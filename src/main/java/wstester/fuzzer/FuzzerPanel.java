package wstester.fuzzer;

import wstester.ui.PlainText;
import wstester.ui.WrapLayout;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyWebSocketMessage;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.RawEditor;
import burp.api.montoya.ui.editor.WebSocketMessageEditor;
import burp.api.montoya.websocket.BinaryMessage;
import burp.api.montoya.websocket.TextMessage;
import burp.api.montoya.websocket.extension.ExtensionWebSocket;
import burp.api.montoya.websocket.extension.ExtensionWebSocketCreation;
import burp.api.montoya.websocket.extension.ExtensionWebSocketCreationStatus;
import burp.api.montoya.websocket.extension.ExtensionWebSocketMessageHandler;
import wstester.core.Correlator;
import wstester.core.Palette;
import wstester.core.WsContext;
import wstester.core.WsEntry;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.*;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Intruder-style WebSocket fuzzer: one connection, a templated message with a
 * marker, and a payload list sent sequentially. Responses received within the
 * delay window after each send are attributed to that payload (best-effort,
 * since WebSocket traffic is asynchronous).
 */
public final class FuzzerPanel extends JPanel implements WsContext.FuzzerSink {

    private final WsContext ctx;

    private volatile HttpRequest target;
    private final JLabel targetLabel = new JLabel("No target — send one from the history.");
    private RawEditor templateEditor;
    private final RawEditor payloadsEditor;
    private final JTextField markerField = new JTextField("§", 4);
    private final JSpinner delaySpinner = new JSpinner(new SpinnerNumberModel(300, 0, 60000, 50));

    // Payload source: a typed list, or an Intruder-style number range.
    private final JComboBox<String> payloadType =
            new JComboBox<>(new String[]{"List (one per line)", "Numbers (range)"});
    private final JSpinner numFrom = new JSpinner(new SpinnerNumberModel(1L, -1_000_000_000L, 1_000_000_000L, 1L));
    private final JSpinner numTo = new JSpinner(new SpinnerNumberModel(1000L, -1_000_000_000L, 1_000_000_000L, 1L));
    private final JSpinner numStep = new JSpinner(new SpinnerNumberModel(1L, 1L, 1_000_000L, 1L));
    private final JSpinner numPad = new JSpinner(new SpinnerNumberModel(0, 0, 12, 1));
    private final JLabel payloadCount = new JLabel("");
    private static final int MAX_PAYLOADS = 500_000;
    private static final int MAX_LOG_CHARS = 1_000_000;

    // Phoenix mode: join a topic once, then send each payload as an event on it.
    private final JCheckBox phoenixMode = new JCheckBox("Phoenix (join topic, fix refs)");
    private final JTextField fzTopic = new JTextField("", 12);
    // Body sent with phx_join. Blank = {} (unchanged). Set it for channels that need join params.
    private final JTextField fzJoinParams = new JTextField("", 16);

    private final JButton startBtn = new JButton("Start attack");
    private final JButton stopBtn = new JButton("Stop");
    private final JProgressBar progress = new JProgressBar();

    private final ResultModel resultModel = new ResultModel();
    private final JTable resultTable = new JTable(resultModel);

    // Live activity log so you can see the join result and every frame received.
    private final JTextArea activityLog = new JTextArea(6, 40);

    // Intruder-style pop-out results window (table + request/response panes).
    private JDialog resultsWindow;
    private WebSocketMessageEditor reqView;
    private WebSocketMessageEditor respView;

    private final List<String> liveResponses = Collections.synchronizedList(new ArrayList<>());
    private final Object replySignal = new Object(); // notified when a reply arrives
    private volatile boolean running = false;
    private volatile Thread worker;
    private volatile ExtensionWebSocket activeSocket; // the current run's socket, so stop() can close it now
    private volatile boolean disposed = false;        // extension unloaded
    private volatile boolean peerClosed = false;      // set when the server closes the socket mid-run

    public FuzzerPanel(WsContext ctx) {
        super(new BorderLayout());
        this.ctx = ctx;

        payloadsEditor = ctx.api.userInterface().createRawEditor();
        payloadsEditor.setEditable(true);
        templateEditor = ctx.api.userInterface().createRawEditor();
        templateEditor.setEditable(true);

        targetLabel.setForeground(Palette.muted(ctx.api));

        JPanel cfg = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 2));
        cfg.add(new JLabel("Marker:"));
        markerField.setToolTipText("Burp Intruder style: wrap the value to fuzz with this on BOTH sides, "
                + "e.g. {\"doc_id\":§1800§}. Each §…§ span is replaced by the payload.");
        cfg.add(markerField);
        cfg.add(new JLabel("(wrap the value: §1800§)"));
        cfg.add(new JLabel("   Delay (ms):"));
        cfg.add(delaySpinner);

        JPanel pcfg = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 2));
        pcfg.add(new JLabel("Payloads:"));
        pcfg.add(payloadType);
        pcfg.add(new JLabel("from"));
        pcfg.add(numFrom);
        pcfg.add(new JLabel("to"));
        pcfg.add(numTo);
        pcfg.add(new JLabel("step"));
        pcfg.add(numStep);
        pcfg.add(new JLabel("pad"));
        pcfg.add(numPad);
        JButton fillBtn = new JButton("Fill list");
        fillBtn.setToolTipText("Write the generated numbers into the Payloads box so you can tweak them");
        fillBtn.addActionListener(e -> fillList());
        pcfg.add(fillBtn);
        payloadCount.setForeground(Palette.muted(ctx.api));
        pcfg.add(payloadCount);

        payloadType.addActionListener(e -> updatePayloadMode());
        for (JSpinner s : new JSpinner[]{numFrom, numTo, numStep, numPad}) {
            s.addChangeListener(e -> updateCount());
        }

        JPanel fzcfg = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 2));
        fzcfg.add(phoenixMode);
        fzcfg.add(new JLabel("topic override:"));
        fzcfg.add(fzTopic);
        fzcfg.add(new JLabel("join params:"));
        fzcfg.add(fzJoinParams);
        fzTopic.setToolTipText("Leave blank to use the topic in the template frame; set it to join a different topic");
        fzJoinParams.setToolTipText("JSON body sent with phx_join, e.g. {\"token\":\"…\"}. "
                + "Leave blank to join with {} (the default). Set it for channels that reject a bare join.");
        phoenixMode.setToolTipText("Template = a full frame with the marker anywhere (event name OR inside the body). "
                + "Joins the frame's topic once, keeps a heartbeat, and rewrites join_ref/ref for every send.");
        phoenixMode.addActionListener(e -> {
            fzTopic.setEnabled(phoenixMode.isSelected());
            fzJoinParams.setEnabled(phoenixMode.isSelected());
        });
        fzTopic.setEnabled(false);
        fzJoinParams.setEnabled(false);

        JPanel config = new JPanel();
        config.setLayout(new BoxLayout(config, BoxLayout.Y_AXIS));
        JPanel tl = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 2));
        JButton tokenBtn = new JButton("Latest token");
        tokenBtn.setToolTipText("Load the newest ?token= WebSocket upgrade from Burp's history as the target (fresh token)");
        tokenBtn.addActionListener(e -> pullLatestToken());
        JButton pickBtn = new JButton("Pick token…");
        pickBtn.setToolTipText("Choose WHICH captured socket to use — shows the user channel (user:<id>) seen on each, "
                + "so you can pick the one that owns the resource you're testing");
        pickBtn.addActionListener(e -> pickToken());
        tl.add(tokenBtn);
        tl.add(pickBtn);
        tl.add(targetLabel);
        config.add(tl);
        config.add(cfg);
        config.add(pcfg);
        config.add(fzcfg);
        updatePayloadMode();

        // Template with Intruder-style marker buttons: select the value, click "Add §".
        JPanel templatePanel = new JPanel(new BorderLayout());
        JPanel tmBar = new JPanel(new WrapLayout(FlowLayout.LEFT, 4, 2));
        JButton addMarker = new JButton("Add §");
        addMarker.setToolTipText("Select the value in the template, then click to wrap it with the marker");
        addMarker.addActionListener(e -> wrapSelection());
        JButton clearMarker = new JButton("Clear §");
        clearMarker.setToolTipText("Remove all markers from the template");
        clearMarker.addActionListener(e -> clearMarkers());
        tmBar.add(addMarker);
        tmBar.add(clearMarker);
        tmBar.add(new JLabel("— select the value to fuzz, then click Add §"));
        templatePanel.add(tmBar, BorderLayout.NORTH);
        templatePanel.add(templateEditor.uiComponent(), BorderLayout.CENTER);

        JSplitPane io = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                titled("Message template  (marker is replaced by each payload)", templatePanel),
                titled("Payloads  (List mode: one per line — or use Numbers range above)",
                        payloadsEditor.uiComponent()));
        io.setResizeWeight(0.62);

        startBtn.addActionListener(e -> start());
        stopBtn.addActionListener(e -> stop());
        stopBtn.setEnabled(false);
        JButton popBtn = new JButton("Results window ⧉");
        popBtn.setToolTipText("Open the results in a separate window (Intruder-style) with Request/Response panes — easy to screenshot");
        popBtn.addActionListener(e -> openResultsWindow());
        JButton clearBtn = new JButton("Clear results");
        clearBtn.setToolTipText("Remove all rows from the results table");
        clearBtn.addActionListener(e -> resultModel.clear());
        JPanel controls = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 3));
        controls.add(startBtn);
        controls.add(stopBtn);
        controls.add(clearBtn);
        controls.add(popBtn);
        controls.add(progress);

        JPanel north = new JPanel(new BorderLayout());
        north.add(config, BorderLayout.NORTH);
        north.add(io, BorderLayout.CENTER);
        north.add(controls, BorderLayout.SOUTH);

        resultTable.setShowGrid(false);
        resultTable.setIntercellSpacing(new Dimension(0, 1));
        resultTable.setAutoCreateRowSorter(true); // sort by Status / Len to spot the odd one out (Intruder-style)
        resultTable.getColumnModel().getColumn(2).setCellRenderer(statusRenderer());
        PlainText.table(resultTable);
        resultTable.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mouseClicked(java.awt.event.MouseEvent e) {
                if (e.getClickCount() == 2) openResultsWindow(); // inspect request/response in the pop-out
            }
        });

        // Live activity log: connect / join result / every received frame / socket close.
        activityLog.setEditable(false);
        activityLog.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        JButton clearLogBtn = new JButton("Clear log");
        clearLogBtn.addActionListener(e -> activityLog.setText(""));
        JPanel logPanel = new JPanel(new BorderLayout());
        JPanel logBar = new JPanel(new WrapLayout(FlowLayout.LEFT, 4, 1));
        logBar.add(new JLabel("Activity log  (join result, <<< = frame received):"));
        logBar.add(clearLogBtn);
        logPanel.add(logBar, BorderLayout.NORTH);
        logPanel.add(new JScrollPane(activityLog), BorderLayout.CENTER);

        // Open the pop-out window (with Request/Response panes) to inspect a row.
        JSplitPane resultsAndLog = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                titled("Results  (double-click a row, or use \"Results window\", to see request / response)",
                        new JScrollPane(resultTable)),
                logPanel);
        resultsAndLog.setResizeWeight(0.65);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, north, resultsAndLog);
        split.setResizeWeight(0.5);
        add(split, BorderLayout.CENTER);
    }

    @Override
    public void seed(HttpRequest upgradeRequest, String baseMessage) {
        SwingUtilities.invokeLater(() -> {
            this.target = upgradeRequest;
            targetLabel.setText("Target: " + shortTarget(upgradeRequest));
            targetLabel.setForeground(Palette.ok(ctx.api));
            // Load the frame into the template so every "Send to Fuzzer" prepares a
            // fresh attack. Don't clobber the template while an attack is in flight.
            if (baseMessage != null && !baseMessage.isEmpty() && !running) {
                templateEditor.setContents(ByteArray.byteArray(baseMessage));
                templateEditor.setCaretPosition(0);
            }
        });
    }

    private static String shortTarget(HttpRequest up) {
        String u = WsEntry.urlOf(up);
        int q = u.indexOf('?');
        return q >= 0 ? u.substring(0, q) : u;
    }

    /** Pull the newest ?token= WebSocket upgrade from Burp's history as the target. */
    private void pullLatestToken() {
        new SwingWorker<HttpRequest, Void>() {
            @Override protected HttpRequest doInBackground() {
                HttpRequest best = null;
                for (ProxyWebSocketMessage m : ctx.api.proxy().webSocketHistory()) {
                    HttpRequest up = m.upgradeRequest();
                    try {
                        if (up != null && up.url() != null && up.url().contains("token=")) best = up;
                    } catch (Exception ignored) { }
                }
                return best;
            }
            @Override protected void done() {
                try {
                    HttpRequest up = get();
                    if (up == null) {
                        JOptionPane.showMessageDialog(FuzzerPanel.this,
                                "No WebSocket upgrade with a ?token= found in Burp history.\n"
                                + "Open the app in your browser (through Burp) so a fresh socket is captured, then retry.");
                        return;
                    }
                    target = up;
                    targetLabel.setText("Target: " + shortTarget(up) + "  (fresh token)");
                    targetLabel.setForeground(Palette.ok(ctx.api));
                } catch (Exception ex) {
                    ctx.error(ex);
                }
            }
        }.execute();
    }

    /** One captured socket: its upgrade request plus the user:&lt;id&gt; channels seen on it. */
    private static final class TokenChoice {
        final HttpRequest up;
        final String target;
        final java.util.LinkedHashSet<String> topics = new java.util.LinkedHashSet<>();
        TokenChoice(HttpRequest up, String target) { this.up = up; this.target = target; }
    }

    /** Short, non-revealing fingerprint of the token (last 6 chars) so sockets can be told apart. */
    private static String tokenFp(HttpRequest up) {
        try {
            String u = up.url();
            int i = u.indexOf("token=");
            if (i < 0) return "no-token";
            String t = u.substring(i + 6);
            int amp = t.indexOf('&');
            if (amp >= 0) t = t.substring(0, amp);
            return t.length() <= 6 ? t : "…" + t.substring(t.length() - 6);
        } catch (Exception e) { return "?"; }
    }

    /**
     * Let the user choose WHICH captured socket to target. Groups Burp's WebSocket history
     * by upgrade (each socket has a unique token) and annotates each with the user:&lt;id&gt;
     * channel(s) seen on it, so you can pick the socket that owns the resource you're testing
     * (e.g. the user that owns the document) instead of blindly taking the newest.
     */
    private void pickToken() {
        new SwingWorker<java.util.List<TokenChoice>, Void>() {
            @Override protected java.util.List<TokenChoice> doInBackground() {
                java.util.LinkedHashMap<String, TokenChoice> byUrl = new java.util.LinkedHashMap<>();
                for (ProxyWebSocketMessage m : ctx.api.proxy().webSocketHistory()) {
                    HttpRequest up = m.upgradeRequest();
                    String url;
                    try { url = (up == null) ? null : up.url(); } catch (Exception e) { url = null; }
                    if (url == null || !url.contains("token=")) continue;
                    TokenChoice c = byUrl.get(url);
                    if (c == null) { c = new TokenChoice(up, shortTarget(up)); byUrl.put(url, c); }
                    try {
                        String[] f = Correlator.phoenixFrame(m.payload().toString());
                        if (f != null && f[0] != null && f[0].startsWith("user:")) c.topics.add(f[0]);
                    } catch (Exception ignored) { }
                }
                java.util.List<TokenChoice> list = new ArrayList<>(byUrl.values());
                java.util.Collections.reverse(list); // newest sockets near the top
                return list;
            }
            @Override protected void done() {
                try {
                    java.util.List<TokenChoice> choices = get();
                    if (choices.isEmpty()) {
                        JOptionPane.showMessageDialog(FuzzerPanel.this,
                                "No WebSocket upgrade with a ?token= found in Burp history.\n"
                                + "Open the app in your browser (through Burp) so a socket is captured, then retry.");
                        return;
                    }
                    String[] labels = new String[choices.size()];
                    for (int i = 0; i < choices.size(); i++) {
                        TokenChoice c = choices.get(i);
                        String who = c.topics.isEmpty() ? "(no user channel seen)" : String.join(" ", c.topics);
                        labels[i] = who + "   —   " + c.target + "   [" + tokenFp(c.up) + "]";
                    }
                    Object chosen = JOptionPane.showInputDialog(FuzzerPanel.this,
                            "Pick the socket to use as the target.\n"
                            + "The user:<id> shown is the channel seen on that socket = the token's owner.\n"
                            + "Pick the one that owns the resource you're testing.",
                            "Pick token", JOptionPane.PLAIN_MESSAGE, null, labels, labels[0]);
                    if (chosen == null) return;
                    int idx = java.util.Arrays.asList(labels).indexOf(chosen);
                    if (idx < 0) return;
                    TokenChoice c = choices.get(idx);
                    target = c.up;
                    String who = c.topics.isEmpty() ? "" : "  (" + String.join(" ", c.topics) + ")";
                    targetLabel.setText("Target: " + c.target + who);
                    targetLabel.setForeground(Palette.ok(ctx.api));
                } catch (Exception ex) {
                    ctx.error(ex);
                }
            }
        }.execute();
    }

    private boolean numbersMode() { return payloadType.getSelectedIndex() == 1; }

    private void updatePayloadMode() {
        boolean nums = numbersMode();
        numFrom.setEnabled(nums);
        numTo.setEnabled(nums);
        numStep.setEnabled(nums);
        numPad.setEnabled(nums);
        payloadsEditor.setEditable(!nums);
        updateCount();
    }

    private void updateCount() {
        if (!numbersMode()) { payloadCount.setText(""); return; }
        long from = asLong(numFrom);
        long to = asLong(numTo);
        long step = asLong(numStep);
        if (step <= 0 || to < from) { payloadCount.setText("invalid range"); return; }
        long count = (to - from) / step + 1;
        payloadCount.setText(count + (count > MAX_PAYLOADS ? " (capped at " + MAX_PAYLOADS + ")" : "") + " payloads");
    }

    /** Builds the payload list from the current source (typed list or number range). */
    /** Build the payload list from a typed list. Strips stray CR/LF so a Windows list does not
     *  leave a trailing "\r" inside the JSON frame (which would be invalid and dropped). */
    static List<String> fromList(String text) {
        List<String> list = new ArrayList<>();
        for (String raw : text.split("\\R", -1)) {
            String line = raw.replace("\r", "").replace("\n", "");
            if (!line.isEmpty()) list.add(line);
        }
        return list;
    }

    /** Build the number range, capped at MAX_PAYLOADS. Pure, so it runs off the EDT. */
    static List<String> numbers(long from, long to, long step, int pad) {
        if (step <= 0) throw new IllegalArgumentException("Step must be >= 1.");
        if (to < from) throw new IllegalArgumentException("\"to\" must be >= \"from\".");
        List<String> list = new ArrayList<>();
        for (long v = from; v <= to && list.size() < MAX_PAYLOADS; v += step) {
            list.add(pad > 0 ? String.format("%0" + pad + "d", v) : Long.toString(v));
        }
        return list;
    }

    /** Read a spinner's value as a long regardless of the Number subtype it returns. */
    private static long asLong(JSpinner spinner) {
        return ((Number) spinner.getValue()).longValue();
    }

    private void fillList() {
        commitSpinners();
        final long from = asLong(numFrom), to = asLong(numTo), step = asLong(numStep);
        final int pad = (int) asLong(numPad);
        // Build off the EDT: a wide range is up to MAX_PAYLOADS strings.
        new SwingWorker<List<String>, Void>() {
            @Override protected List<String> doInBackground() { return numbers(from, to, step, pad); }
            @Override protected void done() {
                try {
                    List<String> nums = get();
                    payloadType.setSelectedIndex(0); // switch to List so the box is used
                    payloadsEditor.setContents(ByteArray.byteArray(String.join("\n", nums)));
                } catch (Exception ex) {
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    JOptionPane.showMessageDialog(FuzzerPanel.this, cause.getMessage());
                }
            }
        }.execute();
    }

    private void start() {
        if (running) {
            if (worker != null && worker.isAlive()) {
                JOptionPane.showMessageDialog(this, "An attack is already running — press Stop first.");
                return;
            }
            running = false; // a previous run left the state stuck; recover so Start works again
        }
        commitSpinners();
        if (target == null) {
            JOptionPane.showMessageDialog(this,
                    "No target yet — the fuzzer needs a socket to connect to. Set one:\n"
                    + "  • click \"Latest token\" above (grabs the newest ?token= socket from Burp), or\n"
                    + "  • right-click a row in History / Pairs → Send to WS Fuzzer");
            return;
        }
        final boolean phoenix = phoenixMode.isSelected();
        final String template = templateEditor.getContents().toString();
        final String marker = markerField.getText().isEmpty() ? "§" : markerField.getText();
        final String topic = fzTopic.getText().trim();
        if (countOccurrences(template, marker) < 2) {
            JOptionPane.showMessageDialog(this,
                    "Wrap the value you want to fuzz with " + marker + " on both sides "
                    + "(Burp Intruder style).\nThe actual values come from the Payloads above.\n\n"
                    + "Example: [\"1\",\"1\",\"user:494\",\"get_document\",{\"doc_id\":" + marker + "1800" + marker + "}]");
            return;
        }
        if (phoenix && Correlator.phoenixFrame(applyMarkers(template, "0", marker)) == null) {
            JOptionPane.showMessageDialog(this,
                    "Phoenix mode: the template must be a full frame, e.g.\n"
                    + "[\"1\",\"1\",\"user:494\",\"get_document\",{\"doc_id\":" + marker + "1800" + marker + "}]");
            return;
        }
        final String joinParams = fzJoinParams.getText().trim();
        if (phoenix && !joinParams.isEmpty() && !looksLikeJsonObject(joinParams)) {
            JOptionPane.showMessageDialog(this,
                    "Join params must be a JSON object, e.g. {\"token\":\"…\"}.\n"
                    + "Leave the field blank to join with {} (the default).");
            return;
        }
        // Read the payload source on the EDT; the list is built on the worker thread so a wide
        // Numbers range (up to MAX_PAYLOADS) does not freeze the UI.
        final boolean numbers = numbersMode();
        final String listText = payloadsEditor.getContents().toString();
        final long nFrom = asLong(numFrom), nTo = asLong(numTo), nStep = asLong(numStep);
        final int nPad = (int) asLong(numPad);
        final int delay = (int) asLong(delaySpinner);

        resultModel.clear();
        openResultsWindow(); // Intruder-style: show the attack results window
        // Make sure the previous run is fully torn down before the next one starts,
        // otherwise a stale socket/heartbeat leaks into it (ref counter continues,
        // a duplicate phx_join is sent, and the real frame is dropped).
        final Thread prev = worker;
        closeActiveSocket();
        startBtn.setEnabled(false);
        stopBtn.setEnabled(true);
        progress.setMinimum(0);
        progress.setValue(0);
        progress.setStringPainted(true);

        worker = new Thread(() -> {
            // Wait for the previous run to fully tear down FIRST. Its finally block sets
            // running=false, so we must flip running=true AFTER that — otherwise the old
            // teardown switches the new run off and its loop exits immediately (0 results).
            if (prev != null && prev.isAlive()) {
                prev.interrupt();
                try { prev.join(3000); } catch (InterruptedException ignored) { return; }
            }
            if (disposed) return;
            final List<String> payloads;
            try {
                payloads = numbers ? numbers(nFrom, nTo, nStep, nPad) : fromList(listText);
            } catch (IllegalArgumentException ex) {
                finishWithError(ex.getMessage());
                resetControls();
                return;
            }
            if (payloads.isEmpty()) {
                finishWithError("No payloads.");
                resetControls();
                return;
            }
            ctx.log("Fuzzer: start — phoenix=" + phoenix + ", payloads=" + payloads.size()
                    + ", target=" + shortTarget(target));
            SwingUtilities.invokeLater(() -> progress.setMaximum(payloads.size()));
            running = true;
            if (phoenix) runPhoenix(topic, template, marker, payloads, delay, joinParams);
            else runAttack(template, marker, payloads, delay);
        }, "ws-fuzzer");
        worker.setDaemon(true);
        worker.start();
    }

    private void runAttack(String template, String marker, List<String> payloads, int delay) {
        ExtensionWebSocket socket = null;
        Registration reg = null;
        try {
            ctx.log("Fuzzer: connecting to " + shortTarget(target));
            setStatus("connecting…");
            // Create on this (long-lived) worker thread, like the Repeater — see runPhoenix.
            final ExtensionWebSocketCreation creation = ctx.api.websockets().createWebSocket(target);
            ctx.log("Fuzzer: connect status = " + creation.status());
            if (creation.status() != ExtensionWebSocketCreationStatus.SUCCESS
                    || creation.webSocket().isEmpty()) {
                addResult(0, "connect", "", List.of("CONNECTION FAILED: " + creation.status() + " — use “Latest token” for a fresh token")); finishWithError("Connection failed: " + creation.status() + ". Click “Latest token” to load a fresh one.");
                return;
            }
            socket = creation.webSocket().get();
            activeSocket = socket;
            reg = socket.registerMessageHandler(new ExtensionWebSocketMessageHandler() {
                @Override public void textMessageReceived(TextMessage m) { liveResponses.add(m.payload()); }
                @Override public void binaryMessageReceived(BinaryMessage m) {
                    liveResponses.add("[binary " + m.payload().length() + " bytes]");
                }
            });

            int i = 0;
            for (String payload : payloads) {
                if (!running) break;
                String message = applyMarkers(template, payload, marker);
                liveResponses.clear();
                socket.sendTextMessage(message);
                sleep(delay);
                List<String> snapshot;
                synchronized (liveResponses) {
                    snapshot = new ArrayList<>(liveResponses);
                }
                addResult(++i, payload, message, snapshot);
                final int done = i;
                SwingUtilities.invokeLater(() -> progress.setValue(done));
            }
        } catch (Throwable ex) {
            ctx.error(ex);
            finishWithError("Error: " + ex);
        } finally {
            if (activeSocket == socket) activeSocket = null;
            try { if (socket != null) socket.close(); } catch (Exception ignored) {}
            try { if (reg != null) reg.deregister(); } catch (Exception ignored) {}
            SwingUtilities.invokeLater(() -> {
                running = false;
                startBtn.setEnabled(true);
                stopBtn.setEnabled(false);
            });
        }
    }

    /**
     * Phoenix fuzzing: the template is a FULL frame with the marker anywhere
     * (event name or inside the body). Joins the frame's topic once, keeps a
     * heartbeat, then for each payload replaces the marker, rewrites join_ref/ref
     * with live values, and sends — so e.g. [..,"get_document",{"doc_id":§1800§}]
     * sweeps doc_id on a properly joined channel.
     */
    private void runPhoenix(String topicOverride, String template, String marker,
                            List<String> payloads, int delay, String joinParams) {
        final String joinBody = (joinParams == null || joinParams.isEmpty()) ? "{}" : joinParams;
        ExtensionWebSocket socket = null;
        Registration reg = null;
        Thread heartbeat = null;
        try {
            String[] base = Correlator.phoenixFrame(template);
            if (base == null) {
                finishWithError("Phoenix mode: the template must be a full frame, e.g.\n"
                        + "[\"1\",\"1\",\"user:494\",\"get_document\",{\"doc_id\":" + marker + "1800" + marker + "}]");
                return;
            }
            // If the topic is the same for every payload (marker is in the body, not the
            // topic), a failed join will fail for all of them — so we abort after the first.
            final boolean topicConstant = (topicOverride != null && !topicOverride.isEmpty())
                    || base[0] == null || !base[0].contains(marker);

            peerClosed = false;
            ctx.log("Fuzzer[phoenix]: connecting to " + shortTarget(target));
            logUi("connecting to " + shortTarget(target) + " …");
            setStatus("connecting…");
            // Create the socket on THIS worker thread (alive for the whole run), exactly like
            // the Repeater — not on a short-lived executor that terminates right after creation,
            // which can leave the socket unstable so the server drops it on the first real frame.
            final ExtensionWebSocketCreation creation = ctx.api.websockets().createWebSocket(target);
            ctx.log("Fuzzer[phoenix]: connect status = " + creation.status());
            logUi("connect status = " + creation.status());
            if (creation.status() != ExtensionWebSocketCreationStatus.SUCCESS
                    || creation.webSocket().isEmpty()) {
                addResult(0, "connect", "", List.of("CONNECTION FAILED: " + creation.status() + " — use “Latest token” for a fresh token")); finishWithError("Connection failed: " + creation.status() + ". Click “Latest token” to load a fresh one.");
                return;
            }
            socket = creation.webSocket().get();
            activeSocket = socket;
            final ExtensionWebSocket s = socket;
            reg = socket.registerMessageHandler(new ExtensionWebSocketMessageHandler() {
                @Override public void textMessageReceived(TextMessage m) {
                    liveResponses.add(m.payload());
                    signalReply();
                    ctx.log("Fuzzer[phoenix]: <<< " + truncate(m.payload(), 200));
                    logUi("<<< " + truncate(m.payload(), 240));
                }
                @Override public void binaryMessageReceived(BinaryMessage m) {
                    liveResponses.add("[binary " + m.payload().length() + " bytes]");
                    signalReply();
                    logUi("<<< [binary " + m.payload().length() + " bytes]");
                }
                @Override public void onClose() {
                    peerClosed = true;
                    signalReply();
                    ctx.log("Fuzzer[phoenix]: socket closed by peer");
                    logUi("!!! socket CLOSED by server");
                }
            });

            // Start refs high (like a long-lived browser socket) so they don't collide with
            // the low refs the real session's socket is already using on the same token.
            final java.util.concurrent.atomic.AtomicInteger ref =
                    new java.util.concurrent.atomic.AtomicInteger(1000 + new java.util.Random().nextInt(9000));

            // Heartbeat so the socket is not dropped during a long run.
            heartbeat = new Thread(() -> {
                try {
                    while (running) {
                        Thread.sleep(25_000);
                        if (!running) break;
                        s.sendTextMessage("[null,\"" + ref.incrementAndGet() + "\",\"phoenix\",\"heartbeat\",{}]");
                    }
                } catch (InterruptedException ignored) {
                } catch (Exception e) {
                    ctx.error(e); // surface a failed heartbeat in Burp's extension error stream
                }
            }, "ws-fuzzer-hb");
            heartbeat.setDaemon(true);
            heartbeat.start();

            setStatus("firing " + payloads.size() + "…");
            // Join the topic that is in each frame, re-joining when it changes (like the Repeater):
            // fuzzing user:§id§ joins user:<id> per payload; a constant topic joins once.
            String joinedTopic = null;
            String joinRef = null;
            int i = 0;
            for (String payload : payloads) {
                if (!running) break;
                String[] f = Correlator.phoenixFrame(applyMarkers(template, payload, marker));
                if (f == null) { addResult(++i, payload, "", List.of("(template no longer a valid frame)")); continue; }
                String topic = (topicOverride != null && !topicOverride.isEmpty()) ? topicOverride : f[0];
                String event = f[1];
                String body = (f[2] == null || f[2].isEmpty()) ? "{}" : f[2];

                // (Re)join only when this payload's topic differs from the one we joined.
                if (!topic.equals(joinedTopic)) {
                    setStatus("joining " + topic + "…");
                    joinRef = String.valueOf(ref.incrementAndGet());
                    String joinMsg = "[\"" + joinRef + "\",\"" + joinRef + "\"," + jstr(topic) + ",\"phx_join\"," + joinBody + "]";
                    liveResponses.clear();
                    logUi(">>> phx_join " + topic);
                    s.sendTextMessage(joinMsg);
                    List<String> joinReply = waitForReply(Math.max(delay, 5000), joinRef, topic, null);
                    String joinStatus = statusOf(joinReply);
                    ctx.log("Fuzzer[phoenix]: join " + topic + " → "
                            + (joinStatus.isEmpty() ? "(no reply)" : joinStatus));
                    logUi("join " + topic + " → " + (joinStatus.isEmpty() ? "NO REPLY" : joinStatus.toUpperCase()));
                    // A channel is joined ONLY when phx_reply status=ok comes back. If the
                    // reply is an error OR never arrives, the channel is NOT joined — sending
                    // the event now would hit an unjoined channel and be silently ignored.
                    if (!"ok".equals(joinStatus)) {
                        List<String> note = joinReply.isEmpty()
                                ? List.of("(no phx_reply to phx_join — channel NOT joined; "
                                        + "the socket's token likely cannot join " + topic + ")")
                                : joinReply;
                        addResult(++i, payload, joinMsg, note);
                        final int d1 = i;
                        SwingUtilities.invokeLater(() -> progress.setValue(d1));
                        // A constant topic fails the same way for every payload — stop now
                        // and explain, instead of firing hundreds of identical failures.
                        if (topicConstant) {
                            finishWithError("Could not join " + topic + " — "
                                    + (joinReply.isEmpty()
                                        ? "the server sent no reply to phx_join."
                                        : "the server replied:\n" + relevantResponse(joinReply))
                                    + "\n\nNothing runs until the channel is joined.\n"
                                    + "• Click \"Latest token\" after loading the app as THIS user "
                                    + "(so the socket carries that user's token), or\n"
                                    + "• change the topic to the user the token belongs to.");
                            return;
                        }
                        continue;
                    }
                    joinedTopic = topic;
                    // Small settle so the channel's after_join can run before the first push.
                    sleep(300);
                }

                String r = String.valueOf(ref.incrementAndGet());
                String msg = "[\"" + joinRef + "\",\"" + r + "\"," + jstr(topic) + "," + jstr(event) + "," + body + "]";
                liveResponses.clear();
                logUi(">>> " + truncate(msg, 240));
                s.sendTextMessage(msg);
                // Wait for the reply whose ref matches THIS frame (not just the first reply):
                // a slow reply can straddle into the next payload's window and be misattributed
                // (off-by-one), which would flag the wrong password as "ok".
                // Match the phx_reply whose ref is THIS frame's, OR a phx_error/phx_close for this
                // channel (the server sends those with ref = the channel's join_ref, not the push
                // ref): a payload that crashes the channel is the answer to that payload, not a
                // timeout, and the next payload must rejoin or it would only ever see "unmatched
                // topic" from then on.
                List<String> resp = waitForReply(Math.max(delay, 5000), r, topic, joinRef);
                boolean channelDied = false;
                for (String rr : resp) {
                    String[] ff = Correlator.phoenixFrame(rr);
                    if (ff != null && ("phx_error".equals(ff[1]) || "phx_close".equals(ff[1]))) channelDied = true;
                }
                if (resp.isEmpty() && !peerClosed) logUi("    (no reply within " + Math.max(delay, 5000) + "ms)");
                addResult(++i, payload, msg, peerClosed && resp.isEmpty()
                        ? List.of("(socket was closed by the server — no reply)") : resp);
                final int done = i;
                SwingUtilities.invokeLater(() -> progress.setValue(done));
                // If the server dropped the socket, every later send hits a dead connection.
                // Stop now and explain instead of firing the rest into nothing.
                if (peerClosed) {
                    logUi("stopping: socket is closed — the server rejected the \"" + event + "\" push on " + topic);
                    finishWithError("The server CLOSED the socket right after the \"" + event + "\" push on "
                            + topic + " — WITHOUT a reply.\n\n"
                            + "The join worked, so the push itself is what the server objected to. One common cause is "
                            + "a token acting on a resource it does not own, e.g. a doc_id of a different user.\n\n"
                            + "Things to try:\n"
                            + "• use the token of the user that OWNS this resource (reload the app signed in as "
                            + "that user, then click \"Latest token\"), or\n"
                            + "• keep this token but target a resource that belongs to " + topic + ".\n\n"
                            + "The server sends no reply before closing, so reconnecting won't recover the answer.");
                    break;
                }
                // The channel process crashed on this payload (phx_error). It is no longer joined,
                // so force a rejoin before the next payload instead of firing into an unmatched topic.
                if (channelDied) {
                    logUi("channel " + topic + " crashed on this payload — rejoining for the next one");
                    joinedTopic = null;
                }
                if (delay > 0) sleep(delay); // pacing between payloads
            }
        } catch (Throwable ex) {
            ctx.error(ex);
            finishWithError("Error: " + ex);
        } finally {
            running = false;
            if (activeSocket == socket) activeSocket = null;
            if (heartbeat != null) heartbeat.interrupt();
            try { if (socket != null) socket.close(); } catch (Exception ignored) {}
            try { if (reg != null) reg.deregister(); } catch (Exception ignored) {}
            SwingUtilities.invokeLater(() -> {
                startBtn.setEnabled(true);
                stopBtn.setEnabled(false);
            });
        }
    }

    private List<String> snapshot() {
        synchronized (liveResponses) { return new ArrayList<>(liveResponses); }
    }

    /**
     * Wait for the server's answer to the frame we just sent, up to {@code capMs}:
     *   - a phx_reply whose ref MATCHES {@code expectRef} — matching by ref (not "first reply
     *     seen") is essential, since a slow reply can land in the next payload's window and be
     *     credited to the wrong payload (off-by-one), which would mark the wrong password "ok"; or
     *   - a phx_error / phx_close for {@code topic} — a channel crash is the answer to the payload
     *     that caused it, not a timeout. The server emits those with ref = the channel's join_ref
     *     (not the push ref), so they are matched on topic (and {@code joinRef} when given).
     * Returns a one-element list with the matching frame, or empty if none arrived in time.
     */
    private List<String> waitForReply(int capMs, String expectRef, String topic, String joinRef) {
        long deadline = System.currentTimeMillis() + Math.max(capMs, 0);
        while (true) {
            // Scan BEFORE the termination check so a reply delivered together with the close
            // frame (same poll) is still returned rather than lost to peerClosed.
            for (String r : snapshot()) {
                String[] f = Correlator.phoenixFrame(r);
                if (f == null) continue;
                String ev = f[1];
                if ("phx_reply".equals(ev) && (expectRef == null || expectRef.equals(frameRef(r)))) {
                    return List.of(r);
                }
                if (("phx_error".equals(ev) || "phx_close".equals(ev))
                        && (topic == null || topic.equals(f[0]))
                        && (joinRef == null || joinRef.equals(frameRef(r)))) {
                    return List.of(r);
                }
            }
            long remaining = deadline - System.currentTimeMillis();
            if (!running || peerClosed || remaining <= 0) {
                return java.util.Collections.emptyList();
            }
            // Block until a reply arrives (signalReply) or the window ends — no busy polling.
            // The cap bounds the wait so a flipped running/peerClosed flag is still noticed.
            synchronized (replySignal) {
                try {
                    replySignal.wait(Math.min(remaining, 500));
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return java.util.Collections.emptyList();
                }
            }
        }
    }

    /** Wake any thread parked in waitForReply (a reply arrived, the socket closed, or we stopped). */
    private void signalReply() {
        synchronized (replySignal) { replySignal.notifyAll(); }
    }

    /** The 2nd top-level element (the ref) of a Phoenix array frame, unquoted; null if unparseable. */
    private static String frameRef(String frame) {
        if (frame == null) return null;
        String s = frame.trim();
        if (!s.startsWith("[")) return null;
        List<String> elems = new ArrayList<>();
        int depth = 0, start = 1;
        boolean inStr = false;
        for (int i = 1; i < s.length() && elems.size() < 2; i++) {
            char c = s.charAt(i);
            if (inStr) {
                if (c == '\\') i++;                       // skip escaped char
                else if (c == '"') inStr = false;
            } else if (c == '"') {
                inStr = true;
            } else if (c == '[' || c == '{') {
                depth++;
            } else if (c == '}' || (c == ']' && depth > 0)) {
                depth--;
            } else if (depth == 0 && (c == ',' || c == ']')) {
                elems.add(s.substring(start, i).trim());
                start = i + 1;
                if (c == ']') break;
            }
        }
        if (elems.size() < 2) return null;
        String ref = elems.get(1);
        if (ref.length() >= 2 && ref.startsWith("\"") && ref.endsWith("\"")) {
            ref = ref.substring(1, ref.length() - 1);
        }
        return ref;
    }

    /**
     * Burp Intruder style: replace each {@code marker}…{@code marker} span with the payload.
     *
     * <p>JSON-aware: when a marker sits INSIDE a JSON string ({@code {"q":"§x§"}}), the payload
     * is JSON-escaped so a value with {@code "} or {@code \} does not break the frame — without
     * this, fuzzing a string value with anything but plain text produces invalid JSON and the
     * send is dropped. When the marker is in a non-string position ({@code {"id":§1800§}}) the
     * payload is inserted raw, so numbers and raw fragments still work. Digits are unaffected
     * either way, so the Numbers range is unchanged.
     */
    static String applyMarkers(String template, String payload, String marker) {
        if (template == null) return "";
        if (payload == null) payload = "";
        StringBuilder sb = new StringBuilder(template.length() + 16);
        boolean inStr = false, esc = false;
        int i = 0;
        int mlen = Math.max(marker.length(), 1);
        while (i < template.length()) {
            if (template.startsWith(marker, i)) {
                int end = template.indexOf(marker, i + mlen);
                if (end < 0) { sb.append(template.substring(i)); break; }
                sb.append(inStr ? jsonEscape(payload) : payload);
                i = end + mlen;
                continue;
            }
            char c = template.charAt(i);
            // Track JSON string state over the TEMPLATE text (markers are skipped above, so
            // they never affect it) to know whether the next marker is inside a string.
            if (inStr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') inStr = false;
            } else if (c == '"') {
                inStr = true;
            }
            sb.append(c);
            i++;
        }
        return sb.toString();
    }

    /** Cheap shape check: the text is a JSON object ({ … }). Not a full parse. */
    static boolean looksLikeJsonObject(String s) {
        if (s == null) return false;
        String t = s.trim();
        return t.startsWith("{") && t.endsWith("}");
    }

    /** Escape a value so it is safe to drop inside a JSON string literal. */
    private static String jsonEscape(String s) {
        StringBuilder b = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                case '\b': b.append("\\b"); break;
                case '\f': b.append("\\f"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.toString();
    }

    private static int countOccurrences(String s, String sub) {
        if (s == null || sub == null || sub.isEmpty()) return 0;
        int n = 0, i = 0;
        while ((i = s.indexOf(sub, i)) >= 0) { n++; i += sub.length(); }
        return n;
    }

    /** Outcome from a payload's responses: phx_reply status (ok/error), or "error" on phx_error, else "—". */
    private static String statusOf(List<String> responses) {
        String fallback = "";
        for (String r : responses) {
            String[] f = Correlator.phoenixFrame(r);
            String event = f != null ? f[1] : null;
            if ("phx_reply".equals(event)) {
                String st = Correlator.replyStatus(r);
                if (st != null) return st;
            } else if ("phx_error".equals(event)) {
                fallback = "error (channel)";
            }
        }
        if (!fallback.isEmpty()) return fallback;
        return responses.isEmpty() ? "" : "—";
    }

    /** The response that answers our frame (phx_reply/phx_error), not a broadcast. */
    private static String relevantResponse(List<String> responses) {
        for (String r : responses) {
            String[] f = Correlator.phoenixFrame(r);
            if (f != null && ("phx_reply".equals(f[1]) || "phx_error".equals(f[1]))) return r;
        }
        return responses.isEmpty() ? "" : responses.get(0);
    }

    private static String jstr(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    /** Re-enable Start / disable Stop (used when a run ends before its own finally block runs). */
    private void resetControls() {
        SwingUtilities.invokeLater(() -> {
            startBtn.setEnabled(true);
            stopBtn.setEnabled(false);
        });
    }

    private void stop() {
        running = false;
        closeActiveSocket();            // kill the socket now so its heartbeat/handler can't leak into the next run
        signalReply();
        if (worker != null) worker.interrupt();
        // Reset the UI immediately so the user can retry even if the worker is wedged.
        SwingUtilities.invokeLater(() -> {
            startBtn.setEnabled(true);
            stopBtn.setEnabled(false);
        });
    }

    /** Close the current run's socket (if any) so the next run starts from a clean slate. */
    private void closeActiveSocket() {
        ExtensionWebSocket s = activeSocket;
        activeSocket = null;
        if (s == null) return;
        // Closing touches the network, so keep it off the Swing thread.
        Thread t = new Thread(() -> { try { s.close(); } catch (Exception ignored) {} }, "ws-fuzzer-close");
        t.setDaemon(true);
        t.start();
    }

    /** Extension unload: end the run, close the socket and the results window. */
    public void shutdown() {
        disposed = true;
        Thread w = worker;
        stop();
        if (w != null) {
            try { w.join(1000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        }
        SwingUtilities.invokeLater(() -> {
            if (resultsWindow != null) resultsWindow.dispose();
        });
    }

    /** Commit any half-typed spinner value so the range is read correctly. */
    private void commitSpinners() {
        for (JSpinner s : new JSpinner[]{numFrom, numTo, numStep, numPad, delaySpinner}) {
            try { s.commitEdit(); } catch (java.text.ParseException ignored) {}
        }
    }

    /** Intruder "Add §": wrap the selected text with the marker (or insert a pair at the caret). */
    private void wrapSelection() {
        String m = markerField.getText().isEmpty() ? "§" : markerField.getText();
        // Burp editor offsets are byte indices, so splice on bytes to stay correct for non-ASCII.
        byte[] mk = m.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] text = templateEditor.getContents().getBytes();
        int s, e;
        java.util.Optional<burp.api.montoya.ui.Selection> sel = templateEditor.selection();
        if (sel.isPresent()) {
            s = sel.get().offsets().startIndexInclusive();
            e = sel.get().offsets().endIndexExclusive();
        } else {
            s = e = templateEditor.caretPosition();
        }
        s = Math.max(0, Math.min(s, text.length));
        e = Math.max(s, Math.min(e, text.length));
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        out.writeBytes(java.util.Arrays.copyOfRange(text, 0, s));
        out.writeBytes(mk);
        out.writeBytes(java.util.Arrays.copyOfRange(text, s, e));
        out.writeBytes(mk);
        out.writeBytes(java.util.Arrays.copyOfRange(text, e, text.length));
        templateEditor.setContents(ByteArray.byteArray(out.toByteArray()));
        templateEditor.setCaretPosition(e + 2 * mk.length);
    }

    /** Remove every marker from the template. */
    private void clearMarkers() {
        String m = markerField.getText().isEmpty() ? "§" : markerField.getText();
        templateEditor.setContents(ByteArray.byteArray(
                templateEditor.getContents().toString().replace(m, "")));
    }

    private void addResult(int n, String payload, String sentMsg, List<String> responses) {
        SwingUtilities.invokeLater(() -> resultModel.add(
                new Result(n, payload, sentMsg, responses)));
    }

    private void finishWithError(String msg) {
        if (disposed) return;
        SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this, PlainText.dialog(msg)));
    }

    private static void sleep(int ms) {
        if (ms <= 0) return;
        try { Thread.sleep(ms); } catch (InterruptedException ignored) {}
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max) + "…";
    }

    /** Show a short live status on the progress bar (connecting / joining / firing). */
    private void setStatus(String s) {
        SwingUtilities.invokeLater(() -> progress.setString(s));
    }

    /** Append a line to the on-screen activity log (also mirrored to Burp's extension output). */
    private void logUi(String line) {
        String stamped = java.time.LocalTime.now()
                .format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss.SSS")) + "  " + line;
        SwingUtilities.invokeLater(() -> {
            activityLog.append(stamped + "\n");
            int len = activityLog.getDocument().getLength();
            if (len > MAX_LOG_CHARS) activityLog.replaceRange("", 0, len - MAX_LOG_CHARS / 2);
            activityLog.setCaretPosition(activityLog.getDocument().getLength());
        });
    }

    /** Status-cell renderer: ok = green, error = red, else muted. Reused by both tables. */
    private DefaultTableCellRenderer statusRenderer() {
        return new DefaultTableCellRenderer() {
            @Override public Component getTableCellRendererComponent(JTable t, Object v, boolean sel,
                    boolean f, int row, int col) {
                Component c = super.getTableCellRendererComponent(t, v, sel, f, row, col);
                if (!sel) {
                    String s = String.valueOf(v);
                    if ("ok".equalsIgnoreCase(s)) c.setForeground(Palette.ok(ctx.api));
                    else if (s.startsWith("error")) c.setForeground(Palette.bad(ctx.api));
                    else c.setForeground(Palette.muted(ctx.api));
                }
                return c;
            }
        };
    }

    /**
     * Intruder-style separate window: the same results table on top, Request (the frame
     * that was sent) and Response (the reply) panes below. Opens on Start and via the
     * "Results window" button; being its own window makes it easy to resize and screenshot.
     */
    private void openResultsWindow() {
        if (resultsWindow == null) {
            reqView = ctx.api.userInterface().createWebSocketMessageEditor(EditorOptions.READ_ONLY);
            respView = ctx.api.userInterface().createWebSocketMessageEditor(EditorOptions.READ_ONLY);
            JTable wt = new JTable(resultModel);
            wt.setShowGrid(false);
            wt.setIntercellSpacing(new Dimension(0, 1));
            wt.setAutoCreateRowSorter(true);
            wt.getColumnModel().getColumn(2).setCellRenderer(statusRenderer());
            PlainText.table(wt);
            wt.getSelectionModel().addListSelectionListener(e -> {
                if (e.getValueIsAdjusting()) return;
                int row = wt.getSelectedRow();
                if (row < 0) return;
                Result r = resultModel.rows.get(wt.convertRowIndexToModel(row));
                reqView.setContents(ByteArray.byteArray(r.sentMsg == null ? "" : r.sentMsg));
                respView.setContents(ByteArray.byteArray(
                        r.responses.isEmpty() ? "" : String.join("\n", r.responses)));
            });
            JSplitPane rr = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                    titled("Request  (sent)", reqView.uiComponent()),
                    titled("Response  (received)", respView.uiComponent()));
            rr.setResizeWeight(0.5);
            JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                    titled("Results  (click a row to see request / response)", new JScrollPane(wt)), rr);
            split.setResizeWeight(0.5);
            // Owned by Burp's main frame, so it stays with Burp and goes away with it.
            resultsWindow = new JDialog(ctx.api.userInterface().swingUtils().suiteFrame(),
                    "WS Fuzzer — attack results", false);
            resultsWindow.setDefaultCloseOperation(WindowConstants.HIDE_ON_CLOSE);
            resultsWindow.getContentPane().add(split);
            resultsWindow.setSize(1000, 720);
            resultsWindow.setLocationByPlatform(true);
            try { ctx.api.userInterface().applyThemeToComponent(resultsWindow.getRootPane()); }
            catch (Exception ignored) {}
        }
        resultsWindow.setVisible(true);
        resultsWindow.toFront();
    }

    private static JComponent titled(String title, Component content) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBorder(BorderFactory.createTitledBorder(title));
        p.add(content, BorderLayout.CENTER);
        return p;
    }

    // ---- results ----
    private static final class Result {
        final int n; final String payload; final String sentMsg; final List<String> responses;
        Result(int n, String payload, String sentMsg, List<String> responses) {
            this.n = n; this.payload = payload; this.sentMsg = sentMsg; this.responses = responses;
        }
    }

    private static final class ResultModel extends AbstractTableModel {
        private final String[] cols = {"#", "Payload", "Status", "Len", "Response"};
        final List<Result> rows = new ArrayList<>();

        void add(Result r) { rows.add(r); fireTableRowsInserted(rows.size() - 1, rows.size() - 1); }
        void clear() { int n = rows.size(); rows.clear(); if (n > 0) fireTableRowsDeleted(0, n - 1); }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Class<?> getColumnClass(int c) {
            return (c == 0 || c == 3) ? Integer.class : String.class; // # and Len sort numerically
        }

        @Override public Object getValueAt(int r, int c) {
            Result row = rows.get(r);
            switch (c) {
                case 0: return row.n;
                case 1: return row.payload;
                case 2: return statusOf(row.responses);
                case 3: return relevantResponse(row.responses).length();
                case 4: {
                    String resp = relevantResponse(row.responses);
                    return resp.isEmpty() ? "" : resp.replaceAll("\\s+", " ").trim();
                }
                default: return "";
            }
        }
    }
}
