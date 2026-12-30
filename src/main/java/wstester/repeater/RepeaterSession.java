package wstester.repeater;

import wstester.ui.PlainText;
import wstester.ui.WrapLayout;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyWebSocketMessage;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.WebSocketMessageEditor;
import burp.api.montoya.websocket.BinaryMessage;
import burp.api.montoya.websocket.Direction;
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
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * One WebSocket Repeater session with stateful control for protocols like
 * Phoenix Channels: keep the socket alive with a heartbeat, join a topic, then
 * push events on the same connection with a matching join_ref.
 */
public final class RepeaterSession extends JPanel {

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss.SSS");

    private final WsContext ctx;
    private final WebSocketMessageEditor sendEditor;
    private final WebSocketMessageEditor convDetail;

    private volatile HttpRequest upgradeRequest;      // used to (re)connect; not shown as an editor
    private final JLabel targetLabel = new JLabel("no target");

    private final JLabel status = new JLabel("Disconnected");
    private final JButton connectBtn = new JButton("Connect");
    private final JButton disconnectBtn = new JButton("Disconnect");
    private final JButton sendBtn = new JButton("Send");

    // Keepalive
    private final JCheckBox keepalive = new JCheckBox("Keepalive", true);
    private final JSpinner kaInterval = new JSpinner(new SpinnerNumberModel(25, 1, 600, 1));
    private final JTextField kaMsg =
            new JTextField("[null,\"{ref}\",\"phoenix\",\"heartbeat\",{}]", 32);
    private volatile ScheduledFuture<?> kaTask;

    // Phoenix helper
    private final JTextField topicField = new JTextField("user:0", 12);

    // Auto-run on connect
    private final JCheckBox autoRun = new JCheckBox("Auto-run on connect", true);
    private final JTextArea initSeq = new JTextArea(3, 40);

    private final ConvModel convModel = new ConvModel();
    private final JTable convTable = new JTable(convModel);

    private final AtomicInteger refCounter = new AtomicInteger(0);
    private final Map<String, String> joinRefByTopic = new ConcurrentHashMap<>();
    private volatile String lastJoinRef;

    private volatile ExtensionWebSocket socket;
    private volatile Registration registration;
    private volatile boolean closed = false; // tab closed or extension unloaded

    // Everything that writes to the socket runs here, in order and off the Swing thread.
    private final ScheduledExecutorService io = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "ws-repeater");
        t.setDaemon(true);
        return t;
    });

    public RepeaterSession(WsContext ctx, HttpRequest upgradeRequest, String samplePayload) {
        super(new BorderLayout());
        this.ctx = ctx;

        this.upgradeRequest = upgradeRequest;
        sendEditor = ctx.api.userInterface().createWebSocketMessageEditor();
        if (samplePayload != null) sendEditor.setContents(ByteArray.byteArray(samplePayload));
        convDetail = ctx.api.userInterface().createWebSocketMessageEditor(EditorOptions.READ_ONLY);

        // Pre-fill the topic from the seeded frame so Send works straight away.
        String[] seed = Correlator.phoenixFrame(samplePayload);
        if (seed != null && !seed[0].isEmpty()) topicField.setText(seed[0]);
        targetLabel.setText(targetText());
        targetLabel.setForeground(Palette.muted(ctx.api));

        status.setForeground(Palette.muted(ctx.api));
        connectBtn.addActionListener(e -> connect());
        disconnectBtn.addActionListener(e -> disconnect());
        disconnectBtn.setEnabled(false);
        sendBtn.addActionListener(e -> sendSmart());
        sendBtn.setToolTipText("Detects topic/event from the frame, auto-joins if needed, fixes join_ref/ref, then sends. "
                + "A non-Phoenix message is sent verbatim ({ref}/{jref} supported).");
        sendBtn.setEnabled(false);

        add(buildNorth(), BorderLayout.NORTH);

        JPanel sendBox = new JPanel(new BorderLayout());
        sendBox.setBorder(BorderFactory.createTitledBorder(
                "Message to send  (paste a frame — Send figures out the rest)"));
        sendBox.add(sendEditor.uiComponent(), BorderLayout.CENTER);
        JPanel sendBar = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 2));
        sendBar.add(sendBtn);
        sendBar.add(new JLabel("one click — topic & join handled automatically"));
        sendBox.add(sendBar, BorderLayout.SOUTH);

        setupConvTable();
        JSplitPane right = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                titled("Conversation", new JScrollPane(convTable)),
                titled("Selected message", convDetail.uiComponent()));
        right.setResizeWeight(0.5);

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, sendBox, right);
        split.setResizeWeight(0.45);
        add(split, BorderLayout.CENTER);
    }

    private String targetText() {
        String u = WsEntry.urlOf(upgradeRequest);
        if (u.isEmpty()) return "no target";
        int q = u.indexOf('?');          // drop the query string (hides the long token)
        if (q >= 0) u = u.substring(0, q);
        return "wss://" + u;
    }

    private JComponent buildNorth() {
        JButton tokenBtn = new JButton("Latest token");
        tokenBtn.setToolTipText("Load the newest ?token= WebSocket upgrade from Burp's history (fresh token)");
        tokenBtn.addActionListener(e -> pullLatestToken());
        JButton joinBtn = new JButton("Join");
        joinBtn.setToolTipText("Manually send phx_join to the topic (usually not needed — Send auto-joins)");
        joinBtn.addActionListener(e -> phxJoin());
        topicField.setToolTipText("Auto-filled from the frame you Send; also the topic joined on connect");
        keepalive.setToolTipText("Auto-send a heartbeat while connected so the socket is not dropped for idle");
        keepalive.addActionListener(e -> {
            if (socket != null) { if (keepalive.isSelected()) startKeepalive(); else stopKeepalive(); }
        });
        autoRun.setToolTipText("On connect, auto-join the Topic (or run the On-connect script) so you can Send right away");

        // One compact toolbar row: connection + phoenix controls together.
        JPanel bar = new JPanel(new WrapLayout(FlowLayout.LEFT, 5, 2));
        bar.add(connectBtn);
        bar.add(disconnectBtn);
        bar.add(status);
        bar.add(tokenBtn);
        bar.add(new JSeparator(SwingConstants.VERTICAL));
        bar.add(new JLabel("Topic:"));
        bar.add(topicField);
        bar.add(joinBtn);
        bar.add(new JSeparator(SwingConstants.VERTICAL));
        bar.add(keepalive);
        bar.add(kaInterval);
        bar.add(new JLabel("s"));
        bar.add(new JSeparator(SwingConstants.VERTICAL));
        bar.add(autoRun);

        JPanel targetRow = new JPanel(new WrapLayout(FlowLayout.LEFT, 5, 0));
        targetRow.add(new JLabel("Target:"));
        targetRow.add(targetLabel);

        // On-connect script: compact, collapsed by default to save space.
        initSeq.setRows(2);
        initSeq.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        initSeq.setToolTipText("Runs once on connect, top-to-bottom. \"join user:494\" sends phx_join; "
                + "other lines are sent as-is with {ref}/{jref} substituted.");
        JScrollPane seqScroll = new JScrollPane(initSeq);
        seqScroll.setPreferredSize(new Dimension(420, 50));
        seqScroll.setMaximumSize(new Dimension(Integer.MAX_VALUE, 50));
        seqScroll.setVisible(false);
        JButton scriptToggle = new JButton("On-connect script ▾");
        scriptToggle.setToolTipText("Optional multi-step bootstrap to run on connect");
        scriptToggle.addActionListener(e -> {
            seqScroll.setVisible(!seqScroll.isVisible());
            scriptToggle.setText(seqScroll.isVisible() ? "On-connect script ▴" : "On-connect script ▾");
            revalidate();
        });
        targetRow.add(new JSeparator(SwingConstants.VERTICAL));
        targetRow.add(scriptToggle);

        JPanel north = new JPanel();
        north.setLayout(new BoxLayout(north, BoxLayout.Y_AXIS));
        north.add(bar);
        north.add(targetRow);
        north.add(seqScroll);
        north.setMaximumSize(new Dimension(Integer.MAX_VALUE, north.getPreferredSize().height + 60));
        return north;
    }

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
                        JOptionPane.showMessageDialog(RepeaterSession.this,
                                "No WebSocket upgrade with a ?token= found in Burp history.\n"
                                + "Open the app in your browser (through Burp) so a fresh socket is captured, then retry.");
                        return;
                    }
                    upgradeRequest = up;
                    targetLabel.setText(targetText());
                    setStatus("Loaded fresh token — ready to Connect", Palette.ok(ctx.api));
                } catch (Exception ex) {
                    ctx.error(ex);
                }
            }
        }.execute();
    }

    private void setupConvTable() {
        convTable.setShowGrid(false);
        convTable.setIntercellSpacing(new Dimension(0, 1));
        convTable.getColumnModel().getColumn(0).setPreferredWidth(95);
        convTable.getColumnModel().getColumn(1).setPreferredWidth(92);
        convTable.getColumnModel().getColumn(2).setPreferredWidth(55);
        convTable.getColumnModel().getColumn(3).setPreferredWidth(320);
        DefaultTableCellRenderer r = new DefaultTableCellRenderer() {
            @Override public Component getTableCellRendererComponent(JTable t, Object v, boolean sel,
                    boolean f, int row, int col) {
                Component c = super.getTableCellRendererComponent(t, v, sel, f, row, col);
                if (!sel) {
                    ConvEntry e = convModel.rows.get(row);
                    c.setForeground(e.direction == Direction.CLIENT_TO_SERVER
                            ? Palette.toServer(ctx.api) : Palette.toClient(ctx.api));
                }
                return c;
            }
        };
        for (int c = 0; c < convTable.getColumnCount(); c++) {
            convTable.getColumnModel().getColumn(c).setCellRenderer(r);
        }
        PlainText.table(convTable);
        convTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int row = convTable.getSelectedRow();
            if (row >= 0) convDetail.setContents(ByteArray.byteArray(convModel.rows.get(row).text));
        });
    }

    private void connect() {
        final HttpRequest req = upgradeRequest;
        if (req == null) {
            JOptionPane.showMessageDialog(this,
                    "No upgrade request. Use \"Latest token\" to load one from Burp's history.");
            return;
        }
        // A fast double-click fires connect() twice and opens two sockets, the first of which
        // Disconnect can never close (the field only tracks the second). Guard against it.
        if (socket != null || !connectBtn.isEnabled()) return;
        connectBtn.setEnabled(false);
        setStatus("Connecting…", Palette.muted(ctx.api));
        new SwingWorker<ExtensionWebSocketCreation, Void>() {
            @Override protected ExtensionWebSocketCreation doInBackground() {
                return ctx.api.websockets().createWebSocket(req);
            }
            @Override protected void done() {
                try {
                    ExtensionWebSocketCreation creation = get();
                    if (creation.status() != ExtensionWebSocketCreationStatus.SUCCESS) {
                        setStatus("Failed: " + creation.status(), Palette.bad(ctx.api));
                        connectBtn.setEnabled(true); // let the user retry
                        return;
                    }
                    Optional<ExtensionWebSocket> ws = creation.webSocket();
                    if (ws.isEmpty()) {
                        setStatus("Failed: no socket", Palette.bad(ctx.api));
                        connectBtn.setEnabled(true);
                        return;
                    }
                    ExtensionWebSocket opened = ws.get();
                    socket = opened;
                    registration = opened.registerMessageHandler(new Handler(opened));
                    if (closed) { // the tab was closed while the socket was still opening
                        closeSession();
                        return;
                    }
                    refCounter.set(0);
                    joinRefByTopic.clear();
                    lastJoinRef = null;
                    setStatus("Connected", Palette.ok(ctx.api));
                    connectBtn.setEnabled(false);
                    disconnectBtn.setEnabled(true);
                    sendBtn.setEnabled(true);
                    if (keepalive.isSelected()) startKeepalive();
                    if (autoRun.isSelected()) runIo(RepeaterSession.this::runOnConnect);
                } catch (Exception ex) {
                    ctx.error(ex);
                    setStatus("Error", Palette.bad(ctx.api));
                    connectBtn.setEnabled(true);
                }
            }
        }.execute();
    }

    /** Close this session's socket and heartbeat (tab closed, or extension unloaded). */
    public void closeSession() {
        closed = true;
        stopKeepalive();
        releaseSocket();
        io.shutdownNow();
    }

    private void disconnect() {
        stopKeepalive();
        releaseSocket();
        setStatus("Disconnected", Palette.muted(ctx.api));
        connectBtn.setEnabled(true);
        disconnectBtn.setEnabled(false);
        sendBtn.setEnabled(false);
    }

    /** Forget the current socket and close it on its own thread (closing touches the network). */
    private void releaseSocket() {
        final ExtensionWebSocket s = socket;
        final Registration r = registration;
        socket = null;
        registration = null;
        if (s == null) return;
        Thread t = new Thread(() -> {
            try {
                s.close();
                if (r != null) r.deregister();
            } catch (Exception ex) {
                ctx.error(ex);
            }
        }, "ws-repeater-close");
        t.setDaemon(true);
        t.start();
    }

    private void runIo(Runnable task) {
        try { io.execute(task); }
        catch (RejectedExecutionException sessionClosed) { /* nothing left to send on */ }
    }

    /**
     * One-button send. If the message is a Phoenix frame, it reads the topic/event/body
     * from it, auto-joins the topic if not joined yet, rewrites join_ref/ref with live
     * values, then sends. Anything else is sent verbatim with {ref}/{jref} substituted.
     */
    private void sendSmart() {
        final String text = sendEditor.getContents().toString().trim();
        if (text.isEmpty()) { JOptionPane.showMessageDialog(this, "Nothing to send."); return; }
        String[] frame = Correlator.phoenixFrame(text);
        if (frame == null) {               // not Phoenix: send raw
            runIo(() -> doSend(substitute(text)));
            return;
        }
        final String topic = frame[0];
        final String event = frame[1];
        final String body = (frame[2] == null || frame[2].isEmpty()) ? "{}" : frame[2];
        if (!topic.isEmpty()) SwingUtilities.invokeLater(() -> topicField.setText(topic));
        // Background so an auto-join can settle before the event is pushed.
        runIo(() -> {
            try {
                if ("phx_join".equals(event)) {
                    joinTopic(topic, body);
                    return;
                }
                if (!joinRefByTopic.containsKey(topic)) {
                    joinTopic(topic, "{}");
                    Thread.sleep(250);
                }
                String jr = joinRefByTopic.getOrDefault(topic, lastJoinRef);
                String jref = (jr == null) ? "null" : "\"" + jr + "\"";
                doSend("[" + jref + ",\"" + nextRef() + "\"," + jstr(topic) + "," + jstr(event) + "," + body + "]");
            } catch (InterruptedException ignored) {
            } catch (Exception ex) {
                ctx.error(ex);
            }
        });
    }

    private void phxJoin() {
        String topic = topicField.getText().trim();
        if (topic.isEmpty()) { JOptionPane.showMessageDialog(this, "Enter a topic."); return; }
        runIo(() -> joinTopic(topic, "{}"));
    }

    private String joinTopic(String topic) { return joinTopic(topic, "{}"); }

    /** Sends phx_join to the topic and remembers its join_ref for later pushes. */
    private String joinTopic(String topic, String body) {
        String jr = nextRef();
        lastJoinRef = jr;
        joinRefByTopic.put(topic, jr);
        String b = (body == null || body.isEmpty()) ? "{}" : body;
        doSend("[\"" + jr + "\",\"" + jr + "\"," + jstr(topic) + ",\"phx_join\"," + b + "]");
        return jr;
    }

    /** Runs the on-connect script (or auto-joins the Topic field if the script is empty). */
    private void runOnConnect() {
        try {
            String script = initSeq.getText().trim();
            if (script.isEmpty()) {
                String topic = topicField.getText().trim();
                if (!topic.isEmpty()) joinTopic(topic);
                return;
            }
            for (String raw : script.split("\n")) {
                if (socket == null) break;
                String line = raw.trim();
                if (line.isEmpty()) continue;
                if (line.regionMatches(true, 0, "join ", 0, 5)) {
                    joinTopic(line.substring(5).trim());
                } else {
                    doSend(substitute(line));
                }
                Thread.sleep(200);
            }
        } catch (InterruptedException ignored) {
        } catch (Exception ex) {
            ctx.error(ex);
        }
    }

    private void doSend(String payload) {
        ExtensionWebSocket s = socket;
        if (s == null) {
            if (!closed) SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this, "Not connected."));
            return;
        }
        try {
            s.sendTextMessage(payload);
            addConv(Direction.CLIENT_TO_SERVER, payload);
        } catch (Exception ex) {
            ctx.error(ex);
        }
    }

    /**
     * Replaces {ref} with a fresh auto-incrementing ref, and {jref} with the last
     * join_ref token ("1" if joined, or null) so hand-written frames stay correct.
     */
    private String substitute(String text) {
        if (text == null) return "";
        String out = text;
        if (out.contains("{jref}")) {
            out = out.replace("{jref}", lastJoinRef == null ? "null" : "\"" + lastJoinRef + "\"");
        }
        if (out.contains("{ref}")) out = out.replace("{ref}", nextRef());
        return out;
    }

    private String nextRef() { return String.valueOf(refCounter.incrementAndGet()); }

    private static String jstr(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    private void startKeepalive() {
        stopKeepalive();
        int sec = (Integer) kaInterval.getValue();
        if (closed) return;
        try {
            kaTask = io.scheduleWithFixedDelay(() -> {
                ExtensionWebSocket s = socket;
                if (s != null) {
                    try { s.sendTextMessage(substitute(kaMsg.getText())); }
                    catch (Exception ex) { ctx.error(ex); }
                }
            }, sec, sec, TimeUnit.SECONDS);
        } catch (RejectedExecutionException sessionClosed) { /* closed in the meantime */ }
    }

    private void stopKeepalive() {
        ScheduledFuture<?> task = kaTask;
        kaTask = null;
        if (task != null) task.cancel(false);
    }

    private final class Handler implements ExtensionWebSocketMessageHandler {
        private final ExtensionWebSocket own;
        Handler(ExtensionWebSocket own) { this.own = own; }

        @Override public void textMessageReceived(TextMessage m) {
            addConv(Direction.SERVER_TO_CLIENT, m.payload());
        }
        @Override public void binaryMessageReceived(BinaryMessage m) {
            addConv(Direction.SERVER_TO_CLIENT,
                    "[binary " + m.payload().length() + " bytes]\n" + m.payload().toString());
        }
        @Override public void onClose() {
            SwingUtilities.invokeLater(() -> {
                if (socket != own) return; // we closed it ourselves, or a newer socket is open
                socket = null;             // otherwise Connect would refuse to open a new one
                registration = null;
                stopKeepalive();
                setStatus("Closed by peer", Palette.muted(ctx.api));
                connectBtn.setEnabled(true);
                disconnectBtn.setEnabled(false);
                sendBtn.setEnabled(false);
            });
        }
    }

    private void addConv(Direction dir, String text) {
        SwingUtilities.invokeLater(() -> convModel.add(new ConvEntry(dir, text)));
    }

    private void setStatus(String text, Color color) {
        SwingUtilities.invokeLater(() -> {
            status.setText(text);
            status.setForeground(color);
        });
    }

    private static JComponent titled(String title, Component content) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBorder(BorderFactory.createTitledBorder(title));
        p.add(content, BorderLayout.CENTER);
        return p;
    }

    // ---- conversation model ----
    private static final class ConvEntry {
        final Direction direction; final String text; final String time;
        ConvEntry(Direction direction, String text) {
            this.direction = direction;
            this.text = text == null ? "" : text;
            this.time = LocalTime.now().format(TIME);
        }
        String arrow() {
            return direction == Direction.CLIENT_TO_SERVER ? "→ To server" : "← To client";
        }
    }

    private static final class ConvModel extends AbstractTableModel {
        private final String[] cols = {"Time", "Direction", "Len", "Preview"};
        final List<ConvEntry> rows = new ArrayList<>();
        void add(ConvEntry e) { rows.add(e); fireTableRowsInserted(rows.size() - 1, rows.size() - 1); }
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Object getValueAt(int r, int c) {
            ConvEntry e = rows.get(r);
            switch (c) {
                case 0: return e.time;
                case 1: return e.arrow();
                case 2: return e.text.length();
                case 3: return e.text.replaceAll("\\s+", " ").trim();
                default: return "";
            }
        }
    }
}
