package wstester.race;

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
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Race-condition tester for stateful WebSocket apps.
 *
 * <p>Phoenix serialises messages per <em>channel process</em> — one per
 * (socket, joined topic) — so firing many frames down a single socket can never
 * race: that one channel process handles them one at a time. This panel instead
 * opens <b>N independent sockets</b>, joins the topic on each, then releases all
 * of them from a single gate so they send the same state-changing frame as close
 * to simultaneously as the JVM allows — N channel processes hitting the same
 * backend resource at once, which is what opens a TOCTOU window.
 *
 * <p>Heuristic: if more than one socket gets a {@code status:ok} for an action
 * that should only succeed once, that is a likely race.
 */
public final class RacePanel extends JPanel implements WsContext.RaceSink {

    private final WsContext ctx;
    private volatile HttpRequest target;
    private final JLabel targetLabel = new JLabel("No target — send a frame from Pairs/History.");
    private final WebSocketMessageEditor frameEditor;
    private final WebSocketMessageEditor detail;

    private final JSpinner connSpinner = new JSpinner(new SpinnerNumberModel(20, 2, 500, 1));
    private final JCheckBox phoenixJoin = new JCheckBox("Phoenix (join topic first)", true);
    private final JTextField topicOverride = new JTextField("", 12);
    // Body sent with phx_join on every socket. Blank = {} (unchanged).
    private final JTextField joinParamsField = new JTextField("", 14);

    // Multi-token (two-account) mode: one token per line; sockets use them round-robin.
    // Blank = every socket uses the target's own token (same-account burst).
    private final RawEditor tokensEditor;
    private final JSpinner settleSpinner = new JSpinner(new SpinnerNumberModel(600, 0, 10000, 100));
    private final JSpinner collectSpinner = new JSpinner(new SpinnerNumberModel(1500, 100, 30000, 100));

    private final JButton startBtn = new JButton("Fire race");
    private final JButton stopBtn = new JButton("Stop");
    private final JProgressBar progress = new JProgressBar();
    private final JLabel summary = new JLabel(" ");

    private final RaceModel model = new RaceModel();
    private final JTable table = new JTable(model);

    private volatile boolean running = false;
    private volatile Thread worker;
    private volatile boolean disposed = false; // extension unloaded

    public RacePanel(WsContext ctx) {
        super(new BorderLayout());
        this.ctx = ctx;
        frameEditor = ctx.api.userInterface().createWebSocketMessageEditor();
        detail = ctx.api.userInterface().createWebSocketMessageEditor(EditorOptions.READ_ONLY);
        tokensEditor = ctx.api.userInterface().createRawEditor();
        tokensEditor.setEditable(true);
        targetLabel.setForeground(Palette.muted(ctx.api));

        JPanel top = new JPanel();
        top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));

        JPanel tl = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 2));
        JButton tokenBtn = new JButton("Latest token");
        tokenBtn.setToolTipText("Load the newest ?token= WebSocket upgrade from Burp's history (fresh token)");
        tokenBtn.addActionListener(e -> pullLatestToken());
        tl.add(tokenBtn);
        tl.add(targetLabel);
        top.add(tl);

        JPanel cfg = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 2));
        cfg.add(new JLabel("Connections:"));
        connSpinner.setToolTipText("How many parallel sockets to open and fire at once");
        cfg.add(connSpinner);
        cfg.add(phoenixJoin);
        cfg.add(new JLabel("topic:"));
        topicOverride.setToolTipText("Leave blank to use the topic in the frame");
        cfg.add(topicOverride);
        cfg.add(new JLabel("join params:"));
        joinParamsField.setToolTipText("JSON body sent with phx_join on every socket, e.g. {\"token\":\"…\"}. "
                + "Leave blank to join with {} (the default).");
        cfg.add(joinParamsField);
        cfg.add(new JLabel("settle(ms):"));
        settleSpinner.setToolTipText("Wait after joining, before the gated fire, so every socket is ready");
        cfg.add(settleSpinner);
        cfg.add(new JLabel("collect(ms):"));
        collectSpinner.setToolTipText("How long to wait for responses after firing");
        cfg.add(collectSpinner);
        phoenixJoin.addActionListener(e -> {
            topicOverride.setEnabled(phoenixJoin.isSelected());
            joinParamsField.setEnabled(phoenixJoin.isSelected());
        });
        top.add(cfg);

        JPanel tokPanel = new JPanel(new BorderLayout());
        JLabel tokLabel = new JLabel("Tokens (one per line — blank = target's token):");
        tokLabel.setToolTipText("Two-account race: paste one ?token= value per line (account A, B, …). "
                + "Sockets use them round-robin. Blank = every socket uses the target's token (same account).");
        tokPanel.add(tokLabel, BorderLayout.NORTH);
        tokPanel.add(tokensEditor.uiComponent(), BorderLayout.CENTER);
        top.add(tokPanel);

        JPanel controls = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 3));
        startBtn.addActionListener(e -> start());
        stopBtn.addActionListener(e -> stop());
        stopBtn.setEnabled(false);
        controls.add(startBtn);
        controls.add(stopBtn);
        controls.add(progress);
        summary.setForeground(Palette.muted(ctx.api));
        controls.add(summary);
        top.add(controls);

        JComponent frame = titled("Frame to race  (the exact state-changing message — fired on every socket)",
                frameEditor.uiComponent());

        JPanel north = new JPanel(new BorderLayout());
        north.add(top, BorderLayout.NORTH);
        north.add(frame, BorderLayout.CENTER);

        table.setShowGrid(false);
        table.setIntercellSpacing(new Dimension(0, 1));
        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int row = table.getSelectedRow();
            if (row < 0) return;
            RaceRow r = model.rows.get(row);
            StringBuilder sb = new StringBuilder();
            sb.append(">> sent:\n").append(r.sent).append("\n\n");
            if (r.responses.isEmpty()) sb.append("(no response in window)");
            else for (String s : r.responses) sb.append("<< ").append(s).append("\n");
            detail.setContents(ByteArray.byteArray(sb.toString()));
        });
        int[] w = {60, 60, 70, 90, 360};
        for (int i = 0; i < w.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(w[i]);

        // Colour the Status cell: ok = green (the winners of the race), error = red.
        DefaultTableCellRenderer statusRenderer = new DefaultTableCellRenderer() {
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
        table.getColumnModel().getColumn(2).setCellRenderer(statusRenderer);
        PlainText.table(table);

        JSplitPane results = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                titled("Results  (one row per socket)", new JScrollPane(table)),
                titled("Selected socket", detail.uiComponent()));
        results.setResizeWeight(0.5);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, north, results);
        split.setResizeWeight(0.45);
        add(split, BorderLayout.CENTER);
    }

    // ---- WsContext.RaceSink ----
    @Override
    public void seed(HttpRequest upgradeRequest, String frame) {
        SwingUtilities.invokeLater(() -> {
            this.target = upgradeRequest;
            targetLabel.setText("Target: " + shortTarget(upgradeRequest));
            targetLabel.setForeground(Palette.ok(ctx.api));
            // Load the frame on every "Send to Race" (unless a race is running), so sending a
            // second frame actually replaces the box. The old guard (only when empty) silently
            // kept the first frame, so a later send fired the wrong message.
            if (frame != null && !frame.isEmpty() && !running) {
                frameEditor.setContents(ByteArray.byteArray(frame));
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
                        JOptionPane.showMessageDialog(RacePanel.this,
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

    private void start() {
        if (running) return;
        if (target == null) {
            JOptionPane.showMessageDialog(this,
                    "No target. Send a frame from Pairs/History, or click Latest token.");
            return;
        }
        final String frame = frameEditor.getContents().toString().trim();
        if (frame.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Put the frame to race in the box.");
            return;
        }
        final boolean phoenix = phoenixJoin.isSelected();
        final String[] pf = Correlator.phoenixFrame(frame);
        if (phoenix && pf == null) {
            JOptionPane.showMessageDialog(this,
                    "Phoenix mode: the frame must be a full Phoenix frame, e.g.\n"
                    + "[\"2\",\"9\",\"user:494\",\"approve_doc\",{\"doc_id\":123}]");
            return;
        }
        final String joinParamsRaw = joinParamsField.getText().trim();
        if (phoenix && !joinParamsRaw.isEmpty()
                && !(joinParamsRaw.startsWith("{") && joinParamsRaw.endsWith("}"))) {
            JOptionPane.showMessageDialog(this,
                    "Join params must be a JSON object, e.g. {\"token\":\"…\"}.\n"
                    + "Leave the field blank to join with {} (the default).");
            return;
        }
        final String joinBody = joinParamsRaw.isEmpty() ? "{}" : joinParamsRaw;
        final int n = (Integer) connSpinner.getValue();
        final String topic = topicOverride.getText().trim().isEmpty()
                ? (pf != null ? pf[0] : "") : topicOverride.getText().trim();
        final String event = pf != null ? pf[1] : "";
        final String body = (pf != null && pf[2] != null && !pf[2].isEmpty()) ? pf[2] : "{}";
        final int settle = (Integer) settleSpinner.getValue();
        final int collect = (Integer) collectSpinner.getValue();

        final List<String> tokens = new ArrayList<>();
        for (String line : tokensEditor.getContents().toString().split("\n")) {
            String t = line.trim();
            if (!t.isEmpty()) tokens.add(t);
        }

        model.clear();
        detail.setContents(ByteArray.byteArray(""));
        running = true;
        startBtn.setEnabled(false);
        stopBtn.setEnabled(true);
        progress.setIndeterminate(true);
        summary.setText("connecting " + n + " sockets" + (tokens.isEmpty() ? "" : " across " + tokens.size() + " tokens") + "…");

        worker = new Thread(() -> runRace(n, phoenix, topic, event, body, frame, settle, collect, tokens, joinBody), "ws-race");
        worker.setDaemon(true);
        worker.start();
    }

    private void runRace(int n, boolean phoenix, String topic, String event, String body,
                         String rawFrame, int settle, int collect, List<String> tokens, String joinBody) {
        List<Conn> conns = new ArrayList<>();
        // The ref the fire frame carries (Phoenix uses "2"; a raw frame keeps its own). Only a
        // reply with THIS ref counts as the race answer, so a slow phx_join "ok" that lands after
        // settle is not mistaken for a winning fire.
        final String fireRef = phoenix ? "2" : Correlator.phoenixRef(rawFrame);
        try {
            // 1) open N sockets, register handlers, and (Phoenix) join the topic on each.
            //    With tokens given, each socket uses one round-robin (two-account race).
            for (int i = 0; i < n && running; i++) {
                String identity = tokens.isEmpty() ? "target" : "T" + (i % tokens.size() + 1);
                HttpRequest upgrade = tokens.isEmpty() ? target : withToken(target, tokens.get(i % tokens.size()));
                ExtensionWebSocketCreation creation = ctx.api.websockets().createWebSocket(upgrade);
                if (creation.status() != ExtensionWebSocketCreationStatus.SUCCESS
                        || creation.webSocket().isEmpty()) {
                    Conn c = new Conn(i + 1, null);
                    c.identity = identity;
                    c.responses.add("CONNECTION FAILED: " + creation.status());
                    conns.add(c);
                    continue;
                }
                final Conn c = new Conn(i + 1, creation.webSocket().get());
                c.identity = identity;
                c.reg = c.socket.registerMessageHandler(new ExtensionWebSocketMessageHandler() {
                    @Override public void textMessageReceived(TextMessage m) { c.responses.add(m.payload()); }
                    @Override public void binaryMessageReceived(BinaryMessage m) {
                        c.responses.add("[binary " + m.payload().length() + " bytes]");
                    }
                });
                conns.add(c);
                if (phoenix) {
                    c.socket.sendTextMessage("[\"1\",\"1\"," + jstr(topic) + ",\"phx_join\"," + joinBody + "]");
                }
            }

            List<Conn> ready = new ArrayList<>();
            for (Conn c : conns) if (c.socket != null) ready.add(c);
            if (ready.isEmpty()) {
                flushResults(conns, fireRef);
                finish("All connections failed — click Latest token for a fresh token, then retry.");
                return;
            }

            // 2) settle so every join completes before we fire, then drop the join replies
            //    so the results show only the race responses.
            sleep(settle);
            // Stop pressed during the settle wait: do NOT fire. Without this, stop() only flips
            // running=false and the gated fire below would still send the state-changing frame on
            // every socket.
            if (!running) {
                flushResults(conns, fireRef);
                finish("Stopped before firing — no frame was sent.");
                return;
            }
            for (Conn c : ready) c.responses.clear();

            // 3) build each socket's fire frame (Phoenix: fresh join_ref/ref per socket).
            for (Conn c : ready) {
                c.sent = phoenix
                        ? "[\"1\",\"2\"," + jstr(topic) + "," + jstr(event) + "," + body + "]"
                        : rawFrame;
            }

            // 4) gated simultaneous fire: every socket waits on one latch, released together.
            final CountDownLatch gate = new CountDownLatch(1);
            final CountDownLatch done = new CountDownLatch(ready.size());
            SwingUtilities.invokeLater(() ->
                    summary.setText("firing " + ready.size() + " sockets simultaneously…"));
            for (Conn c : ready) {
                Thread t = new Thread(() -> {
                    try {
                        gate.await();
                        c.socket.sendTextMessage(c.sent);
                    } catch (Exception e) {
                        ctx.error(e); // a failed fire on one socket shouldn't vanish silently
                    } finally {
                        done.countDown();
                    }
                }, "ws-race-fire-" + c.n);
                t.setDaemon(true);
                t.start();
            }
            gate.countDown(); // release all at once
            done.await(5, TimeUnit.SECONDS);

            // 5) collect responses, then summarise.
            sleep(collect);
            flushResults(conns, fireRef);

            int ok = 0;
            for (Conn c : ready) if (hasOk(c.responses, fireRef)) ok++;
            final int okCount = ok;
            final int total = ready.size();
            // Per-identity breakdown so a two-account race shows who committed (lost update).
            java.util.Map<String, int[]> byId = new java.util.LinkedHashMap<>();
            for (Conn c : ready) {
                int[] a = byId.computeIfAbsent(c.identity, k -> new int[2]);
                a[1]++;
                if (hasOk(c.responses, fireRef)) a[0]++;
            }
            StringBuilder bd = new StringBuilder();
            if (byId.size() > 1) {
                bd.append("  [");
                for (java.util.Map.Entry<String, int[]> e : byId.entrySet()) {
                    bd.append(" ").append(e.getKey()).append(":")
                      .append(e.getValue()[0]).append("/").append(e.getValue()[1]).append("ok");
                }
                bd.append(" ]");
            }
            final String breakdown = bd.toString();
            final String verdict;
            if (!phoenix) {
                // Non-Phoenix: we can't parse ok/error from an unknown protocol, so "0 succeeded"
                // here means "nothing matched phx_reply", not a failure. Don't talk about joins.
                verdict = "non-Phoenix — compare the responses yourself (no ok/error parsing)";
            } else if (okCount == 0) {
                // None committed. This is NOT "correctly serialised" — most often the join failed,
                // the token is wrong, or the frame was rejected. Don't claim a clean single winner.
                verdict = "0 succeeded — nothing committed; check the join reply, token and the frame";
            } else if (okCount == 1) {
                verdict = "1 succeeded: correctly serialised";
            } else {
                verdict = "race ONLY if this should succeed ≤ 1× / be unique — check the invariant";
            }
            SwingUtilities.invokeLater(() -> summary.setText(phoenix
                    ? okCount + " / " + total + " succeeded" + breakdown + "  —  " + verdict
                    : total + " sockets fired  —  " + verdict));
        } catch (Exception ex) {
            ctx.error(ex);
            finish("Error: " + ex.getMessage());
        } finally {
            for (Conn c : conns) {
                try { if (c.reg != null) c.reg.deregister(); } catch (Exception ignored) {}
                try { if (c.socket != null) c.socket.close(); } catch (Exception ignored) {}
            }
            SwingUtilities.invokeLater(() -> {
                running = false;
                startBtn.setEnabled(true);
                stopBtn.setEnabled(false);
                progress.setIndeterminate(false);
            });
        }
    }

    private static boolean hasOk(List<String> responses, String expectRef) {
        return "ok".equalsIgnoreCase(statusOf(responses, expectRef));
    }

    /**
     * Summarise a socket's outcome from its responses: the phx_reply status
     * ("ok"/"error") if there is one, otherwise "error" when the channel crashed
     * (phx_error), otherwise "—". Broadcasts (server pushes) are ignored.
     *
     * <p>{@code expectRef} is the fire frame's ref: a phx_reply with a different ref is skipped,
     * so a slow phx_join "ok" that arrived after the settle window is not counted as a race win.
     */
    private static String statusOf(List<String> responses, String expectRef) {
        String fallback = "";
        for (String r : responses) {
            String[] f = Correlator.phoenixFrame(r);
            String event = f != null ? f[1] : null;
            if ("phx_reply".equals(event)) {
                if (expectRef != null && !expectRef.equals(Correlator.phoenixRef(r))) continue;
                String st = Correlator.replyStatus(r);
                if (st != null) return st; // ok / error — the definitive answer
            } else if ("phx_error".equals(event)) {
                fallback = "error (channel crashed)";
            }
        }
        if (!fallback.isEmpty()) return fallback;
        return responses.isEmpty() ? "" : "—";
    }

    /** The response that actually answers our fire frame (its phx_reply, or a phx_error), not a broadcast. */
    private static String relevantResponse(List<String> responses, String expectRef) {
        for (String r : responses) {
            String[] f = Correlator.phoenixFrame(r);
            if (f == null) continue;
            if ("phx_reply".equals(f[1])) {
                if (expectRef != null && !expectRef.equals(Correlator.phoenixRef(r))) continue;
                return r;
            }
            if ("phx_error".equals(f[1])) return r;
        }
        return responses.isEmpty() ? "" : responses.get(0);
    }

    private void flushResults(List<Conn> conns, String fireRef) {
        List<RaceRow> rows = new ArrayList<>();
        for (Conn c : conns) rows.add(new RaceRow(c.n, c.identity, c.sent, new ArrayList<>(c.responses), fireRef));
        SwingUtilities.invokeLater(() -> model.setRows(rows));
    }

    /** Clone the upgrade request with the ?token= value swapped (for two-account race). */
    private HttpRequest withToken(HttpRequest base, String token) {
        try {
            String path = base.path();
            if (path.contains("token=")) {
                return base.withPath(path.replaceFirst("([?&]token=)[^&]*",
                        "$1" + java.util.regex.Matcher.quoteReplacement(token)));
            }
        } catch (Exception ignored) { }
        return base;
    }

    private static String jstr(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    private void stop() {
        running = false;
        if (worker != null) worker.interrupt();
    }

    /** Extension unload: end the run. The worker closes its sockets on the way out. */
    public void shutdown() {
        disposed = true;
        Thread w = worker;
        stop();
        if (w != null) {
            try { w.join(1000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        }
    }

    private void finish(String msg) {
        if (disposed) return;
        SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this, PlainText.dialog(msg)));
    }

    private static void sleep(int ms) {
        if (ms <= 0) return;
        try { Thread.sleep(ms); } catch (InterruptedException ignored) {}
    }

    private static JComponent titled(String title, Component content) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBorder(BorderFactory.createTitledBorder(title));
        p.add(content, BorderLayout.CENTER);
        return p;
    }

    // ---- model ----
    private static final class Conn {
        final int n;
        final ExtensionWebSocket socket;
        Registration reg;
        String sent = "";
        String identity = "";
        final List<String> responses = new CopyOnWriteArrayList<>();
        Conn(int n, ExtensionWebSocket socket) { this.n = n; this.socket = socket; }
    }

    private static final class RaceRow {
        final int n; final String identity; final String sent; final List<String> responses;
        final String fireRef;
        RaceRow(int n, String identity, String sent, List<String> responses, String fireRef) {
            this.n = n; this.identity = identity; this.sent = sent; this.responses = responses;
            this.fireRef = fireRef;
        }
    }

    private static final class RaceModel extends AbstractTableModel {
        private final String[] cols = {"Socket", "Token", "# Resp", "Status", "First response"};
        final List<RaceRow> rows = new ArrayList<>();

        void setRows(List<RaceRow> r) { rows.clear(); rows.addAll(r); fireTableDataChanged(); }
        void clear() { int n = rows.size(); rows.clear(); if (n > 0) fireTableRowsDeleted(0, n - 1); }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }

        @Override public Object getValueAt(int r, int c) {
            RaceRow row = rows.get(r);
            switch (c) {
                case 0: return row.n;
                case 1: return row.identity;
                case 2: return row.responses.size();
                case 3: return statusOf(row.responses, row.fireRef);
                case 4: {
                    String resp = relevantResponse(row.responses, row.fireRef);
                    return resp.isEmpty() ? "" : resp.replaceAll("\\s+", " ").trim();
                }
                default: return "";
            }
        }
    }
}
