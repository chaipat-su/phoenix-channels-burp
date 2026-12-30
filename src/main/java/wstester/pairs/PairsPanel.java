package wstester.pairs;

import wstester.ui.PlainText;
import wstester.ui.WrapLayout;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.WebSocketMessageEditor;
import burp.api.montoya.websocket.Direction;
import wstester.core.Correlator;
import wstester.core.Palette;
import wstester.core.Retention;
import wstester.core.WsContext;
import wstester.core.WsEntry;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Shows WebSocket messages as request/response pairs, HTTP-style, under a
 * selectable pairing strategy:
 *   - AUTO       : Phoenix Channels (ref) / JSON-RPC (id) correlation ids.
 *   - FIELD      : a user-named JSON key used as the correlation id.
 *   - SEQUENTIAL : generic, no protocol knowledge — within each connection a
 *                  client message opens an exchange and the next server message
 *                  is its response.
 * Server-initiated messages with no matching request show as their own rows.
 */
public final class PairsPanel extends JPanel implements WsContext.HistorySink {

    private enum Mode { AUTO, FIELD, SEQUENTIAL }

    private final WsContext ctx;
    private final PairModel model = new PairModel();
    private final JTable table = new JTable(model);
    private final TableRowSorter<PairModel> sorter = new TableRowSorter<>(model);

    // Free-text search across the pair's fields, and a shown/total counter.
    private final JTextField searchField = new JTextField(16);
    private final JCheckBox searchRegex = new JCheckBox("Regex");
    private final JLabel countLabel = new JLabel("0");

    private final WebSocketMessageEditor reqEditor;
    private final WebSocketMessageEditor respEditor;

    private final JComboBox<String> modeBox = new JComboBox<>(new String[]{
            "Auto (correlation id)", "By JSON field", "Sequential (generic, by time)"});
    private final JTextField fieldKey = new JTextField("id", 10);

    // User-configurable noise filter: hide rows whose event/topic matches any term.
    private final JCheckBox hideEnabled = new JCheckBox("Hide noise", true);
    private final JTextField hideField = new JTextField("heartbeat", 24);

    // Replay buffer so changing the mode re-pairs everything seen so far.
    private final List<WsEntry> raw = new ArrayList<>();
    private long rawChars = 0;

    // Per-strategy state (reset on rebuild).
    private final Map<String, PairRow> pendingById = new HashMap<>();
    private final Map<String, PairRow> pendingSeqByConn = new HashMap<>();

    // Correlation keys (conn|ref) of hidden requests, so their phx_reply is hidden too.
    private final Set<String> hiddenKeys = new HashSet<>();

    private long seqCounter = 0; // running request number, realtime order

    private Mode mode = Mode.AUTO;

    public PairsPanel(WsContext ctx) {
        super(new BorderLayout());
        this.ctx = ctx;
        reqEditor = ctx.api.userInterface().createWebSocketMessageEditor(EditorOptions.READ_ONLY);
        respEditor = ctx.api.userInterface().createWebSocketMessageEditor(EditorOptions.READ_ONLY);

        add(buildToolbar(), BorderLayout.NORTH);
        buildTable();
        buildBody();
    }

    private JComponent buildToolbar() {
        JPanel bar = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 4));
        bar.add(new JLabel("Pairing:"));
        modeBox.setToolTipText("Auto-detect the correlation id (Phoenix Channels ref or JSON-RPC id), "
                + "name your own JSON key, or pair sequentially by time");
        bar.add(modeBox);
        bar.add(new JLabel("key:"));
        fieldKey.setEnabled(false);
        fieldKey.setToolTipText("JSON key used as the correlation id (e.g. id, requestId, msgId)");
        bar.add(fieldKey);
        JButton apply = new JButton("Apply");
        apply.addActionListener(e -> applyMode());
        bar.add(apply);
        modeBox.addActionListener(e -> fieldKey.setEnabled(modeBox.getSelectedIndex() == 1));
        fieldKey.addActionListener(e -> applyMode());

        bar.add(Box.createHorizontalStrut(14));
        hideEnabled.setToolTipText("Hide noisy rows (heartbeats, health checks) from the pairs view");
        bar.add(hideEnabled);
        bar.add(new JLabel("hide:"));
        hideField.setToolTipText("Comma-separated event or topic names to hide "
                + "(case-insensitive substring). e.g. heartbeat, presence_diff");
        bar.add(hideField);
        hideEnabled.addActionListener(e -> applyMode());
        hideField.addActionListener(e -> applyMode());

        bar.add(Box.createHorizontalStrut(14));
        bar.add(new JLabel("Search:"));
        searchField.setToolTipText("Filter pairs by text in topic / event / ref / request / response "
                + "(press Enter). Blank shows all.");
        bar.add(searchField);
        bar.add(searchRegex);
        searchField.addActionListener(e -> applyRowFilter());
        searchRegex.addActionListener(e -> applyRowFilter());
        countLabel.setForeground(Palette.muted(ctx.api));
        bar.add(countLabel);
        return bar;
    }

    /** Filter the visible rows by the search text (substring or regex) across all fields. */
    private void applyRowFilter() {
        final String text = searchField.getText().trim();
        if (text.isEmpty()) {
            sorter.setRowFilter(null);
            updateCount();
            return;
        }
        final Pattern pattern;
        if (searchRegex.isSelected()) {
            try {
                pattern = Pattern.compile(text);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this, "Bad regex: " + ex.getMessage());
                return;
            }
        } else {
            pattern = null;
        }
        final String lower = text.toLowerCase();
        sorter.setRowFilter(new RowFilter<PairModel, Integer>() {
            @Override
            public boolean include(Entry<? extends PairModel, ? extends Integer> e) {
                PairRow p = model.rows.get(e.getIdentifier());
                String hay = (p.conn + " " + (p.ref == null ? "" : p.ref) + " " + p.topic + " "
                        + p.event + " " + (p.reqPayload == null ? "" : p.reqPayload) + " "
                        + (p.respPayload == null ? "" : p.respPayload));
                return pattern != null ? pattern.matcher(hay).find()
                        : hay.toLowerCase().contains(lower);
            }
        });
        updateCount();
    }

    /** Update the "shown / total" counter in the toolbar. */
    private void updateCount() {
        int shown = table.getRowCount();
        int total = model.rows.size();
        countLabel.setText(shown == total ? total + " pairs" : shown + " / " + total + " pairs");
    }

    /** Parsed, lower-cased hide terms from the filter field (empty when disabled). */
    private String[] hideTerms() {
        if (!hideEnabled.isSelected()) return new String[0];
        String t = hideField.getText().trim();
        if (t.isEmpty()) return new String[0];
        List<String> out = new ArrayList<>();
        for (String p : t.toLowerCase().split(",")) {
            String s = p.trim();
            if (!s.isEmpty()) out.add(s);
        }
        return out.toArray(new String[0]);
    }

    /**
     * True when this message should be hidden. A message is hidden when its own
     * event/topic matches a term, OR when it is the reply to a request we already
     * hid — a Phoenix reply carries event {@code phx_reply}, not the original event
     * name, so matching the term alone would hide the request but leak the reply as
     * an orphan row. We track the request's correlation key and drop its reply too.
     */
    private boolean hidden(WsEntry entry) {
        String[] terms = hideTerms();
        if (terms.length == 0) return false;
        boolean c2s = entry.direction == Direction.CLIENT_TO_SERVER;
        Correlator.Result r = Correlator.analyze(entry.payload, c2s);
        String topic = r.topic == null ? "" : r.topic.toLowerCase();
        String event = r.event == null ? "" : r.event.toLowerCase();
        String key = r.ref == null ? null : entry.connection + "|" + r.ref;
        for (String term : terms) {
            if (topic.contains(term) || event.contains(term)) {
                if (key != null) hiddenKeys.add(key); // hide the paired reply/request as well
                return true;
            }
        }
        // The reply (phx_reply) to a hidden request: same key, won't match a term by name.
        return key != null && r.kind == Correlator.Kind.REPLY && hiddenKeys.remove(key);
    }

    private void buildTable() {
        table.setShowGrid(false);
        table.setIntercellSpacing(new Dimension(0, 1));
        table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        table.setRowSorter(sorter); // click "#" header to toggle order
        // Default to newest request on top; the user can click the "#" header to flip it.
        sorter.setSortKeys(java.util.List.of(
                new javax.swing.RowSorter.SortKey(0, javax.swing.SortOrder.DESCENDING)));
        // Keep the shown/total counter current as rows arrive or the filter changes.
        // Later, because the table itself has not processed the same event yet.
        model.addTableModelListener(e -> SwingUtilities.invokeLater(this::updateCount));
        int[] w = {45, 50, 50, 90, 150, 280, 70, 280, 60};
        for (int i = 0; i < w.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(w[i]);
        PairRenderer renderer = new PairRenderer();
        for (int c = 0; c < table.getColumnCount(); c++) {
            table.getColumnModel().getColumn(c).setCellRenderer(renderer);
        }
        PlainText.table(table);
        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int row = table.getSelectedRow();
            if (row < 0) return;
            PairRow p = model.rows.get(table.convertRowIndexToModel(row));
            reqEditor.setContents(ByteArray.byteArray(p.reqPayload == null ? "" : p.reqPayload));
            respEditor.setContents(ByteArray.byteArray(p.respPayload == null ? "" : p.respPayload));
        });

        JPopupMenu menu = new JPopupMenu();
        JMenuItem toRepeater = new JMenuItem("Send to WS Repeater");
        toRepeater.addActionListener(e -> sendPair(true));
        menu.add(toRepeater);
        JMenuItem toFuzzer = new JMenuItem("Send to WS Fuzzer");
        toFuzzer.addActionListener(e -> sendPair(false));
        menu.add(toFuzzer);
        JMenuItem toRace = new JMenuItem("Send to WS Race");
        toRace.addActionListener(e -> sendPairRace());
        menu.add(toRace);
        table.setComponentPopupMenu(menu);
    }

    private PairRow selectedPair() {
        int row = table.getSelectedRow();
        if (row < 0) return null;
        return model.rows.get(table.convertRowIndexToModel(row));
    }

    private void sendPair(boolean repeater) {
        PairRow p = selectedPair();
        if (p == null) {
            JOptionPane.showMessageDialog(this, "Select a pair in the table first.");
            return;
        }
        if (p.upgradeRequest == null) {
            JOptionPane.showMessageDialog(this,
                    "This pair has no upgrade request, so it cannot be reconnected.");
            return;
        }
        // Seed with the request to replay; fall back to the response for server pushes.
        String sample = p.reqPayload != null ? p.reqPayload : p.respPayload;
        String title = !p.topic.isEmpty() ? p.topic : (p.ref != null ? "ref " + p.ref : p.conn);
        if (repeater) {
            if (ctx.repeaterSink != null) ctx.repeaterSink.openSession(p.upgradeRequest, sample, title);
        } else {
            if (ctx.fuzzerSink != null) ctx.fuzzerSink.seed(p.upgradeRequest, sample);
        }
    }

    private void sendPairRace() {
        PairRow p = selectedPair();
        if (p == null) {
            JOptionPane.showMessageDialog(this, "Select a pair in the table first.");
            return;
        }
        if (p.upgradeRequest == null) {
            JOptionPane.showMessageDialog(this,
                    "This pair has no upgrade request, so it cannot be reconnected.");
            return;
        }
        String sample = p.reqPayload != null ? p.reqPayload : p.respPayload;
        if (ctx.raceSink != null) ctx.raceSink.seed(p.upgradeRequest, sample);
    }

    private void buildBody() {
        JSplitPane editors = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                titled("Request  (client → server)", reqEditor.uiComponent()),
                titled("Response  (server → client)", respEditor.uiComponent()));
        editors.setResizeWeight(0.5);

        // Action bar above the opened request/response so the selected pair can be
        // sent to Repeater/Fuzzer with one click — no table right-click needed.
        JPanel actions = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 3));
        JButton toRep = new JButton("Send to Repeater");
        toRep.setToolTipText("Reconnect and replay the selected pair in the WS Repeater");
        toRep.addActionListener(e -> sendPair(true));
        JButton toFuzz = new JButton("Send to Fuzzer");
        toFuzz.setToolTipText("Seed the WS Fuzzer with the selected pair");
        toFuzz.addActionListener(e -> sendPair(false));
        JButton toRace = new JButton("Send to Race");
        toRace.setToolTipText("Seed the WS Race tester with the selected pair's frame");
        toRace.addActionListener(e -> sendPairRace());
        actions.add(toRep);
        actions.add(toFuzz);
        actions.add(toRace);

        JPanel detail = new JPanel(new BorderLayout());
        detail.add(actions, BorderLayout.NORTH);
        detail.add(editors, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(table), detail);
        split.setResizeWeight(0.55);
        add(split, BorderLayout.CENTER);
    }

    private void applyMode() {
        switch (modeBox.getSelectedIndex()) {
            case 1: mode = Mode.FIELD; break;
            case 2: mode = Mode.SEQUENTIAL; break;
            default: mode = Mode.AUTO;
        }
        rebuild();
    }

    private void rebuild() {
        model.clear();
        pendingById.clear();
        pendingSeqByConn.clear();
        hiddenKeys.clear();
        seqCounter = 0;
        processAll(raw);
    }

    // ---- WsContext.HistorySink ----
    @Override
    public void addAll(List<WsEntry> entries) {
        SwingUtilities.invokeLater(() -> {
            raw.addAll(entries);
            rawChars += Retention.chars(entries);
            int drop = Retention.excess(raw, rawChars);
            if (drop == 0) {
                processAll(entries);
                return;
            }
            List<WsEntry> oldest = raw.subList(0, drop);
            rawChars -= Retention.chars(oldest);
            oldest.clear();
            rebuild();
        });
    }

    private void processAll(List<WsEntry> entries) {
        model.beginBatch();
        try {
            for (WsEntry e : entries) process(e);
        } finally {
            model.endBatch();
        }
    }

    private void process(WsEntry entry) {
        if (hidden(entry)) return;
        boolean c2s = entry.direction == Direction.CLIENT_TO_SERVER;
        switch (mode) {
            case SEQUENTIAL: processSequential(entry, c2s); break;
            case FIELD:      processById(entry, c2s, Correlator.field(entry.payload, fieldKey.getText().trim()), "", ""); break;
            default:         processAuto(entry, c2s);
        }
    }

    private void processAuto(WsEntry entry, boolean c2s) {
        Correlator.Result r = Correlator.analyze(entry.payload, c2s);
        if (r.kind == Correlator.Kind.NONE) return;
        if (r.kind == Correlator.Kind.PUSH) {
            PairRow push = new PairRow(entry.connection, r.ref, r.topic, r.event);
            push.serverPush = true;
            push.respPayload = entry.payload;
            push.respTime = entry.time;
            push.upgradeRequest = entry.upgradeRequest;
            model.add(push);
            return;
        }
        boolean reply = r.kind == Correlator.Kind.REPLY;
        processById(entry, !reply, r.ref, r.topic, r.event, reply, r.status);
    }

    /** Correlation-id pairing shared by AUTO and FIELD modes. */
    private void processById(WsEntry entry, boolean c2s, String id, String topic, String event) {
        boolean reply = !c2s; // in FIELD mode: client = request, server = reply
        processById(entry, c2s, id, topic, event, reply, Correlator.field(entry.payload, "status"));
    }

    private void processById(WsEntry entry, boolean isRequest, String id, String topic, String event,
                             boolean isReply, String status) {
        if (id == null) {
            // No correlation id: show standalone so it is not lost.
            PairRow solo = new PairRow(entry.connection, null, topic, event);
            solo.upgradeRequest = entry.upgradeRequest;
            if (entry.direction == Direction.CLIENT_TO_SERVER) {
                solo.reqPayload = entry.payload; solo.reqTime = entry.time;
            } else {
                solo.serverPush = true; solo.respPayload = entry.payload; solo.respTime = entry.time;
            }
            model.add(solo);
            return;
        }
        String key = entry.connection + "|" + id;
        if (isReply) {
            PairRow row = pendingById.remove(key);
            if (row != null) {
                row.respPayload = entry.payload; row.respTime = entry.time; row.respStatus = status;
                model.updated(row);
            } else {
                PairRow orphan = new PairRow(entry.connection, id, topic, event);
                orphan.respPayload = entry.payload; orphan.respTime = entry.time; orphan.respStatus = status;
                orphan.upgradeRequest = entry.upgradeRequest;
                model.add(orphan);
            }
        } else {
            PairRow row = new PairRow(entry.connection, id, topic, event);
            row.reqPayload = entry.payload; row.reqTime = entry.time;
            row.upgradeRequest = entry.upgradeRequest;
            model.add(row);
            pendingById.put(key, row);
        }
    }

    /** Generic time-ordered pairing: one request, the next server message is its response. */
    private void processSequential(WsEntry entry, boolean c2s) {
        String conn = entry.connection;
        if (c2s) {
            PairRow row = new PairRow(conn, null, "", "");
            row.reqPayload = entry.payload; row.reqTime = entry.time;
            row.upgradeRequest = entry.upgradeRequest;
            model.add(row);
            pendingSeqByConn.put(conn, row);
        } else {
            PairRow cur = pendingSeqByConn.get(conn);
            if (cur != null && cur.respPayload == null) {
                cur.respPayload = entry.payload; cur.respTime = entry.time;
                model.updated(cur);
            } else {
                PairRow push = new PairRow(conn, null, "", "");
                push.serverPush = true;
                push.respPayload = entry.payload; push.respTime = entry.time;
                push.upgradeRequest = entry.upgradeRequest;
                model.add(push);
            }
        }
    }

    private static JComponent titled(String title, Component content) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBorder(BorderFactory.createTitledBorder(title));
        p.add(content, BorderLayout.CENTER);
        return p;
    }

    // ---- model ----
    static final class PairRow {
        long seq;
        int index; // position in the model
        final String conn, ref, topic, event;
        String reqPayload, respPayload, respStatus;
        ZonedDateTime reqTime, respTime;
        boolean serverPush;
        HttpRequest upgradeRequest;
        PairRow(String conn, String ref, String topic, String event) {
            this.conn = conn; this.ref = ref; this.topic = topic; this.event = event;
        }
        String rtt() {
            if (reqTime == null || respTime == null) return "";
            return Duration.between(reqTime, respTime).toMillis() + " ms";
        }
        static String oneLine(String s) {
            if (s == null) return "";
            String f = s.replaceAll("\\s+", " ").trim();
            return f.length() > 160 ? f.substring(0, 160) + "…" : f;
        }
    }

    private final class PairModel extends AbstractTableModel {
        private final String[] cols =
                {"#", "Conn", "Ref/ID", "Topic", "Event", "Request", "Status", "Response", "RTT"};
        final List<PairRow> rows = new ArrayList<>();

        // Table events are sent once per batch. One event per message makes the sorter redo its
        // work every time, which freezes the UI on a large history.
        private int batchStart, dirtyFrom, dirtyTo;

        void beginBatch() {
            batchStart = rows.size();
            dirtyFrom = Integer.MAX_VALUE;
            dirtyTo = -1;
        }
        void add(PairRow row) {
            row.seq = ++seqCounter;
            row.index = rows.size();
            rows.add(row);
        }
        void updated(PairRow row) {
            if (row.index >= batchStart) return; // not shown yet
            dirtyFrom = Math.min(dirtyFrom, row.index);
            dirtyTo = Math.max(dirtyTo, row.index);
        }
        void endBatch() {
            if (rows.size() > batchStart) fireTableRowsInserted(batchStart, rows.size() - 1);
            if (dirtyTo >= 0) fireTableRowsUpdated(dirtyFrom, dirtyTo);
        }
        void clear() { int n = rows.size(); rows.clear(); if (n > 0) fireTableRowsDeleted(0, n - 1); }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }

        @Override public Class<?> getColumnClass(int c) { return c == 0 ? Long.class : String.class; }

        @Override public Object getValueAt(int r, int c) {
            PairRow p = rows.get(r);
            switch (c) {
                case 0: return p.seq;
                case 1: return p.conn;
                case 2: return p.ref == null ? "" : p.ref;
                case 3: return p.topic;
                case 4: return p.serverPush ? (p.event.isEmpty() ? "(push)" : p.event + "  (push)") : p.event;
                case 5: return PairRow.oneLine(p.reqPayload);
                case 6: return p.respStatus == null ? "" : p.respStatus;
                case 7: return PairRow.oneLine(p.respPayload);
                case 8: return p.rtt();
                default: return "";
            }
        }
    }

    private final class PairRenderer extends DefaultTableCellRenderer {
        @Override public Component getTableCellRendererComponent(JTable t, Object v, boolean sel,
                boolean f, int row, int col) {
            Component c = super.getTableCellRendererComponent(t, v, sel, f, row, col);
            if (!sel) {
                PairRow p = model.rows.get(t.convertRowIndexToModel(row));
                if (col == 6 && p.respStatus != null && !p.respStatus.isEmpty()) {
                    c.setForeground("error".equalsIgnoreCase(p.respStatus)
                            ? Palette.bad(ctx.api) : Palette.ok(ctx.api));
                } else if (col == 4 && p.serverPush) {
                    c.setForeground(Palette.toClient(ctx.api));
                } else if (col == 0 || col == 1 || col == 2 || col == 8) {
                    c.setForeground(Palette.muted(ctx.api));
                } else {
                    c.setForeground(t.getForeground());
                }
            }
            return c;
        }
    }
}
