package wstester.history;

import wstester.ui.PlainText;
import wstester.ui.WrapLayout;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.WebSocketMessageEditor;
import burp.api.montoya.websocket.Direction;
import wstester.core.Palette;
import wstester.core.WsContext;
import wstester.core.WsEntry;

import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.util.List;
import java.util.regex.Pattern;

/** The improved WebSocket history viewer: scannable table + native Burp detail editor. */
public final class HistoryPanel extends JPanel implements WsContext.HistorySink {

    private final WsContext ctx;
    private final HistoryTableModel model = new HistoryTableModel();
    private final TableRowSorter<HistoryTableModel> sorter = new TableRowSorter<>(model);
    private final JTable table = new JTable(model);

    private final JTextField filterField = new JTextField(20);
    private final JComboBox<String> dirFilter =
            new JComboBox<>(new String[]{"All directions", "Client → Server", "Server → Client"});
    private final JCheckBox regexFilter = new JCheckBox("Regex");
    private final JCheckBox autoScroll = new JCheckBox("Auto-scroll", true);
    private final JCheckBox live = new JCheckBox("Live", true);
    private final JLabel countLabel = new JLabel("0");
    private final JLabel connLabel = new JLabel("");

    private final WebSocketMessageEditor detail;
    private final JLabel detailHeader = new JLabel(" ");

    private volatile String connectionFilter = null; // null = all connections

    public HistoryPanel(WsContext ctx) {
        super(new BorderLayout());
        this.ctx = ctx;
        this.detail = ctx.api.userInterface().createWebSocketMessageEditor(EditorOptions.READ_ONLY);
        buildToolbar();
        buildTable();
        buildDetail();
    }

    private void buildToolbar() {
        JPanel bar = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 4));
        bar.add(new JLabel("Search:"));
        bar.add(filterField);
        bar.add(regexFilter);
        bar.add(dirFilter);

        JButton apply = new JButton("Apply");
        apply.addActionListener(e -> applyAll());
        bar.add(apply);

        JButton clearFilter = new JButton("Reset");
        clearFilter.addActionListener(e -> {
            filterField.setText("");
            dirFilter.setSelectedIndex(0);
            connectionFilter = null;
            applyAll();
        });
        bar.add(clearFilter);

        bar.add(new JSeparator(SwingConstants.VERTICAL));

        live.setToolTipText("Capture Burp's WebSocket traffic in realtime (auto). Uncheck to pause.");
        live.addActionListener(e -> {
            if (ctx.liveControl != null) ctx.liveControl.setEnabled(live.isSelected());
        });
        bar.add(live);

        JButton clearBtn = new JButton("Clear");
        clearBtn.setToolTipText("Clear the current view (already-seen messages will not reappear)");
        clearBtn.addActionListener(e -> model.clear());
        bar.add(clearBtn);

        bar.add(autoScroll);
        countLabel.setForeground(Palette.muted(ctx.api));
        bar.add(countLabel);
        connLabel.setForeground(Palette.toClient(ctx.api));
        bar.add(connLabel);

        filterField.addActionListener(e -> applyAll());
        add(bar, BorderLayout.NORTH);
    }

    private void buildTable() {
        table.setRowSorter(sorter);
        table.setAutoCreateRowSorter(false);
        // Default to newest message on top; click the "#" header to flip the order.
        sorter.setSortKeys(List.of(
                new javax.swing.RowSorter.SortKey(0, javax.swing.SortOrder.DESCENDING)));
        table.setFillsViewportHeight(true);
        table.setShowGrid(false);
        table.setIntercellSpacing(new Dimension(0, 1));
        table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        int[] widths = {45, 90, 55, 92, 55, 440, 180};
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }

        CellRenderer renderer = new CellRenderer();
        for (int c = 0; c < table.getColumnCount(); c++) {
            table.getColumnModel().getColumn(c).setCellRenderer(renderer);
        }

        PlainText.table(table);

        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showSelected();
        });

        JPopupMenu menu = new JPopupMenu();
        JMenuItem focus = new JMenuItem("Show only this connection");
        focus.addActionListener(e -> {
            WsEntry sel = selectedEntry();
            if (sel != null) { connectionFilter = sel.connection; applyAll(); }
        });
        menu.add(focus);
        JMenuItem showAll = new JMenuItem("Show all connections");
        showAll.addActionListener(e -> { connectionFilter = null; applyAll(); });
        menu.add(showAll);
        menu.addSeparator();
        JMenuItem toRepeater = new JMenuItem("Send to WS Repeater");
        toRepeater.addActionListener(e -> sendSelected(true));
        menu.add(toRepeater);
        JMenuItem toFuzzer = new JMenuItem("Send to WS Fuzzer");
        toFuzzer.addActionListener(e -> sendSelected(false));
        menu.add(toFuzzer);
        JMenuItem toRace = new JMenuItem("Send to WS Race");
        toRace.addActionListener(e -> sendSelectedRace());
        menu.add(toRace);
        menu.addSeparator();
        menu.add(buildHighlightMenu());
        JMenuItem copy = new JMenuItem("Copy payload");
        copy.addActionListener(e -> copyPayload());
        menu.add(copy);
        table.setComponentPopupMenu(menu);
    }

    private void buildDetail() {
        JPanel south = new JPanel(new BorderLayout());
        detailHeader.setBorder(BorderFactory.createEmptyBorder(3, 6, 3, 6));
        south.add(detailHeader, BorderLayout.NORTH);
        south.add(detail.uiComponent(), BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(table), south);
        split.setResizeWeight(0.62);
        add(split, BorderLayout.CENTER);
    }

    // ---- WsContext.HistorySink ----
    @Override
    public void addAll(List<WsEntry> entries) {
        SwingUtilities.invokeLater(() -> {
            model.addAll(entries);
            countLabel.setText(model.size() + (model.isTrimmed() ? " newest msgs" : " msgs"));
            countLabel.setToolTipText(model.isTrimmed()
                    ? "Older messages were dropped from this view. Burp's own history still has them." : null);
            // Only follow new messages when the user is already parked at the newest edge
            // AND has nothing selected — so reading/selecting an older row is never yanked away.
            if (autoScroll.isSelected() && table.getSelectedRow() < 0 && isAtNewestEdge()) {
                int newest = model.size() - 1;
                if (newest >= 0) {
                    int viewRow = table.convertRowIndexToView(newest);
                    if (viewRow >= 0) table.scrollRectToVisible(table.getCellRect(viewRow, 0, true));
                }
            }
        });
    }

    private void applyAll() {
        applyFilter();
        connLabel.setText(connectionFilter == null ? "" : "  ◉ focused: " + connectionFilter);
    }

    private void applyFilter() {
        final String text = filterField.getText();
        final boolean useRegex = regexFilter.isSelected();
        final int dir = dirFilter.getSelectedIndex(); // 0 all, 1 c2s, 2 s2c
        final String conn = connectionFilter;
        final Pattern pattern;
        if (useRegex && !text.isEmpty()) {
            Pattern p;
            try { p = Pattern.compile(text); }
            catch (Exception ex) {
                JOptionPane.showMessageDialog(this, "Bad regex: " + ex.getMessage());
                return;
            }
            pattern = p;
        } else {
            pattern = null;
        }

        sorter.setRowFilter(new javax.swing.RowFilter<HistoryTableModel, Integer>() {
            @Override
            public boolean include(Entry<? extends HistoryTableModel, ? extends Integer> e) {
                WsEntry ws = model.entryAt(e.getIdentifier());
                if (conn != null && !conn.equals(ws.connection)) return false;
                if (dir == 1 && ws.direction != Direction.CLIENT_TO_SERVER) return false;
                if (dir == 2 && ws.direction != Direction.SERVER_TO_CLIENT) return false;
                if (text.isEmpty()) return true;
                String hay = ws.payload + " " + ws.url;
                if (pattern != null) return pattern.matcher(hay).find();
                return hay.toLowerCase().contains(text.toLowerCase());
            }
        });
    }

    private void showSelected() {
        WsEntry e = selectedEntry();
        if (e == null) {
            detailHeader.setText(" ");
            detail.setContents(ByteArray.byteArray(new byte[0]));
            return;
        }
        detailHeader.setText(e.directionArrow() + "   conn=" + e.connection
                + "   len=" + e.length + "   " + (e.binary ? "binary" : "text")
                + "   " + e.url);
        detailHeader.setForeground(e.direction == Direction.CLIENT_TO_SERVER
                ? Palette.toServer(ctx.api) : Palette.toClient(ctx.api));
        detail.setContents(ByteArray.byteArray(e.payload));
    }

    private WsEntry selectedEntry() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) return null;
        return model.entryAt(table.convertRowIndexToModel(viewRow));
    }

    private void sendSelected(boolean repeater) {
        WsEntry e = selectedEntry();
        if (e == null) return;
        if (e.upgradeRequest == null) {
            JOptionPane.showMessageDialog(this,
                    "This row has no upgrade request, so it cannot be reconnected.");
            return;
        }
        if (repeater) {
            WsContext.RepeaterSink r = ctx.repeaterSink;
            if (r != null) r.openSession(e.upgradeRequest, e.payload, e.url);
        } else {
            WsContext.FuzzerSink f = ctx.fuzzerSink;
            if (f != null) f.seed(e.upgradeRequest, e.payload);
        }
    }

    private void sendSelectedRace() {
        WsEntry e = selectedEntry();
        if (e == null) return;
        if (e.upgradeRequest == null) {
            JOptionPane.showMessageDialog(this,
                    "This row has no upgrade request, so it cannot be reconnected.");
            return;
        }
        WsContext.RaceSink r = ctx.raceSink;
        if (r != null) r.seed(e.upgradeRequest, e.payload);
    }

    private void copyPayload() {
        WsEntry e = selectedEntry();
        if (e == null) return;
        Toolkit.getDefaultToolkit().getSystemClipboard()
                .setContents(new java.awt.datatransfer.StringSelection(e.payload), null);
    }

    // ---- row highlighting (Burp-style) ----
    private JMenu buildHighlightMenu() {
        JMenu hl = new JMenu("Highlight");
        addHighlight(hl, "None", null);
        hl.addSeparator();
        addHighlight(hl, "Red", new Color(0xF8, 0xD7, 0xDA));
        addHighlight(hl, "Orange", new Color(0xFC, 0xE5, 0xCD));
        addHighlight(hl, "Yellow", new Color(0xFF, 0xF3, 0xCD));
        addHighlight(hl, "Green", new Color(0xD4, 0xED, 0xDA));
        addHighlight(hl, "Blue", new Color(0xCF, 0xE2, 0xFF));
        addHighlight(hl, "Purple", new Color(0xE2, 0xD9, 0xF3));
        return hl;
    }

    private void addHighlight(JMenu menu, String name, Color colour) {
        JMenuItem item = new JMenuItem(name);
        item.addActionListener(e -> {
            for (int viewRow : table.getSelectedRows()) {
                WsEntry we = model.entryAt(table.convertRowIndexToModel(viewRow));
                if (we != null) we.highlight = colour;
            }
            table.repaint();
        });
        menu.add(item);
    }

    /** True when the user is parked at the newest edge, so following new rows won't yank them. */
    private boolean isAtNewestEdge() {
        int newest = model.size() - 1;
        if (newest < 0) return true;
        int viewRow = table.convertRowIndexToView(newest);
        if (viewRow < 0) return true;
        Rectangle cell = table.getCellRect(viewRow, 0, true);
        Container p = table.getParent();
        if (p instanceof JViewport) {
            Rectangle visible = ((JViewport) p).getViewRect();
            return cell.y >= visible.y - cell.height
                    && cell.y <= visible.y + visible.height;
        }
        return true;
    }

    /** Direction colours + dimmed metadata + row highlight, echoing Burp. */
    private final class CellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable t, Object value, boolean selected,
                                                       boolean focus, int row, int col) {
            Component c = super.getTableCellRendererComponent(t, value, selected, focus, row, col);
            if (selected) return c; // selection colours handled by super
            WsEntry e = model.entryAt(t.convertRowIndexToModel(row));
            // Row highlight background (Burp-style), else the table default.
            c.setBackground(e != null && e.highlight != null ? e.highlight : t.getBackground());
            if (e != null && e.highlight != null) {
                c.setForeground(Color.DARK_GRAY); // readable on the pastel highlight
            } else if (col == 3) {
                c.setForeground(e.direction == Direction.CLIENT_TO_SERVER
                        ? Palette.toServer(ctx.api) : Palette.toClient(ctx.api));
            } else if (col == 0 || col == 1 || col == 4 || col == 6) {
                c.setForeground(Palette.muted(ctx.api));
            } else {
                c.setForeground(t.getForeground());
            }
            return c;
        }
    }
}
