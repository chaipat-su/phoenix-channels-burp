package wstester.history;

import wstester.core.Retention;
import wstester.core.WsEntry;

import javax.swing.table.AbstractTableModel;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

public final class HistoryTableModel extends AbstractTableModel {

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss.SSS");
    private static final String[] COLS =
            {"#", "Time", "Conn", "Dir", "Len", "Preview", "URL"};

    private final List<WsEntry> entries = new ArrayList<>();
    private long chars = 0;
    private boolean trimmed = false;

    public WsEntry entryAt(int modelRow) {
        return entries.get(modelRow);
    }

    /** Append new messages, then drop the oldest ones if the view is over its limit. */
    public void addAll(List<WsEntry> incoming) {
        if (incoming.isEmpty()) return;
        // Copy so the caller's list can be reused, and so this model owns its data. This runs on
        // the EDT (HistoryPanel.addAll dispatches it there), as Swing's table model requires.
        List<WsEntry> added = new java.util.ArrayList<>(incoming);
        int first = entries.size();
        entries.addAll(added);
        chars += Retention.chars(added);
        fireTableRowsInserted(first, entries.size() - 1);
        int drop = Retention.excess(entries, chars);
        if (drop > 0) {
            List<WsEntry> oldest = entries.subList(0, drop);
            chars -= Retention.chars(oldest);
            oldest.clear();
            trimmed = true;
            fireTableRowsDeleted(0, drop - 1);
        }
    }

    /** True once older messages were dropped from this view. */
    public boolean isTrimmed() { return trimmed; }

    public void clear() {
        int n = entries.size();
        if (n == 0) return;
        entries.clear();
        chars = 0;
        trimmed = false;
        fireTableRowsDeleted(0, n - 1);
    }

    public int size() { return entries.size(); }

    @Override public int getRowCount() { return entries.size(); }
    @Override public int getColumnCount() { return COLS.length; }
    @Override public String getColumnName(int c) { return COLS[c]; }

    @Override
    public Class<?> getColumnClass(int c) {
        if (c == 0 || c == 4) return Long.class;
        return String.class;
    }

    @Override
    public Object getValueAt(int row, int col) {
        WsEntry e = entries.get(row);
        switch (col) {
            case 0: return e.index;
            case 1: return e.time == null ? "" : e.time.format(TIME);
            case 2: return e.connection;
            case 3: return e.directionArrow();
            case 4: return (long) e.length;
            case 5: return preview(e.payload);
            case 6: return e.url;
            default: return "";
        }
    }

    private static String preview(String payload) {
        String oneLine = payload.replaceAll("\\s+", " ").trim();
        return oneLine.length() > 300 ? oneLine.substring(0, 300) + "…" : oneLine;
    }
}
