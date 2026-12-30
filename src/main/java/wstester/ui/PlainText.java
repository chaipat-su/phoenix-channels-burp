package wstester.ui;

import javax.swing.*;
import javax.swing.table.TableCellRenderer;

/**
 * Swing renders any label text that starts with {@code <html>} as HTML, including remote images.
 * Table cells and dialogs here show data sent by the server under test, so that has to be off.
 */
public final class PlainText {

    private PlainText() {}

    /** Turn off HTML rendering in every cell. Call after the column renderers are set. */
    public static void table(JTable table) {
        disableHtml(table.getDefaultRenderer(Object.class));
        for (int i = 0; i < table.getColumnCount(); i++) {
            disableHtml(table.getColumnModel().getColumn(i).getCellRenderer());
        }
    }

    /** JOptionPane makes one label per line, so a tag at the start of any line would count. */
    public static String dialog(String message) {
        return message == null ? "" : message.replaceAll("(?i)<html", "< html");
    }

    private static void disableHtml(TableCellRenderer renderer) {
        if (renderer instanceof JComponent c) c.putClientProperty("html.disable", Boolean.TRUE);
    }
}
