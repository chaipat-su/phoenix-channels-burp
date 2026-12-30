package wstester.repeater;

import wstester.ui.WrapLayout;
import burp.api.montoya.http.message.requests.HttpRequest;
import wstester.core.WsContext;

import javax.swing.*;
import java.awt.*;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/** Holds Repeater sessions as closeable tabs. */
public final class RepeaterPanel extends JPanel implements WsContext.RepeaterSink {

    private final WsContext ctx;
    private final JTabbedPane tabs = new JTabbedPane();
    private final AtomicInteger counter = new AtomicInteger(0);
    // Kept apart from the tabs so unload can close them from any thread.
    private final List<RepeaterSession> sessions = new CopyOnWriteArrayList<>();

    public RepeaterPanel(WsContext ctx) {
        super(new BorderLayout());
        this.ctx = ctx;

        JPanel bar = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 4));
        JButton empty = new JButton("New empty tab");
        empty.addActionListener(e -> openSession(null, "", "empty"));
        bar.add(empty);
        JButton close = new JButton("Close current tab");
        close.addActionListener(e -> {
            int i = tabs.getSelectedIndex();
            if (i >= 0) closeTab(i);
        });
        bar.add(close);
        bar.add(new JLabel("  Right-click a history row → \"Send to WS Repeater\" to seed a tab."));

        add(bar, BorderLayout.NORTH);
        add(tabs, BorderLayout.CENTER);
    }

    @Override
    public void openSession(HttpRequest upgradeRequest, String samplePayload, String title) {
        SwingUtilities.invokeLater(() -> {
            RepeaterSession session = new RepeaterSession(ctx, upgradeRequest, samplePayload);
            sessions.add(session);
            int n = counter.incrementAndGet();
            String label = n + ": " + shorten(title);
            tabs.addTab(label, session);
            tabs.setSelectedComponent(session);
        });
    }

    /** Close a tab and tear down its socket + heartbeat, so nothing is left running. */
    private void closeTab(int i) {
        Component c = tabs.getComponentAt(i);
        if (c instanceof RepeaterSession session) {
            sessions.remove(session);
            session.closeSession();
        }
        tabs.remove(i);
    }

    /** Close every session (socket + heartbeat), e.g. when the extension is unloaded. */
    public void closeAll() {
        for (RepeaterSession session : sessions) session.closeSession();
    }

    private static String shorten(String s) {
        if (s == null || s.isEmpty()) return "ws";
        return s.length() > 24 ? s.substring(0, 24) + "…" : s;
    }
}
