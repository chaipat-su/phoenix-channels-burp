package wstester;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import wstester.core.WsContext;
import wstester.proxy.HistoryPoller;
import wstester.ui.MainUI;
import wstester.ui.WsContextMenuProvider;

import javax.swing.*;

/**
 * Entry point: a Phoenix Channels testing workbench for Burp Suite (Montoya API).
 * It reads Phoenix's [join_ref, ref, topic, event, payload] frames and handles the join,
 * the heartbeat and the ref matching. Plain WebSocket and JSON-RPC traffic works too.
 */
public final class WsTesterExtension implements BurpExtension {

    // Shown in Burp's Extensions list and used as the BApp Store name.
    private static final String NAME = "Phoenix Channels Workbench - WebSocket Security Testing Suite";
    // Kept short so the suite tab stays readable.
    private static final String TAB_NAME = "Phoenix Channels";

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(NAME);

        WsContext ctx = new WsContext(api);

        // Build the UI on the EDT, then register the tab.
        final MainUI[] ui = new MainUI[1];
        try {
            SwingUtilities.invokeAndWait(() -> ui[0] = new MainUI(ctx));
        } catch (Exception e) {
            api.logging().logToError(e);
            ui[0] = new MainUI(ctx); // fallback (shouldn't happen)
        }

        api.userInterface().registerSuiteTab(TAB_NAME, ui[0].component());
        api.userInterface().registerContextMenuItemsProvider(new WsContextMenuProvider(ctx));

        // Realtime history: poll Burp's WS history and dedupe by message id.
        HistoryPoller poller = new HistoryPoller(ctx);
        ctx.liveControl = poller;
        poller.start();
        final MainUI mainUi = ui[0];
        api.extension().registerUnloadingHandler(() -> {
            poller.stop();
            mainUi.shutdown();
        });

        api.logging().logToOutput(NAME + " loaded. "
                + "Tabs: History, Pairs, Repeater, Fuzzer, Race. "
                + "Auto-detects Phoenix Channels frames for join/keepalive/ref correlation; "
                + "History captures live from Burp's WebSocket traffic automatically.");
    }
}
