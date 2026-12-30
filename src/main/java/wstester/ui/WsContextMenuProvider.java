package wstester.ui;

import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.WebSocketContextMenuEvent;
import burp.api.montoya.ui.contextmenu.WebSocketMessage;
import wstester.core.WsContext;
import wstester.core.WsEntry;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

/**
 * Adds "Send to Workbench Repeater" to Burp's own WebSocket history / editor
 * context menus, so the native history can feed our Repeater too.
 */
public final class WsContextMenuProvider implements ContextMenuItemsProvider {

    private final WsContext ctx;

    public WsContextMenuProvider(WsContext ctx) {
        this.ctx = ctx;
    }

    @Override
    public List<Component> provideMenuItems(WebSocketContextMenuEvent event) {
        List<WebSocketMessage> selected = event.selectedWebSocketMessages();
        if (selected == null || selected.isEmpty()) return null;

        List<Component> items = new ArrayList<>();
        JMenuItem toRepeater = new JMenuItem("Send to Workbench Repeater");
        toRepeater.addActionListener(e -> {
            WsContext.RepeaterSink sink = ctx.repeaterSink;
            if (sink == null) return;
            for (WebSocketMessage m : selected) {
                sink.openSession(m.upgradeRequest(), m.payload().toString(),
                        WsEntry.urlOf(m.upgradeRequest()));
            }
        });
        items.add(toRepeater);
        return items;
    }
}
