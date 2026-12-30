package wstester.ui;

import wstester.core.WsContext;
import wstester.fuzzer.FuzzerPanel;
import wstester.history.HistoryPanel;
import wstester.pairs.PairsPanel;
import wstester.race.RacePanel;
import wstester.repeater.RepeaterPanel;

import javax.swing.*;
import java.awt.*;

/** The suite tab: History / Pairs / Repeater / Fuzzer / Race. */
public final class MainUI {

    private final JTabbedPane root = new JTabbedPane();
    private final RepeaterPanel repeater;
    private final FuzzerPanel fuzzer;
    private final RacePanel race;

    public MainUI(WsContext ctx) {
        HistoryPanel history = new HistoryPanel(ctx);
        PairsPanel pairs = new PairsPanel(ctx);
        this.repeater = new RepeaterPanel(ctx);
        this.fuzzer = new FuzzerPanel(ctx);
        this.race = new RacePanel(ctx);

        // Fan captured messages out to both the flat History and the Pairs view.
        ctx.historySink = entries -> { history.addAll(entries); pairs.addAll(entries); };
        ctx.repeaterSink = repeater;
        ctx.fuzzerSink = fuzzer;
        ctx.raceSink = race;

        root.addTab("History", history);
        root.addTab("Pairs", pairs);
        root.addTab("Repeater", repeater);
        root.addTab("Fuzzer", fuzzer);
        root.addTab("Race", race);

        try {
            ctx.api.userInterface().applyThemeToComponent(root);
        } catch (Exception ignored) {
            // older Burp without this API: components still inherit the L&F
        }
    }

    public Component component() {
        return root;
    }

    /** Called on extension unload: stop every run and close every socket, thread and window. */
    public void shutdown() {
        fuzzer.shutdown();
        race.shutdown();
        repeater.closeAll();
    }
}
