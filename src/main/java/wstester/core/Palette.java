package wstester.core;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.Theme;

import java.awt.Color;

/**
 * Theme-aware colours that echo Burp's own direction coding:
 * client-to-server (outgoing) in Burp's orange, server-to-client (incoming)
 * in a blue tone. Resolved against the current Burp theme so they read well
 * in both light and dark mode.
 */
public final class Palette {

    private Palette() {}

    private static boolean dark(MontoyaApi api) {
        try { return api.userInterface().currentTheme() == Theme.DARK; }
        catch (Exception e) { return false; }
    }

    /** Foreground for a client-to-server (outgoing) message. */
    public static Color toServer(MontoyaApi api) {
        return dark(api) ? new Color(0xE9, 0x97, 0x3E) : new Color(0xBE, 0x5A, 0x00);
    }

    /** Foreground for a server-to-client (incoming) message. */
    public static Color toClient(MontoyaApi api) {
        return dark(api) ? new Color(0x5C, 0xA8, 0xE6) : new Color(0x1C, 0x5D, 0x99);
    }

    public static Color muted(MontoyaApi api) {
        return dark(api) ? new Color(0x9A, 0x9A, 0x9A) : new Color(0x70, 0x70, 0x70);
    }

    public static Color ok(MontoyaApi api) {
        return dark(api) ? new Color(0x5F, 0xB3, 0x5F) : new Color(0x1E, 0x7E, 0x1E);
    }

    public static Color bad(MontoyaApi api) {
        return dark(api) ? new Color(0xE2, 0x6D, 0x6D) : new Color(0xC0, 0x39, 0x2B);
    }
}
