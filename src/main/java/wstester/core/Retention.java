package wstester.core;

import java.util.List;

/**
 * Keeps the in-memory copy of the WebSocket history bounded, so a very large Burp project does
 * not fill the heap. Only our own view is trimmed: Burp's history still has every message.
 */
public final class Retention {

    public static final int MAX_MESSAGES = 50_000;
    public static final long MAX_CHARS = 100_000_000L;

    private Retention() {}

    /**
     * How many of the oldest entries to drop. 0 while within the limits. Once over, it trims
     * down to 90% so that a busy socket does not cause a trim on every poll.
     */
    public static int excess(List<WsEntry> oldestFirst, long totalChars) {
        if (oldestFirst.size() <= MAX_MESSAGES && totalChars <= MAX_CHARS) return 0;
        int keepMessages = MAX_MESSAGES / 10 * 9;
        long keepChars = MAX_CHARS / 10 * 9;
        int drop = 0;
        long chars = totalChars;
        // Always keep the newest message, even if it is over the limit on its own.
        while (drop < oldestFirst.size() - 1
                && (oldestFirst.size() - drop > keepMessages || chars > keepChars)) {
            chars -= oldestFirst.get(drop++).length;
        }
        return drop;
    }

    public static long chars(List<WsEntry> entries) {
        long n = 0;
        for (WsEntry e : entries) n += e.length;
        return n;
    }
}
