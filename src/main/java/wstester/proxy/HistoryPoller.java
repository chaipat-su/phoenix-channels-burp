package wstester.proxy;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyWebSocketMessage;
import wstester.core.Retention;
import wstester.core.WsContext;
import wstester.core.WsEntry;

import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Polls Burp's Proxy WebSocket history on a short interval and pushes any new
 * messages into the UI, deduplicated by their stable message id. This makes the
 * History/Pairs tabs populate in realtime with no "Import" button, and never
 * duplicate rows — including messages from connections that were already open
 * before the extension loaded (which the proxy creation handler cannot see).
 *
 * <p>All state below is touched only by the single poller thread.
 */
public final class HistoryPoller implements WsContext.LiveControl {

    private static final long INITIAL_DELAY_MS = 300;
    private static final long INTERVAL_MS = 800;
    private static final int BATCH = 500;

    private final WsContext ctx;
    private final ScheduledExecutorService exec = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "ws-history-poller");
        t.setDaemon(true);
        return t;
    });
    private final Set<Integer> seen = new HashSet<>();
    // One upgrade request per connection, not one per message.
    private final Map<Integer, HttpRequest> upgrades = new HashMap<>();

    private int lastSize = 0;
    private int lastId = 0;
    private boolean errorLogged = false;

    private volatile boolean enabled = true;

    public HistoryPoller(WsContext ctx) {
        this.ctx = ctx;
    }

    public void start() { schedule(INITIAL_DELAY_MS); }

    public void stop() { exec.shutdownNow(); }

    @Override public void setEnabled(boolean enabled) { this.enabled = enabled; }
    @Override public boolean isEnabled() { return enabled; }

    private void schedule(long delayMs) {
        try { exec.schedule(this::tick, delayMs, TimeUnit.MILLISECONDS); }
        catch (RejectedExecutionException stopped) { /* unloaded */ }
    }

    private void tick() {
        long start = System.nanoTime();
        try {
            if (enabled) poll();
        } catch (Exception e) {
            // Usually transient (history not ready yet): try again next tick, but say so once.
            if (!errorLogged) { errorLogged = true; ctx.error(e); }
        }
        // Reading a huge history takes time. Back off so polling never uses more than ~10%.
        long tookMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        schedule(Math.max(INTERVAL_MS, tookMs * 10));
    }

    private void poll() {
        WsContext.HistorySink sink = ctx.historySink;
        if (sink == null) return;
        List<ProxyWebSocketMessage> msgs = ctx.api.proxy().webSocketHistory();
        int size = msgs.size();
        if (size == 0) { lastSize = 0; return; }

        // The history normally only grows, so start after the last message we handled. If that
        // message moved (rows deleted in Burp), scan from the top; "seen" drops the duplicates.
        int from = lastSize > 0 && size >= lastSize && msgs.get(lastSize - 1).id() == lastId ? lastSize : 0;
        // Older messages than the view can hold would be dropped again straight away.
        int firstKept = Math.max(from, size - Retention.MAX_MESSAGES);
        for (int i = from; i < firstKept; i++) seen.add(msgs.get(i).id());

        List<WsEntry> batch = new ArrayList<>();
        for (int i = firstKept; i < size && !Thread.currentThread().isInterrupted(); i++) {
            ProxyWebSocketMessage m = msgs.get(i);
            if (!seen.add(m.id())) continue; // already delivered
            try {
                batch.add(entry(m));
            } catch (Exception e) {
                if (!errorLogged) { errorLogged = true; ctx.error(e); }
            }
            if (batch.size() == BATCH) { sink.addAll(batch); batch = new ArrayList<>(); }
        }
        if (!batch.isEmpty()) sink.addAll(batch);
        lastSize = size;
        lastId = msgs.get(size - 1).id();
    }

    private WsEntry entry(ProxyWebSocketMessage m) {
        ZonedDateTime time;
        try { time = m.time(); } catch (Exception e) { time = ZonedDateTime.now(); }
        HttpRequest upgrade = upgrades.computeIfAbsent(m.webSocketId(), id -> detached(m.upgradeRequest()));
        return new WsEntry(ctx.nextIndex(), "#" + m.webSocketId(), m.direction(), false,
                m.payload().toString(), WsEntry.urlOf(upgrade), time, WsEntry.Source.PROXY, upgrade);
    }

    /** A copy backed by a temp file, so the view does not pin Burp's own message objects. */
    private static HttpRequest detached(HttpRequest request) {
        return request == null ? null : request.copyToTempFile();
    }
}
