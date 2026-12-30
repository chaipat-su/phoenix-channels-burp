package wstester.core;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Shared wiring between the proxy capture layer and the UI panels.
 * UI components register themselves here so background threads can push data.
 */
public final class WsContext {

    public final MontoyaApi api;

    private final AtomicLong sequence = new AtomicLong(0);

    // Set by MainUI after construction.
    public volatile HistorySink historySink;
    public volatile RepeaterSink repeaterSink;
    public volatile FuzzerSink fuzzerSink;
    public volatile RaceSink raceSink;

    // Set by the extension once the live poller exists; lets the UI pause/resume it.
    public volatile LiveControl liveControl;

    public WsContext(MontoyaApi api) {
        this.api = api;
    }

    public long nextIndex() { return sequence.incrementAndGet(); }

    public void log(String msg) {
        if (api != null) api.logging().logToOutput(msg);
    }

    public void error(Throwable t) {
        if (api != null) api.logging().logToError(t);
    }

    public interface HistorySink {
        /** New messages, oldest first. Called on the poller thread. */
        void addAll(List<WsEntry> entries);
    }

    public interface RepeaterSink {
        /** Open a new Repeater tab seeded with this upgrade request + sample payload. */
        void openSession(HttpRequest upgradeRequest, String samplePayload, String title);
    }

    public interface FuzzerSink {
        /** Seed the Fuzzer tab with a target connection + base message. */
        void seed(HttpRequest upgradeRequest, String baseMessage);
    }

    public interface RaceSink {
        /** Seed the Race tab with a target connection + the frame to fire concurrently. */
        void seed(HttpRequest upgradeRequest, String frame);
    }

    public interface LiveControl {
        void setEnabled(boolean enabled);
        boolean isEnabled();
    }
}
