package wstester.core;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.websocket.Direction;

import java.time.ZonedDateTime;

/**
 * A single captured/sent WebSocket message. Immutable snapshot used by the
 * history table and the "send to Repeater/Fuzzer" actions.
 */
public final class WsEntry {

    public enum Source { PROXY, LIVE, REPEATER, FUZZER }

    public final long index;             // global sequential number
    public final String connection;      // connection label, e.g. "C3" or proxy id "#12"
    public final Direction direction;    // CLIENT_TO_SERVER / SERVER_TO_CLIENT
    public final boolean binary;
    public final String payload;         // text payload (for binary: best-effort string view)
    public final int length;
    public final String url;             // best-effort ws URL / host+path
    public final ZonedDateTime time;
    public final Source source;
    public final HttpRequest upgradeRequest; // may be null (not reconnectable)

    /** Optional row highlight colour (UI state), null = none. */
    public volatile java.awt.Color highlight;

    public WsEntry(long index, String connection, Direction direction, boolean binary,
                   String payload, String url, ZonedDateTime time, Source source,
                   HttpRequest upgradeRequest) {
        this.index = index;
        this.connection = connection;
        this.direction = direction;
        this.binary = binary;
        this.payload = payload == null ? "" : payload;
        this.length = this.payload.length();
        this.url = url == null ? "" : url;
        this.time = time;
        this.source = source;
        this.upgradeRequest = upgradeRequest;
    }

    public String directionArrow() {
        if (direction == Direction.CLIENT_TO_SERVER) return "→ To server";
        return "← To client";
    }

    public static String urlOf(HttpRequest upgradeRequest) {
        if (upgradeRequest == null) return "";
        try {
            String host = upgradeRequest.httpService() != null
                    ? upgradeRequest.httpService().host() : "";
            return host + upgradeRequest.path();
        } catch (Exception e) {
            return "";
        }
    }
}
