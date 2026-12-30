package wstester.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Extracts a correlation id from a WebSocket payload so requests can be paired
 * with their responses, the way HTTP shows request/response.
 *
 * Currently understands Phoenix Channels / LiveView frames:
 *   [join_ref, ref, topic, event, payload]
 * where the client "ref" is echoed back in the server's phx_reply, and
 * JSON-RPC 2.0 objects ({"id":N,"method":...} paired with {"id":N,"result":...}).
 */
public final class Correlator {

    public enum Kind { REQUEST, REPLY, PUSH, NONE }

    public static final class Result {
        public final Kind kind;
        public final String ref;    // correlation id (null = not correlatable)
        public final String topic;  // Phoenix topic, or ""
        public final String event;  // event / method name
        public final String status; // reply status (phx_reply / rpc), or ""

        Result(Kind kind, String ref, String topic, String event, String status) {
            this.kind = kind;
            this.ref = ref;
            this.topic = topic == null ? "" : topic;
            this.event = event == null ? "" : event;
            this.status = status == null ? "" : status;
        }
        static final Result NONE = new Result(Kind.NONE, null, "", "", "");
    }

    private Correlator() {}

    public static Result analyze(String payload, boolean clientToServer) {
        if (payload == null) return Result.NONE;
        String t = payload.trim();
        if (t.isEmpty()) return Result.NONE;
        if (t.charAt(0) == '[') {
            Result phx = phoenix(t, clientToServer);
            if (phx != null) return phx;
        }
        if (t.charAt(0) == '{') {
            Result rpc = jsonRpc(t, clientToServer);
            if (rpc != null) return rpc;
        }
        return Result.NONE;
    }

    private static Result phoenix(String t, boolean c2s) {
        List<String> parts = topLevelArray(t);
        if (parts == null || parts.size() != 5) return null;
        String ref = unquote(parts.get(1));
        String topic = unquote(parts.get(2));
        String event = unquote(parts.get(3));
        if (event == null) return null;
        if ("phx_reply".equals(event)) {
            // The status lives at the TOP level of the 5th element ({"response":…,"status":"ok"}).
            // valueOf would grab the first "status" anywhere, so a nested status inside the
            // response (e.g. a job whose own status is "error") would be read as the reply status.
            return new Result(Kind.REPLY, ref, topic, event, topLevelField(parts.get(4), "status"));
        }
        return new Result(c2s ? Kind.REQUEST : Kind.PUSH, ref, topic, event, "");
    }

    private static Result jsonRpc(String t, boolean c2s) {
        String id = valueOf(t, "id");
        if (id == null) return null;
        String method = valueOf(t, "method");
        boolean hasResult = t.contains("\"result\"") || t.contains("\"error\"");
        if (method != null) {
            return new Result(c2s ? Kind.REQUEST : Kind.PUSH, id, "", method, "");
        }
        if (hasResult) {
            return new Result(Kind.REPLY, id, "", "", t.contains("\"error\"") ? "error" : "ok");
        }
        return null;
    }

    // ---- small tolerant JSON helpers (no external deps) ----

    private static List<String> topLevelArray(String s) {
        if (s.length() < 2 || s.charAt(0) != '[') return null;
        List<String> out = new ArrayList<>();
        int depth = 0;
        boolean inStr = false, esc = false;
        int start = 1;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (inStr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') inStr = false;
                continue;
            }
            switch (c) {
                case '"': inStr = true; break;
                case '[': case '{': depth++; break;
                case ']': case '}':
                    depth--;
                    if (depth == 0 && c == ']') {
                        out.add(s.substring(start, i).trim());
                        return out.size() == 1 && out.get(0).isEmpty() ? null : out;
                    }
                    break;
                case ',':
                    if (depth == 1) { out.add(s.substring(start, i).trim()); start = i + 1; }
                    break;
                default: break;
            }
        }
        return null;
    }

    private static String unquote(String token) {
        if (token == null) return null;
        token = token.trim();
        if (token.length() >= 2 && token.charAt(0) == '"' && token.charAt(token.length() - 1) == '"') {
            return token.substring(1, token.length() - 1);
        }
        if ("null".equals(token)) return null;
        return token;
    }

    /**
     * Parses a Phoenix v2 frame [join_ref, ref, topic, event, body].
     * Returns {topic, event, bodyRaw} (topic/event unquoted, body as raw JSON),
     * or null if the text is not a 5-element Phoenix array.
     */
    public static String[] phoenixFrame(String payload) {
        if (payload == null) return null;
        String t = payload.trim();
        if (t.isEmpty() || t.charAt(0) != '[') return null;
        List<String> parts = topLevelArray(t);
        if (parts == null || parts.size() != 5) return null;
        String topic = unquote(parts.get(2));
        String event = unquote(parts.get(3));
        if (event == null) return null;
        return new String[]{topic == null ? "" : topic, event, parts.get(4)};
    }

    /** Returns the Phoenix ref (2nd array element) of a frame, or null. */
    public static String phoenixRef(String payload) {
        if (payload == null) return null;
        String t = payload.trim();
        if (t.isEmpty() || t.charAt(0) != '[') return null;
        List<String> parts = topLevelArray(t);
        if (parts == null || parts.size() < 2) return null;
        return unquote(parts.get(1));
    }

    /** Public generic extractor: value of a JSON key anywhere in the payload, or null. */
    public static String field(String json, String key) {
        if (json == null || key == null || key.isEmpty()) return null;
        return valueOf(json, key);
    }

    /**
     * Status of a Phoenix phx_reply, read only from the TOP level of the frame's 5th element,
     * so a nested "status" inside the response body is never mistaken for the reply status.
     * Returns null if the payload is not a phx_reply frame.
     */
    public static String replyStatus(String payload) {
        String[] f = phoenixFrame(payload);
        if (f == null || !"phx_reply".equals(f[1])) return null;
        return topLevelField(f[2], "status");
    }

    /**
     * Value of {@code key} at the TOP level (depth 1) of a JSON object, ignoring any key of the
     * same name nested inside a child object or array. Returns null if absent or not an object.
     */
    public static String topLevelField(String json, String key) {
        if (json == null || key == null || key.isEmpty()) return null;
        String s = json.trim();
        if (s.isEmpty() || s.charAt(0) != '{') return null;
        int depth = 0;
        boolean inStr = false, esc = false;
        int keyStart = -1;
        String pendingKey = null;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (inStr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') {
                    inStr = false;
                    if (depth == 1 && keyStart >= 0) pendingKey = s.substring(keyStart, i);
                }
                continue;
            }
            switch (c) {
                case '"': inStr = true; keyStart = (depth == 1) ? i + 1 : -1; break;
                case '{': case '[': depth++; break;
                case '}': case ']': depth--; break;
                case ':':
                    if (depth == 1 && key.equals(pendingKey)) return readValue(s, i + 1);
                    break;
                case ',':
                    if (depth == 1) pendingKey = null;
                    break;
                default: break;
            }
        }
        return null;
    }

    /** Reads a JSON scalar value (quoted string or bare token) starting at index {@code i}. */
    private static String readValue(String s, int i) {
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
        if (i >= s.length()) return null;
        if (s.charAt(i) == '"') {
            int start = ++i;
            boolean esc = false;
            for (; i < s.length(); i++) {
                char c = s.charAt(i);
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') return s.substring(start, i);
            }
            return null;
        }
        int start = i;
        while (i < s.length() && ",}] \t\n\r".indexOf(s.charAt(i)) < 0) i++;
        return s.substring(start, i);
    }

    // Compiling the pattern on every call is costly when Pairs re-reads the whole history
    // on the EDT (one call per entry). Cache one compiled pattern per field name.
    private static final Map<String, Pattern> FIELD_PATTERNS = new ConcurrentHashMap<>();

    private static String valueOf(String json, String key) {
        Pattern pattern = FIELD_PATTERNS.computeIfAbsent(key, k ->
                Pattern.compile("\"" + Pattern.quote(k) + "\"\\s*:\\s*(\"([^\"]*)\"|[-\\w.]+)"));
        Matcher m = pattern.matcher(json);
        if (m.find()) {
            String quoted = m.group(2);
            return quoted != null ? quoted : m.group(1);
        }
        return null;
    }
}
