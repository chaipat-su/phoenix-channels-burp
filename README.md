# Phoenix Channels Workbench

A Burp Suite extension (Montoya API) for testing Phoenix Channels, the WebSocket
layer behind Elixir/Phoenix and LiveView apps. It also works on plain WebSocket
apps, but the automation is built for Phoenix.

Use it only on systems you are allowed to test. Fuzzer and Race send real traffic
and can change data on the server.

## Why this exists

Phoenix WebSockets are stateful. A plain Burp Repeater replay of a captured frame
fails, and here is why:

- You have to `phx_join` a topic before the server will answer anything on it. A
  fresh socket that never joined gets `unmatched topic` back.
- The socket is dropped if it goes quiet, so you need a heartbeat running the
  whole time.
- Every reply is matched to its request by a `ref` field, not by arrival order.
  A slow reply lands on the wrong row if you just read replies top to bottom.

Burp's Repeater does none of that, which is what makes Phoenix painful to test by
hand. This extension does the join, the heartbeat, and the ref matching for you on
every tab.

Phoenix frames are a 5-element array:

```
[join_ref, ref, topic, event, payload]
```

The extension reads that format everywhere, so when you paste a frame it already
knows the topic, the event, and which ref to wait for.

A note on words, because it matters when you read the code and the docs: a
**channel** is the Elixir module that handles messages. A **topic** is the string
you join, like `user:494`. The `user:` part is just a prefix the app picked; it is
not a Phoenix concept. This README says "topic" for the string and "channel" for
the code, and avoids calling either one a "room".

## The workflow

You capture traffic in History, line it up into request/reply pairs in Pairs, then
push one of those pairs into Repeater, Fuzzer, or Race depending on what you are
testing. That is the whole loop.

```mermaid
flowchart TD
    BROWSE["Browse the target<br/>through Burp's proxy"]
    HIST["History<br/>every WS frame, live"]
    PAIRS["Pairs<br/>request to reply, matched by ref"]
    REP["Repeater<br/>one live session, Smart Send"]
    FUZZ["Fuzzer<br/>sweep one value, matched by ref"]
    RACE["Race<br/>N sockets fired from one gate"]
    FIND["Finding<br/>IDOR · authz bypass · no rate limit · race"]

    BROWSE --> HIST --> PAIRS
    PAIRS -->|"replay / probe one frame"| REP
    PAIRS -->|"enumerate a value"| FUZZ
    PAIRS -->|"double-submit / TOCTOU"| RACE
    REP --> FIND
    FUZZ --> FIND
    RACE --> FIND

    classDef capture fill:#0e3a5f,stroke:#4aa3e0,stroke-width:1px,color:#eaf2fb
    classDef attack fill:#5a3a12,stroke:#e0a24a,stroke-width:1px,color:#fbf1e2
    classDef result fill:#1f5c33,stroke:#48d17a,stroke-width:1px,color:#e8fbef
    class BROWSE,HIST,PAIRS capture
    class REP,FUZZ,RACE attack
    class FIND result
```

Everything uses Burp's own editors, theme, and direction colours, so it looks like
the rest of the suite in light or dark mode.

## The tabs

### History — see every frame as it happens

![History tab](docs/img/history.png)

**What it is for.** A live table of every WebSocket message going through Burp:
number, time, connection, direction, length, a preview, and the URL. This is where
you watch the app talk and figure out its frame format.

**How to use it.** Browse the target through Burp and rows show up on their own.
There is no Import button. A background poller reads Burp's WebSocket history every
0.8 seconds and skips anything it has already shown, so you also catch sockets that
were open before the extension loaded, and you never get duplicate rows.

- Right-click a row for **Show only this connection**, send to Repeater / Fuzzer /
  Race, or copy the payload.
- The detail pane is Burp's native WebSocket editor (pretty-print, hex, search).
- Untick **Live** to pause capture. **Clear** empties the table, and cleared rows
  do not come back.
- Newest row is on top. Click the `#` header to flip the order.

### Pairs — read it like HTTP request/response

![Pairs tab](docs/img/pairs.png)

**What it is for.** WebSocket frames arrive as a flat stream, which is hard to
read. Pairs lines each request up with its reply so you can see round-trip time,
the reply status, and both payloads side by side.

**How to use it.** Pick a pairing strategy:

- **Auto** matches on the correlation id it detects: the Phoenix `ref`, or a
  JSON-RPC `id`.
- **By JSON field** lets you name your own key when the app uses something custom,
  like `requestId` or `msgId`.
- **Sequential** needs no protocol knowledge. Inside one connection, a client
  message opens an exchange and the next server message is treated as its reply.
  Use it for apps the other two modes do not understand.

The **Hide noise** box drops rows whose event or topic contains any term you list
(comma-separated, case-insensitive; default `heartbeat`). A Phoenix
reply carries the event `phx_reply`, not the original event name, so the filter
also tracks the request's `ref` and hides its reply, otherwise you would be left
with orphan reply rows. Edit the box to hide other events, or untick it to see
everything.

Select a pair to open it in the editors, then use **Send to Repeater / Fuzzer /
Race** above the editors, or right-click the row. Server pushes with no request
show up as their own rows. Changing the strategy or the filter re-pairs everything
captured so far.

### Repeater — one live session you keep open

![Repeater tab](docs/img/repeater.png)

**What it is for.** Reconnect to an endpoint and drive a stateful session on one
connection, one tab per target. This is the Phoenix answer to Burp's Repeater:
join first, keep the socket alive, then push.

**How to use it.** The main button is **Send**. Paste a Phoenix frame and click it:

- It reads the topic and event out of the frame.
- If you have not joined that topic yet, it joins first, then sends.
- It rewrites `join_ref` and `ref` with live values so the server accepts the
  frame and the reply matches.

A non-Phoenix message is sent as-is, with `{ref}` and `{jref}` substituted if you
used them.

Around that:

- **Keepalive** sends a heartbeat every N seconds so the socket is not dropped for
  idle.
- **Latest token** loads the newest `?token=` upgrade from Burp's history into the
  request, so you reconnect with a fresh token instead of an expired one.
- **Auto-run on connect** joins the Topic the moment the socket opens. For anything
  more involved, open the **On-connect script** and give it one step per line
  (`join user:494`, or a raw frame to send). It runs top to bottom on connect.
- A manual **Join** button is there for the odd case where you want to join by hand.

### Fuzzer — sweep one value across a channel

![Fuzzer tab](docs/img/fuzzer.png)

**What it is for.** Burp Intruder, but for WebSocket. You mark a value in a frame
and the fuzzer sends the frame once per payload, attributing each reply to its
payload by `ref`. Good for IDOR and enumeration (`doc_id`, `user:N`, event names).

**How to use it.** Wrap the value to fuzz with `§…§`, the same idea as Intruder.
The text between the markers is just the baseline:

```
["1","1","user:494","get_document",{"doc_id":§1800§}]
```

Payloads come from a typed list or a **Numbers** range. For the range, set
`from` / `to` / `step` and an optional zero-`pad` to sweep, say, `1..1000` without
typing them out. "Fill list" dumps the generated numbers into the box so you can
edit them.

Turn on **Phoenix mode** when the template is a full frame. It joins the frame's
topic once, keeps a heartbeat going, and for every payload it replaces the marker
and rewrites `join_ref` / `ref` before sending. The marker can sit in the body
(`{"doc_id":§1800§}`) or in the topic itself (`user:§494§`); when it is in the
topic, the fuzzer re-joins as the topic changes.

If the channel will not let you in on a bare join, put the join body in **join
params** (`{"token":"…"}`). Leave it blank to join with `{}`, which is the default.

Matching replies by `ref` is the point here. If you credit the first reply that
comes back to the frame you just sent, a slow reply (say the server runs bcrypt)
lands on the next payload's row and you read the wrong result. The fuzzer waits for
the reply whose `ref` matches the frame it sent.

When the marker sits inside a JSON string (`{"q":"§x§"}`), the payload is escaped
for you, so a value with a `"` or a `\` still produces a valid frame instead of
breaking it. When the marker is in a number slot (`{"id":§1800§}`) the payload goes
in as-is, so numbers and raw fragments are untouched. You do not have to escape
anything by hand.

A few things it does so a run does not lie to you:

- The results window has a sortable table plus Request and Response panes, so you
  can sort by status or length and spot the odd one out.
- The activity log shows the join result and every frame received.
- If a join fails for a constant topic, it stops after the first payload instead of
  firing hundreds of identical failures.
- If the server closes the socket after a push (common when a token acts on a
  resource it does not own), it stops and tells you, because every later send would
  hit a dead connection.

### Race — fire N sockets at once

![Race tab](docs/img/race.png)

**What it is for.** Race conditions. Phoenix serialises messages per channel
process, which is one process per socket-and-joined-topic, so firing many frames
down a single socket can never race. That one process handles them one at a time.

**How to use it.** Race opens N independent sockets, joins the topic on each, then
releases all of them from a single gate so they send the same state-changing frame
as close to the same instant as the JVM allows. That is N channel processes hitting
the same backend row at once, which is what opens a TOCTOU window.

- Right-click a Pairs or History row and choose **Send to WS Race**, or paste the
  frame.
- Set **Connections** (how many parallel sockets), **settle** (wait for every join
  to finish before firing), and **collect** (how long to gather replies).
- If the channel needs join params to let you in, put the JSON in **join params**.
  Blank joins with `{}`, the same as before.
- You get one result row per socket with its status.

**Reading it.** If more than one socket gets `status:ok` for an action that should
only succeed once, that is a likely race: double-submit, limit bypass, redeeming a
one-time code twice. The summary line says how many succeeded and reminds you that
it only means a race if the action was supposed to be unique.

There is also a two-account mode. Paste one `?token=` value per line in the Tokens
box and the sockets use them round-robin, so you can race account A against account
B and see which one commits. Leave it blank and every socket uses the target's own
token. Use **Latest token** for a fresh upgrade before firing. Untick **Phoenix**
to race a non-Phoenix socket, where each one just fires the frame verbatim. In that
mode the tool cannot read `ok`/`error` out of an unknown protocol, so it does not
guess a winner. It fires every socket and leaves the responses for you to compare.

## A real test, start to finish

This is the kind of run the tool is built for. The values here are made up
(`user:494`, `doc_id:1800`), but the shape is real.

1. **Capture.** Open the target through Burp and click around the feature you care
   about. In **History** you see the socket connect and join, then frames like
   `["1","1","user:494","get_document",{"doc_id":1800}]` going by.
2. **Line it up.** Switch to **Pairs** on Auto. The `get_document` request now sits
   next to its `phx_reply` with the data. `heartbeat` rows are hidden, so the view
   is just the real traffic.
3. **Replay it.** Right-click that pair and **Send to WS Repeater**. Click
   **Connect**, then **Send**. The Repeater joins `user:494` for you and pushes the
   frame, and you get the same `phx_reply` back. Now you know the replay works and
   the session is live.

```mermaid
sequenceDiagram
    participant R as Repeater
    participant S as Phoenix server
    R->>S: ["1","1","user:494","phx_join",{}]
    S-->>R: ["1","1","user:494","phx_reply",{"status":"ok"}]
    Note over R,S: topic joined, socket kept alive by heartbeat
    R->>S: ["1","2","user:494","get_document",{"doc_id":1800}]
    S-->>R: ["1","2","user:494","phx_reply",{"status":"ok","response":{...}}]
```

4. **Probe for IDOR.** In the Repeater frame, change `doc_id` to a value you do not
   own and Send again. If the reply still comes back `ok` with data, the channel is
   not scoping the id to the user. That is the finding.
5. **Prove the scale of it.** Send the same pair to **Fuzzer**, mark the id
   (`{"doc_id":§1800§}`), and run a Numbers range. Sort the results by status and
   read off every id that returned `ok`. The activity log and the ref-matched rows
   mean the hits line up with the right ids.
6. **Check rate limiting while you are there.** A few hundred payloads with no
   lockout is its own finding. Phoenix has no built-in rate limiting, and teams
   often guard the HTTP routes but forget the channel.

## Other WebSocket extensions

Two BApps cover nearby ground, and you may want them as well:

- [Socket Sleuth](https://portswigger.net/bappstore/42bda36c7fab496a87313943df698668)
  has an Intruder, an AutoRepeater, and match and replace for WebSockets in general.
- [WebSocket Turbo Intruder](https://portswigger.net/bappstore/ba292c5982ea426c95c9d7325d9a1066)
  runs custom Python scripts against a WebSocket, so it can do almost anything you
  are willing to script.

This one knows the Phoenix protocol. It joins the topic, keeps the socket alive,
and matches each reply by `ref`, with nothing to script. Race also joins on every
socket before it fires.

## Requirements

- Burp Suite (Community or Professional) **2025.10 or later**. The history poller
  uses a Montoya proxy API that older releases do not have, so the extension will
  not compile or load against them.
- JDK 17+ to build.

## Build

With Gradle:

```bash
./gradlew jar
```

That writes `build/libs/phoenix-channels-workbench.jar`. Gradle fetches
`montoya-api` from Maven Central.

Without Gradle, using plain `javac`:

```bash
./build.sh
```

It downloads `montoya-api` from Maven Central into `libs/`, compiles, and writes
`build/phoenix-channels-workbench.jar`. The default API version is 2026.7. Override
it, down to 2025.10, with:

```bash
MONTOYA_VERSION=2025.10 ./build.sh
```

## Load in Burp

1. **Extensions → Installed → Add**
2. Extension type: **Java**
3. Select the jar you built (`build/libs/` with Gradle, `build/` with `build.sh`)
4. A **Phoenix Channels Workbench** tab appears. Browse a site that uses WebSockets
   through Burp and frames stream into History.

## Notes and limits

- **Capture is realtime.** History and Pairs run off a poller (~0.8s) that reads
  Burp's WebSocket history and dedupes by message id. Connections are labelled
  `#<webSocketId>`. On a very large project the poller slows itself down, so new rows
  can take a little longer. Untick **Live** to pause.
- **History and Pairs hold the newest 50,000 messages** (or about 100 million
  characters, whichever comes first). Older rows drop out of these two tabs. Burp's
  own WebSocket history still has them.
- **Reconnecting needs a valid token.** Repeater, Fuzzer, and Race open a brand-new
  client socket with Burp's `websockets().createWebSocket()`. They reuse the
  original upgrade request (host, port, TLS, cookies, headers), so if the endpoint
  wants `?token=` in the URL, click **Latest token** first. Expired tokens fail the
  upgrade.
- **Sends are always client to server.** There is no way to spoof a server frame;
  that is not how the socket works.
- **Reply timing is best-effort on raw sends.** WebSocket traffic is asynchronous.
  The Phoenix paths wait for the reply whose `ref` matches, which is reliable. A
  non-Phoenix send attributes whatever arrives in the delay window, so raise the
  delay for slow endpoints.
- **Fire-and-forget events wait the full window.** If an event never replies (a
  Phoenix handler that returns `:noreply`), the Fuzzer still waits up to 5s on that
  payload before moving on, because it cannot tell "no reply yet" from "no reply
  coming". A sweep of a silent event is slow for that reason, not stuck.
- **Give the config toolbars room.** The controls at the top of Fuzzer, Race, and
  Pairs wrap to a second line when the tab is narrow. Below roughly 1000px wide the
  widest row (the Fuzzer Numbers range) can still clip, so keep the Burp window at a
  normal width.

## Project layout

```
src/main/java/wstester/
  WsTesterExtension.java       entry point (BurpExtension)
  core/                        shared state, frame parsing, colours, memory limit
  proxy/HistoryPoller.java     realtime history poller (dedupe by message id)
  history/                     filterable history table + detail pane
  pairs/                       request/reply correlation view
  repeater/                    reconnect + stateful send sessions
  fuzzer/                      intruder-style payload runner
  race/                        parallel-connection race tester
  ui/                          suite tab + native context-menu hook
```

## License

MIT. See [LICENSE](LICENSE).
