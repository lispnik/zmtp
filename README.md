# zmtp — ZeroMQ in pure Common Lisp

A ZeroMQ implementation written in Common Lisp, without libzmq. It runs on SBCL,
Clozure CL and ECL, on Linux, macOS and FreeBSD. Its foreign calls are to the C
library's socket, `poll` and name-lookup functions, made through CFFI.
It covers the ZMTP 3.1 wire protocol, all eleven classic socket types, the tcp, ipc
and inproc transports, and NULL, PLAIN and CURVE security, each in both the client
and server role. It interoperates with libzmq 4.3; the interop test suite checks this.

Dependencies: CFFI, bordeaux-threads (v2 API), babel, Ironclad. Tests: fiveam.

## Install (ocicl)

```sh
cd zmtp
ocicl install cffi bordeaux-threads babel ironclad fiveam
```

```lisp
(asdf:load-system "zmtp")
(asdf:test-system "zmtp")          ; unit + Lisp<->Lisp integration (~15 s)
(asdf:test-system "zmtp/interop")  ; against libzmq; needs python3 + pyzmq (~15 s)
```

The interop suite runs whichever `python3` is first on `PATH`, so a virtualenv works:
`python3 -m venv .venv && .venv/bin/pip install pyzmq`, then start your Lisp with
`PATH=$PWD/.venv/bin:$PATH`.

## Example

```lisp
(zmtp:with-context (ctx)
  (zmtp:with-socket (rep ctx :rep)
    (zmtp:with-socket (req ctx :req)
      (zmtp:connect req (zmtp:bind rep "tcp://127.0.0.1:*"))
      (zmtp:send req "hello")
      (print (zmtp:recv-string rep))       ; "hello"
      (zmtp:send rep "world")
      (print (zmtp:recv-string req)))))    ; "world"
```

CURVE, with a ZAP hook on the server's context:

```lisp
(multiple-value-bind (server-public server-secret) (zmtp:curve-keypair)
  (multiple-value-bind (client-public client-secret) (zmtp:curve-keypair)
    (zmtp:with-context (ctx :zap-handler
                            (lambda (req)        ; plist: :mechanism :credentials :address ...
                              (if (string= client-public
                                           (zmtp:z85-encode (first (getf req :credentials))))
                                  "200" "400")))
      (zmtp:with-socket (server ctx :router :curve-server t :curve-secretkey server-secret)
        (zmtp:with-socket (client ctx :dealer :curve-serverkey server-public
                                              :curve-publickey client-public
                                              :curve-secretkey client-secret)
          (zmtp:connect client (zmtp:bind server "tcp://127.0.0.1:*"))
          (zmtp:send client "secret")
          (print (zmtp:recv-multipart server)))))))   ; (routing-id #(115 101 ...))
```

## Examples

The `zmtp/examples` system is a set of small, self-contained programs that each
teach one part of the library, with comments explaining what happens and why.
Each file in `examples/` defines one function; run one from the REPL, or all of
them with `run-all` (CI runs them too):

```lisp
(asdf:load-system "zmtp/examples")
(zmtp-examples:hello-world)
(zmtp-examples:run-all)
```

| Function | File | Shows |
|---|---|---|
| `hello-world` | `01-hello-world.lisp` | REQ/REP, contexts, bind/connect, ephemeral ports |
| `pub-sub` | `02-pub-sub.lisp` | PUB/SUB, topic prefixes, multipart messages, receive timeouts, the slow-joiner effect |
| `pipeline` | `03-pipeline.lisp` | PUSH/PULL fan-out and fan-in over inproc |
| `router-dealer` | `04-router-dealer.lisp` | ROUTER/DEALER, routing ids, asynchronous replies |
| `broker` | `05-broker.lisp` | a REQ → ROUTER/DEALER → REP broker with `proxy`; shutting down with `context-term` |
| `polling` | `06-polling.lisp` | `poll` over several sockets with a timeout |
| `pair-signaling` | `07-pair-signaling.lisp` | PAIR over inproc to coordinate threads; connect before bind |
| `curve-security` | `08-curve-security.lisp` | CURVE keys, encryption, a Lisp ZAP handler, `User-Id` |
| `plain-and-zap` | `09-plain-and-zap.lisp` | PLAIN passwords checked by a ZAP socket at `inproc://zeromq.zap.01` |
| `monitoring` | `10-monitoring.lisp` | `socket-monitor` and `recv-event`: connects, retries, handshakes, disconnects |
| `pubsub-proxy` | `11-pubsub-proxy.lisp` | an XSUB/XPUB forwarder with a capture socket and a steerable control socket |
| `last-value-cache` | `12-last-value-cache.lisp` | XPUB subscription messages and `:xpub-manual-last-value` |
| `stream-http` | `13-stream-http.lisp` | a STREAM socket serving HTTP to a plain TCP client |
| `lazy-pirate` | `14-lazy-pirate.lisp` | reliable request/reply with `:rcvtimeo`, `:req-relaxed` and `:req-correlate` |
| `event-loop` | `15-event-loop.lisp` | `poll` on raw file descriptors, and `:fd` inside a small poll(2) event loop |
| `metadata-and-notifications` | `16-metadata-and-notifications.lisp` | `:metadata`, `message-property`, `:router-notify`, `:hello-msg`, `:disconnect-msg` |
| `reusable-buffer` | `17-reusable-buffer.lisp` | `recv-into`: decoding binary messages from one reused buffer, and detecting truncation |
| `paranoid-pirate` | `18-paranoid-pirate.lisp` | a broker that tracks workers with heartbeats and re-queues the jobs of workers that crash |
| `clone-state` | `19-clone.lisp` | the Clone pattern: snapshot plus sequenced updates, without missing or repeating an update |
| `back-pressure` | `20-back-pressure.lisp` | a slow subscriber: dropping at the high-water mark, blocking with `:xpub-nodrop`, and conflation |
| `graceful-shutdown` | `21-graceful-shutdown.lisp` | `context-shutdown` to stop threads blocked in `recv`, `poll` or work, then `context-term` |
| `python-interop` | `22-python-interop.lisp` | a pyzmq (libzmq) REQ client talking CURVE to a Lisp ROUTER, run as a child process; skipped without pyzmq |
| `two-processes` | `23-two-processes.lisp` | a worker in a second Lisp process (the same implementation), PUSH/PULL over `ipc://`, with a startup timeout and a clean STOP |
| `http-gateway` | `24-http-gateway.lisp` | HTTP clients → STREAM gateway → DEALER → REP workers |
| `chat` | `25-chat.lisp` | a chat room: clients send on DEALER to a ROUTER, the server republishes on PUB |

## API

| Function | Notes |
|---|---|
| `make-context &key zap-handler max-sockets ipv6 blocky max-msgsz thread-name-prefix`, `context-term`, `with-context` | `context-term` wakes blocked calls (`terminated`), closes sockets, joins threads; see context options below |
| `context-option ctx key`, `(setf context-option)` | like `zmq_ctx_get`/`zmq_ctx_set` |
| `context-shutdown ctx` | like `zmq_ctx_shutdown`: blocked and later calls signal `terminated`, but sockets stay open so threads can close their own; `context-term` then cleans up |
| `make-socket ctx type &rest options`, `close s &key linger`, `with-socket` | types: `:pair :pub :sub :xpub :xsub :req :rep :dealer :router :push :pull :stream`. Like `zmq_close`, `close` returns at once: messages queued for tcp/ipc peers are sent in the background for up to `:linger` ms (-1 = while the peer stays connected), inproc ones stay readable by the peer, and `context-term` waits for lingering sockets up to its `:timeout`. Listening ports, ipc files and inproc names are released at once, so they can be bound again while the old socket lingers |
| `bind s endpoint` → resolved endpoint | `tcp://host:port`, `tcp://*:*`, `tcp://[::1]:port`, `tcp://[fe80::1%en0]:port`, `ipc:///path`, `inproc://name` |
| `connect`, `unbind`, `disconnect` | `connect` returns at once; messages queue and the socket reconnects in the background, trying each address of a host name in turn |
| `send s data &key more dontwait`, `recv s &key dontwait` → `(values octets more-p)` | data: octet vector, string (UTF-8) or NIL. Octet vectors are not copied (zero-copy): don't modify one after sending it. Over inproc the receivers get that same array, shared by every subscriber of a PUB, so treat received arrays as read-only there |
| `send-multipart`, `recv-multipart`, `recv-string` | `send-multipart` is all or nothing: after an error nothing of the message is left behind |
| `recv-into s buffer &key start end dontwait` → `(values size more-p)` | like `zmq_recv`: copies the next frame into your octet vector so you can reuse one buffer. SIZE is the frame's full length; a longer frame is truncated to fit. (The library still allocates each frame as it arrives, as libzmq does internally.) |
| `message-property s name` → string or NIL, `message-metadata s` → alist | properties of the message last received on `s` (like `zmq_msg_gets`); see below |
| `subscribe`, `unsubscribe` | SUB/XSUB |
| `socket-option s key`, `(setf socket-option)` | see below |
| `poll items &key timeout` | items: `((socket :pollin :pollout) (fd :pollin :pollout :pollerr) ...)`; an integer is a raw file descriptor; signals `socket-closed` if a socket is closed |
| `proxy frontend backend &key capture control` | runs until context termination, one of its sockets is closed, or until `TERMINATE` arrives on `control` (returns `:terminated`); see below |
| `socket-monitor s endpoint &key events`, `recv-event monitor` → `(values event value endpoint)` | connection events on an `inproc://` endpoint; see below |
| `curve-keypair`, `curve-public`, `z85-encode`, `z85-decode` | |
| `has capability` → boolean | like `zmq_has`: `(zmtp:has :curve)` → T, `(zmtp:has "draft")` → NIL. Also `:plain`, `:stream`, `:socks`, and the OS-dependent `:bindtodevice`, `:ipc-filter`, `:ipc-filter-pid`, `:tcp-maxrt`, `:tcp-keepalive-tuning`, `:nonblocking-connect`, `:ipv6-scope`. A second value NIL means the name is unknown |
| `capabilities &key all` → list of keywords | the supported capability names; with `:all t`, every known name as `(name . supported-p)` |

Socket options (libzmq names and defaults): `:sndhwm :rcvhwm` (1000), `:linger` (-1),
`:rcvtimeo :sndtimeo` (-1), `:routing-id`, `:reconnect-ivl` (100; -1 disables),
`:reconnect-ivl-max`, `:heartbeat-ivl :heartbeat-timeout :heartbeat-ttl`, `:handshake-ivl`
(30000), `:maxmsgsize`, `:router-mandatory`, `:xpub-verbose`, `:plain-server
:plain-username :plain-password`, `:curve-server :curve-publickey :curve-secretkey
:curve-serverkey` (Z85 strings or 32 octets), `:zap-domain`, `:immediate`, `:conflate`,
`:ipv6`, `:connect-timeout` (0 = until the OS gives up), `:tcp-keepalive
:tcp-keepalive-idle :tcp-keepalive-cnt :tcp-keepalive-intvl` (-1 = OS default),
`:max-connections`, `:stream-notify` (T), `:router-handover`, `:req-correlate`,
`:req-relaxed`, `:xpub-nodrop`, `:xpub-manual`, `:xpub-welcome-msg`, `:xpub-verboser`,
`:invert-matching`, `:probe-router`, `:connect-routing-id`, `:zap-enforce-domain`,
`:sndbuf :rcvbuf` (-1 = OS default), `:tos`, `:bindtodevice`, `:tcp-accept-filter`,
`:ipc-filter-uid :ipc-filter-gid :ipc-filter-pid`, `:reconnect-stop`, `:socks-proxy
:socks-username :socks-password`, `:backlog` (100), `:tcp-maxrt` (0 = OS default),
`:use-fd` (-1), `:xpub-manual-last-value`, `:only-first-subscribe`, `:router-notify`,
`:hello-msg`, `:disconnect-msg`, `:hiccup-msg`, `:metadata`; read-only `:type
:last-endpoint :rcvmore :events :fd :mechanism :thread-safe :topics-count`.

Old aliases, accepted so code written for older libzmq versions works unchanged (libzmq
deprecated them; prefer the new names in new code):

- `:identity` — the old name of `:routing-id` (ZMQ_IDENTITY).
- `:ipv4only` — the inverse of `:ipv6` (ZMQ_IPV4ONLY); T by default.
- `:router-raw` (write-only) — ZMQ_ROUTER_RAW, from before STREAM sockets existed. Set
  on a ROUTER before it binds or connects, it turns the socket into a STREAM socket
  (`:type` then reads `:stream`) that, like libzmq's raw router, does not report
  connects and disconnects (`:stream-notify` NIL). Setting it to NIL does nothing.
- `:affinity` — ZMQ_AFFINITY, a bitmask choosing which of libzmq's I/O threads serve
  the socket. This library has no I/O-thread pool (each connection has its own
  threads), so it is stored and read back but has no effect.

Two defaults differ from libzmq, because each connection here costs a reader and a writer
thread:

- `:tcp-keepalive` is 1, with `:tcp-keepalive-idle` 60, `:tcp-keepalive-intvl` 10 and
  `:tcp-keepalive-cnt` 6 (libzmq: -1, leaving keepalive to the OS, normally off). A peer
  that vanishes without closing (power loss, pulled cable) is dropped after about two
  minutes instead of holding its threads and file descriptors until the context ends.
  Set `:tcp-keepalive -1` for libzmq's behaviour; heartbeats (`:heartbeat-ivl`) detect a
  dead peer faster.
- `:max-connections` (1024; -1 = unlimited, libzmq's behaviour) caps the connections a
  socket accepts at once. Further ones are closed as soon as they are accepted, with an
  `:accept-failed` monitor event; a peer turned away retries like after any failed
  connection.

- `:immediate` — a connecting socket only queues messages to peers whose connection is
  complete, and drops what is queued for a peer when its connection is lost. Set it
  before `connect`.
- `:conflate` — each pipe keeps only the newest message. As in libzmq it applies to
  DEALER, PUSH, PULL, PUB and SUB, and is meant for single-frame messages. Set it before
  `bind`/`connect`.
- `:ipv6` — `tcp://*:port` binds the IPv6 wildcard (`[::]`), which on most systems also
  accepts IPv4, and host names use their IPv6 address when they have one. Without it,
  host names use their IPv4 address. Either way a name with addresses of only one family
  resolves to that family (libzmq instead fails on IPv6-only names without `ZMQ_IPV6`).
  Bracketed IPv6 literals work with or without it.

- `:stream` — a raw TCP or IPC socket for peers that do not speak ZMTP (an HTTP
  client, a line protocol). Messages are `[routing-id, data]`: received data arrives in
  whatever chunks the kernel delivers, a connection opening or closing arrives as
  `[routing-id, ""]` (unless `:stream-notify` is NIL), and sending `[routing-id, ""]`
  closes that connection. As in libzmq, a peer that shuts down its sending side ends
  the connection, and sending to an unknown routing id signals `host-unreachable`. No
  security mechanism applies, and inproc is not supported.
- `message-property` / `message-metadata` — the properties of the connection the last
  received message came from: the peer's handshake metadata (`Socket-Type`, `Identity`,
  any `X-` properties from its `:metadata`),
  `Peer-Address`, `User-Id` (from a ZAP handler) and any metadata the ZAP handler
  returned as its third value (an alist of `(name . value)`, or octets in the ZMTP
  metadata encoding). Names are case-insensitive.
- `:fd` — a file descriptor that becomes readable whenever the socket's state may have
  changed, for use in an external event loop (e.g. `sb-sys:add-fd-handler`). As with
  libzmq's `ZMQ_FD` it is edge-triggered: on readiness, read `:events` (which re-arms
  it) and handle everything the socket has before waiting again. Do not read from it.
- `:router-handover` — a ROUTER peer connecting with a routing id that is already in
  use takes it over; the old connection is closed (libzmq's `ZMQ_ROUTER_HANDOVER`).
  Without it the newcomer gets a generated id.
- `:req-relaxed` — a REQ socket may send a new request without waiting for the reply
  to the last one; the earlier reply, if it ever comes, is discarded. `:req-correlate`
  prefixes each request with a 4-byte request id and accepts only the reply carrying
  the current one. libzmq uses the two together, and so should you.
- `:xpub-nodrop` — a PUB/XPUB socket whose matching subscriber is at its HWM does not
  drop the message: `send` waits (honouring `:sndtimeo`), or signals `again` with
  `:dontwait`. Nothing is sent to any subscriber until every one has room.
- `:xpub-manual` (XPUB) — subscriptions from peers are not applied. Every subscribe and
  cancel, duplicates included, is passed up to `recv`, and the application decides what
  each peer gets by calling `subscribe`/`unsubscribe` on the XPUB, which apply to the
  peer whose subscription it last received (as libzmq's `ZMQ_SUBSCRIBE` on a manual
  XPUB). When a peer disconnects, cancels for its topics are passed up. `subscribe` on
  an XPUB without this option signals `invalid-argument`.
- `:xpub-welcome-msg` (XPUB) — sent to every subscriber as soon as its connection is
  ready, including after reconnects. As in libzmq, a SUB receives it only if it
  subscribes to a prefix of it.
- `:xpub-manual-last-value` (XPUB) — `:xpub-manual` plus last-value caching: after the
  application reads a subscription (and typically applies it with `subscribe`), the
  next message it sends goes only to the peer that subscribed, so a new subscriber can
  be sent the current value without repeating it to everyone. As in libzmq, that
  message is sent only if the peer matches its topic (otherwise nobody gets it), and
  setting this option sets `:xpub-manual` to the same value.
- `:only-first-subscribe` (XPUB, XSUB; libzmq draft) — the first frame of a multipart
  message may be a subscribe or cancel; the frames after it are plain data. On an XPUB
  the first frame is applied (or passed up under `:xpub-manual`) and the rest come up
  as a separate message; on an XSUB the first frame is recorded as a subscription and
  the whole message is sent upstream. Without it, a multipart message is always data
  (libzmq instead treats every frame as a possible subscription).
- `:topics-count` (read-only; SUB, XSUB, PUB, XPUB; libzmq draft) — the number of
  distinct topics subscribed: a SUB/XSUB's own, or those any peer holds on a PUB/XPUB
  (under `:xpub-manual`, those the application applied).
- `:xpub-verboser` (XPUB) — like `:xpub-verbose`, and every cancel is passed up too,
  including those for a departing peer's topics.
- `:invert-matching` (PUB, XPUB, SUB, XSUB) — a publisher sends each message only to
  peers with no matching subscription (including peers with none at all); a subscriber
  delivers only messages matching none of its subscriptions. Set it on both sides.
- `:probe-router` (ROUTER, DEALER, REQ) — sends an empty message to each peer as soon
  as the connection is made (again after each reconnect), so a ROUTER peer learns this
  socket's routing id at once. A ROUTER receives it as `[routing-id, ""]`.
- `:connect-routing-id` (ROUTER, STREAM) — the routing id (at most 255 octets) for the
  peer of the next `connect` only, overriding any Identity the peer declares; `connect`
  clears it, and the connection keeps the id across reconnects. An id already in use
  makes `connect` signal `invalid-argument` and leaves the option set.
- `:zap-enforce-domain` — when no ZAP handler is available, the handshake fails instead
  of accepting the peer: always for PLAIN and CURVE, and for NULL when `:zap-domain` is
  set (NULL never consults ZAP without one). The monitor reports
  `:handshake-failed-no-detail`.
- `:sndbuf`, `:rcvbuf` — SO_SNDBUF and SO_RCVBUF on TCP and IPC sockets (listening,
  connecting and accepted). macOS still grows a TCP receive buffer as data flows, so
  there `:rcvbuf` is only the starting size.
- `:tos` — IP_TOS, and IPV6_TCLASS on IPv6 sockets.
- `:bindtodevice` (an interface name) — SO_BINDTODEVICE on Linux (which usually needs
  CAP_NET_RAW), IP_BOUND_IF/IPV6_BOUND_IF on macOS.
- `:tcp-accept-filter` — a list of addresses or CIDR masks, e.g. `'("10.0.0.0/8" "::1")`;
  NIL (the default) accepts everyone. Setting it replaces the whole filter (libzmq adds
  one mask per call). Other TCP peers are closed at once with an `:accept-failed`
  monitor event.
- `:ipc-filter-uid`, `:ipc-filter-gid`, `:ipc-filter-pid` — lists of integers checked
  against an IPC peer's credentials. When any is set, a peer must match one entry of
  one of them, or it is closed with `:accept-failed`. The gid filter matches the peer's
  effective gid only (libzmq also accepts supplementary group members).
- `:reconnect-stop` — a list of `:conn-refused`, `:handshake-failed` and
  `:after-disconnect`. When a listed condition ends a connect attempt, the endpoint
  stops reconnecting and drops its queued messages. `:after-disconnect` is accepted for
  compatibility: `disconnect` always stops reconnection here.
- `:router-notify` (ROUTER) — a list of `:connect` and/or `:disconnect`. Each time a peer
  connects or disconnects, the application receives `[routing-id, ""]`; a disconnect
  arrives after everything that peer sent and carries the id it had then. Unlike
  libzmq, inproc peers are covered too, and a disconnect is also reported when this
  socket drops the connection itself (`disconnect`, `unbind`, `:router-handover`).
- `:hello-msg` (ROUTER, DEALER) — sent to the peer each time a connection is
  established, on either side and after every reconnect, ahead of anything already
  queued for it.
- `:disconnect-msg` (ROUTER) — when a peer disconnects, the application receives
  `[routing-id, disconnect-msg]` as if the peer had sent it (after the `:router-notify`
  notification, if that is on).
- `:hiccup-msg` (DEALER) — when a connection this socket made drops and will be
  retried, the application receives this message as if the peer had sent it. Not
  delivered after `disconnect`, with `:reconnect-ivl -1`, for accepted connections, or
  over inproc (which does not reconnect). CLIENT, SERVER and PEER do not exist here,
  so these four apply to ROUTER and DEALER only; `""` or NIL clears the three message
  options.
- `:metadata` — custom properties this socket sends in its handshake (READY/INITIATE,
  and to inproc peers), as an alist, e.g. `'(("X-Service" . "billing"))`. Setting it
  replaces the whole set (libzmq adds one `"X-name:value"` per call). Names must start
  with `X-` and be valid ZMTP property names; anything else signals
  `invalid-argument`. The peer reads them with `message-property`.
- `:mechanism` (read-only) — `:null`, `:plain` or `:curve`, as the options select.
  `:thread-safe` (read-only) is NIL for every socket type here.
- `:backlog` — the listen(2) backlog of tcp and ipc binds. The OS may cap it (Linux:
  `net.core.somaxconn`).
- `:tcp-maxrt` (ms) — how long unacknowledged data may be retransmitted before the
  connection is dropped: TCP_USER_TIMEOUT on Linux, TCP_RXT_CONNDROPTIME on macOS
  (whole seconds, rounded up). Ignored on other systems.
- `:use-fd` — the file descriptor of a socket already bound and listening (e.g. from
  systemd socket activation); `bind` adopts it instead of creating one. The endpoint
  still names the transport, and `:last-endpoint` reports the fd's real address.
  `unbind` and `close` close the fd but leave an ipc socket's file. An fd of the wrong
  kind makes `bind` signal `invalid-argument` and stays open.
- `:socks-proxy` (`"host:port"`), `:socks-username`, `:socks-password` — each `tcp://`
  connect (and reconnect) goes through this SOCKS5 proxy (RFC 1928), which is asked to
  CONNECT to the endpoint before the ZMTP handshake. Host names are passed to the proxy
  to resolve; IP literals are sent as addresses. With a username, username/password
  authentication (RFC 1929) is offered as well as none. Any failure counts as a failed
  connection (`:connect-retried`, the usual backoff); the proxy handshake gives up after
  `:handshake-ivl` and stops at once when the socket closes. Binds, ipc and inproc
  ignore it, and an empty string means no proxy.

ZAP: the `:zap-handler` hook given to `make-context` is used when set. Otherwise, if a
socket in the context is bound to `inproc://zeromq.zap.01`, authentication requests go
to it using the ZAP protocol (RFC 27), as in libzmq; a REP or ROUTER handler there gets
`["1.0", request-id, domain, address, identity, mechanism, credentials...]` and replies
`["1.0", request-id, status-code, status-text, user-id, metadata]`. Requests time out
after 10 s, and a handler that fails or answers malformed replies counts as `"500"`.
As in libzmq, `"300"` (temporary failure) closes the connection without an ERROR
command, `"400"` and `"500"` send ERROR, and any other status code fails the handshake
as a protocol error.
With neither, every peer is accepted (unless `:zap-enforce-domain` is set). As in libzmq, a NULL-mechanism socket consults ZAP
only when its `:zap-domain` is set.

`proxy` with a `control` socket (usually a PAIR or SUB) is steerable: the commands
`PAUSE`, `RESUME`, `TERMINATE` and `STATISTICS` are honoured. `STATISTICS` replies on
`control` with eight 8-byte little-endian counters: messages and bytes received by the
frontend, sent by the frontend, received by the backend, sent by the backend.

Monitor events:

```lisp
(zmtp:socket-monitor server "inproc://server-events")       ; before bind/connect
(zmtp:with-socket (mon ctx :pair)
  (zmtp:connect mon "inproc://server-events")
  (zmtp:bind server "tcp://127.0.0.1:5555")
  (zmtp:recv-event mon))            ; => :LISTENING, 7, "tcp://127.0.0.1:5555"
```

Events emitted: `:listening :bind-failed :accepted :accept-failed :closed :close-failed
:connected :connect-delayed :connect-retried
:handshake-succeeded :handshake-failed-protocol :handshake-failed-auth
:handshake-failed-no-detail :disconnected :monitor-stopped`. `:events` takes a list to
filter them. The messages use libzmq's `zmq_socket_monitor` layout (a 6-byte event/value
frame, then the endpoint), and events raised while no PAIR socket is connected to the
monitor endpoint are dropped. `:connect-delayed` (value EINPROGRESS) means a TCP connect
is under way; `:bind-failed` (value the errno) comes just before `bind` signals;
`:accept-failed` carries the errno of a failed accept or connection setup (0 when a
filter or `:max-connections` turned the peer away);
`:close-failed` replaces `:closed` when a listener's socket or ipc file, or a
connection's socket, cannot be closed or removed.

Errors are conditions under `zmtp-error`: `again` (EAGAIN), `fsm-error`, `terminated`,
`not-supported`, `host-unreachable`, `invalid-argument`, `address-in-use`,
`socket-closed`, `protocol-error`, `handshake-error`, `too-many-sockets` (EMFILE).

Context options (libzmq's `zmq_ctx_set`, same defaults), given to `make-context` or set
with `(setf context-option)`:

- `:max-sockets` (1023) — the most sockets the context may have open; `make-socket`
  beyond it signals `too-many-sockets`. Closed sockets still sending in the background
  don't count.
- `:ipv6` (NIL) — the default `:ipv6` for sockets created afterwards.
- `:blocky` (T) — NIL gives sockets created afterwards `:linger 0`, so neither `close`
  nor `context-term` ever waits to send queued messages.
- `:max-msgsz` (-1, none) — a message size limit for every socket; with a socket's own
  `:maxmsgsize` too, the smaller applies.
- `:thread-name-prefix` (NIL) — put in front of the names of the context's threads
  (`"orders/zmtp connection"`), to tell contexts apart in a debugger.

libzmq's I/O-thread options (`ZMQ_IO_THREADS`, thread priority, scheduling and CPU
affinity) have no equivalent: each connection has its own threads instead.

## Design

```
api        bind/connect, multipart, poll, proxy
patterns   lb / fair-queue / dist routing, REQ/REP envelopes, ROUTER ids, PUB/SUB/XPUB/XSUB
socket     context, options, pipe lifecycle, blocking send/recv, close/linger
transport  tcp/ipc listeners, reconnecting sessions, inproc links
engine     one connection: greeting, handshake, frames, heartbeats (reader + writer thread)
mechanism  NULL / PLAIN / CURVE client+server as pure state machines, ZAP hook
wire       greeting, frames, commands, metadata (pure functions)
x25519     constant-time X25519 (RFC 7748) in 51-bit limbs (SBCL)
x25519-16  the same in 16-bit fixnum limbs (CCL, ECL)
crypto     crypto_box / secretbox: own X25519 and HSalsa20, Ironclad XSalsa20 and Poly1305
z85        RFC 32
sys        the OS and threads: sockets, poll, pipes, errno via CFFI; fd streams; bordeaux-threads
```

- Each socket has a single mutex and condition variable (a *signaler*). Pipes are pairs of
  bounded queues that carry whole multipart messages, so delivery is atomic. To prevent
  lock-order deadlocks, any notification that would cross to another socket is deferred
  until the current lock is released. A queue wakes its reader only when it goes from
  empty to non-empty, so a sender that is ahead of its receiver pays no wakeup per message.
- Subscriptions are held in a reference-counted, path-compressed byte trie, so matching a
  message costs at most one step per byte of its first frame, however many topics are
  subscribed, and a topic costs one or two nodes plus its own bytes, however long it is.
  Every walk of the trie is a loop, so no topic is too long to handle. A PUB socket also
  keeps one shared trie whose nodes list the peers subscribed to each prefix, so it finds
  every matching peer in a single walk, whatever the number of peers. As in libzmq, a
  PUB holds each peer's topics as a set, and an XSUB forwards every subscribe but a
  cancel only when it drops the last reference.
- A PUB or XPUB socket learns of new subscriptions without polling its peers: when a
  peer's inbound queue goes from empty to non-empty, the queue adds the peer to a list
  on the socket, and each send (or XPUB receive) reads only the peers on that list.
  With nothing new it checks one slot, so publishing to one subscriber costs the same
  however many idle peers are connected.
- A frame larger than 64 KiB is read into a 64 KiB buffer that grows fourfold each time
  it fills, so memory grows with the data that arrives (at most four times it), not with
  the size a peer declares in the frame header. (`:maxmsgsize` still bounds what an
  honest-looking peer can make us hold.) Growing copies under a third of the frame, so a
  frame within an explicit `:maxmsgsize` is read in one piece instead: the limit already
  says how much a peer may make us allocate. Before the handshake is done, a command
  may not exceed 256 KiB, and its buffer always grows with the data.
- Copies: SEND keeps the caller's octet vector (one array can sit in many peers'
  queues), the engine writes it to the kernel through the Lisp's own fd-stream buffer, and the
  receiver gets one freshly allocated array per frame. Bypassing the stream buffers
  with direct read(2)/write(2) into the final arrays was tried and measured no faster
  (`bench/large.lisp`): kernel copies, allocation and GC dominate.
- X25519 uses 5 limbs of 51 bits, a Montgomery ladder of a fixed 255 steps, and swaps
  done with a mask. Limb products are 128 bits: the low word is a modular multiply and
  the high word comes from `sb-kernel:%multiply-high`, which SBCL compiles inline to one
  instruction (`UMULH` on arm64, `MUL` on x86-64). Other Lisps have no such operation
  and would need bignums for it, so there `src/x25519-16.lisp` is used instead: the
  same ladder in TweetNaCl's representation, 16 limbs of 16 bits, where every
  intermediate value stays a fixnum. Everything else in the 51-bit version is 64-bit modular
  arithmetic, with carries computed by bit operations rather than comparisons, so no
  bignum arithmetic (whose time depends on operand size) is involved. In the 16-bit
  version every intermediate value has a declared range small enough for CCL and ECL,
  not only SBCL, to compile its arithmetic inline; its limbs are kept in simple vectors
  outside SBCL, since CCL and ECL check the range of each element they read from a
  fixnum-specialized array (a branch on the value, and a bignum if it fails); and its
  helpers are all inline, so its ladder is one function. The tests check the compiled
  code for this:
  - the 51-bit ladder calls only its own helpers (so the high multiply is inline), and
    the 16-bit ladder calls nothing at all. This is read from the disassembly on SBCL
    and CCL, and on ECL from the C that ECL generates, where generic arithmetic, bignums
    and Lisp calls are all calls into ECL's runtime;
  - neither allocates, since their callers supply all scratch space, so no bignum can
    be made even inline. This is read from the disassembly on SBCL and CCL, and measured
    with the Lisp's allocation counter over runs of the ladder on SBCL, CCL and ECL;
  - on arm64, every conditional branch follows a compare of a loop counter with a
    constant: in both versions on SBCL, and in the 16-bit version on CCL.

  A timing comparison between very different scalars was tried and dropped, since it
  could not tell this implementation from Ironclad's bignum one. X25519 takes about 80 µs
  per operation, against Ironclad's 590 µs.
- TCP connects run in non-blocking mode, so a pending connect gives up after
  `:connect-timeout` and ends promptly when the socket closes. A host name is looked up
  on a short-lived thread of its own, which the connecting thread stops waiting for when
  the socket closes (getaddrinfo cannot be interrupted, so that thread finishes the
  lookup and its answer is dropped). Closing a bound socket
  interrupts its listener thread instead of waiting for it to poll.
- Each connection runs a reader thread and a writer thread. The writer doubles as the
  handshake watchdog. On the connect side, a socket keeps its pipe for an endpoint across
  reconnects, so messages sent before the peer exists are queued. Subscriptions are
  replayed after a reconnect.
- Behaviour taken from libzmq 4.3.5 itself, where the RFCs are ambiguous:
  - CURVE MESSAGEs travel as plain data frames, with the MORE/COMMAND flags inside the box.
  - HELLO uses 72 bytes of padding.
  - Routing ids that ROUTER generates are 5 bytes.
  - Inbound SUBSCRIBE/CANCEL commands are accepted by PUB and XPUB (other sockets ignore
    them), and subscriptions are sent as 0x01/0x00 messages, which libzmq accepts from
    both 3.0 and 3.1 peers.
- A PAIR socket that already has its peer refuses a newcomer before the handshake, not
  after it, so the newcomer keeps what it has queued and retries until the first peer
  goes. Over inproc, which does not reconnect, `connect` signals `not-supported` instead.
- `sb-sys:make-fd-stream` creates two fd-streams per connection: input on the fd and
  output on a `dup()` of it. This way two threads never share a Lisp stream.

## Tests

- **Crypto known-answer tests**: RFC 7748 X25519 (including the 1,000-iteration vector),
  box/secretbox/beforenm vectors generated with libsodium, RFC 32 Z85, and the
  `zmq_curve(7)` test keys. A CURVE HELLO built from a fixed transient key is compared byte
  for byte with a libsodium-built reference. X25519 is also compared with Ironclad on
  random inputs and on non-canonical points (p-1, p, p+1, top bit set), and its compiled
  code is checked as described above.
- **Codec**: property tests over frame sizes and flags, boundary cases (255/256-byte
  frames), and rejection of malformed greetings, frames, commands and metadata.
- **Handshakes in memory**: NULL, PLAIN and CURVE succeed; incompatible socket types are
  rejected; ZAP rejection sends an ERROR command; a wrong server key is detected; replayed,
  reordered or tampered CURVE messages are rejected.
- **Integration**: every pattern over inproc, ipc and tcp. Also covered: HWM, back-pressure,
  timeouts, reconnect, connect-before-bind, linger flush, poll, proxy, PLAIN/CURVE/ZAP over
  TCP, heartbeats, handshake timeout against a silent peer, maxmsgsize, unbind/rebind, and
  context termination waking blocked calls.
- **Features**: the subscription trie (including 5,000 topics and PUB/SUB with 3,000
  subscriptions), PUB delivering once to overlapping subscriptions, applying a subscription
  from one of many peers on the next send, and forgetting departed peers, IPv6
  loopback and wildcard binds, connecting to a host name over IPv6, falling
  back to a host name's second address, link-local addresses with a scope, connect
  timeouts and closing during a pending connect or a slow host name lookup, monitor events for the server and client
  lifecycle, retries and authentication failures, `:immediate`, `:conflate`, and keepalive
  options reaching the kernel. Tests that need an IPv6 loopback or a link-local loopback
  address (macOS has `fe80::1%lo0`) skip themselves where there is none.
- **Robustness**: a failed send leaving nothing behind, unique ROUTER ids, reconnect after
  a handover, heartbeats under jittery round trips and slowly arriving frames, PING
  floods, frames before authentication, running out of memory or file descriptors, failed
  connection setup, GC while a thread is blocked in a read (CCL), close-on-exec,
  dual-stack IPv6, ipc paths with wildcard characters, ZAP status codes, and CURVE
  secrets being zeroed.
- **Interop with libzmq 4.3.5**:
  - REQ/REP, DEALER/ROUTER, PUB/SUB, XPUB and PUSH/PULL in both directions
  - a libzmq REQ connecting to a Lisp REP over IPv6
  - frames up to 70 KB
  - PLAIN and CURVE, client and server, accepted and rejected through ZAP
  - libzmq's heartbeats answered, and our heartbeats answered by libzmq
  - monitor events: our event numbers equal libzmq's, and pyzmq's own parser decodes
    the monitor messages we produce into the same events, values and endpoints
- **Fuzzing** (`zmtp/fuzz`; `(asdf:test-system "zmtp/fuzz")` runs the first two, about
  30 s):
  - X25519 field arithmetic against bignums, with limbs at the edges of their bounds, and
    X25519 against an RFC 7748 bignum reference and Ironclad
  - frames, greeting, commands, metadata and Z85 with valid, mutated and random input;
    Poly1305 and XSalsa20 against independent references; NULL, PLAIN and CURVE
    handshakes with commands tampered with, replayed or injected in transit
  - `(zmtp-fuzz::run-socket-fuzz)`, about 90 s: the subscription trie and queues against
    models, random traffic for every pattern over inproc, tcp and ipc, and hostile raw
    peers (garbage, oversized frame headers, huge subscriptions, slow and abrupt
    disconnects), with the crash cases run in a child process of the same Lisp with a small heap

Rough figures on one machine (Apple silicon; `bench/throughput.lisp`,
`bench/pubsub.lisp` and `bench/large.lisp`; they vary a good deal between runs):

| | |
|---|---|
| PUSH→PULL, 16-byte messages | 3 to 4 million msg/s over inproc, 1.5 to 2 million over TCP loopback |
| PUSH→PULL over TCP, CURVE | about 310k msg/s for 16-byte messages, about 110 MB/s for 4 KB messages |
| Connect to first message over TCP | about 0.3 ms without security, about 1.3 ms with CURVE (12 X25519 operations) |
| PUB to one of many subscribers on distinct topics | about 2 million msg/s, with 10, 500 or 2,000 subscribers |
| PUSH→PULL over TCP, large messages | 2.5 to 8 GB/s for 64 KB to 16 MB messages (noisy); 16 MB frames allocate half as much with `:maxmsgsize` set |

## Limitations

- Runs on SBCL, Clozure CL and ECL. All the OS and thread code is in `src/sys.lisp`
  (CFFI and bordeaux-threads); another Lisp with native threads and CFFI support needs
  little more than its constructor for a binary stream on a file descriptor there.
  Windows is not supported: the library uses POSIX sockets, `poll` and pipes.
- The benchmark figures above are SBCL's. On CCL and ECL, as measured on the same
  machine, messages over TCP run at roughly a quarter of SBCL's rate, a CURVE connect
  takes about 20 ms instead of about 3 ms (X25519 does 16-bit limb arithmetic there),
  and CURVE encryption of large messages is slowest on CCL, where Ironclad's
  XSalsa20 and Poly1305 run several times slower than on SBCL or ECL.
- Socket calls need per-OS constants and struct layouts, which this library has for
  Linux, macOS and FreeBSD only. `:bindtodevice` and `:ipc-filter-pid` work on Linux and
  macOS only; elsewhere setting them signals `not-supported`. `:tcp-maxrt` takes effect
  on Linux and macOS only.
- Peers must speak ZMTP 3.x. ZMTP 1.0/2.0 (libzmq < 3.2) is not supported.
- Not implemented: draft socket types (CLIENT/SERVER, RADIO/DISH, …).
- `:bind-failed` is not emitted for `inproc://`, as in libzmq.
- Constant-time X25519 is shown, not guaranteed: Common Lisp gives no such guarantee, and
  the checks above are of the compiled code on the machines tested. Both versions are
  checked on SBCL, and the 16-bit version on CCL and ECL, which use it. The call and
  allocation checks run on every machine; the branch checks read arm64 code and run on
  arm64 only, so on x86-64 no Lisp's branches are checked. On ECL the check reads the C
  that ECL generates, not the machine code that the C compiler makes from it, and
  nothing checks ECL's branches.

## License

MIT. See LICENSE.
