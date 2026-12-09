# zmtp — ZeroMQ in pure Common Lisp

A ZeroMQ implementation written in Common Lisp for SBCL, with no FFI and no libzmq.
It covers the ZMTP 3.1 wire protocol, all eleven classic socket types, the tcp, ipc
and inproc transports, and NULL, PLAIN and CURVE security, each in both the client
and server role. It interoperates with libzmq 4.3; the interop test suite checks this.

Dependencies: SBCL (`sb-bsd-sockets`), Ironclad. Tests: fiveam, sb-posix.

## Install (ocicl)

```sh
cd zmtp
ocicl install ironclad fiveam
```

```lisp
(asdf:load-system "zmtp")
(asdf:test-system "zmtp")          ; unit + Lisp<->Lisp integration (~15 s)
(asdf:test-system "zmtp/interop")  ; against libzmq; needs python3 + pyzmq (~15 s)
```

The interop suite runs whichever `python3` is first on `PATH`, so a virtualenv works:
`python3 -m venv .venv && .venv/bin/pip install pyzmq`, then start SBCL with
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

## API

| Function | Notes |
|---|---|
| `make-context &key zap-handler`, `context-term`, `with-context` | `context-term` wakes blocked calls (`terminated`), closes sockets, joins threads |
| `make-socket ctx type &rest options`, `close s &key linger`, `with-socket` | types: `:pair :pub :sub :xpub :xsub :req :rep :dealer :router :push :pull` |
| `bind s endpoint` → resolved endpoint | `tcp://host:port`, `tcp://*:*`, `tcp://[::1]:port`, `ipc:///path`, `inproc://name` |
| `connect`, `unbind`, `disconnect` | `connect` returns at once; messages queue and the socket reconnects in the background |
| `send s data &key more dontwait`, `recv s &key dontwait` → `(values octets more-p)` | data: octet vector, string (UTF-8) or NIL |
| `send-multipart`, `recv-multipart`, `recv-string` | |
| `subscribe`, `unsubscribe` | SUB/XSUB |
| `socket-option s key`, `(setf socket-option)` | see below |
| `poll items &key timeout` | items: `((socket :pollin :pollout) ...)` |
| `proxy frontend backend &key capture` | runs until context termination |
| `socket-monitor s endpoint &key events`, `recv-event monitor` → `(values event value endpoint)` | connection events on an `inproc://` endpoint; see below |
| `curve-keypair`, `curve-public`, `z85-encode`, `z85-decode` | |

Socket options (libzmq names and defaults): `:sndhwm :rcvhwm` (1000), `:linger` (-1),
`:rcvtimeo :sndtimeo` (-1), `:routing-id`, `:reconnect-ivl` (100; -1 disables),
`:reconnect-ivl-max`, `:heartbeat-ivl :heartbeat-timeout :heartbeat-ttl`, `:handshake-ivl`
(30000), `:maxmsgsize`, `:router-mandatory`, `:xpub-verbose`, `:plain-server
:plain-username :plain-password`, `:curve-server :curve-publickey :curve-secretkey
:curve-serverkey` (Z85 strings or 32 octets), `:zap-domain`, `:immediate`, `:conflate`,
`:ipv6`, `:tcp-keepalive :tcp-keepalive-idle :tcp-keepalive-cnt :tcp-keepalive-intvl`
(-1 = OS default); read-only `:type :last-endpoint :rcvmore :events`.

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

Monitor events:

```lisp
(zmtp:socket-monitor server "inproc://server-events")       ; before bind/connect
(zmtp:with-socket (mon ctx :pair)
  (zmtp:connect mon "inproc://server-events")
  (zmtp:bind server "tcp://127.0.0.1:5555")
  (zmtp:recv-event mon))            ; => :LISTENING, 7, "tcp://127.0.0.1:5555"
```

Events emitted: `:listening :accepted :accept-failed :closed :connected :connect-retried
:handshake-succeeded :handshake-failed-protocol :handshake-failed-auth
:handshake-failed-no-detail :disconnected :monitor-stopped`. `:events` takes a list to
filter them. The messages use libzmq's `zmq_socket_monitor` layout (a 6-byte event/value
frame, then the endpoint), and events raised while no PAIR socket is connected to the
monitor endpoint are dropped.

Errors are conditions under `zmtp-error`: `again` (EAGAIN), `fsm-error`, `terminated`,
`not-supported`, `host-unreachable`, `invalid-argument`, `address-in-use`,
`socket-closed`, `protocol-error`, `handshake-error`.

## Design

```
api        bind/connect, multipart, poll, proxy
patterns   lb / fair-queue / dist routing, REQ/REP envelopes, ROUTER ids, PUB/SUB/XPUB/XSUB
socket     context, options, pipe lifecycle, blocking send/recv, close/linger
transport  tcp/ipc listeners, reconnecting sessions, inproc links
engine     one connection: greeting, handshake, frames, heartbeats (reader + writer thread)
mechanism  NULL / PLAIN / CURVE client+server as pure state machines, ZAP hook
wire       greeting, frames, commands, metadata (pure functions)
crypto     crypto_box / secretbox from Ironclad X25519, XSalsa20, Poly1305 + own HSalsa20
z85        RFC 32
```

- Each socket has a single mutex and condition variable (a *signaler*). Pipes are pairs of
  bounded queues that carry whole multipart messages, so delivery is atomic. To prevent
  lock-order deadlocks, any notification that would cross to another socket is deferred
  until the current lock is released. A queue wakes its reader only when it goes from
  empty to non-empty, so a sender that is ahead of its receiver pays no wakeup per message.
- Subscriptions are held in a reference-counted byte trie, so matching a message costs at
  most one step per byte of its first frame, however many topics are subscribed. A PUB
  socket keeps one trie per peer and checks each peer in turn.
- Each connection runs a reader thread and a writer thread. The writer doubles as the
  handshake watchdog. On the connect side, a socket keeps its pipe for an endpoint across
  reconnects, so messages sent before the peer exists are queued. Subscriptions are
  replayed after a reconnect.
- Behaviour taken from libzmq 4.3.5 itself, where the RFCs are ambiguous:
  - CURVE MESSAGEs travel as plain data frames, with the MORE/COMMAND flags inside the box.
  - HELLO uses 72 bytes of padding.
  - Routing ids that ROUTER generates are 5 bytes.
  - Inbound SUBSCRIBE/CANCEL commands are accepted, and subscriptions are sent as 0x01/0x00
    messages, which libzmq accepts from both 3.0 and 3.1 peers.
- `sb-sys:make-fd-stream` creates two fd-streams per connection: input on the fd and
  output on a `dup()` of it. This way two threads never share a Lisp stream.

## Tests

- **Crypto known-answer tests**: RFC 7748 X25519, box/secretbox/beforenm vectors generated
  with libsodium, RFC 32 Z85, and the `zmq_curve(7)` test keys. A CURVE HELLO built from a
  fixed transient key is compared byte for byte with a libsodium-built reference.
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
  subscriptions), IPv6 loopback and wildcard binds, connecting to a host name over IPv6, monitor events for the server and
  client lifecycle, retries and authentication failures, `:immediate`, `:conflate`, and
  keepalive options reaching the kernel. The IPv6 tests are skipped on machines without
  an IPv6 loopback.
- **Interop with libzmq 4.3.5**:
  - REQ/REP, DEALER/ROUTER, PUB/SUB, XPUB and PUSH/PULL in both directions
  - a libzmq REQ connecting to a Lisp REP over IPv6
  - frames up to 70 KB
  - PLAIN and CURVE, client and server, accepted and rejected through ZAP
  - libzmq's heartbeats answered, and our heartbeats answered by libzmq

Rough throughput on one machine, PUSH→PULL with 16-byte messages
(`bench/throughput.lisp`; the figures vary a good deal between runs): 3 to 4 million
msg/s over inproc and 1 to 1.5 million msg/s over TCP loopback.

## Limitations

- SBCL only: it uses `sb-bsd-sockets`, `sb-thread` and `sb-sys`.
- Scoped IPv6 addresses (`fe80::1%en0`) are not supported. Only the first address of a
  host name is tried, and connects use blocking DNS lookup and `connect()`.
- Peers must speak ZMTP 3.x. ZMTP 1.0/2.0 (libzmq < 3.2) is not supported.
- ZAP is an in-process Lisp hook (`:zap-handler`). The `inproc://zeromq.zap.01` REQ/REP
  protocol is not implemented.
- Not implemented: draft socket types (CLIENT/SERVER, RADIO/DISH, …).
- Monitor events are not interop-tested against libzmq's own monitor, and
  `:connect-delayed`, `:bind-failed` and `:close-failed` are never emitted (a failed
  bind signals a condition instead).
- Keepalive idle/count/interval are set on Linux, macOS and FreeBSD only; elsewhere
  only `:tcp-keepalive` itself takes effect.
- X25519 is Ironclad's implementation, which uses bignum arithmetic and makes no
  constant-time guarantee.
- A PUB socket matches each message against every connected peer in turn, so publishing
  cost grows with the number of subscribers (though no longer with the number of topics).

## License

MIT. See LICENSE.
