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
(asdf:test-system "zmtp")          ; unit + Lisp<->Lisp integration (~12 s)
(asdf:test-system "zmtp/interop")  ; against libzmq; needs python3 + pyzmq (~15 s)
```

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
| `bind s endpoint` → resolved endpoint | `tcp://host:port`, `tcp://*:*`, `ipc:///path`, `inproc://name` |
| `connect`, `unbind`, `disconnect` | `connect` returns at once; messages queue and the socket reconnects in the background |
| `send s data &key more dontwait`, `recv s &key dontwait` → `(values octets more-p)` | data: octet vector, string (UTF-8) or NIL |
| `send-multipart`, `recv-multipart`, `recv-string` | |
| `subscribe`, `unsubscribe` | SUB/XSUB |
| `socket-option s key`, `(setf socket-option)` | see below |
| `poll items &key timeout` | items: `((socket :pollin :pollout) ...)` |
| `proxy frontend backend &key capture` | runs until context termination |
| `curve-keypair`, `curve-public`, `z85-encode`, `z85-decode` | |

Socket options (libzmq names and defaults): `:sndhwm :rcvhwm` (1000), `:linger` (-1),
`:rcvtimeo :sndtimeo` (-1), `:routing-id`, `:reconnect-ivl` (100; -1 disables),
`:reconnect-ivl-max`, `:heartbeat-ivl :heartbeat-timeout :heartbeat-ttl`, `:handshake-ivl`
(30000), `:maxmsgsize`, `:router-mandatory`, `:xpub-verbose`, `:plain-server
:plain-username :plain-password`, `:curve-server :curve-publickey :curve-secretkey
:curve-serverkey` (Z85 strings or 32 octets), `:zap-domain`; read-only `:type
:last-endpoint :rcvmore :events`.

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
  until the current lock is released.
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
- **Interop with libzmq 4.3.5**:
  - REQ/REP, DEALER/ROUTER, PUB/SUB, XPUB and PUSH/PULL in both directions
  - frames up to 70 KB
  - PLAIN and CURVE, client and server, accepted and rejected through ZAP
  - libzmq's heartbeats answered, and our heartbeats answered by libzmq

Rough throughput on one machine, PUSH→PULL over TCP: about 600k msg/s for 16-byte
messages, about 1 GB/s for 4 KB messages, about 180k msg/s for 16-byte messages under
CURVE, and about 145 MB/s for 4 KB messages under CURVE.

## Limitations

- SBCL only: it uses `sb-bsd-sockets`, `sb-thread` and `sb-sys`.
- IPv4 only for TCP, and connects use blocking DNS lookup and `connect()`.
- Peers must speak ZMTP 3.x. ZMTP 1.0/2.0 (libzmq < 3.2) is not supported.
- ZAP is an in-process Lisp hook (`:zap-handler`). The `inproc://zeromq.zap.01` REQ/REP
  protocol is not implemented.
- Not yet implemented: socket monitor events, draft socket types (CLIENT/SERVER,
  RADIO/DISH, …), `ZMQ_IMMEDIATE`, `ZMQ_CONFLATE`, TCP keepalive options.
- X25519 is Ironclad's implementation, which uses bignum arithmetic and makes no
  constant-time guarantee.
- Subscriptions are matched by a linear prefix scan, which is fine for tens of topics but
  not for thousands.
- inproc sends and receives on one mutex per socket, so it is currently slower than TCP
  loopback.

## License

MIT. See LICENSE.
