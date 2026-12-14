#!/usr/bin/env python3
"""libzmq peer for zmtp interop tests (driven by interop.lisp).

usage: peer.py SCENARIO WHERE [ARGS...]
  WHERE is "bind" (bind tcp://127.0.0.1:* and print "ENDPOINT <ep>") or an
  endpoint to connect to.  The script prints diagnostic lines, then "OK ..."
  on success or "FAIL ..." on failure, and exits.
"""
import sys
import time

import zmq
from zmq.auth.thread import ThreadAuthenticator
import zmq.utils.monitor

SCENARIO, WHERE, ARGS = sys.argv[1], sys.argv[2], sys.argv[3:]
ctx = zmq.Context()


def out(*a):
    print(*a, flush=True)


def fail(msg):
    out("FAIL", msg)
    sys.exit(1)


def make(kind, **opts):
    s = ctx.socket(kind)
    s.setsockopt(zmq.LINGER, 2000)
    s.setsockopt(zmq.RCVTIMEO, 8000)
    s.setsockopt(zmq.SNDTIMEO, 8000)
    s.setsockopt(zmq.IPV6, 1)  # lets WHERE be tcp://[::1]:port; IPv4 still works
    for k, v in opts.items():
        s.setsockopt(getattr(zmq, k), v)
    return s


def attach(s):
    if WHERE == "bind":
        s.bind("tcp://127.0.0.1:*")
        out("ENDPOINT", s.getsockopt_string(zmq.LAST_ENDPOINT))
    else:
        s.connect(WHERE)


def auth(**kw):
    a = ThreadAuthenticator(ctx)
    a.start()
    if "passwords" in kw:
        a.configure_plain(domain="*", passwords=kw["passwords"])
    if "curve" in kw:
        a.configure_curve_callback(domain="*", credentials_provider=kw["curve"])
    return a


class KeyCheck:
    def __init__(self, allowed):
        self.allowed = allowed

    def callback(self, domain, key):
        return self.allowed is None or key == self.allowed.encode()


def echo_rep(s, n):
    for _ in range(n):
        msg = s.recv_multipart()
        s.send_multipart(msg)


def req_check(s, n, size=10):
    for i in range(n):
        payload = [b"req-%d" % i, bytes([i % 256]) * size]
        s.send_multipart(payload)
        try:
            reply = s.recv_multipart()
        except zmq.Again:
            fail("timeout waiting for reply %d" % i)
        if reply != payload:
            fail("bad reply %r" % reply[:1])


try:
    if SCENARIO == "rep-echo":
        s = make(zmq.REP)
        attach(s)
        echo_rep(s, int(ARGS[0]))
        out("OK echoed")

    elif SCENARIO == "req-client":
        s = make(zmq.REQ)
        attach(s)
        req_check(s, int(ARGS[0]), size=300)
        out("OK requests")

    elif SCENARIO == "router-echo":
        s = make(zmq.ROUTER)
        attach(s)
        ids = set()
        for _ in range(int(ARGS[0])):
            msg = s.recv_multipart()
            ids.add(msg[0])
            s.send_multipart([msg[0], b"echo"] + msg[1:])
        out("OK ids", ",".join(sorted(i.hex() for i in ids)))

    elif SCENARIO == "dealer-client":
        s = make(zmq.DEALER, ROUTING_ID=b"py-dealer")
        attach(s)
        for i in range(int(ARGS[0])):
            s.send_multipart([b"a%d" % i, b"b" * 300])
            reply = s.recv_multipart()
            if reply != [b"echo", b"a%d" % i, b"b" * 300]:
                fail("bad reply %r" % reply[:2])
        out("OK dealer")

    elif SCENARIO == "pub-server":
        s = make(zmq.PUB)
        attach(s)
        deadline = time.time() + float(ARGS[0])
        i = 0
        while time.time() < deadline:
            s.send(b"A-skip %d" % i)
            s.send_multipart([b"B-take %d" % i, b"payload"])
            i += 1
            time.sleep(0.01)
        out("OK published", i)

    elif SCENARIO == "sub-client":
        s = make(zmq.SUB)
        s.setsockopt(zmq.SUBSCRIBE, b"T")
        attach(s)
        for _ in range(int(ARGS[0])):
            m = s.recv()
            if not m.startswith(b"T"):
                fail("unfiltered message %r" % m)
        out("OK filtered")

    elif SCENARIO == "xpub-server":
        s = make(zmq.XPUB)
        attach(s)
        sub = s.recv()
        out("SUB", sub.hex())
        if sub != b"\x01topic":
            fail("unexpected subscription %r" % sub)
        for i in range(50):
            s.send(b"topic %d" % i)
            s.send(b"other %d" % i)
            time.sleep(0.01)
        out("OK xpub")

    elif SCENARIO == "welcome-sub":
        s = make(zmq.SUB)
        s.setsockopt(zmq.SUBSCRIBE, b"WELCOME")
        attach(s)
        m = s.recv()
        if m != b"WELCOME":
            fail("expected the welcome message, got %r" % m)
        out("OK welcome")

    elif SCENARIO == "welcome-xpub":
        s = make(zmq.XPUB, XPUB_WELCOME_MSG=b"WELCOME")
        attach(s)
        sub = s.recv()
        out("SUB", sub.hex())
        time.sleep(1)
        out("OK welcome-xpub")

    elif SCENARIO == "mlv-xpub":
        # libzmq XPUB with ZMQ_XPUB_MANUAL_LAST_VALUE: each subscriber gets its own
        # "last value" right after its subscription is applied, then a broadcast.
        s = make(zmq.XPUB, XPUB_MANUAL_LAST_VALUE=1)
        attach(s)
        for i in (1, 2):
            sub = s.recv()
            out("SUB", sub.hex())
            if sub != b"\x01T":
                fail("unexpected subscription %r" % sub)
            s.setsockopt(zmq.SUBSCRIBE, b"T")
            s.send(b"T-%d" % i)
        s.send(b"T-all")
        time.sleep(1)
        out("OK mlv-xpub")

    elif SCENARIO == "mlv-subs":
        # Two libzmq SUBs on a zmtp XPUB with :xpub-manual-last-value.
        a = make(zmq.SUB)
        a.setsockopt(zmq.SUBSCRIBE, b"T")
        a.connect(WHERE)
        if a.recv() != b"T-1":
            fail("first subscriber: expected T-1")
        b = make(zmq.SUB)
        b.setsockopt(zmq.SUBSCRIBE, b"T")
        b.connect(WHERE)
        if b.recv() != b"T-2":
            fail("second subscriber: expected T-2")
        for name, x in (("first", a), ("second", b)):
            m = x.recv()
            if m != b"T-all":
                fail("%s subscriber: expected T-all, got %r" % (name, m))
        out("OK mlv-subs")

    elif SCENARIO == "invert-sub":
        s = make(zmq.SUB, INVERT_MATCHING=1)
        s.setsockopt(zmq.SUBSCRIBE, b"A")
        attach(s)
        for _ in range(int(ARGS[0])):
            m = s.recv()
            if m.startswith(b"A"):
                fail("matching message delivered %r" % m)
        out("OK inverted")

    elif SCENARIO == "invert-pub":
        s = make(zmq.PUB, INVERT_MATCHING=1)
        attach(s)
        deadline = time.time() + float(ARGS[0])
        i = 0
        while time.time() < deadline:
            s.send(b"A-skip %d" % i)
            s.send(b"B-take %d" % i)
            i += 1
            time.sleep(0.01)
        out("OK published", i)

    elif SCENARIO == "pull-sink":
        s = make(zmq.PULL)
        attach(s)
        n = int(ARGS[0])
        total = 0
        for i in range(n):
            m = s.recv()
            expect = (i * 997) % 70000
            if len(m) != expect or (expect and m[0] != i % 256):
                fail("message %d has length %d, expected %d" % (i, len(m), expect))
            total += len(m)
        out("OK received", n, total)

    elif SCENARIO == "push-source":
        s = make(zmq.PUSH)
        attach(s)
        for i in range(int(ARGS[0])):
            size = (i * 997) % 70000
            s.send(bytes([i % 256]) * size)
        time.sleep(0.5)
        out("OK sent")

    elif SCENARIO == "plain-server":
        a = auth(passwords={"admin": "secret"})
        s = make(zmq.REP, PLAIN_SERVER=1)
        attach(s)
        try:
            echo_rep(s, int(ARGS[0]))
            out("OK plain-server")
        finally:
            a.stop()

    elif SCENARIO == "plain-client":
        s = make(zmq.REQ, PLAIN_USERNAME=ARGS[1].encode(), PLAIN_PASSWORD=ARGS[2].encode())
        s.setsockopt(zmq.RCVTIMEO, int(ARGS[3]) if len(ARGS) > 3 else 8000)
        attach(s)
        req_check(s, int(ARGS[0]))
        out("OK plain-client")

    elif SCENARIO == "curve-server":
        allowed = ARGS[2] if len(ARGS) > 2 and ARGS[2] != "any" else None
        a = auth(curve=KeyCheck(allowed))
        s = make(zmq.REP, CURVE_SERVER=1, CURVE_SECRETKEY=ARGS[1].encode())
        attach(s)
        try:
            echo_rep(s, int(ARGS[0]))
            out("OK curve-server")
        finally:
            a.stop()

    elif SCENARIO == "curve-client":
        server_pub, pub, sec = ARGS[1], ARGS[2], ARGS[3]
        s = make(zmq.REQ, CURVE_SERVERKEY=server_pub.encode(),
                 CURVE_PUBLICKEY=pub.encode(), CURVE_SECRETKEY=sec.encode())
        if len(ARGS) > 4:
            s.setsockopt(zmq.RCVTIMEO, int(ARGS[4]))
        attach(s)
        req_check(s, int(ARGS[0]), size=100000)
        out("OK curve-client")

    elif SCENARIO == "metadata-rep":
        # ARGS: n mechanism(null|plain|curve) server-secret|- NAME=VALUE...
        # Checks each request's properties (zmq_msg_gets) and echoes it.  With a
        # draft libzmq it also sends X-From-Libzmq via ZMQ_METADATA.
        n, mech, secret, expected = int(ARGS[0]), ARGS[1], ARGS[2], ARGS[3:]
        draft = zmq.has("draft")
        out("DRAFT", "yes" if draft else "no")
        a = None
        if mech == "plain":
            a = auth(passwords={"admin": "secret"})
            s = make(zmq.REP, PLAIN_SERVER=1)
        elif mech == "curve":
            a = auth(curve=KeyCheck(None))
            s = make(zmq.REP, CURVE_SERVER=1, CURVE_SECRETKEY=secret.encode())
        else:
            s = make(zmq.REP)
        if draft:
            s.setsockopt(getattr(zmq, "METADATA", 95), b"X-From-Libzmq:yes")
        attach(s)
        try:
            for _ in range(n):
                frames = s.recv_multipart(copy=False)
                for pair in expected:
                    name, value = pair.split("=", 1)
                    try:
                        got = frames[0].get(name)
                    except zmq.ZMQError as e:
                        fail("no property %s (%s)" % (name, e))
                    if got != value:
                        fail("property %s is %r, expected %r" % (name, got, value))
                s.send_multipart([f.bytes for f in frames])
            out("OK metadata-rep")
        finally:
            if a:
                a.stop()

    elif SCENARIO == "heartbeat-pair":
        s = make(zmq.PAIR, HEARTBEAT_IVL=100, HEARTBEAT_TIMEOUT=400)
        mon = s.get_monitor_socket(zmq.EVENT_DISCONNECTED | zmq.EVENT_ACCEPTED | zmq.EVENT_CONNECTED)
        attach(s)
        first = s.recv()
        time.sleep(float(ARGS[0]))      # idle: only heartbeats flow
        s.send(first)
        last = s.recv()
        events = []
        while mon.poll(100):
            ev = zmq.utils.monitor.recv_monitor_message(mon)
            events.append(ev["event"])
        disconnects = sum(1 for e in events if e == zmq.EVENT_DISCONNECTED)
        out("EVENTS", events)
        if disconnects:
            fail("libzmq dropped the connection %d times" % disconnects)
        out("OK heartbeat", last.decode())

    elif SCENARIO == "monitor-decode":
        # Print libzmq's event numbers, then decode forwarded monitor messages
        # with pyzmq's own parser until a MONITOR_STOPPED arrives.
        for name in dir(zmq):
            if name.startswith("EVENT_") and name not in ("EVENT_ALL", "EVENT_ALL_V1", "EVENT_ALL_V2"):
                out("CONST", name[len("EVENT_"):], getattr(zmq, name))
        s = make(zmq.PULL)
        attach(s)
        while True:
            ev = zmq.utils.monitor.parse_monitor_message(s.recv_multipart())
            name = zmq.Event(ev["event"]).name
            out("EVENT", name, ev["value"], ev["endpoint"].decode())
            if name == "MONITOR_STOPPED":
                break
        out("OK monitor-decode")

    elif SCENARIO == "router-expect-probe":
        # A ROUTER that must hear from the peer before anything is sent: the
        # probe, [routing-id, ""].  Replies [routing-id, "hi"] to it.
        s = make(zmq.ROUTER)
        attach(s)
        msg = s.recv_multipart()
        out("PROBE", [m.hex() for m in msg])
        if len(msg) != 2 or msg[1] != b"" or msg[0] != ARGS[0].encode():
            fail("expected a probe from %r, got %r" % (ARGS[0], msg))
        s.send_multipart([msg[0], b"hi"])
        out("OK probe")

    elif SCENARIO == "router-probing-client":
        # A ROUTER with ZMQ_PROBE_ROUTER (and optionally ZMQ_CONNECT_ROUTING_ID):
        # the peer replies to the probe with [our-id, "hello"].
        s = make(zmq.ROUTER, ROUTING_ID=b"py-router", PROBE_ROUTER=1)
        if len(ARGS) > 0:
            s.setsockopt(zmq.CONNECT_ROUTING_ID, ARGS[0].encode())
        attach(s)
        msg = s.recv_multipart()
        out("GOT", [m.hex() for m in msg])
        expect_id = ARGS[0].encode() if len(ARGS) > 0 else b"lisp-router"
        if msg != [expect_id, b"hello"]:
            fail("unexpected %r" % msg)
        out("OK probing-client")

    elif SCENARIO == "router-connect-rid":
        # libzmq ROUTER naming its peer with ZMQ_CONNECT_ROUTING_ID, then sending
        # to that name once it is routable.
        s = make(zmq.ROUTER, ROUTER_MANDATORY=1, CONNECT_ROUTING_ID=ARGS[0].encode())
        attach(s)
        deadline = time.time() + 8
        while True:
            try:
                s.send_multipart([ARGS[0].encode(), b"hello"])
                break
            except zmq.ZMQError as e:
                if e.errno != zmq.EHOSTUNREACH or time.time() > deadline:
                    raise
                time.sleep(0.02)
        msg = s.recv_multipart()
        if msg != [ARGS[0].encode(), b"back"]:
            fail("unexpected %r" % msg)
        out("OK connect-rid")

    elif SCENARIO == "router-expect-hello":
        # A ROUTER whose first message must be [ARGS[0], ARGS[1]] (the peer's
        # ZMQ_HELLO_MSG); replies [routing-id, "hi"].
        s = make(zmq.ROUTER)
        attach(s)
        msg = s.recv_multipart()
        out("GOT", [m.hex() for m in msg])
        if msg != [ARGS[0].encode(), ARGS[1].encode()]:
            fail("expected a hello %r, got %r" % (ARGS, msg))
        s.send_multipart([msg[0], b"hi"])
        out("OK hello")

    elif SCENARIO == "dealer-hello":
        # libzmq DEALER with ZMQ_HELLO_MSG ARGS[1] (a draft option), routing id
        # ARGS[0]; expects "hi" back.
        if not zmq.has("draft"):
            out("SKIP libzmq without draft API")
            sys.exit(0)
        s = make(zmq.DEALER, ROUTING_ID=ARGS[0].encode(), HELLO_MSG=ARGS[1].encode())
        attach(s)
        if s.recv() != b"hi":
            fail("no reply to the hello")
        out("OK dealer-hello")

    elif SCENARIO == "dealer-send-and-leave":
        # DEALER (routing id ARGS[0]) sends "x" and closes.
        s = make(zmq.DEALER, ROUTING_ID=ARGS[0].encode())
        attach(s)
        s.send(b"x")
        time.sleep(0.3)
        s.close()
        out("OK send-and-leave")

    else:
        fail("unknown scenario " + SCENARIO)
except zmq.Again:
    fail("timeout")
