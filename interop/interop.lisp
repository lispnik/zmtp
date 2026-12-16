;;;; interop/interop.lisp -- zmtp <-> libzmq interoperability tests
;;;;
;;;; Each test starts interop/peer.py (pyzmq, i.e. real libzmq) as a
;;;; subprocess.  The library under test never links libzmq.

(defpackage #:zmtp-interop
  (:use #:common-lisp #:fiveam)
  (:shadowing-import-from #:zmtp #:close))

(in-package #:zmtp-interop)

(def-suite :zmtp-interop :description "Interoperability with libzmq")
(in-suite :zmtp-interop)

(defparameter *python* "python3")

(defparameter *peer-script*
  (namestring (asdf:system-relative-pathname "zmtp" "interop/peer.py")))

(defparameter *client-public* "Yne@$w-vo<fVvi]a<NY6T1ed:M$fCG*[IaLV{hID")
(defparameter *client-secret* "D:)Q[IlAW!ahhC2ac:9*A}h:p?([4%wOTJ%JR%cs")
(defparameter *server-public* "rq:rM>}U?@Lns47E1%kR.o@n%FcmmsL/@{H8]yf7")
(defparameter *server-secret* "JTKVSB%%)wK0E.X)V>+}o?pNmC{O&4W4b!Ni{Lh6")

(defun libzmq-available-p ()
  (ignore-errors
   (zerop (nth-value 2 (uiop:run-program (list *python* "-c" "import zmq")
                                         :ignore-error-status t)))))

(defstruct peer process output lines)

(defun start-peer (scenario where &rest args)
  (let ((process (uiop:launch-program
                  (list* *python* *peer-script* scenario where (mapcar #'princ-to-string args))
                  :output :stream :error-output :output)))
    (make-peer :process process :output (uiop:process-info-output process))))

(defun peer-line (peer)
  (let ((line (read-line (peer-output peer) nil nil)))
    (when line (push line (peer-lines peer)))
    line))

(defun peer-endpoint (peer)
  "Read lines until the peer announces its bound endpoint."
  (loop for line = (peer-line peer)
        while line
        do (when (uiop:string-prefix-p "ENDPOINT " line)
             (return (subseq line 9)))
        finally (error "peer exited before binding: ~{~A~^ | ~}" (reverse (peer-lines peer)))))

(defun finish-peer (peer &key (timeout 20))
  "Wait for the peer to exit; returns its final status line (\"OK ...\" or \"FAIL ...\")."
  (let ((deadline (+ (get-universal-time) timeout)))
    (loop while (and (uiop:process-alive-p (peer-process peer))
                     (< (get-universal-time) deadline))
          do (sleep 0.05))
    (when (uiop:process-alive-p (peer-process peer))
      (uiop:terminate-process (peer-process peer) :urgent t))
    (loop while (peer-line peer))
    (uiop:wait-process (peer-process peer))
    (or (find-if (lambda (l) (or (uiop:string-prefix-p "OK" l) (uiop:string-prefix-p "FAIL" l)))
                 (peer-lines peer))
        (format nil "NO STATUS: ~{~A~^ | ~}" (reverse (peer-lines peer))))))

(defmacro is-ok (peer-form)
  `(let ((status (finish-peer ,peer-form)))
     (is (uiop:string-prefix-p "OK" status) "peer: ~A" status)))

(defvar *ctx*)

(defmacro with-ctx (() &body body)
  `(let ((*ctx* (zmtp:make-context)))
     (unwind-protect (progn ,@body)
       (zmtp:context-term *ctx* :timeout 3000))))

(defun sock (type &rest options)
  (apply #'zmtp:make-socket *ctx* type (append options (list :linger 2000 :rcvtimeo 8000 :sndtimeo 8000))))

(defun ostr (string) (babel:string-to-octets string :encoding :utf-8))

(defun repeat-octet (byte n)
  (make-array n :element-type '(unsigned-byte 8) :initial-element byte))

(defun lisp-req-check (req n &key (size 10))
  (dotimes (i n t)
    (let ((payload (list (ostr (format nil "req-~D" i)) (repeat-octet (mod i 256) size))))
      (zmtp:send-multipart req payload)
      (unless (equalp payload (zmtp:recv-multipart req))
        (return nil)))))

(defun lisp-echo (s n)
  (dotimes (i n t)
    (zmtp:send-multipart s (zmtp:recv-multipart s))))

;;; NULL mechanism, request/reply

(defun ipv6-loopback-p ()
  "True if a socket can bind to the IPv6 loopback address ::1."
  (ignore-errors
   (zmtp:with-context (ctx)
     (zmtp:with-socket (s ctx :rep :linger 0)
       (zmtp:bind s "tcp://[::1]:*")
       t))))

(test libzmq-req-to-lisp-rep-over-ipv6
  (if (not (ipv6-loopback-p))
      (skip "No IPv6 loopback on this machine")
      (with-ctx ()
        (let* ((rep (sock :rep))
               (ep (zmtp:bind rep "tcp://[::1]:*"))
               (peer (start-peer "req-client" ep 20)))
          (is-true (lisp-echo rep 20))
          (is-ok peer)))))

(test lisp-req-to-libzmq-rep
  (with-ctx ()
    (let* ((peer (start-peer "rep-echo" "bind" 20))
           (req (sock :req)))
      (zmtp:connect req (peer-endpoint peer))
      (is-true (lisp-req-check req 20 :size 1000))
      (is-ok peer))))

(test libzmq-req-to-lisp-rep
  (with-ctx ()
    (let* ((rep (sock :rep))
           (ep (zmtp:bind rep "tcp://127.0.0.1:*"))
           (peer (start-peer "req-client" ep 20)))
      (is-true (lisp-echo rep 20))
      (is-ok peer))))

(test lisp-dealer-to-libzmq-router
  (with-ctx ()
    (let* ((peer (start-peer "router-echo" "bind" 10))
           (dealer (sock :dealer :routing-id "lisp-dealer")))
      (zmtp:connect dealer (peer-endpoint peer))
      (dotimes (i 10)
        (zmtp:send-multipart dealer (list (format nil "m~D" i) (repeat-octet 9 300)))
        (is (equalp (list (ostr "echo") (ostr (format nil "m~D" i)) (repeat-octet 9 300))
                    (zmtp:recv-multipart dealer))))
      (let ((status (finish-peer peer)))
        (is (uiop:string-prefix-p "OK" status))
        ;; libzmq saw our Identity property.  (Hex by hand: ironclad's
        ;; byte-array-to-hex-string returns garbage on Ubuntu's ECL.)
        (is (search (format nil "~(~{~2,'0x~}~)" (coerce (ostr "lisp-dealer") 'list))
                    status))))))

(test libzmq-dealer-to-lisp-router
  (with-ctx ()
    (let* ((router (sock :router))
           (ep (zmtp:bind router "tcp://127.0.0.1:*"))
           (peer (start-peer "dealer-client" ep 10)))
      (dotimes (i 10)
        (let ((msg (zmtp:recv-multipart router)))
          (is (equalp (ostr "py-dealer") (first msg)))
          (zmtp:send-multipart router (list* (first msg) "echo" (rest msg)))))
      (is-ok peer))))

;;; Publish/subscribe

(test libzmq-pub-to-lisp-sub
  (with-ctx ()
    (let* ((peer (start-peer "pub-server" "bind" 3))
           (sub (sock :sub :subscribe "B")))
      (zmtp:connect sub (peer-endpoint peer))
      (dotimes (i 20)
        (let ((msg (zmtp:recv-multipart sub)))
          (is (= 2 (length msg)))
          (is (uiop:string-prefix-p "B-take" (zmtp::octets-to-string (first msg))))))
      (is-ok peer))))

(test lisp-pub-to-libzmq-sub
  ;; libzmq 4.3 sends ZMTP 3.1 SUBSCRIBE commands; zmtp must honour them.
  (with-ctx ()
    (let* ((pub (sock :pub))
           (ep (zmtp:bind pub "tcp://127.0.0.1:*"))
           (peer (start-peer "sub-client" ep 10)))
      (loop repeat 600
            while (uiop:process-alive-p (peer-process peer))
            do (zmtp:send pub "U-unwanted")
               (zmtp:send pub "T-wanted")
               (sleep 0.01))
      (is-ok peer))))

(test lisp-sub-to-libzmq-xpub
  (with-ctx ()
    (let* ((peer (start-peer "xpub-server" "bind"))
           (sub (sock :sub :subscribe "topic")))
      (zmtp:connect sub (peer-endpoint peer))
      (dotimes (i 5)
        (is (uiop:string-prefix-p "topic" (zmtp:recv-string sub))))
      (is-ok peer))))

;;; PUB/SUB options

(test lisp-xpub-welcome-to-libzmq-sub
  (with-ctx ()
    (let* ((xpub (sock :xpub :xpub-welcome-msg "WELCOME"))
           (ep (zmtp:bind xpub "tcp://127.0.0.1:*"))
           (peer (start-peer "welcome-sub" ep)))
      (is (equalp (ostr (format nil "~CWELCOME" (code-char 1))) (zmtp:recv xpub)))
      (is-ok peer))))

(test libzmq-xpub-welcome-to-lisp-sub
  (with-ctx ()
    (let* ((peer (start-peer "welcome-xpub" "bind"))
           (sub (sock :sub :subscribe "WELCOME")))
      (zmtp:connect sub (peer-endpoint peer))
      (is (string= "WELCOME" (zmtp:recv-string sub)))
      (is-ok peer))))

(test libzmq-xpub-manual-last-value-to-lisp-subs
  (with-ctx ()
    (let* ((peer (start-peer "mlv-xpub" "bind"))
           (ep (peer-endpoint peer))
           (a (sock :sub :subscribe "T"))
           (b (sock :sub :subscribe "T")))
      (zmtp:connect a ep)
      (is (string= "T-1" (zmtp:recv-string a)))
      (zmtp:connect b ep)
      (is (string= "T-2" (zmtp:recv-string b)))
      (is (string= "T-all" (zmtp:recv-string a)) "the first subscriber never saw T-2")
      (is (string= "T-all" (zmtp:recv-string b)))
      (is-ok peer))))

(test lisp-xpub-manual-last-value-to-libzmq-subs
  (with-ctx ()
    (let* ((xpub (sock :xpub :xpub-manual-last-value t))
           (ep (zmtp:bind xpub "tcp://127.0.0.1:*"))
           (peer (start-peer "mlv-subs" ep)))
      (dolist (n '("T-1" "T-2"))
        (is (equalp (ostr (format nil "~CT" (code-char 1))) (zmtp:recv xpub)))
        (zmtp:subscribe xpub "T")
        (zmtp:send xpub n))
      (zmtp:send xpub "T-all")
      (is-ok peer))))

(test lisp-inverted-pub-to-libzmq-inverted-sub
  (with-ctx ()
    (let* ((pub (sock :pub :invert-matching t))
           (ep (zmtp:bind pub "tcp://127.0.0.1:*"))
           (peer (start-peer "invert-sub" ep 10)))
      (loop repeat 600
            while (uiop:process-alive-p (peer-process peer))
            do (zmtp:send pub "A-unwanted")
               (zmtp:send pub "B-wanted")
               (sleep 0.01))
      (is-ok peer))))

(test libzmq-inverted-pub-to-lisp-inverted-sub
  (with-ctx ()
    (let* ((peer (start-peer "invert-pub" "bind" 3))
           (sub (sock :sub :invert-matching t :subscribe "A")))
      (zmtp:connect sub (peer-endpoint peer))
      (dotimes (i 20)
        (is (uiop:string-prefix-p "B-take" (zmtp:recv-string sub))))
      (is-ok peer))))

;;; Monitor events: libzmq's numbering and libzmq's (pyzmq's) decoder

(defun peer-lines-with (peer prefix)
  (loop for line in (reverse (peer-lines peer))
        when (uiop:string-prefix-p prefix line)
          collect (uiop:split-string (subseq line (1+ (length prefix))) :separator " ")))

(defun libzmq-event-name (keyword)
  (substitute #\_ #\- (symbol-name keyword)))

(test monitor-events-decoded-by-libzmq
  (with-ctx ()
    (let* ((peer (start-peer "monitor-decode" "bind"))
           (forward (sock :push))
           (server (sock :rep))
           (mon (sock :pair))
           (client (sock :req)))
      (zmtp:connect forward (peer-endpoint peer))
      (zmtp:socket-monitor server "inproc://interop-monitor")
      (zmtp:connect mon "inproc://interop-monitor")
      (let ((ep (zmtp:bind server "tcp://127.0.0.1:*")))
        (zmtp:connect client ep)
        (zmtp:send client "hi")
        (zmtp:recv server)
        (zmtp:close client :linger 0)
        (sleep 0.2)
        (zmtp:close server :linger 0)     ; emits :closed and :monitor-stopped
        ;; Forward every event message, untouched, for pyzmq to decode.
        (let ((sent '()))
          (loop for frames = (zmtp:recv-multipart mon)
                do (zmtp:send-multipart forward frames)
                   (push (multiple-value-list (zmtp::decode-monitor-event (first frames))) sent)
                until (eq (first (first sent)) :monitor-stopped))
          (setf sent (nreverse sent))
          (is-ok peer)
          ;; Our numbering is libzmq's.
          (let ((constants (peer-lines-with peer "CONST")))
            (loop for (keyword . number) in zmtp::+monitor-events+
                  do (let ((theirs (find (libzmq-event-name keyword) constants
                                         :key #'first :test #'string=)))
                       (is (and theirs (= number (parse-integer (second theirs))))
                           "~A: ours ~D, libzmq ~A" keyword number (second theirs)))))
          ;; pyzmq decodes what we sent into the same events, values and endpoints.
          (let ((decoded (peer-lines-with peer "EVENT")))
            (is (= (length sent) (length decoded)))
            (loop for (event value) in sent
                  for (name their-value their-endpoint) in decoded
                  do (is (string= (libzmq-event-name event) name))
                     (is (= value (parse-integer their-value)))
                     (unless (eq event :monitor-stopped)
                       (is (string= ep their-endpoint))))
            (is (equal '("LISTENING" "ACCEPTED" "HANDSHAKE_SUCCEEDED" "DISCONNECTED" "CLOSED" "MONITOR_STOPPED")
                       (mapcar #'first decoded)))))))))

;;; Pipeline with long frames

(test lisp-push-to-libzmq-pull
  (with-ctx ()
    (let* ((peer (start-peer "pull-sink" "bind" 300))
           (push (sock :push)))
      (zmtp:connect push (peer-endpoint peer))
      (dotimes (i 300)
        (zmtp:send push (repeat-octet (mod i 256) (mod (* i 997) 70000))))
      (is-ok peer))))

(test libzmq-push-to-lisp-pull
  (with-ctx ()
    (let* ((pull (sock :pull))
           (ep (zmtp:bind pull "tcp://127.0.0.1:*"))
           (peer (start-peer "push-source" ep 300)))
      (dotimes (i 300)
        (let ((m (zmtp:recv pull))
              (expect (mod (* i 997) 70000)))
          (unless (and (= expect (length m)) (or (zerop expect) (= (aref m 0) (mod i 256))))
            (fail "message ~D: length ~D, expected ~D" i (length m) expect))))
      (pass)
      (is-ok peer))))

;;; PLAIN

(test lisp-plain-client-to-libzmq-server
  (with-ctx ()
    (let* ((peer (start-peer "plain-server" "bind" 5))
           (ep (peer-endpoint peer))
           (good (sock :req :plain-username "admin" :plain-password "secret")))
      (zmtp:connect good ep)
      (is-true (lisp-req-check good 5))
      (is-ok peer))))

(test lisp-plain-client-rejected-by-libzmq
  (with-ctx ()
    (let* ((peer (start-peer "plain-server" "bind" 1))
           (ep (peer-endpoint peer))
           (bad (zmtp:make-socket *ctx* :req :plain-username "admin" :plain-password "wrong"
                                              :rcvtimeo 1500 :linger 0)))
      (zmtp:connect bad ep)
      (zmtp:send bad "x")
      (signals zmtp:again (zmtp:recv bad))
      (uiop:terminate-process (peer-process peer)))))

(test libzmq-plain-client-to-lisp-server
  (let ((*ctx* (zmtp:make-context
                :zap-handler (lambda (req)
                               (destructuring-bind (user pass) (getf req :credentials)
                                 (if (and (equalp user (ostr "admin")) (equalp pass (ostr "secret")))
                                     "200" "400"))))))
    (unwind-protect
         (let* ((rep (sock :rep :plain-server t))
                (ep (zmtp:bind rep "tcp://127.0.0.1:*"))
                (good (start-peer "plain-client" ep 5 "admin" "secret"))
                (bad (start-peer "plain-client" ep 1 "admin" "wrong" 1500)))
           (is-true (lisp-echo rep 5))
           (is-ok good)
           (is (uiop:string-prefix-p "FAIL" (finish-peer bad))))
      (zmtp:context-term *ctx* :timeout 3000))))

;;; CURVE

(test lisp-curve-client-to-libzmq-server
  (with-ctx ()
    (let* ((peer (start-peer "curve-server" "bind" 5 *server-secret* *client-public*))
           (req (sock :req :curve-serverkey *server-public*
                           :curve-publickey *client-public* :curve-secretkey *client-secret*)))
      (zmtp:connect req (peer-endpoint peer))
      (is-true (lisp-req-check req 5 :size 100000))
      (is-ok peer))))

(test lisp-curve-client-rejected-by-libzmq
  (with-ctx ()
    (multiple-value-bind (pub sec) (zmtp:curve-keypair)
      (let* ((peer (start-peer "curve-server" "bind" 1 *server-secret* *client-public*))
             (req (zmtp:make-socket *ctx* :req :curve-serverkey *server-public*
                                                :curve-publickey pub :curve-secretkey sec
                                                :rcvtimeo 1500 :linger 0)))
        (zmtp:connect req (peer-endpoint peer))
        (zmtp:send req "x")
        (signals zmtp:again (zmtp:recv req))
        (uiop:terminate-process (peer-process peer))))))

(test libzmq-curve-client-to-lisp-server
  (let ((*ctx* (zmtp:make-context
                :zap-handler (lambda (req)
                               (if (string= *client-public* (zmtp:z85-encode (first (getf req :credentials))))
                                   "200" "400")))))
    (unwind-protect
         (multiple-value-bind (pub sec) (zmtp:curve-keypair)
           (let* ((rep (sock :rep :curve-server t :curve-secretkey *server-secret*))
                  (ep (zmtp:bind rep "tcp://127.0.0.1:*"))
                  (good (start-peer "curve-client" ep 5 *server-public* *client-public* *client-secret*))
                  (bad (start-peer "curve-client" ep 1 *server-public* pub sec 1500)))
             (is-true (lisp-echo rep 5))
             (is-ok good)
             (is (uiop:string-prefix-p "FAIL" (finish-peer bad)))))
      (zmtp:context-term *ctx* :timeout 3000))))

;;; Custom metadata (:metadata, ZMQ_METADATA)

(defun lisp-metadata-to-libzmq (mechanism &rest client-options)
  "A Lisp REQ with X- properties talks to libzmq's REP, which checks them with
zmq_msg_gets.  libzmq without drafts cannot send its own, but still reads ours."
  (with-ctx ()
    (let* ((peer (start-peer "metadata-rep" "bind" 3 (string-downcase mechanism)
                             (if (eq mechanism :curve) *server-secret* "-")
                             "X-Foo=bar" "X-Trace-Id=abc.123+x" "Socket-Type=REQ"))
           (ep (peer-endpoint peer))
           (draft (find "DRAFT yes" (peer-lines peer) :test #'string=))
           (req (apply #'sock :req
                       :metadata '(("X-Foo" . "bar") ("X-Trace-Id" . "abc.123+x"))
                       client-options)))
      (zmtp:connect req ep)
      (is-true (lisp-req-check req 3))
      (when draft
        (is (string= "yes" (zmtp:message-property req "X-From-Libzmq"))))
      (is-ok peer))))

(test lisp-metadata-to-libzmq-null
  (lisp-metadata-to-libzmq :null))

(test lisp-metadata-to-libzmq-plain
  (lisp-metadata-to-libzmq :plain :plain-username "admin" :plain-password "secret"))

(test lisp-metadata-to-libzmq-curve
  (lisp-metadata-to-libzmq :curve :curve-serverkey *server-public*
                                  :curve-publickey *client-public* :curve-secretkey *client-secret*))

(test libzmq-accepts-lisp-server-metadata
  ;; libzmq as the client must take a READY carrying our X- properties.
  (with-ctx ()
    (let* ((rep (sock :rep :metadata '(("X-Server" . "lisp") ("X-Empty" . ""))))
           (ep (zmtp:bind rep "tcp://127.0.0.1:*"))
           (peer (start-peer "req-client" ep 5)))
      (is-true (lisp-echo rep 5))
      (is-ok peer))))

;;; Heartbeats

(test libzmq-heartbeats-answered
  ;; libzmq PINGs every 100 ms and drops the link after 400 ms without traffic;
  ;; zmtp must answer with PONGs while the application is idle.
  (with-ctx ()
    (let* ((peer (start-peer "heartbeat-pair" "bind" 1.5))
           (pair (sock :pair)))
      (zmtp:connect pair (peer-endpoint peer))
      (zmtp:send pair "hello")
      (is (string= "hello" (zmtp:recv-string pair)))
      (zmtp:send pair "after-idle")
      (is-ok peer))))

(test lisp-heartbeats-to-libzmq
  ;; zmtp sends PINGs; libzmq answers with PONGs, keeping our timeout satisfied.
  (with-ctx ()
    (let* ((peer (start-peer "rep-echo" "bind" 2))
           (req (sock :req :heartbeat-ivl 50 :heartbeat-timeout 300)))
      (zmtp:connect req (peer-endpoint peer))
      (is-true (lisp-req-check req 1))
      (sleep 1)
      (let ((pipe (first (zmtp::socket-pipes req))))
        (is-true (zmtp::pipe-connected pipe)))
      (is-true (lisp-req-check req 1))
      (is-ok peer))))

;;; ZMQ_PROBE_ROUTER and ZMQ_CONNECT_ROUTING_ID

(test lisp-probe-router-to-libzmq-router
  (with-ctx ()
    (let* ((peer (start-peer "router-expect-probe" "bind" "lisp-probe"))
           (dealer (sock :dealer :routing-id "lisp-probe" :probe-router t)))
      (zmtp:connect dealer (peer-endpoint peer))
      (is (string= "hi" (zmtp:recv-string dealer)))
      (is-ok peer))))

(test libzmq-probe-router-to-lisp-router
  (with-ctx ()
    (let* ((router (sock :router :routing-id "lisp-router"))
           (ep (zmtp:bind router "tcp://127.0.0.1:*"))
           (peer (start-peer "router-probing-client" ep)))
      (is (equalp (list (ostr "py-router") (ostr "")) (zmtp:recv-multipart router)))
      (zmtp:send-multipart router (list "py-router" "hello"))
      (is-ok peer))))

(test lisp-connect-routing-id-to-libzmq-router
  ;; Our ROUTER names the libzmq ROUTER "srv" and probes it; libzmq answers the probe.
  (with-ctx ()
    (let* ((peer (start-peer "router-expect-probe" "bind" "lisp-router"))
           (router (sock :router :routing-id "lisp-router" :probe-router t
                                 :connect-routing-id "srv")))
      (zmtp:connect router (peer-endpoint peer))
      (is (equalp (list (ostr "srv") (ostr "hi")) (zmtp:recv-multipart router)))
      (is-ok peer))))

(test libzmq-connect-routing-id-to-lisp-router
  (with-ctx ()
    (let* ((router (sock :router :routing-id "ignored"))
           (ep (zmtp:bind router "tcp://127.0.0.1:*"))
           (peer (start-peer "router-connect-rid" ep "lisp")))
      (let ((msg (zmtp:recv-multipart router)))
        (is (equalp (ostr "hello") (second msg)))
        (zmtp:send-multipart router (list (first msg) "back")))
      (is-ok peer))))

(test libzmq-probe-router-with-connect-routing-id
  ;; libzmq names us "named" and probes; our reply goes to its declared id.
  (with-ctx ()
    (let* ((router (sock :router :routing-id "lisp-router"))
           (ep (zmtp:bind router "tcp://127.0.0.1:*"))
           (peer (start-peer "router-probing-client" ep "named")))
      (is (equalp (list (ostr "py-router") (ostr "")) (zmtp:recv-multipart router)))
      (zmtp:send-multipart router (list "py-router" "hello"))
      (is-ok peer))))

;;; :hello-msg, :router-notify, :disconnect-msg

(test lisp-hello-msg-to-libzmq-router
  ;; Our DEALER's hello is the first message libzmq's ROUTER sees.
  (with-ctx ()
    (let* ((peer (start-peer "router-expect-hello" "bind" "lisp-dealer" "HELLO"))
           (dealer (sock :dealer :routing-id "lisp-dealer" :hello-msg "HELLO")))
      (zmtp:connect dealer (peer-endpoint peer))
      (is (string= "hi" (zmtp:recv-string dealer)))
      (is-ok peer))))

(test lisp-router-notify-and-disconnect-msg-with-libzmq-dealer
  (with-ctx ()
    (let* ((router (sock :router :router-notify '(:connect :disconnect) :disconnect-msg "BYE"))
           (ep (zmtp:bind router "tcp://127.0.0.1:*"))
           (peer (start-peer "dealer-send-and-leave" ep "py")))
      (is (equalp (list (ostr "py") (ostr "")) (zmtp:recv-multipart router)) "connect")
      (is (equalp (list (ostr "py") (ostr "x")) (zmtp:recv-multipart router)))
      (is (equalp (list (ostr "py") (ostr "")) (zmtp:recv-multipart router)) "disconnect")
      (is (equalp (list (ostr "py") (ostr "BYE")) (zmtp:recv-multipart router)))
      (is-ok peer))))

(test libzmq-hello-msg-to-lisp-router
  ;; Needs a libzmq built with the draft API (ZMQ_HELLO_MSG); skipped otherwise.
  (with-ctx ()
    (let* ((router (let ((r (sock :router))) (setf (zmtp:socket-option r :rcvtimeo) 3000) r))
           (ep (zmtp:bind router "tcp://127.0.0.1:*"))
           (peer (start-peer "dealer-hello" ep "py" "HELLO"))
           (msg (handler-case (zmtp:recv-multipart router) (zmtp:again () nil))))
      (cond (msg
             (is (equalp (list (ostr "py") (ostr "HELLO")) msg))
             (zmtp:send-multipart router (list "py" "hi"))
             (is-ok peer))
            (t
             (let ((status (finish-peer peer)))
               (if (search "SKIP" (format nil "~{~A~%~}" (peer-lines peer)))
                   (skip "libzmq has no draft API")
                   (fail "no hello from libzmq: ~A" status))))))))
