;;;; tests/options-routing.lisp -- :probe-router, :connect-routing-id and
;;;; :zap-enforce-domain

(in-package #:zmtp-tests)

(def-suite :zmtp/options-routing :in :zmtp)
(in-suite :zmtp/options-routing)

(defun send-when-routable (router id data &key (timeout 10000))
  "Send [ID, DATA] on ROUTER once ID is routable.  Returns T on success."
  (when (wait-until (lambda ()
                      (zmtp::with-socket-lock (router)
                        (zmtp::find-routable-pipe router (str id))))
                    :timeout timeout)
    (send-multipart router (list id data))))

(defun endpoint-port (endpoint)
  (parse-integer endpoint :start (1+ (position #\: endpoint :from-end t))))

;;; ZMQ_PROBE_ROUTER

(test probe-router-dealer-announces-itself
  (do-transports (tr)
    (let* ((router (sock :router)) (ep (bind-fresh router tr))
           (dealer (sock :dealer :routing-id "d1" :probe-router t)))
      (connect dealer ep)
      ;; Nothing sent by the application, yet the ROUTER hears from the peer.
      (is (equalp (list (str "d1") (str "")) (recv-multipart router)) "~A: probe" tr)
      (send-multipart router (list "d1" "hello"))
      (is (string= "hello" (recv-string dealer)) "~A" tr))))

(test probe-router-req-sends-a-bare-empty-message
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :tcp))
           (req (sock :req :routing-id "r1" :probe-router t)))
      (connect req ep)
      (is (equalp (list (str "r1") (str "")) (recv-multipart router)) "no REQ envelope on the probe")
      (send req "q")
      (is (equalp (list (str "r1") (str "") (str "q")) (recv-multipart router))))))

(test probe-router-router-to-router
  ;; Both directions: the connecting ROUTER probes the bound one and vice versa.
  (dolist (tr '(:inproc :tcp))
    (with-ctx ()
      (let* ((server (sock :router :routing-id "server" :probe-router t))
             (ep (bind-fresh server tr))
             (client (sock :router :routing-id "client" :probe-router t)))
        (connect client ep)
        (is (equalp (list (str "client") (str "")) (recv-multipart server)) "~A: client's probe" tr)
        (is (equalp (list (str "server") (str "")) (recv-multipart client)) "~A: server's probe" tr)
        (send-multipart server (list "client" "ping"))
        (is (equalp (list (str "server") (str "ping")) (recv-multipart client)))
        (send-multipart client (list "server" "pong"))
        (is (equalp (list (str "client") (str "pong")) (recv-multipart server)))))))

(test probe-router-off-by-default-and-not-for-stream
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :tcp))
           (dealer (sock :dealer :routing-id "quiet")))
      (connect dealer ep)
      (signals zmtp:again (progn (sleep 0.3) (recv router :dontwait t)))))
  ;; On a STREAM socket an empty message would close the connection: no probe.
  (with-ctx ()
    (let* ((server (sock :stream)) (ep (bind-fresh server :tcp))
           (client (sock :stream :probe-router t)))
      (connect client ep)
      (destructuring-bind (cid empty) (recv-multipart client)
        (is (zerop (length empty)))
        (destructuring-bind (sid empty) (recv-multipart server)
          (is (zerop (length empty)))
          (sleep 0.3)
          (send-multipart client (list cid "data"))
          (is (equalp (str "data") (recv-stream-data server sid 4))))))))

(test probe-router-again-after-reconnect
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :tcp))
           (port (endpoint-port ep))
           (dealer (sock :dealer :routing-id "d" :probe-router t :reconnect-ivl 50)))
      (connect dealer ep)
      (is (equalp (list (str "d") (str "")) (recv-multipart router)))
      (close router)
      (let ((router2 (sock :router)))
        ;; The port may take a moment to be free again.
        (is (wait-until (lambda () (ignore-errors (bind router2 (format nil "tcp://127.0.0.1:~D" port))))
                        :timeout 5000))
        (is (equalp (list (str "d") (str "")) (recv-multipart router2))
            "the new ROUTER learns the id from a fresh probe")))))

;;; ZMQ_CONNECT_ROUTING_ID

(test connect-routing-id-names-the-peer
  (dolist (tr '(:inproc :ipc :tcp))
    (with-ctx ()
      (let* ((server (sock :router :routing-id "declared")) (ep (bind-fresh server tr))
             (client (sock :router :router-mandatory t)))
        (setf (socket-option client :connect-routing-id) "chosen")
        (is (equalp (str "chosen") (socket-option client :connect-routing-id)))
        (connect client ep)
        (is (null (socket-option client :connect-routing-id)) "~A: used up by one connect" tr)
        (is (send-when-routable client "chosen" "hi") "~A: routed by the chosen id" tr)
        (destructuring-bind (id data) (recv-multipart server)
          (is (= 5 (length id)) "~A: the server sees a generated id for us" tr)
          (is (equalp (str "hi") data))
          (send-multipart server (list id "back"))
          (is (equalp (list (str "chosen") (str "back")) (recv-multipart client))
              "~A: the peer's declared Identity is overridden" tr))
        (signals zmtp:host-unreachable (send-multipart client (list "declared" "x")))))))

(test connect-routing-id-applies-to-one-connect
  (with-ctx ()
    (let* ((a (sock :dealer :routing-id "da")) (ep-a (bind-fresh a :tcp))
           (b (sock :dealer :routing-id "db")) (ep-b (bind-fresh b :tcp))
           (router (sock :router :router-mandatory t :connect-routing-id "first")))
      (connect router ep-a)
      (connect router ep-b)
      (is (send-when-routable router "first" "to-a"))
      (is (string= "to-a" (recv-string a)))
      ;; The second connection uses the peer's own Identity.
      (is (send-when-routable router "db" "to-b"))
      (is (string= "to-b" (recv-string b))))))

(test connect-routing-id-in-use-is-an-error
  (with-ctx ()
    (let* ((a (sock :dealer)) (ep-a (bind-fresh a :inproc))
           (b (sock :dealer)) (ep-b (bind-fresh b :tcp))
           (router (sock :router :connect-routing-id "dup")))
      (connect router ep-a)
      (setf (socket-option router :connect-routing-id) "dup")
      (signals zmtp:invalid-argument (connect router ep-b))
      (is (equalp (str "dup") (socket-option router :connect-routing-id))
          "a refused connect leaves the option set")
      (setf (socket-option router :connect-routing-id) "other")
      (connect router ep-b)
      (is (null (socket-option router :connect-routing-id)))))
  (with-ctx ()
    ;; An id that a bound-side peer already declared is taken too.
    (let* ((router (sock :router)) (ep (bind-fresh router :inproc))
           (peer (sock :dealer :routing-id "taken"))
           (other (sock :dealer)) (ep-other (bind-fresh other :inproc)))
      (connect peer ep)
      (send peer "x")
      (recv-multipart router)
      (setf (socket-option router :connect-routing-id) "taken")
      (signals zmtp:invalid-argument (connect router ep-other))))
  (with-ctx ()
    (let ((router (sock :router)))
      (signals zmtp:invalid-argument
        (setf (socket-option router :connect-routing-id) (make-string 256 :initial-element #\a)))
      (setf (socket-option router :connect-routing-id) "")
      (is (null (socket-option router :connect-routing-id)) "\"\" clears it"))))

(test connect-routing-id-survives-reconnect
  (with-ctx ()
    (let* ((d1 (sock :dealer :routing-id "one")) (ep (bind-fresh d1 :tcp))
           (port (endpoint-port ep))
           (router (sock :router :router-mandatory t :connect-routing-id "peer" :reconnect-ivl 50)))
      (connect router ep)
      (is (send-when-routable router "peer" "m1"))
      (is (string= "m1" (recv-string d1)))
      (close d1)
      (is (wait-until (lambda ()
                        (notany #'zmtp::pipe-connected (zmtp::socket-pipes router)))
                      :timeout 5000))
      (let ((d2 (sock :dealer :routing-id "two")))
        (is (wait-until (lambda () (ignore-errors (bind d2 (format nil "tcp://127.0.0.1:~D" port))))
                        :timeout 5000))
        (is (send-when-routable router "peer" "m2") "same id after the reconnect")
        (is (string= "m2" (recv-string d2)))
        (signals zmtp:host-unreachable (send-multipart router (list "two" "x")))))))

(test connect-routing-id-on-stream
  (with-ctx ()
    (let* ((server (sock :stream)) (ep (bind-fresh server :tcp))
           (client (sock :stream :connect-routing-id "raw-peer")))
      (connect client ep)
      (is (equalp (list (str "raw-peer") (str "")) (recv-multipart client))
          "the connection is announced with the chosen id")
      (send-multipart client (list "raw-peer" "bytes"))
      (destructuring-bind (id empty) (recv-multipart server)
        (declare (ignore empty))
        (is (equalp (str "bytes") (recv-stream-data server id 5)))))))

(test connect-routing-id-with-probe-router
  ;; The usual libzmq ROUTER-to-ROUTER setup: each side can address the other
  ;; at once, by a name the connecting side chose.
  (with-ctx ()
    (let* ((server (sock :router :routing-id "server")) (ep (bind-fresh server :tcp))
           (client (sock :router :routing-id "client" :probe-router t
                                 :connect-routing-id "srv")))
      (connect client ep)
      (is (equalp (list (str "client") (str "")) (recv-multipart server)))
      (send-multipart server (list "client" "hello"))
      (is (equalp (list (str "srv") (str "hello")) (recv-multipart client))))))

;;; ZMQ_ZAP_ENFORCE_DOMAIN

(defun null-delivers-p (ctx &rest server-options)
  "Whether a PUSH reaches a PULL that has SERVER-OPTIONS, with NULL security."
  (let ((*ctx* ctx))
    (let* ((pull (apply #'sock :pull server-options)) (ep (bind-fresh pull :tcp))
           (push (sock :push)))
      (connect push ep)
      (send push "m")
      (handler-case (progn (setf (socket-option pull :rcvtimeo) 1000)
                           (string= "m" (recv-string pull)))
        (zmtp:again () nil)))))

(test zap-enforce-domain-null
  (with-ctx ()
    (is (null-delivers-p *ctx* :zap-domain "d")
        "no handler, not enforced: accepted (the default)")
    (is (not (null-delivers-p *ctx* :zap-domain "d" :zap-enforce-domain t))
        "no handler, enforced: refused")
    (is (null-delivers-p *ctx* :zap-enforce-domain t)
        "no domain: NULL does not use ZAP, enforced or not"))
  (let ((ctx (make-context :zap-handler (lambda (req) (declare (ignore req)) "200"))))
    (unwind-protect
         (is (null-delivers-p ctx :zap-domain "d" :zap-enforce-domain t)
             "a handler that accepts")
      (context-term ctx :timeout 3000)))
  ;; Over inproc://zeromq.zap.01 as well.
  (let* ((ctx (make-context)) (requests (list '())))
    (unwind-protect
         (progn
           (run-zap-handler ctx requests)
           (is (not (null-delivers-p ctx :zap-domain "d" :zap-enforce-domain t))
               "the handler there refuses NULL")
           (is (string= "NULL" (zmtp::octets-to-string (sixth (first (car requests)))))))
      (context-term ctx :timeout 3000))))

(test zap-enforce-domain-reports-handshake-failure
  (with-ctx ()
    (let* ((pull (sock :pull :zap-domain "d" :zap-enforce-domain t))
           (mon (monitored pull))
           (ep (bind-fresh pull :tcp))
           (push (sock :push)))
      (connect push ep)
      (let ((events (events-until mon :handshake-failed-no-detail)))
        (is (eq :handshake-failed-no-detail (first (car (last events)))))))))

(test zap-enforce-domain-plain
  (flet ((delivers (&rest options)
           (let* ((pull (apply #'sock :pull :plain-server t options))
                  (ep (bind-fresh pull :tcp))
                  (push (sock :push :plain-username "u" :plain-password "p")))
             (connect push ep)
             (send push "m")
             (setf (socket-option pull :rcvtimeo) 1000)
             (handler-case (string= "m" (recv-string pull))
               (zmtp:again () nil)))))
    (with-ctx ()
      (is (delivers :zap-domain "d"))
      (is (not (delivers :zap-domain "d" :zap-enforce-domain t)))
      ;; As in libzmq, PLAIN and CURVE always need a handler under enforcement.
      (is (not (delivers :zap-enforce-domain t)) "no domain: PLAIN still enforced"))))

;;; Old libzmq option names: :identity, :ipv4only, :router-raw, :affinity

(test old-option-identity-is-routing-id
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :tcp))
           (dealer (sock :dealer :identity "old-name")))
      (is (equalp (str "old-name") (socket-option dealer :routing-id)))
      (is (equalp (str "old-name") (socket-option dealer :identity)))
      (connect dealer ep)
      (send dealer "hi")
      (is (equalp (list (str "old-name") (str "hi")) (recv-multipart router))))))

(test old-option-ipv4only-is-not-ipv6
  (with-ctx ()
    (let ((s (sock :dealer)))
      (is (eq t (socket-option s :ipv4only)) "default: IPv4 only")
      (setf (socket-option s :ipv4only) nil)
      (is (eq t (socket-option s :ipv6)))
      (is (null (socket-option s :ipv4only)))
      (setf (socket-option s :ipv6) nil)
      (is (eq t (socket-option s :ipv4only))))))

(test old-option-affinity-is-stored
  (with-ctx ()
    (let ((s (sock :dealer)))
      (is (= 0 (socket-option s :affinity)))
      (setf (socket-option s :affinity) 3)
      (is (= 3 (socket-option s :affinity)))
      (signals zmtp:invalid-argument (setf (socket-option s :affinity) -1))
      (signals zmtp:invalid-argument (setf (socket-option s :affinity) "x")))))

(test old-option-router-raw-makes-a-stream-socket
  (with-ctx ()
    (let* ((server (sock :router :router-raw t)) (ep (bind-fresh server :tcp)))
      (is (eq :stream (socket-option server :type)))
      (signals zmtp:invalid-argument (socket-option server :router-raw))
      (let ((client (raw-tcp-client ep)))
        (unwind-protect
             (progn
               (write-sequence (str "ping") client)
               (finish-output client)
               ;; No connect notification first, unlike a STREAM socket.
               (destructuring-bind (id data) (recv-multipart server)
                 (is (equalp (str "ping") data))
                 (send-multipart server (list id "pong"))
                 (send-multipart server (list id ""))
                 (is (equalp (str "pong") (read-all-octets client)))))
          (close-raw-stream client))))))

(test old-option-router-raw-refusals
  (with-ctx ()
    (signals zmtp:invalid-argument (sock :dealer :router-raw t))
    (let ((router (sock :router)))
      (bind-fresh router :tcp)
      (signals zmtp:invalid-argument (setf (socket-option router :router-raw) t))
      (is (eq :router (socket-option router :type))))
    (let ((router (sock :router)))
      (setf (socket-option router :router-raw) nil)
      (is (eq :router (socket-option router :type)) "NIL leaves it a ROUTER"))))
