;;;; tests/options-socks.lisp -- :socks-proxy, :socks-username, :socks-password,
;;;; against a minimal SOCKS5 server (RFC 1928, RFC 1929) written here

(in-package #:zmtp-tests)

(def-suite :zmtp/options-socks :in :zmtp)
(in-suite :zmtp/options-socks)

;;; A minimal SOCKS5 server
;;;
;;; MODE is :accept (relay CONNECTs), :refuse (answer CONNECT with "connection
;;; refused") or :stall (accept the TCP connection, then never answer).  With
;;; CREDENTIALS, a (username . password) pair, only username/password
;;; authentication is accepted.  Each request is recorded in LOG as a plist.

(defclass socks-server ()
  ((raw :initarg :raw :reader socks-raw)
   (port :initarg :port :reader socks-port)
   (mode :initarg :mode :accessor socks-mode)
   (credentials :initarg :credentials :accessor socks-credentials)
   (stopping :initform nil :accessor socks-stopping)
   (lock :initform (sb-thread:make-mutex :name "socks test server") :reader socks-lock)
   (log :initform '() :accessor %socks-log)
   (accepted :initform 0 :accessor %socks-accepted)
   (sockets :initform '() :accessor socks-sockets)
   (threads :initform '() :accessor socks-threads)))

(defun socks-log (server)
  (sb-thread:with-mutex ((socks-lock server)) (reverse (%socks-log server))))

(defun socks-accepted (server)
  (sb-thread:with-mutex ((socks-lock server)) (%socks-accepted server)))

(defun socks-record (server &rest entry)
  (sb-thread:with-mutex ((socks-lock server)) (push entry (%socks-log server))))

(defun socks-spawn (server name fn)
  (let ((thread (sb-thread:make-thread (lambda () (ignore-errors (funcall fn))) :name name)))
    (sb-thread:with-mutex ((socks-lock server)) (push thread (socks-threads server)))
    thread))

(defun socks-track (server raw)
  (sb-thread:with-mutex ((socks-lock server)) (push raw (socks-sockets server)))
  raw)

(defun start-socks-server (&key (mode :accept) credentials)
  (let ((raw (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (setf (sb-bsd-sockets:sockopt-reuse-address raw) t)
    (sb-bsd-sockets:socket-bind raw #(127 0 0 1) 0)
    (sb-bsd-sockets:socket-listen raw 16)
    (setf (sb-bsd-sockets:non-blocking-mode raw) t)
    (let ((server (make-instance 'socks-server :raw raw :mode mode :credentials credentials
                                               :port (nth-value 1 (sb-bsd-sockets:socket-name raw)))))
      (socks-spawn server "socks accept" (lambda () (socks-accept-loop server)))
      server)))

(defun stop-socks-server (server)
  (setf (socks-stopping server) t)
  (dolist (raw (sb-thread:with-mutex ((socks-lock server)) (socks-sockets server)))
    (ignore-errors (sb-bsd-sockets:socket-close raw)))
  (dolist (thread (sb-thread:with-mutex ((socks-lock server)) (socks-threads server)))
    (sb-thread:join-thread thread :default nil :timeout 2)
    (when (sb-thread:thread-alive-p thread)
      (ignore-errors (sb-thread:terminate-thread thread))))
  (ignore-errors (sb-bsd-sockets:socket-close (socks-raw server))))

(defmacro with-socks-server ((var &rest args) &body body)
  `(let ((,var (start-socks-server ,@args)))
     (unwind-protect (progn ,@body) (stop-socks-server ,var))))

(defun socks-proxy-of (server)
  (format nil "127.0.0.1:~D" (socks-port server)))

(defun socks-accept-loop (server)
  (let ((fd (sb-bsd-sockets:socket-file-descriptor (socks-raw server))))
    (loop until (socks-stopping server)
          do (when (sb-sys:wait-until-fd-usable fd :input 0.1)
               (let ((client (ignore-errors (sb-bsd-sockets:socket-accept (socks-raw server)))))
                 (when client
                   (setf (sb-bsd-sockets:non-blocking-mode client) nil)
                   (socks-track server client)
                   (sb-thread:with-mutex ((socks-lock server)) (incf (%socks-accepted server)))
                   (socks-spawn server "socks client" (lambda () (socks-serve server client)))))))))

(defun socks-read (raw n)
  "Exactly N octets from RAW; signals on end of file."
  (let ((v (make-array n :element-type '(unsigned-byte 8)))
        (buf (make-array n :element-type '(unsigned-byte 8)))
        (got 0))
    (loop while (< got n)
          do (let ((k (nth-value 1 (sb-bsd-sockets:socket-receive raw buf (- n got)))))
               (when (or (null k) (zerop k)) (error "socks test server: eof"))
               (replace v buf :start1 got :end2 k)
               (incf got k)))
    v))

(defun socks-write (raw &rest octets)
  (let ((v (apply #'octs octets)))
    (sb-bsd-sockets:socket-send raw v (length v))))

(defun socks-write-vector (raw v)
  (sb-bsd-sockets:socket-send raw v (length v)))

(defun socks-serve (server client)
  (unwind-protect
       (let* ((greeting (socks-read client 2))
              (methods (coerce (socks-read client (aref greeting 1)) 'list))
              (credentials (socks-credentials server)))
         (assert (= 5 (aref greeting 0)))
         (cond ((eq (socks-mode server) :stall)
                (socks-record server :methods methods :stalled t)
                (loop until (socks-stopping server) do (sleep 0.05))
                (return-from socks-serve))
               (credentials
                (unless (member 2 methods)
                  (socks-record server :methods methods :auth :none-acceptable)
                  (socks-write client 5 #xff)
                  (return-from socks-serve))
                (socks-write client 5 2)
                (let* ((ver (aref (socks-read client 1) 0))
                       (username (zmtp::octets-to-string
                                  (socks-read client (aref (socks-read client 1) 0))))
                       (password (zmtp::octets-to-string
                                  (socks-read client (aref (socks-read client 1) 0))))
                       (ok (and (= ver 1)
                                (equal username (car credentials))
                                (equal password (cdr credentials)))))
                  (socks-record server :methods methods :username username :password password
                                       :auth (if ok :accepted :rejected))
                  (socks-write client 1 (if ok 0 1))
                  (unless ok (return-from socks-serve))))
               (t
                (unless (member 0 methods)
                  (socks-write client 5 #xff)
                  (return-from socks-serve))
                (socks-record server :methods methods :auth :none)
                (socks-write client 5 0)))
         (let* ((head (socks-read client 4))
                (atyp (aref head 3))
                (host (ecase atyp
                        (1 (format nil "~{~D~^.~}" (coerce (socks-read client 4) 'list)))
                        (4 (sb-bsd-sockets::unparse-inet6-address (socks-read client 16)))
                        (3 (zmtp::octets-to-string (socks-read client (aref (socks-read client 1) 0))))))
                (port-octets (socks-read client 2))
                (port (+ (* 256 (aref port-octets 0)) (aref port-octets 1))))
           (socks-record server :command (aref head 1) :atyp atyp :host host :port port)
           (when (eq (socks-mode server) :refuse)
             (socks-write client 5 5 0 1 0 0 0 0 0 0)
             (return-from socks-serve))
           (let ((target (socks-connect-target host port)))
             (unless target
               (socks-write client 5 4 0 1 0 0 0 0 0 0)
               (return-from socks-serve))
             (socks-track server target)
             ;; Reply with a domain-name bound address, to exercise ATYP 3 parsing.
             (socks-write-vector client (zmtp::concat-octets (octs 5 0 0 3 5) (str "relay") (octs 0 1)))
             (let ((back (socks-spawn server "socks relay"
                                      (lambda () (socks-relay target client)))))
               (socks-relay client target)
               (sb-thread:join-thread back :default nil :timeout 2)))))
    (ignore-errors (sb-bsd-sockets:socket-close client))))

(defun socks-connect-target (host port)
  (dolist (candidate (ignore-errors (zmtp::resolve-addresses host)))
    (let* ((address (car candidate))
           (raw (make-instance (if (= (length address) 16)
                                   'sb-bsd-sockets:inet6-socket
                                   'sb-bsd-sockets:inet-socket)
                               :type :stream :protocol :tcp)))
      (if (ignore-errors (sb-bsd-sockets:socket-connect raw address port) t)
          (return raw)
          (ignore-errors (sb-bsd-sockets:socket-close raw))))))

(defun socks-relay (from to)
  (let ((buf (make-array 4096 :element-type '(unsigned-byte 8))))
    (unwind-protect
         (loop (let ((n (nth-value 1 (sb-bsd-sockets:socket-receive from buf 4096))))
                 (when (or (null n) (zerop n)) (return))
                 (let ((sent 0))
                   (loop while (< sent n)
                         do (incf sent (sb-bsd-sockets:socket-send to (subseq buf sent n) (- n sent)))))))
      (ignore-errors (sb-bsd-sockets:socket-shutdown to :direction :output)))))

;;; Helpers

(defun endpoint-port-string (ep)
  (subseq ep (1+ (position #\: ep :from-end t))))

(defun req-rep-round-trip (req rep &optional (text "through the proxy"))
  (send req text)
  (and (string= text (recv-string rep))
       (progn (send rep "ack") (string= "ack" (recv-string req)))))

(defun nothing-arrives (s)
  (settle)
  (handler-case (progn (recv s :dontwait t) nil)
    (zmtp:again () t)))

;;; Tests

(defun socks-pending-events (mon)
  "The events already queued on MON, as (event value endpoint) lists."
  (loop for e = (handler-case (multiple-value-list (zmtp:recv-event mon :dontwait t))
                  (zmtp:again () nil))
        while e collect e))

(test socks-connect-request-encoding
  (is (equalp (octs 5 1 0 1 127 0 0 1 #x15 #xb3) (zmtp::socks-connect-request "127.0.0.1" 5555)))
  (is (equalp (zmtp::concat-octets (octs 5 1 0 3 9) (str "localhost") (octs 0 80))
              (zmtp::socks-connect-request "localhost" 80)))
  (is (equalp (zmtp::concat-octets (octs 5 1 0 4) (zmtp::make-octets 15) (octs 1 0 1))
              (zmtp::socks-connect-request "::1" 1)))
  (is (equalp (zmtp::concat-octets (octs 5 1 0 4 #xfe #x80) (zmtp::make-octets 13) (octs 1 0 1))
              (zmtp::socks-connect-request "fe80::1%lo0" 1))
      "an IPv6 scope is not sent")
  (signals zmtp:host-unreachable
    (zmtp::socks-connect-request (make-string 256 :initial-element #\a) 1)))

(test socks-option-defaults-and-validation
  (with-ctx ()
    (let ((s (sock :req)))
      (is (null (socket-option s :socks-proxy)))
      (is (null (socket-option s :socks-username)))
      (is (null (socket-option s :socks-password)))
      (dolist (bad '("no-port" "127.0.0.1:*" ":1080" "127.0.0.1:0" "[::1:1080"))
        (setf (socket-option s :socks-proxy) bad)
        (signals zmtp:invalid-argument (connect s "tcp://127.0.0.1:5555")))
      (setf (socket-option s :socks-proxy) "127.0.0.1:1080"
            (socket-option s :socks-username) (make-string 256 :initial-element #\u))
      (signals zmtp:invalid-argument (connect s "tcp://127.0.0.1:5555"))
      ;; The empty string means no proxy, as in libzmq.
      (setf (socket-option s :socks-proxy) "")
      (connect s "tcp://127.0.0.1:5555"))))

(test socks-req-rep-by-name-and-by-ip
  (with-socks-server (proxy)
    (with-ctx ()
      (let* ((rep (sock :rep)) (port (endpoint-port-string (bind-fresh rep :tcp)))
             (by-name (sock :req :socks-proxy (socks-proxy-of proxy)))
             (by-ip (sock :req :socks-proxy (socks-proxy-of proxy))))
        (connect by-name (format nil "tcp://localhost:~A" port))
        (is (req-rep-round-trip by-name rep "by name"))
        (connect by-ip (format nil "tcp://127.0.0.1:~A" port))
        (is (req-rep-round-trip by-ip rep "by ip"))
        (let ((requests (remove nil (socks-log proxy) :key (lambda (e) (getf e :command)))))
          (is (equal (list (list :command 1 :atyp 3 :host "localhost" :port (parse-integer port))
                           (list :command 1 :atyp 1 :host "127.0.0.1" :port (parse-integer port)))
                     requests)))
        (is (every (lambda (e) (equal '(0) (getf e :methods)))
                   (remove nil (socks-log proxy) :key (lambda (e) (getf e :auth))))
            "no username: only \"no authentication\" is offered")))))

(test socks-ipv6-literal-target
  (if (not (ipv6-loopback-p))
      (skip "No IPv6 loopback on this machine")
      (with-socks-server (proxy)
        (with-ctx ()
          (let* ((pull (sock :pull :ipv6 t))
                 (port (endpoint-port-string (bind pull "tcp://[::1]:*")))
                 (push (sock :push :socks-proxy (socks-proxy-of proxy))))
            (connect push (format nil "tcp://[::1]:~A" port))
            (send push "v6 via socks")
            (is (string= "v6 via socks" (recv-string pull)))
            (is (find-if (lambda (e) (and (eql 4 (getf e :atyp)) (equal "::1" (getf e :host))))
                         (socks-log proxy))))))))

(test socks-username-password-accepted
  (with-socks-server (proxy :credentials '("alice" . "s3cret"))
    (with-ctx ()
      (let* ((rep (sock :rep)) (port (endpoint-port-string (bind-fresh rep :tcp)))
             (req (sock :req :socks-proxy (socks-proxy-of proxy)
                             :socks-username "alice" :socks-password "s3cret")))
        (connect req (format nil "tcp://127.0.0.1:~A" port))
        (is (req-rep-round-trip req rep))
        (let ((auth (find :accepted (socks-log proxy) :key (lambda (e) (getf e :auth)))))
          (is (equal '(0 2) (getf auth :methods)) "both no-auth and username/password offered")
          (is (equal "alice" (getf auth :username))))))))

(test socks-username-password-rejected-then-fixed
  (with-socks-server (proxy :credentials '("alice" . "right"))
    (with-ctx ()
      (let* ((rep (sock :rep)) (port (endpoint-port-string (bind-fresh rep :tcp)))
             (ep (format nil "tcp://127.0.0.1:~A" port))
             (req (sock :req :reconnect-ivl 50 :socks-proxy (socks-proxy-of proxy)
                             :socks-username "alice" :socks-password "wrong"))
             (mon (monitored req)))
        (connect req ep)
        (send req "hello")
        (is (equal (list :connect-retried 50 ep) (car (last (events-until mon :connect-retried)))))
        (is (nothing-arrives rep))
        (is (wait-until (lambda () (>= (count :rejected (socks-log proxy) :key (lambda (e) (getf e :auth)))
                                       2)))
            "the session keeps retrying")
        (is (null (find :connected (socks-pending-events mon) :key #'first))
            "a failed SOCKS handshake is not a connection")
        ;; Fix the server side: the next retry gets through.
        (setf (socks-credentials proxy) '("alice" . "wrong"))
        (is (string= "hello" (recv-string rep)))))))

(test socks-auth-required-but-no-username
  (with-socks-server (proxy :credentials '("alice" . "pw"))
    (with-ctx ()
      (let* ((rep (sock :rep)) (port (endpoint-port-string (bind-fresh rep :tcp)))
             (req (sock :req :reconnect-ivl 50 :socks-proxy (socks-proxy-of proxy))))
        (connect req (format nil "tcp://127.0.0.1:~A" port))
        (send req "hello")
        (is (wait-until (lambda () (>= (count :none-acceptable (socks-log proxy)
                                              :key (lambda (e) (getf e :auth)))
                                       2))))
        (is (nothing-arrives rep))
        (setf (socket-option req :socks-username) "alice"
              (socket-option req :socks-password) "pw")
        (is (string= "hello" (recv-string rep)) "options are read again on each retry")))))

(test socks-refused-connect-retries
  (with-socks-server (proxy :mode :refuse)
    (with-ctx ()
      (let* ((rep (sock :rep)) (port (endpoint-port-string (bind-fresh rep :tcp)))
             (ep (format nil "tcp://localhost:~A" port))
             (req (sock :req :reconnect-ivl 50 :socks-proxy (socks-proxy-of proxy)))
             (mon (monitored req)))
        (connect req ep)
        (send req "eventually")
        (is (equal (list :connect-retried 50 ep) (car (last (events-until mon :connect-retried)))))
        (is (nothing-arrives rep))
        (is (wait-until (lambda () (>= (count 1 (socks-log proxy) :key (lambda (e) (getf e :command))) 2))))
        (setf (socks-mode proxy) :accept)
        (is (string= "eventually" (recv-string rep)))))))

(test socks-proxy-down-retries
  (let ((port (with-socks-server (proxy) (socks-port proxy)))) ; a port nobody listens on now
    (with-ctx ()
      (let* ((req (sock :req :reconnect-ivl 50 :socks-proxy (format nil "127.0.0.1:~D" port)))
             (mon (monitored req)))
        (connect req "tcp://127.0.0.1:1")
        (is (eq :connect-retried (first (car (last (events-until mon :connect-retried))))))))))

(test socks-stalled-proxy-times-out
  (with-socks-server (proxy :mode :stall)
    (with-ctx ()
      (let ((req (sock :req :reconnect-ivl 50 :handshake-ivl 200
                            :socks-proxy (socks-proxy-of proxy))))
        (connect req "tcp://127.0.0.1:1")
        (is (wait-until (lambda () (>= (socks-accepted proxy) 2)))
            "the handshake gives up after :handshake-ivl and the session reconnects")))))

(test socks-close-mid-handshake
  (with-socks-server (proxy :mode :stall)
    (let ((start (zmtp::now-ms)))
      (with-ctx ()
        (let ((req (sock :req :socks-proxy (socks-proxy-of proxy))))
          (connect req "tcp://127.0.0.1:1")
          (is (wait-until (lambda () (socks-log proxy))))
          (setf start (zmtp::now-ms))
          (close req)))
      (is (< (- (zmtp::now-ms) start) 2000) "close and context-term do not wait on the proxy")))
  (with-socks-server (proxy :mode :stall)
    (let ((ctx (make-context)) (start nil))
      (let ((req (make-socket ctx :req :linger 0 :socks-proxy (socks-proxy-of proxy))))
        (connect req "tcp://127.0.0.1:1")
        (is (wait-until (lambda () (socks-log proxy))))
        (setf start (zmtp::now-ms))
        (context-term ctx :timeout 3000)
        (is (< (- (zmtp::now-ms) start) 2000) "context-term with the socket still open")))))

(test socks-bind-unaffected
  (with-ctx ()
    (let* ((rep (sock :rep :socks-proxy "127.0.0.1:1"))
           (req (sock :req)))
      (connect req (bind-fresh rep :tcp))
      (is (req-rep-round-trip req rep "direct")))))
