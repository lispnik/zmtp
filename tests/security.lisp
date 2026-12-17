;;;; tests/security.lisp -- ZAP status handling, handshake strictness, key wiping

(in-package #:zmtp-tests)

(def-suite :zmtp/security :in :zmtp)
(in-suite :zmtp/security)

;;; ZAP replies, as libzmq 4.3.5 handles them

(defun plain-zap-outcome (handler)
  "Run a PLAIN server's HELLO through HANDLER.  Returns the condition signalled, or :ok."
  (let ((client (mech :dealer :plain-username "u" :plain-password "p"))
        (server (zmtp::make-mechanism (options-fn :plain-server t) :socket-type :router
                                      :zap-handler handler)))
    (handler-case (progn (zmtp::mechanism-process server (first (zmtp::mechanism-start client)))
                         :ok)
      (error (e) e))))

(defun error-reason (body)
  (multiple-value-bind (name data) (zmtp::parse-command body)
    (is (string= "ERROR" name))
    (zmtp::octets-ascii data :start 1 :end (1+ (aref data 0)))))

(defun check-auth-failure (outcome status &key (error-sent t))
  (is (typep outcome 'zmtp:handshake-error) "~S" outcome)
  (when (typep outcome 'zmtp:handshake-error)
    (is-true (zmtp::handshake-error-auth outcome))
    (is (= status (zmtp::handshake-error-value outcome)))
    (if error-sent
        (is (string= (format nil "~D" status) (error-reason (zmtp::handshake-error-reply outcome))))
        (is (null (zmtp::handshake-error-reply outcome))))))

(test zap-status-codes
  (check-auth-failure (plain-zap-outcome (constantly "300")) 300 :error-sent nil)
  (check-auth-failure (plain-zap-outcome (constantly 300)) 300 :error-sent nil)
  (check-auth-failure (plain-zap-outcome (constantly "400")) 400)
  (check-auth-failure (plain-zap-outcome (constantly 500)) 500)
  (check-auth-failure (plain-zap-outcome (constantly (str "400"))) 400)
  (is (eq :ok (plain-zap-outcome (constantly 200))))
  (is (eq :ok (plain-zap-outcome (constantly (str "200"))))))

(test zap-invalid-status-is-a-protocol-error
  ;; libzmq: ZMQ_PROTOCOL_ERROR_ZAP_INVALID_STATUS_CODE, no ERROR command.
  (dolist (status (list "201" 404 "abc" "2é0" (octs 255 0 0) nil :ok "" "2000"))
    (let ((outcome (plain-zap-outcome (constantly status))))
      (is (typep outcome 'zmtp:handshake-error) "~S gave ~S" status outcome)
      (when (typep outcome 'zmtp:handshake-error)
        (is-false (zmtp::handshake-error-auth outcome))
        (is (null (zmtp::handshake-error-reply outcome)))
        (is (= #x20000004 (zmtp::handshake-error-value outcome)))))))

(test zap-handler-error-is-a-500
  (check-auth-failure (plain-zap-outcome (lambda (req) (declare (ignore req)) (error "boom"))) 500)
  (check-auth-failure (plain-zap-outcome (lambda (req) (declare (ignore req)) (values "200" 42))) 500))

(test zap-user-id-with-bad-utf-8
  (let ((client (mech :dealer :plain-username "u" :plain-password "p"))
        (server (zmtp::make-mechanism (options-fn :plain-server t) :socket-type :router
                                      :zap-handler (lambda (req) (declare (ignore req))
                                                     (values "200" (octs 97 255 98))))))
    (run-handshake client server)
    (is (string= "a?b" (zmtp::mechanism-user-id server)))))

(test error-command-takes-any-reason
  (is (string= "500" (error-reason (zmtp::error-command "500"))))
  (is (= 256 (length (nth-value 1 (zmtp::parse-command
                                   (zmtp::error-command (make-string 300 :initial-element #\x)))))))
  (finishes (zmtp::error-command "é")))

(defun zap-replier (ctx reply-fn)
  "Serve ZAP on inproc://zeromq.zap.01 with a ROUTER-less REP whose reply frames come
from (funcall REPLY-FN request-frames)."
  (let ((rep (make-socket ctx :rep :linger 0)))
    (bind rep "inproc://zeromq.zap.01")
    (bt2:make-thread
     (lambda ()
       (handler-case
           (loop (send-multipart rep (funcall reply-fn (recv-multipart rep))))
         (zmtp:zmtp-error () nil)))
     :name "zap replier")))

(defun inproc-zap-events (reply-fn)
  "Connect a PLAIN client to a PLAIN server whose ZAP handler answers with REPLY-FN.
Returns (values server-events client-events), each a list of event keywords."
  (let ((*ctx* (make-context)))
    (unwind-protect
         (progn
           (zap-replier *ctx* reply-fn)
           (let* ((server (sock :pull :plain-server t))
                  (client (sock :push :plain-username "u" :plain-password "p" :reconnect-ivl -1))
                  (smon (monitored server)) (cmon (monitored client)))
             (connect client (bind-fresh server :tcp))
             (values (mapcar #'first (events-until smon :handshake-failed-auth :limit 8))
                     (mapcar #'first (events-until cmon :disconnected :limit 8)))))
      (context-term *ctx* :timeout 3000))))

(defun zap-reply (status &key (version "1.0") (user-id ""))
  (lambda (frames)
    (list version (second frames) status "text" user-id "")))

(test zap-inproc-300-closes-without-error
  (multiple-value-bind (server client) (inproc-zap-events (zap-reply "300"))
    (is (member :handshake-failed-auth server))
    (is (member :disconnected client))
    (is (not (member :handshake-failed-auth client)) "no ERROR for 300: ~S" client)))

(test zap-inproc-400-sends-error
  (multiple-value-bind (server client) (inproc-zap-events (zap-reply "400"))
    (is (member :handshake-failed-auth server))
    (is (member :handshake-failed-auth client))))

(test zap-inproc-malformed-reply-is-a-500
  ;; A version frame that is not UTF-8 used to escape as a babel decoding error.
  (multiple-value-bind (server client) (inproc-zap-events (zap-reply "200" :version (octs 255 254)))
    (is (member :handshake-failed-auth server))
    (is (member :handshake-failed-auth client))))

;;; Secret key material is zeroed once used, on failure, and by MECHANISM-WIPE

(defun zeroed-p (v) (and v (every #'zerop v)))

(test curve-handshake-wipes-transient-secrets
  (multiple-value-bind (client server) (curve-pair)
    (let* ((hello (first (zmtp::mechanism-start client)))
           (client-cn (slot-value client 'zmtp::cn-secret))
           (hello-key (slot-value client 'zmtp::hello-key))
           (client-sk (slot-value client 'zmtp::secret-key))
           (welcome (first (zmtp::mechanism-process server hello)))
           (server-cn (slot-value server 'zmtp::cn-secret))
           (cookie-key (slot-value server 'zmtp::cookie-key)))
      (is (not (zeroed-p client-cn)))
      (is (not (zeroed-p cookie-key)))
      (is (null (slot-value server 'zmtp::secret-key)) "server long-term key dropped after WELCOME")
      (let ((initiate (first (zmtp::mechanism-process client welcome))))
        (is (zeroed-p client-cn))
        (is (zeroed-p hello-key))
        (is (zeroed-p client-sk))
        (is (null (slot-value client 'zmtp::cn-secret)))
        (is (null (slot-value client 'zmtp::secret-key)))
        (let ((ready (first (zmtp::mechanism-process server initiate))))
          (is (zeroed-p server-cn))
          (is (zeroed-p cookie-key))
          (is (null (slot-value server 'zmtp::cookie-key)))
          (zmtp::mechanism-process client ready)))
      ;; Messages still flow; then MECHANISM-WIPE zeroes the session keys.
      (is (equalp (str "hi") (round-trip client server (str "hi"))))
      (let ((precoms (list (slot-value client 'zmtp::precom) (slot-value server 'zmtp::precom))))
        (zmtp::mechanism-wipe client)
        (zmtp::mechanism-wipe server)
        (zmtp::mechanism-wipe server)
        (is (every #'zeroed-p precoms))
        (is (null (slot-value server 'zmtp::precom)))))))

(test curve-failed-handshake-wipes-secrets
  (multiple-value-bind (pub sec) (curve-keypair)
    (declare (ignore sec))
    (multiple-value-bind (client server) (curve-pair :server-key pub)
      (let* ((hello (first (zmtp::mechanism-start client)))
             (cn (slot-value client 'zmtp::cn-secret))
             (sk (slot-value client 'zmtp::secret-key)))
        (signals zmtp:handshake-error (zmtp::mechanism-process server hello))
        (is (null (slot-value server 'zmtp::secret-key)))
        ;; The client fails on a WELCOME it cannot open.
        (signals zmtp:handshake-error
          (zmtp::mechanism-process client (zmtp::make-command "WELCOME" (zmtp::make-octets 160))))
        (is (zeroed-p cn))
        (is (zeroed-p sk))
        (is (null (slot-value client 'zmtp::hello-key)))))))

(test mechanism-wipe-spares-the-callers-keys
  (let* ((secret (z85-decode *server-secret*))
         (copy (copy-seq secret))
         (server (zmtp::make-mechanism (options-fn :curve-server t :curve-secretkey secret)
                                       :socket-type :router))
         (client (mech :dealer :curve-serverkey *server-public*
                               :curve-publickey *client-public* :curve-secretkey *client-secret*)))
    (run-handshake client server)
    (zmtp::mechanism-wipe server)
    (is (equalp copy secret))))

;;; Strictness

(test plain-client-rejects-welcome-with-a-body
  (let ((client (mech :dealer :plain-username "u" :plain-password "p")))
    (zmtp::mechanism-start client)
    (signals zmtp:handshake-error
      (zmtp::mechanism-process client (zmtp::make-command "WELCOME" (str "x")))))
  (let ((client (mech :dealer :plain-username "u" :plain-password "p")))
    (zmtp::mechanism-start client)
    (is (= 1 (length (zmtp::mechanism-process client (zmtp::make-command "WELCOME")))))))
