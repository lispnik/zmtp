;;;; tests/mechanism.lisp -- security handshakes driven entirely in memory

(in-package #:zmtp-tests)

(def-suite :zmtp/mechanism :in :zmtp)
(in-suite :zmtp/mechanism)

(defun options-fn (&rest plist)
  (lambda (key) (getf plist key)))

(defun mech (type &rest options)
  (zmtp::make-mechanism (apply #'options-fn options) :socket-type type
                        :routing-id (and (getf options :routing-id) (str (getf options :routing-id)))))

(defun run-handshake (client server &key (max-steps 10))
  "Shuttle commands between two mechanisms until both finish.  Returns the
number of commands exchanged.  Errors propagate."
  (let ((to-server (zmtp::mechanism-start client))
        (to-client (zmtp::mechanism-start server))
        (client-done nil) (server-done nil) (count 0))
    (loop repeat max-steps
          until (and client-done server-done)
          do (dolist (cmd (shiftf to-server '()))
               (incf count)
               (multiple-value-bind (replies done) (zmtp::mechanism-process server cmd)
                 (setf to-client (append to-client replies))
                 (when done (setf server-done t))))
             (dolist (cmd (shiftf to-client '()))
               (incf count)
               (multiple-value-bind (replies done) (zmtp::mechanism-process client cmd)
                 (setf to-server (append to-server replies))
                 (when done (setf client-done t)))))
    (unless (and client-done server-done)
      (error "handshake did not complete"))
    count))

(defun round-trip (from to body &key more command)
  (multiple-value-bind (wb wm wc) (zmtp::mechanism-encode from body more command)
    (zmtp::mechanism-decode to wb wm wc)))

(test null-handshake
  (let ((a (mech :req :routing-id "client-1"))
        (b (mech :router)))
    (is (= 2 (run-handshake a b)))
    (is (equalp (str "client-1") (zmtp::metadata-get (zmtp::mechanism-peer-metadata b) "Identity")))
    (is (equalp (str "ROUTER") (zmtp::metadata-get (zmtp::mechanism-peer-metadata a) "Socket-Type")))))

(test null-incompatible-types
  (signals zmtp:handshake-error (run-handshake (mech :req) (mech :req))))

(test plain-handshake
  (let* ((seen nil)
         (a (mech :dealer :plain-username "admin" :plain-password "secret"))
         (b (zmtp::make-mechanism (options-fn :plain-server t) :socket-type :router
                                  :zap-handler (lambda (req) (setf seen req) (values "200" "admin-user" nil)))))
    (is (= 4 (run-handshake a b)))
    (is (string= "PLAIN" (getf seen :mechanism)))
    (is (equalp (list (str "admin") (str "secret")) (getf seen :credentials)))
    (is (string= "admin-user" (zmtp::mechanism-user-id b)))))

(test plain-zap-rejection-sends-error
  (let ((a (mech :dealer :plain-username "admin" :plain-password "wrong"))
        (b (zmtp::make-mechanism (options-fn :plain-server t) :socket-type :router
                                 :zap-handler (lambda (req) (declare (ignore req)) "400"))))
    (let ((err (handler-case (progn (zmtp::mechanism-process b (first (zmtp::mechanism-start a))) nil)
                 (zmtp:handshake-error (e) e))))
      (is-true err)
      (is (zmtp::command-name-p (zmtp::handshake-error-reply err) "ERROR"))
      ;; The client turns the ERROR into a handshake failure.
      (signals zmtp:handshake-error (zmtp::mechanism-process a (zmtp::handshake-error-reply err))))))

(defun curve-pair (&key (server-key *server-public*) zap)
  (values (mech :dealer :curve-serverkey server-key
                        :curve-publickey *client-public* :curve-secretkey *client-secret*)
          (zmtp::make-mechanism (options-fn :curve-server t :curve-secretkey *server-secret*)
                                :socket-type :router :zap-handler zap)))

(test curve-hello-is-byte-exact
  ;; Reference computed with libsodium (PyNaCl) for the same transient key.
  (let ((zmtp::*random-octets-function* (deterministic-rng)))
    (let ((hello (first (zmtp::mechanism-start (curve-pair)))))
      (is (= 200 (length hello)))
      (is (equalp (hex "0548454c4c4f01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007c6b7bdbb51b36f48a3c685efc8fd931d386b162d417da9a8364e43b4a14c52800000000000000011cf678e4a20f593924da5ccb6a8feb4240377553545d322bde55877a5e23631a1b487304eb5eee1d26be0034a6b2766747432cb9da33ee800dbbf9f65199be3e27d3bb15ae6e801fb1f3b584c0671cc7")
                  hello)))))

(test curve-handshake-and-messages
  (let ((zap-key nil))
    (multiple-value-bind (client server)
        (curve-pair :zap (lambda (req) (setf zap-key (first (getf req :credentials))) "200"))
      (is (= 4 (run-handshake client server)))
      (is (string= *client-public* (z85-encode zap-key)))
      (is (equalp (str "DEALER") (zmtp::metadata-get (zmtp::mechanism-peer-metadata server) "Socket-Type")))
      (dolist (body (list (octs) (str "hello") (ironclad:random-data 5000)))
        (multiple-value-bind (b m c) (round-trip client server body :more t)
          (is (equalp body b)) (is-true m) (is-false c))
        (multiple-value-bind (b m c) (round-trip server client body :command t)
          (is (equalp body b)) (is-false m) (is-true c))))))

(test curve-wrong-server-key
  (multiple-value-bind (pub sec) (curve-keypair)
    (declare (ignore sec))
    (multiple-value-bind (client server) (curve-pair :server-key pub)
      (signals zmtp:handshake-error (run-handshake client server)))))

(test curve-rejects-replay-and-tampering
  (multiple-value-bind (client server) (curve-pair)
    (run-handshake client server)
    (let ((wire (zmtp::mechanism-encode client (str "once") nil nil)))
      (is (equalp (str "once") (zmtp::mechanism-decode server wire nil nil)))
      (signals zmtp:protocol-error (zmtp::mechanism-decode server wire nil nil)))
    (let ((wire (zmtp::mechanism-encode client (str "x") nil nil)))
      (setf (aref wire (1- (length wire))) (logxor 1 (aref wire (1- (length wire)))))
      (signals zmtp:protocol-error (zmtp::mechanism-decode server wire nil nil)))
    ;; A server-direction message cannot be fed back to the server (different nonce prefix).
    (let ((wire (zmtp::mechanism-encode server (str "y") nil nil)))
      (signals zmtp:protocol-error (zmtp::mechanism-decode server wire nil nil)))
    (signals zmtp:protocol-error (zmtp::mechanism-decode server (str "garbage") nil nil))))

(test curve-zap-rejection
  (multiple-value-bind (client server) (curve-pair :zap (lambda (req) (declare (ignore req)) 400))
    (signals zmtp:handshake-error (run-handshake client server))))

(test curve-rejects-malformed-hello
  (multiple-value-bind (client server) (curve-pair)
    (let ((hello (first (zmtp::mechanism-start client))))
      (signals zmtp:handshake-error (zmtp::mechanism-process server (subseq hello 0 199)))
      (let ((bad (copy-seq hello)))
        (setf (aref bad 150) (logxor 1 (aref bad 150)))
        (multiple-value-bind (c2 s2) (curve-pair)
          (declare (ignore c2))
          (signals zmtp:handshake-error (zmtp::mechanism-process s2 bad)))))))

(test mechanism-selection
  (is (typep (mech :pub) 'zmtp::null-mechanism))
  (is (typep (mech :pub :plain-server t) 'zmtp::plain-server))
  (is (typep (mech :sub :plain-username "u") 'zmtp::plain-client))
  (is (typep (mech :pub :curve-server t :curve-secretkey *server-secret*) 'zmtp::curve-server))
  (is (typep (mech :sub :curve-serverkey *server-public* :curve-secretkey *client-secret*) 'zmtp::curve-client))
  (signals zmtp:invalid-argument (mech :sub :curve-serverkey "short" :curve-secretkey *client-secret*)))
