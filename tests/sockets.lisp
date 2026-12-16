;;;; tests/sockets.lisp -- Lisp<->Lisp integration over inproc, ipc and tcp

(in-package #:zmtp-tests)

(def-suite :zmtp/sockets :in :zmtp)
(in-suite :zmtp/sockets)

(defvar *ctx*)

(defmacro with-ctx (() &body body)
  `(let ((*ctx* (make-context)))
     (unwind-protect (progn ,@body)
       (context-term *ctx* :timeout 3000))))

(defun sock (type &rest options)
  "Test sockets never linger and never block for more than 5 s."
  (apply #'make-socket *ctx* type
         (append options (list :linger 0 :rcvtimeo 5000 :sndtimeo 5000))))

(defvar *counter* 0)

(defun fresh-endpoint (transport)
  (ecase transport
    (:tcp "tcp://127.0.0.1:*")
    (:ipc (format nil "ipc:///tmp/zmtp-test-~D-~D.sock" (getpid) (incf *counter*)))
    (:inproc (format nil "inproc://test-~D" (incf *counter*)))))

(defun bind-fresh (s transport)
  (bind s (fresh-endpoint transport)))

(defparameter *transports* '(:inproc :ipc :tcp))

(defmacro do-transports ((var) &body body)
  `(dolist (,var *transports*)
     (with-ctx () ,@body)))

(defun wait-until (fn &key (timeout 3000))
  (let ((deadline (+ (zmtp::now-ms) timeout)))
    (loop (when (funcall fn) (return t))
          (when (> (zmtp::now-ms) deadline) (return nil))
          (sleep 0.01))))

(defun settle () (sleep 0.15))

(defun drain (s)
  "Discard everything that arrives within a short quiet period."
  (settle)
  (loop while (ignore-errors (recv s :dontwait t))))

;;; Basic patterns over every transport

(test pair-all-transports
  (do-transports (tr)
    (let* ((a (sock :pair)) (b (sock :pair)))
      (connect b (bind-fresh a tr))
      (send a "ping")
      (is (string= "ping" (recv-string b)))
      (send b "pong")
      (is (string= "pong" (recv-string a))))))

(test multipart-all-transports
  (do-transports (tr)
    (let* ((a (sock :pair)) (b (sock :pair)))
      (connect b (bind-fresh a tr))
      (send-multipart a (list "one" (str "") (make-array 70000 :element-type '(unsigned-byte 8) :initial-element 7) "four"))
      (let ((frames (recv-multipart b)))
        (is (= 4 (length frames)))
        (is (equalp (str "one") (first frames)))
        (is (= 0 (length (second frames))))
        (is (= 70000 (length (third frames))))
        (is (every (lambda (x) (= x 7)) (third frames)))
        (is (equalp (str "four") (fourth frames)))))))

(test req-rep-all-transports
  (do-transports (tr)
    (let* ((rep (sock :rep)) (req (sock :req)))
      (connect req (bind-fresh rep tr))
      (dotimes (i 5)
        (send req (format nil "req ~D" i))
        (is (string= (format nil "req ~D" i) (recv-string rep)))
        (send rep (format nil "rep ~D" i))
        (is (string= (format nil "rep ~D" i) (recv-string req)))))))

(test req-rep-state-machine
  (with-ctx ()
    (let* ((rep (sock :rep)) (req (sock :req)))
      (connect req (bind-fresh rep :inproc))
      (signals zmtp:fsm-error (recv req))
      (signals zmtp:fsm-error (send rep "x"))
      (send req "a")
      (signals zmtp:fsm-error (send req "b"))
      (is (string= "a" (recv-string rep)))
      (signals zmtp:fsm-error (recv rep))
      (send rep "c")
      (is (string= "c" (recv-string req))))))

(test push-pull-load-balances
  (do-transports (tr)
    (let* ((push (sock :push)) (pull1 (sock :pull)) (pull2 (sock :pull))
           (ep (bind-fresh push tr)))
      (connect pull1 ep)
      (connect pull2 ep)
      (is (wait-until (lambda () (= 2 (count-if #'zmtp::pipe-connected (zmtp::socket-pipes push))))))
      (dotimes (i 10) (send push (format nil "~D" i)))
      (let ((got1 (loop repeat 5 collect (recv-string pull1)))
            (got2 (loop repeat 5 collect (recv-string pull2))))
        ;; Strict alternation; which peer gets the first message depends on accept order.
        (is (equal '(("0" "2" "4" "6" "8") ("1" "3" "5" "7" "9"))
                   (sort (list (sort (copy-list got1) #'string<) (sort (copy-list got2) #'string<))
                         #'string< :key #'first)))))))

(test pull-fair-queues
  (with-ctx ()
    (let* ((pull (sock :pull)) (ep (bind-fresh pull :inproc))
           (p1 (sock :push)) (p2 (sock :push)))
      (connect p1 ep) (connect p2 ep)
      (dotimes (i 3) (send p1 "a") (send p2 "b"))
      (let ((got (loop repeat 6 collect (recv-string pull))))
        (is (equal '("a" "b" "a" "b" "a" "b") got))))))

(test dealer-router-all-transports
  (do-transports (tr)
    (let* ((router (sock :router)) (dealer (sock :dealer :routing-id "dealer-7")))
      (connect dealer (bind-fresh router tr))
      (send-multipart dealer (list "hello" "world"))
      (let ((msg (recv-multipart router)))
        (is (equalp (list (str "dealer-7") (str "hello") (str "world")) msg))
        (send-multipart router (list (first msg) "reply"))
        (is (equalp (list (str "reply")) (recv-multipart dealer)))))))

(test router-generated-ids-and-req-envelope
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :tcp))
           (r1 (sock :req)) (r2 (sock :req)))
      (connect r1 ep) (connect r2 ep)
      (send r1 "from1")
      (send r2 "from2")
      (let ((m1 (recv-multipart router)) (m2 (recv-multipart router)))
        (dolist (m (list m1 m2))
          (is (= 3 (length m)))
          (is (= 5 (length (first m))))
          (is (= 0 (aref (first m) 0)))
          (is (= 0 (length (second m)))))
        (is (not (equalp (first m1) (first m2))))
        (dolist (m (list m1 m2))
          (send-multipart router (list (first m) "" (concatenate 'string "re:" (zmtp::octets-to-string (third m))))))
        (is (string= "re:from1" (recv-string r1)))
        (is (string= "re:from2" (recv-string r2)))))))

(test router-mandatory
  (with-ctx ()
    (let ((router (sock :router)))
      (send-multipart router (list "nobody" "x"))       ; silently dropped
      (setf (socket-option router :router-mandatory) t)
      (signals zmtp:host-unreachable (send-multipart router (list "nobody" "x"))))))

(test router-rejects-duplicate-identity
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :tcp))
           (d1 (sock :dealer :routing-id "same")) (d2 (sock :dealer :routing-id "same")))
      (connect d1 ep)
      (send d1 "first")
      (is (equalp (list (str "same") (str "first")) (recv-multipart router)))
      (connect d2 ep)
      (send d2 "second")
      (settle)
      (send-multipart router (list "same" "to-first"))
      (is (string= "to-first" (recv-string d1)))
      (signals zmtp:again (recv router :dontwait t)))))

(test pub-sub-filtering-all-transports
  (do-transports (tr)
    (let* ((pub (sock :pub)) (sub (sock :sub :subscribe "weather")))
      (connect sub (bind-fresh pub tr))
      (is (wait-until (lambda ()
                        (send pub "weather.probe")
                        (ignore-errors (recv sub :dontwait t)))))
      (drain sub)
      (send pub "sports: no")
      (send-multipart pub (list "weather.austin" "sunny"))
      (is (equalp (list (str "weather.austin") (str "sunny")) (recv-multipart sub)))
      (signals zmtp:again (recv sub :dontwait t))
      (unsubscribe sub "weather")
      (settle)
      (send pub "weather.later")
      (settle)
      (signals zmtp:again (recv sub :dontwait t)))))

(test pub-sub-multiple-subscribers
  (with-ctx ()
    (let* ((pub (sock :pub)) (ep (bind-fresh pub :tcp))
           (all (sock :sub :subscribe "")) (some (sock :sub :subscribe "b")))
      (connect all ep) (connect some ep)
      (is (wait-until (lambda () (send pub "b-probe") (ignore-errors (recv some :dontwait t)))))
      (drain all) (drain some)
      (is (= 2 (length (zmtp::socket-pipes pub))))
      (send pub "a1") (send pub "b1")
      (is (string= "a1" (recv-string all)))
      (is (string= "b1" (recv-string all)))
      (is (string= "b1" (recv-string some)))
      (signals zmtp:again (recv some :dontwait t)))))

(test xpub-xsub-subscription-forwarding
  (with-ctx ()
    (let* ((xpub (sock :xpub)) (ep (bind-fresh xpub :tcp))
           (s1 (sock :sub)) (s2 (sock :sub)))
      (connect s1 ep) (connect s2 ep)
      (subscribe s1 "t")
      (subscribe s2 "t")
      (is (equalp (str (format nil "~Ct" (code-char 1))) (recv xpub)))
      ;; The second identical subscription is not repeated (non-verbose).
      (signals zmtp:again (progn (settle) (recv xpub :dontwait t)))
      (unsubscribe s1 "t")
      (settle)
      (signals zmtp:again (recv xpub :dontwait t))
      (unsubscribe s2 "t")
      (is (equalp (str (format nil "~Ct" (code-char 0))) (recv xpub)))))
  (with-ctx ()
    ;; XSUB sends raw subscription messages upstream.
    (let* ((pub (sock :pub)) (ep (bind-fresh pub :inproc)) (xsub (sock :xsub)))
      (connect xsub ep)
      (send xsub (octs 1 (char-code #\k)))
      (is (wait-until (lambda () (send pub "k1") (ignore-errors (recv xsub :dontwait t))))))))

(test xsub-keeps-references-across-connect
  ;; XSUB holds two references to "a" taken before it connected; the publisher
  ;; holds the topic once.  One cancel must not drop it upstream; the second must.
  (with-ctx ()
    (let* ((pub (sock :pub)) (ep (bind-fresh pub :inproc)) (xsub (sock :xsub)))
      (send xsub (octs 1 (char-code #\a)))
      (send xsub (octs 1 (char-code #\a)))
      (connect xsub ep)
      (is (wait-until (lambda () (send pub "a-probe") (ignore-errors (recv xsub :dontwait t)))))
      (drain xsub)
      (send xsub (octs 0 (char-code #\a)))
      (settle)
      (send pub "a-still")
      (is (string= "a-still" (recv-string xsub)))
      (send xsub (octs 0 (char-code #\a)))
      (is (wait-until (lambda ()
                        (send pub "a-gone")
                        (zmtp::with-socket-lock (pub) (zmtp::process-subscriptions pub))
                        (zmtp::subs-childless-p (zmtp::pub-mtrie pub)))))))
  ;; The same after connecting: both subscribes go upstream, the publisher holds
  ;; the topic once, and only the last cancel goes upstream.
  (with-ctx ()
    (let* ((pub (sock :pub)) (ep (bind-fresh pub :inproc)) (xsub (sock :xsub)))
      (connect xsub ep)
      (send xsub (octs 1 (char-code #\a)))
      (send xsub (octs 1 (char-code #\a)))
      (is (wait-until (lambda () (send pub "a-probe") (ignore-errors (recv xsub :dontwait t)))))
      (drain xsub)
      (send xsub (octs 0 (char-code #\a)))
      (settle)
      (send pub "a-still")
      (is (string= "a-still" (recv-string xsub))))))

(test proxy-forwards-pubsub
  (with-ctx ()
    (let* ((xsub (sock :xsub)) (xpub (sock :xpub))
           (upstream (bind-fresh xsub :inproc)) (downstream (bind-fresh xpub :tcp))
           (pub (sock :pub)) (sub (sock :sub :subscribe "")))
      (connect pub upstream)
      (connect sub downstream)
      (let ((thread (bt2:make-thread (lambda () (proxy xsub xpub)) :name "proxy")))
        (is (wait-until (lambda () (send pub "through") (ignore-errors (recv sub :dontwait t)))))
        (context-term *ctx* :timeout 2000)
        (is-true (zmtp::join-thread-within thread 2) "the proxy returns")))))

;;; Queueing, HWM, timeouts

(test connect-before-bind-queues
  (dolist (tr '(:tcp :inproc :ipc))
    (with-ctx ()
      (let* ((push (sock :push)) (pull (sock :pull))
             (ep (if (eq tr :tcp)
                     ;; find a free port, then release it
                     (let* ((tmp (sock :pull)) (e (bind-fresh tmp :tcp))) (close tmp) e)
                     (fresh-endpoint tr))))
        (connect push ep)
        (send push "early")
        (settle)
        (bind pull ep)
        (is (string= "early" (recv-string pull)))))))

(test reconnect-after-peer-restart
  (with-ctx ()
    (let* ((pull (sock :pull)) (ep (bind-fresh pull :tcp))
           (push (sock :push :reconnect-ivl 50)))
      (connect push ep)
      (send push "one")
      (is (string= "one" (recv-string pull)))
      (close pull)
      (settle)
      (let ((pull2 (sock :pull)))
        (bind pull2 ep)
        (send push "two")
        (is (string= "two" (recv-string pull2)))))))

(test sndhwm-and-dontwait
  (with-ctx ()
    (let ((push (sock :push :sndhwm 3)))
      (connect push (fresh-endpoint :inproc))   ; never bound: messages stay queued
      (dotimes (i 3) (send push "x" :dontwait t))
      (signals zmtp:again (send push "x" :dontwait t)))))

(test rcvtimeo
  (with-ctx ()
    (let ((pull (make-socket *ctx* :pull :rcvtimeo 100 :linger 0)))
      (bind-fresh pull :inproc)
      (let ((start (zmtp::now-ms)))
        (signals zmtp:again (recv pull))
        (is (<= 90 (- (zmtp::now-ms) start) 1000))))))

(test hwm-backpressure-over-tcp
  (with-ctx ()
    (let* ((pull (sock :pull :rcvhwm 5)) (ep (bind-fresh pull :tcp))
           (push (sock :push :sndhwm 5)))
      (connect push ep)
      ;; The receiver never reads, so eventually sends must fail with AGAIN.
      (let ((sent 0))
        (handler-case
            (loop repeat 100000
                  do (send push (make-array 10000 :element-type '(unsigned-byte 8)) :dontwait t)
                     (incf sent))
          (zmtp:again () nil))
        (is (< sent 100000))
        (is (plusp sent))
        ;; Everything that was accepted is delivered.
        (is (= sent (loop repeat sent count (recv pull))))))))

(test send-on-wrong-socket-types
  (with-ctx ()
    (signals zmtp:not-supported (send (sock :pull) "x"))
    (signals zmtp:not-supported (recv (sock :push)))
    (signals zmtp:not-supported (send (sock :sub) "x"))
    (signals zmtp:not-supported (recv (sock :pub)))
    (signals zmtp:not-supported (subscribe (sock :pub) "x"))))

(test pair-refuses-second-peer
  (with-ctx ()
    (let* ((a (sock :pair)) (ep (bind-fresh a :inproc)))
      (connect (sock :pair) ep)
      (settle)
      (let ((c (sock :pair)))
        (signals zmtp:not-supported (connect c ep))
        (settle)
        (is (= 1 (count-if-not #'zmtp::pipe-terminated (zmtp::socket-pipes a))))))))

(test pair-second-peer-waits-its-turn
  ;; A second PAIR peer is refused before its handshake, so what it sends stays
  ;; queued and arrives once the first peer has gone.
  (dolist (transport '(:tcp :ipc))
    (with-ctx ()
      (let* ((server (sock :pair)) (ep (bind-fresh server transport))
             (a (sock :pair)) (b (sock :pair :reconnect-ivl 20)))
        (connect a ep)
        (send a "from-a")
        (is (string= "from-a" (recv-string server)))
        (connect b ep)
        (send b "from-b")
        (settle)
        (signals zmtp:again (recv server :dontwait t))
        (close a)
        (is (equal "from-b" (handler-case (recv-string server) (zmtp:again () transport)))))))
  ;; Inproc does not reconnect, so the refusal is reported by CONNECT instead.
  (with-ctx ()
    (let* ((server (sock :pair)) (ep (bind-fresh server :inproc)) (a (sock :pair)) (b (sock :pair)))
      (connect a ep)
      (signals zmtp:not-supported (connect b ep))
      (close a)
      (is (wait-until (lambda () (ignore-errors (connect b ep) t))))
      (send b "from-b")
      (is (string= "from-b" (recv-string server))))))

(test incompatible-socket-types-do-not-connect
  (with-ctx ()
    (let* ((a (sock :push)) (ep (bind-fresh a :tcp)) (b (sock :push)))
      (connect b ep)
      (settle)
      (is (zerop (count-if #'zmtp::pipe-connected (zmtp::socket-pipes a)))))))

;;; Security over TCP

(test plain-over-tcp
  (let ((*ctx* (make-context :zap-handler
                             (lambda (req)
                               (destructuring-bind (user pass) (getf req :credentials)
                                 (if (and (equalp user (str "admin")) (equalp pass (str "secret")))
                                     (values "200" "admin")
                                     "400"))))))
    (unwind-protect
         (let* ((server (sock :rep :plain-server t)) (ep (bind-fresh server :tcp))
                (good (sock :req :plain-username "admin" :plain-password "secret"))
                (bad (sock :req :plain-username "admin" :plain-password "nope")))
           (connect good ep)
           (connect bad ep)
           (send bad "should not arrive")
           (send good "hi")
           (is (string= "hi" (recv-string server)))
           (send server "ok")
           (is (string= "ok" (recv-string good)))
           (signals zmtp:again (recv server :dontwait t)))
      (context-term *ctx* :timeout 3000))))

(test curve-over-tcp
  (let ((*ctx* (make-context :zap-handler
                             (lambda (req)
                               (if (string= *client-public* (z85-encode (first (getf req :credentials))))
                                   "200" "400")))))
    (unwind-protect
         (let* ((server (sock :router :curve-server t :curve-secretkey *server-secret*))
                (ep (bind-fresh server :tcp))
                (client (sock :dealer :curve-serverkey *server-public*
                                      :curve-publickey *client-public* :curve-secretkey *client-secret*
                                      :routing-id "c1")))
           (connect client ep)
           (send-multipart client (list "secret" (make-array 100000 :element-type '(unsigned-byte 8) :initial-element 3)))
           (let ((msg (recv-multipart server)))
             (is (equalp (str "c1") (first msg)))
             (is (equalp (str "secret") (second msg)))
             (is (= 100000 (length (third msg)))))
           (send-multipart server (list "c1" "back"))
           (is (string= "back" (recv-string client)))
           ;; A client with another key is rejected by ZAP.
           (multiple-value-bind (pub sec) (curve-keypair)
             (let ((intruder (sock :dealer :curve-serverkey *server-public*
                                           :curve-publickey pub :curve-secretkey sec)))
               (connect intruder ep)
               (send intruder "let me in")
               (settle) (settle)
               (signals zmtp:again (recv server :dontwait t)))))
      (context-term *ctx* :timeout 3000))))

(test curve-over-tcp-pubsub
  (with-ctx ()
    (let* ((pub (sock :pub :curve-server t :curve-secretkey *server-secret*))
           (ep (bind-fresh pub :tcp))
           (sub (sock :sub :subscribe "x" :curve-serverkey *server-public*
                           :curve-secretkey *client-secret*)))
      (connect sub ep)
      (is (wait-until (lambda () (send pub "xyz") (ignore-errors (recv sub :dontwait t))))))))

(test mechanism-mismatch-does-not-connect
  (with-ctx ()
    (let* ((server (sock :pull :curve-server t :curve-secretkey *server-secret*))
           (ep (bind-fresh server :tcp))
           (client (sock :push)))
      (connect client ep)
      (send client "x")
      (settle) (settle)
      (signals zmtp:again (recv server :dontwait t)))))

;;; Heartbeats and limits

(test heartbeats-keep-connection-alive
  (with-ctx ()
    (let* ((a (sock :pair :heartbeat-ivl 50)) (ep (bind-fresh a :tcp))
           (b (sock :pair :heartbeat-ivl 50)))
      (connect b ep)
      (send b "x")
      (is (string= "x" (recv-string a)))
      (sleep 0.5)
      (send a "still here")
      (is (string= "still here" (recv-string b))))))

(test handshake-timeout-on-silent-peer
  ;; A raw TCP server that accepts but never speaks: the client must give up.
  (with-ctx ()
    (multiple-value-bind (server port) (tcp-listen :reuse-address t)
      (unwind-protect
           (let ((client (sock :push :handshake-ivl 200 :reconnect-ivl 10000)))
             (connect client (format nil "tcp://127.0.0.1:~D" port))
             (let* ((conn (raw-accept-wait server))
                    (stream (raw-stream conn)))
               (unwind-protect
                    (progn
                      ;; Read the greeting, then expect EOF once the handshake times out.
                      (let ((buf (make-array 64 :element-type '(unsigned-byte 8))))
                        (is (= 64 (read-sequence buf stream))))
                      (let ((start (zmtp::now-ms)))
                        (is (null (ignore-errors (loop (when (null (read-byte stream nil nil)) (return nil))))))
                        (is (< (- (zmtp::now-ms) start) 3000))))
                 (close-raw-stream stream))))
        (raw-close server)))))

(test maxmsgsize-drops-connection
  (with-ctx ()
    (let* ((pull (sock :pull :maxmsgsize 1000)) (ep (bind-fresh pull :tcp))
           (push (sock :push :reconnect-ivl -1)))
      (connect push ep)
      (send push (make-array 2000 :element-type '(unsigned-byte 8)))
      (settle)
      (signals zmtp:again (recv pull :dontwait t)))))

;;; Poll, close, termination

(test poll-readiness
  (with-ctx ()
    (let* ((a (sock :pair)) (b (sock :pair)) (c (sock :pull)))
      (connect b (bind-fresh a :inproc))
      (bind-fresh c :inproc)
      (is (null (poll (list (cons a '(:pollin)) (cons c '(:pollin))) :timeout 50)))
      (bt2:make-thread (lambda () (sleep 0.1) (send b "wake")))
      (let ((ready (poll (list (cons a '(:pollin)) (cons c '(:pollin))) :timeout 3000)))
        (is (equal (list (cons a '(:pollin))) ready)))
      (is (string= "wake" (recv-string a)))
      (is (equal '(:pollout) (cdr (first (poll (list (cons a '(:pollout))) :timeout 0))))))))

(test linger-flushes-on-close
  (with-ctx ()
    (let* ((pull (sock :pull)) (ep (bind-fresh pull :tcp))
           (push (make-socket *ctx* :push :linger 2000)))
      (connect push ep)
      (send push "warmup")
      (is (string= "warmup" (recv-string pull)))
      (dotimes (i 200) (send push (format nil "m~D" i)))
      (close push)
      (is (= 200 (loop repeat 200 count (recv pull)))))))

;; Like zmq_close, CLOSE returns at once whatever is still queued.
(defun close-returns-quickly-p (s)
  (let ((start (get-internal-real-time)))
    (close s)
    (< (- (get-internal-real-time) start) (* 0.5 internal-time-units-per-second))))

(test close-returns-at-once-and-inproc-messages-stay-readable
  (with-ctx ()
    (let* ((pull (sock :pull :rcvtimeo 2000))
           (push (make-socket *ctx* :push :linger -1)))
      (bind pull "inproc://close-at-once")
      (connect push "inproc://close-at-once")
      (dotimes (i 3) (send push (format nil "m~D" i)))
      ;; Nobody has read anything yet: close must not wait for the reader.
      (is (close-returns-quickly-p push))
      (is (equal '("m0" "m1" "m2") (loop repeat 3 collect (recv-string pull)))
          "queued inproc messages are still delivered after the sender closed"))))

(test close-returns-at-once-and-tcp-lingers-in-background
  (with-ctx ()
    (let* ((pull (sock :pull :rcvtimeo 3000))
           (ep (bind-fresh pull :tcp))
           (push (make-socket *ctx* :push :linger -1 :sndhwm 0)))
      (connect push ep)
      (send push "warmup")
      (is (string= "warmup" (recv-string pull)))
      ;; Far more than the kernel buffers hold, so most is still queued at close.
      (let ((big (make-array 100000 :element-type '(unsigned-byte 8) :initial-element 7)))
        (dotimes (i 200) (send push big)))
      (is (close-returns-quickly-p push))
      (signals zmtp:socket-closed (send push "after close"))
      (is (= 200 (loop repeat 200 count (recv pull)))
          "the lingering socket still delivers everything"))))

(test inproc-name-is-free-as-soon-as-the-binder-closes
  (with-ctx ()
    (let ((a (sock :pull)))
      (bind a "inproc://reused")
      (close a)
      (let ((b (sock :pull)))
        (is (string= "inproc://reused" (bind b "inproc://reused")))))))

(test a-lingering-socket-frees-its-port-and-ipc-file-at-once
  (dolist (transport '(:tcp :ipc))
    (with-ctx ()
      (let* ((pull (sock :pull :rcvhwm 1))
             (push (make-socket *ctx* :push :linger -1 :sndhwm 0))
             (ep (bind push (fresh-endpoint transport))))
        (connect pull ep)
        (send push "warmup")
        (is (string= "warmup" (recv-string pull)))
        ;; The puller reads nothing more, so PUSH keeps lingering after CLOSE.
        (let ((big (make-array 100000 :element-type '(unsigned-byte 8) :initial-element 7)))
          (dotimes (i 50) (send push big)))
        (is (close-returns-quickly-p push))
        (let ((again (sock :push)))
          (is (string= ep (bind again ep))
              "~A: the endpoint can be bound again while the old socket lingers" transport))
        ;; The old connection is still alive: the puller can read what was queued.
        (is (typep (recv pull) '(simple-array (unsigned-byte 8) (*))))))))

(test context-term-gives-up-on-a-stuck-linger
  (let* ((ctx (make-context))
         (pull (make-socket ctx :pull :linger 0 :rcvhwm 1))
         (ep (bind pull "tcp://127.0.0.1:*"))
         (push (make-socket ctx :push :linger -1 :sndhwm 0)))
    (connect push ep)
    (send push "warmup")
    (recv pull)
    ;; The reader never reads again, so this can never all be delivered.
    (let ((big (make-array 100000 :element-type '(unsigned-byte 8) :initial-element 7)))
      (dotimes (i 200) (send push big)))
    (is (close-returns-quickly-p push))
    (let ((start (get-internal-real-time)))
      (context-term ctx :timeout 1000)
      (is (< (- (get-internal-real-time) start) (* 3 internal-time-units-per-second))
          "CONTEXT-TERM waits for the lingering socket only up to its timeout"))))

(test context-term-wakes-blocked-recv
  (let* ((ctx (make-context))
         (pull (make-socket ctx :pull :linger 0))
         (result nil))
    (bind pull "inproc://blocked")
    (let ((thread (bt2:make-thread
                   (lambda () (handler-case (recv pull) (zmtp:zmtp-error (e) (setf result e)))))))
      (sleep 0.1)
      (context-term ctx :timeout 2000)
      (zmtp::join-thread-within thread 2)
      (is (typep result 'zmtp:zmtp-error)))))

(test closed-socket-errors
  (with-ctx ()
    (let ((s (sock :pair)))
      (close s)
      (signals zmtp:socket-closed (send s "x"))
      (signals zmtp:socket-closed (bind s "inproc://x"))
      (is (null (close s))))))

(test unbind-and-rebind
  (with-ctx ()
    (let* ((a (sock :pull)) (ep (bind-fresh a :tcp)))
      (unbind a ep)
      (let ((b (sock :pull)))
        (is (string= ep (bind b ep))))
      (signals zmtp:invalid-argument (unbind a ep)))))

(test bind-errors
  (with-ctx ()
    (let* ((a (sock :pull)) (ep (bind-fresh a :tcp)))
      (signals zmtp:address-in-use (bind (sock :pull) ep))
      (signals zmtp:address-in-use (bind (sock :pull) (progn (bind a "inproc://dup") "inproc://dup")))
      (signals zmtp:invalid-argument (bind a "bogus"))
      (signals zmtp:not-supported (bind a "udp://1.2.3.4:5")))))

(test disconnect-stops-delivery
  (with-ctx ()
    (let* ((pull (sock :pull)) (ep (bind-fresh pull :tcp)) (push (sock :push)))
      (connect push ep)
      (send push "a")
      (is (string= "a" (recv-string pull)))
      (disconnect push ep)
      (signals zmtp:again (send push "b" :dontwait t)))))

(test many-messages-throughput-sanity
  (with-ctx ()
    (let* ((pull (sock :pull)) (ep (bind-fresh pull :tcp)) (push (sock :push)) (n 20000))
      (connect push ep)
      (let ((sender (bt2:make-thread (lambda () (dotimes (i n) (send push (format nil "~D" i)))))))
        (is (= n (loop for i below n
                       count (string= (format nil "~D" i) (recv-string pull)))))
        (zmtp::join-thread-within sender 10)))))

(defun raw-null-peer (endpoint socket-type)
  "A raw TCP connection to ENDPOINT that has completed a NULL handshake as SOCKET-TYPE.
Returns (values stream raw); close it with CLOSE-RAW-STREAM."
  (multiple-value-bind (st raw) (raw-tcp-client endpoint)
    (write-sequence (zmtp::make-greeting "NULL" nil) st)
    (dolist (c (zmtp::mechanism-start (make-instance 'zmtp::null-mechanism :socket-type socket-type)))
      (zmtp::write-frame st c :command t))
    (finish-output st)
    (values st raw)))

(test subscribe-commands-ignored-by-non-publishers
  ;; SUBSCRIBE/CANCEL are for publishers; a PULL must not hand them up as data.
  (with-ctx ()
    (let* ((pull (sock :pull)) (ep (bind-fresh pull :tcp)))
      (let ((st (raw-null-peer ep :push)))
        (unwind-protect
             (progn
               (zmtp::write-frame st (zmtp::make-command "SUBSCRIBE" (str "abc")) :command t)
               (zmtp::write-frame st (zmtp::make-command "CANCEL" (str "abc")) :command t)
               (zmtp::write-frame st (str "data"))
               (finish-output st)
               (is (string= "data" (recv-string pull)) "only the data frame arrives")
               (signals zmtp:again (progn (settle) (recv pull :dontwait t))))
          (close-raw-stream st))))))

(test inproc-messages-survive-a-connecter-closed-before-bind
  ;; As in libzmq: what a socket sent to an inproc name that was not yet bound is
  ;; delivered once it is bound, even if the sender closed in between.
  (with-ctx ()
    (let ((push (sock :push)))
      (connect push "inproc://orphan-pipeline")
      (dolist (m '("one" "two" "three")) (send push m))
      (close push))
    (let ((pull (sock :pull :rcvtimeo 2000)))
      (bind pull "inproc://orphan-pipeline")
      (is (equal '("one" "two" "three")
                 (loop repeat 3 collect (recv-string pull))))))
  (with-ctx ()
    (let ((a (sock :pair)))
      (connect a "inproc://orphan-pair")
      (send a "hi")
      (close a))
    (let ((b (sock :pair :rcvtimeo 2000)))
      (bind b "inproc://orphan-pair")
      (is (string= "hi" (recv-string b)))
      ;; The closed peer is gone once drained, so a new one can take its place.
      (let ((c (sock :pair :rcvtimeo 2000)))
        (is (wait-until (lambda ()
                          (handler-case (progn (connect c "inproc://orphan-pair") t)
                            (zmtp:not-supported () nil)))))
        (send c "again")
        (is (string= "again" (recv-string b)))))))
