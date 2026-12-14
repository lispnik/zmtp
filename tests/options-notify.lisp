;;;; tests/options-notify.lisp -- :router-notify, :hello-msg, :disconnect-msg and
;;;; :hiccup-msg

(in-package #:zmtp-tests)

(def-suite :zmtp/options-notify :in :zmtp)
(in-suite :zmtp/options-notify)

(defun nt-port (endpoint)
  (parse-integer endpoint :start (1+ (position #\: endpoint :from-end t))))

(defun nt-rebind (s endpoint)
  "Bind S to ENDPOINT, retrying while the address is still taken."
  (wait-until (lambda () (ignore-errors (bind s endpoint))) :timeout 5000))

(defun nt-msg (&rest strings)
  (mapcar #'str strings))

(defun nt-quiet-p (s &key (ms 300))
  "True if nothing arrives on S within MS."
  (sleep (/ ms 1000))
  (handler-case (progn (recv s :dontwait t) nil)
    (zmtp:again () t)))

;;; ZMQ_ROUTER_NOTIFY

(test router-notify-connect-and-disconnect
  (do-transports (tr)
    (let* ((router (sock :router :router-notify '(:connect :disconnect)))
           (ep (bind-fresh router tr))
           (dealer (sock :dealer :routing-id "d1")))
      (connect dealer ep)
      (is (equalp (nt-msg "d1" "") (recv-multipart router)) "~A: connect" tr)
      (send dealer "x")
      (is (equalp (nt-msg "d1" "x") (recv-multipart router)) "~A: data" tr)
      (send-multipart router (list "d1" "back"))
      (is (string= "back" (recv-string dealer)) "~A" tr)
      (close dealer)
      (is (equalp (nt-msg "d1" "") (recv-multipart router)) "~A: disconnect" tr)
      (is (nt-quiet-p router) "~A: nothing more" tr))))

(test router-notify-generated-ids-and-several-peers
  (dolist (tr '(:inproc :tcp))
    (with-ctx ()
      (let* ((router (sock :router :router-notify '(:connect :disconnect)))
             (ep (bind-fresh router tr))
             (a (sock :dealer)) (b (sock :dealer)))
        (connect a ep)
        (let ((ida (first (recv-multipart router))))
          (is (= 5 (length ida)) "~A: generated id" tr)
          (connect b ep)
          (destructuring-bind (idb empty) (recv-multipart router)
            (is (zerop (length empty)))
            (is (not (equalp ida idb)))
            (send a "from-a")
            (is (equalp (list ida (str "from-a")) (recv-multipart router)) "~A" tr)
            (close b)
            (is (equalp (list idb (str "")) (recv-multipart router)) "~A: b left" tr)
            (close a)
            (is (equalp (list ida (str "")) (recv-multipart router)) "~A: a left" tr)))))))

(test router-notify-one-kind-only-and-off-by-default
  (with-ctx ()
    (let* ((router (sock :router :router-notify :connect))
           (ep (bind-fresh router :tcp))
           (dealer (sock :dealer :routing-id "c")))
      (is (equal '(:connect) (socket-option router :router-notify)))
      (connect dealer ep)
      (is (equalp (nt-msg "c" "") (recv-multipart router)))
      (close dealer)
      (is (nt-quiet-p router) "no disconnect notification")))
  (with-ctx ()
    (let* ((router (sock :router :router-notify '(:disconnect)))
           (ep (bind-fresh router :tcp))
           (dealer (sock :dealer :routing-id "d")))
      (connect dealer ep)
      (send dealer "x")
      (is (equalp (nt-msg "d" "x") (recv-multipart router)) "no connect notification first")
      (close dealer)
      (is (equalp (nt-msg "d" "") (recv-multipart router)))))
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :tcp))
           (dealer (sock :dealer :routing-id "q")))
      (is (null (socket-option router :router-notify)))
      (connect dealer ep)
      (is (nt-quiet-p router))
      (close dealer)
      (is (nt-quiet-p router)))))

(test router-notify-rejects-bad-values
  (with-ctx ()
    (let ((router (sock :router)))
      (signals zmtp:invalid-argument (setf (socket-option router :router-notify) '(:connect :bogus)))
      (signals zmtp:invalid-argument (setf (socket-option router :router-notify) 3))
      (setf (socket-option router :router-notify) nil)
      (is (null (socket-option router :router-notify))))))

(test router-notify-inproc-connect-before-bind
  ;; Messages the peer queued before the bind come after its connect notification.
  (with-ctx ()
    (let* ((ep (fresh-endpoint :inproc))
           (dealer (sock :dealer :routing-id "early" :hello-msg "HI")))
      (connect dealer ep)
      (send dealer "m1")
      (let ((router (sock :router :router-notify '(:connect :disconnect))))
        (bind router ep)
        (is (equalp (nt-msg "early" "") (recv-multipart router)))
        (is (equalp (nt-msg "early" "HI") (recv-multipart router)))
        (is (equalp (nt-msg "early" "m1") (recv-multipart router)))))))

(test router-notify-not-on-stream
  (with-ctx ()
    (let* ((server (sock :stream :router-notify '(:connect :disconnect) :stream-notify nil))
           (ep (bind-fresh server :tcp))
           (client (sock :stream)))
      (connect client ep)
      (is (nt-quiet-p server)))))

(test router-notify-connect-side-reconnects
  ;; The ROUTER connects; the bound DEALER goes away and comes back on the same port.
  (dolist (tr '(:tcp :ipc))
    (with-ctx ()
      (let* ((d1 (sock :dealer :routing-id "srv"))
             (ep (bind-fresh d1 tr))
             (ep (if (eq tr :tcp) (format nil "tcp://127.0.0.1:~D" (nt-port ep)) ep))
             (router (sock :router :router-notify '(:connect :disconnect) :reconnect-ivl 50)))
        (connect router ep)
        (is (equalp (nt-msg "srv" "") (recv-multipart router)) "~A: connect" tr)
        (send d1 "one")
        (is (equalp (nt-msg "srv" "one") (recv-multipart router)))
        (close d1)
        (is (equalp (nt-msg "srv" "") (recv-multipart router)) "~A: disconnect" tr)
        (let ((d2 (sock :dealer :routing-id "srv")))
          (is (nt-rebind d2 ep) "~A: rebind" tr)
          (is (equalp (nt-msg "srv" "") (recv-multipart router)) "~A: reconnect" tr)
          (send d2 "two")
          (is (equalp (nt-msg "srv" "two") (recv-multipart router)))
          (send-multipart router (list "srv" "back"))
          (is (string= "back" (recv-string d2)) "~A" tr))))))

(test router-notify-bind-side-restarts
  ;; The ROUTER binds and is replaced; the reconnecting DEALER is announced to the new one.
  (with-ctx ()
    (let* ((r1 (sock :router :router-notify '(:connect :disconnect)))
           (ep (format nil "tcp://127.0.0.1:~D" (nt-port (bind-fresh r1 :tcp))))
           (dealer (sock :dealer :routing-id "d" :reconnect-ivl 50)))
      (connect dealer ep)
      (is (equalp (nt-msg "d" "") (recv-multipart r1)))
      (close r1)
      (let ((r2 (sock :router :router-notify '(:connect :disconnect))))
        (is (nt-rebind r2 ep))
        (is (equalp (nt-msg "d" "") (recv-multipart r2)))
        (close dealer)
        (is (equalp (nt-msg "d" "") (recv-multipart r2)))))))

;;; ZMQ_HELLO_MSG

(test hello-msg-dealer-to-router
  (do-transports (tr)
    (let* ((router (sock :router)) (ep (bind-fresh router tr))
           (dealer (sock :dealer :routing-id "d" :hello-msg "HELLO")))
      (is (equalp (str "HELLO") (socket-option dealer :hello-msg)))
      (connect dealer ep)
      (is (equalp (nt-msg "d" "HELLO") (recv-multipart router)) "~A" tr)
      (send dealer "after")
      (is (equalp (nt-msg "d" "after") (recv-multipart router)) "~A" tr))))

(test hello-msg-router-to-dealer-both-directions
  (do-transports (tr)
    (let* ((router (sock :router :hello-msg "from-router")) (ep (bind-fresh router tr))
           (dealer (sock :dealer :routing-id "d" :hello-msg "from-dealer")))
      (connect dealer ep)
      (is (string= "from-router" (recv-string dealer)) "~A" tr)
      (is (equalp (nt-msg "d" "from-dealer") (recv-multipart router)) "~A" tr))))

(test hello-msg-goes-ahead-of-queued-messages
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :tcp))
           (dealer (sock :dealer :routing-id "d" :hello-msg "HELLO")))
      (connect dealer ep)
      (send dealer "queued")             ; most likely before the handshake is done
      (is (equalp (nt-msg "d" "HELLO") (recv-multipart router)))
      (is (equalp (nt-msg "d" "queued") (recv-multipart router))))))

(test hello-msg-on-every-connection
  ;; The bound ROUTER is replaced: the DEALER greets the new one too.
  (with-ctx ()
    (let* ((r1 (sock :router))
           (ep (format nil "tcp://127.0.0.1:~D" (nt-port (bind-fresh r1 :tcp))))
           (dealer (sock :dealer :routing-id "d" :hello-msg "HELLO" :reconnect-ivl 50)))
      (connect dealer ep)
      (is (equalp (nt-msg "d" "HELLO") (recv-multipart r1)))
      (close r1)
      (let ((r2 (sock :router)))
        (is (nt-rebind r2 ep))
        (is (equalp (nt-msg "d" "HELLO") (recv-multipart r2)) "hello again")
        (is (nt-quiet-p r2))))))

(test hello-msg-ignored-elsewhere-and-cleared-by-empty
  (with-ctx ()
    (let* ((pull (sock :pull)) (ep (bind-fresh pull :tcp))
           (push (sock :push :hello-msg "HELLO")))
      (connect push ep)
      (send push "data")
      (is (string= "data" (recv-string pull)) "PUSH sends no hello")))
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :tcp))
           (dealer (sock :dealer :routing-id "d" :hello-msg "HELLO")))
      (setf (socket-option dealer :hello-msg) "")
      (is (null (socket-option dealer :hello-msg)))
      (connect dealer ep)
      (is (nt-quiet-p router)))))

;;; ZMQ_DISCONNECT_MSG

(test disconnect-msg-on-router
  (do-transports (tr)
    (let* ((router (sock :router :disconnect-msg "BYE")) (ep (bind-fresh router tr))
           (dealer (sock :dealer :routing-id "d")))
      (connect dealer ep)
      (send dealer "x")
      (is (equalp (nt-msg "d" "x") (recv-multipart router)) "~A" tr)
      (close dealer)
      (is (equalp (nt-msg "d" "BYE") (recv-multipart router)) "~A: disconnect-msg" tr)
      (is (nt-quiet-p router) "~A" tr))))

(test disconnect-msg-with-router-notify
  (dolist (tr '(:inproc :tcp))
    (with-ctx ()
      (let* ((router (sock :router :disconnect-msg "BYE" :router-notify '(:connect :disconnect)))
             (ep (bind-fresh router tr))
             (dealer (sock :dealer :routing-id "d")))
        (connect dealer ep)
        (is (equalp (nt-msg "d" "") (recv-multipart router)) "~A" tr)
        (close dealer)
        (is (equalp (nt-msg "d" "") (recv-multipart router)) "~A: notification" tr)
        (is (equalp (nt-msg "d" "BYE") (recv-multipart router)) "~A: then the message" tr)))))

(test disconnect-msg-connect-side-reconnects
  (with-ctx ()
    (let* ((d1 (sock :dealer :routing-id "srv"))
           (ep (format nil "tcp://127.0.0.1:~D" (nt-port (bind-fresh d1 :tcp))))
           (router (sock :router :disconnect-msg "BYE" :reconnect-ivl 50)))
      (connect router ep)
      (send d1 "one")
      (is (equalp (nt-msg "srv" "one") (recv-multipart router)))
      (close d1)
      (is (equalp (nt-msg "srv" "BYE") (recv-multipart router)))
      (let ((d2 (sock :dealer :routing-id "srv")))
        (is (nt-rebind d2 ep))
        (send d2 "two")
        (is (equalp (nt-msg "srv" "two") (recv-multipart router)))))))

(test disconnect-msg-only-on-router
  (with-ctx ()
    (let* ((dealer (sock :dealer :disconnect-msg "BYE")) (ep (bind-fresh dealer :tcp))
           (peer (sock :dealer)))
      (connect peer ep)
      (send peer "x")
      (is (string= "x" (recv-string dealer)))
      (close peer)
      (is (nt-quiet-p dealer)))))

;;; ZMQ_HICCUP_MSG

(test hiccup-msg-when-the-bound-peer-restarts
  (dolist (tr '(:tcp :ipc))
    (with-ctx ()
      (let* ((r1 (sock :router))
             (ep (bind-fresh r1 tr))
             (ep (if (eq tr :tcp) (format nil "tcp://127.0.0.1:~D" (nt-port ep)) ep))
             (dealer (sock :dealer :routing-id "d" :hiccup-msg "HICCUP" :hello-msg "HELLO"
                                   :reconnect-ivl 50)))
        (connect dealer ep)
        (is (equalp (nt-msg "d" "HELLO") (recv-multipart r1)) "~A" tr)
        (is (nt-quiet-p dealer) "~A: no hiccup on the first connect" tr)
        (close r1)
        (is (string= "HICCUP" (recv-string dealer)) "~A: hiccup" tr)
        (let ((r2 (sock :router)))
          (is (nt-rebind r2 ep) "~A" tr)
          (is (equalp (nt-msg "d" "HELLO") (recv-multipart r2)) "~A: hello again" tr)
          (send-multipart r2 (list "d" "welcome back"))
          (is (string= "welcome back" (recv-string dealer)) "~A" tr)
          (is (nt-quiet-p dealer) "~A: one hiccup" tr))))))

(test hiccup-msg-not-on-local-disconnect-or-accepted-connections
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :tcp))
           (dealer (sock :dealer :routing-id "d" :hiccup-msg "HICCUP")))
      (connect dealer ep)
      (send dealer "x")
      (is (equalp (nt-msg "d" "x") (recv-multipart router)))
      (disconnect dealer ep)
      (is (nt-quiet-p dealer) "disconnect is not a hiccup")))
  (with-ctx ()
    ;; Bound DEALER: its peers' departures are not hiccups.
    (let* ((dealer (sock :dealer :hiccup-msg "HICCUP")) (ep (bind-fresh dealer :tcp))
           (peer (sock :dealer)))
      (connect peer ep)
      (send peer "x")
      (is (string= "x" (recv-string dealer)))
      (close peer)
      (is (nt-quiet-p dealer))))
  (with-ctx ()
    ;; Inproc never reconnects: no hiccup when the binder goes.
    (let* ((router (sock :router)) (ep (bind-fresh router :inproc))
           (dealer (sock :dealer :routing-id "d" :hiccup-msg "HICCUP")))
      (connect dealer ep)
      (send dealer "x")
      (is (equalp (nt-msg "d" "x") (recv-multipart router)))
      (close router)
      (is (nt-quiet-p dealer)))))

(test hiccup-msg-not-without-reconnect
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :tcp))
           (dealer (sock :dealer :routing-id "d" :hiccup-msg "HICCUP" :reconnect-ivl -1)))
      (connect dealer ep)
      (send dealer "x")
      (is (equalp (nt-msg "d" "x") (recv-multipart router)))
      (close router)
      (is (nt-quiet-p dealer :ms 500)))))
