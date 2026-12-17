;;;; tests/robustness.lisp -- failed sends, routing ids, handover, proxy shutdown,
;;;; stale subscriptions

(in-package #:zmtp-tests)

(def-suite :zmtp/robustness :in :zmtp)
(in-suite :zmtp/robustness)

;;; A failed send leaves nothing behind for the next message

(test failed-send-multipart-leaves-no-stale-frames
  (with-ctx ()
    (let* ((router (sock :router :router-mandatory t)) (ep (bind-fresh router :inproc))
           (dealer (sock :dealer :routing-id "w1")))
      (connect dealer ep)
      (send dealer "hi")
      (is (equalp (list (str "w1") (str "hi")) (recv-multipart router)))
      (signals zmtp:host-unreachable (send-multipart router (list "gone" "" "x")))
      (send-multipart router (list "w1" "" "y"))
      (is (equalp (list (str "") (str "y")) (recv-multipart dealer))))))

(test failed-final-send-discards-the-message
  (with-ctx ()
    (let* ((router (sock :router :router-mandatory t)) (ep (bind-fresh router :inproc))
           (dealer (sock :dealer :routing-id "w1")))
      (connect dealer ep)
      (send dealer "hi")
      (recv-multipart router)
      (send router "gone" :more t)
      (signals zmtp:host-unreachable (send router "x"))
      (send router "w1" :more t)
      (send router "y")
      (is (equalp (list (str "y")) (recv-multipart dealer))))))

(test send-multipart-again-is-all-or-nothing
  (with-ctx ()
    (let* ((push (sock :push :sndhwm 1)) (ep (bind-fresh push :inproc))
           (pull (sock :pull :rcvhwm 1)))
      (connect pull ep)
      ;; Fill the pipe until a non-blocking send is refused.
      (is (loop repeat 100
                thereis (handler-case (progn (send-multipart push (list "a" "b") :dontwait t) nil)
                          (zmtp:again () t))))
      ;; Retrying the refused message must not pile up its leading frames.
      (loop repeat 3 do (signals zmtp:again (send-multipart push (list "c" "d") :dontwait t)))
      (loop for m = (handler-case (recv-multipart pull :dontwait t) (zmtp:again () nil))
            while m do (is (equalp (list (str "a") (str "b")) m)))
      (send-multipart push (list "e" "f"))
      (is (equalp (list (str "e") (str "f")) (recv-multipart pull))))))

(test send-again-keeps-earlier-frames-for-retry
  (with-ctx ()
    (let* ((push (sock :push :sndhwm 1)) (ep (bind-fresh push :inproc))
           (pull (sock :pull :rcvhwm 1)))
      (connect pull ep)
      (is (loop repeat 100
                thereis (handler-case (progn (send push "x" :dontwait t) nil)
                          (zmtp:again () t))))
      (send push "head" :more t)
      (signals zmtp:again (send push "tail" :dontwait t))
      (loop for m = (handler-case (recv-multipart pull :dontwait t) (zmtp:again () nil))
            while m do (is (equalp (list (str "x")) m)))
      ;; The retried final frame goes out with the frame sent before it.
      (send push "tail")
      (is (equalp (list (str "head") (str "tail")) (recv-multipart pull))))))

;;; ROUTER routing ids

(test router-generated-ids-skip-ids-peers-declared
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :inproc))
           (taken (octs 0 0 0 0 5))
           (named (sock :dealer :routing-id taken))
           (anon (sock :dealer)))
      ;; A peer may declare an id starting with 0x00, as with libzmq.
      (connect named ep)
      (send named "named")
      (is (equalp (list taken (str "named")) (recv-multipart router)))
      ;; The next generated id would be the one NAMED took.
      (setf (slot-value router 'zmtp::next-id) 5)
      (connect anon ep)
      (send anon "anon")
      (let ((id (first (recv-multipart router))))
        (is (= 5 (length id)))
        (is (not (equalp taken id)) "a generated id must not repeat a peer's")
        (send-multipart router (list id "to-anon"))
        (send-multipart router (list taken "to-named"))
        (is (string= "to-anon" (recv-string anon)))
        (is (string= "to-named" (recv-string named)))))))

(test router-id-counter-not-from-random-state
  ;; Two ROUTERs made with the same *RANDOM-STATE* still start at different ids.
  (with-ctx ()
    (let* ((state (make-random-state nil))
           (ids (loop repeat 4
                      collect (let ((*random-state* (make-random-state state)))
                                (slot-value (sock :router) 'zmtp::next-id)))))
      (is (< 1 (length (remove-duplicates ids)))))))

;;; ROUTER_HANDOVER of a connect-side pipe

(test router-handover-of-a-session-pipe-reconnects
  (with-ctx ()
    (let* ((ep-a (fresh-endpoint :ipc))
           (a (sock :dealer :routing-id "X"))
           (b (sock :dealer :routing-id "X"))
           (ep-b (bind-fresh b :tcp))
           (router (sock :router :router-handover t :reconnect-ivl 50)))
      (bind a ep-a)
      (connect router ep-a)
      (send a "from-a")
      (is (equalp (list (str "X") (str "from-a")) (recv-multipart router)))
      ;; B takes the id over from A, whose connection was made by the ROUTER.
      (connect router ep-b)
      (send b "from-b")
      (is (equalp (list (str "X") (str "from-b")) (recv-multipart router)))
      ;; A goes away; a new peer at the same address must be reachable again.
      (close a)
      (let ((a2 (sock :dealer :routing-id "Y")))
        (is (wait-until (lambda () (ignore-errors (bind a2 ep-a))) :timeout 3000))
        (is (send-when-routable router "Y" "to-y" :timeout 5000) "the session reconnected")
        (is (string= "to-y" (recv-string a2)))
        (send a2 "from-y")
        (is (equalp (list (str "Y") (str "from-y")) (recv-multipart router)))))))

;;; Proxy and closed sockets

(test poll-signals-socket-closed
  (with-ctx ()
    (let ((a (sock :pull)) (b (sock :pull)))
      (close a)
      (signals zmtp:socket-closed (poll (list (cons a '(:pollin))) :timeout 0))
      ;; Closed while a poll waits on it: the poll ends instead of waiting forever.
      (let* ((outcome :waiting)
             (thread (bt2:make-thread
                      (lambda ()
                        (setf outcome (handler-case (poll (list (cons b '(:pollin))))
                                        (zmtp:socket-closed () :closed))))
                      :name "poller")))
        (settle)
        (close b)
        (is-true (zmtp::join-thread-within thread 3) "the poll returns")
        (is (eq :closed outcome))))))

(test proxy-returns-when-a-socket-is-closed
  (with-ctx ()
    (let* ((front (sock :router)) (back (sock :dealer))
           (result :running)
           (thread (bt2:make-thread (lambda () (setf result (proxy front back))) :name "proxy")))
      (bind-fresh front :inproc)
      (bind-fresh back :inproc)
      (settle)
      (close back)
      (is-true (zmtp::join-thread-within thread 3) "the proxy returns")
      (is (null result)))))

(test proxy-blocked-destination-does-not-block-control
  (with-ctx ()
    ;; No :sndtimeo: a send to a PUSH without peers would wait forever.
    (let* ((front (make-socket *ctx* :pull :linger 0)) (front-ep (bind-fresh front :inproc))
           (back (make-socket *ctx* :push :linger 0))
           (control (sock :pair)) (control-ep (bind-fresh control :inproc))
           (producer (sock :push)) (steer (sock :pair))
           (result :running))
      (bind-fresh back :inproc)
      (connect producer front-ep)
      (connect steer control-ep)
      (let ((thread (bt2:make-thread
                     (lambda () (setf result (proxy front back :control control)))
                     :name "proxy")))
        (send producer "stuck")
        (settle)
        (send steer "STATISTICS")
        (is (= 8 (length (recv-multipart steer))) "control is still served")
        (send steer "TERMINATE")
        (is-true (zmtp::join-thread-within thread 3) "the proxy returns")
        (is (eq :terminated result))
        ;; The message waits on the frontend instead.
        (is (string= "stuck" (recv-string front)))))))

;;; Subscriptions from a connection that is gone

(test xpub-drops-unread-subscriptions-of-a-lost-connection
  (with-ctx ()
    (let* ((sub (sock :sub)) (ep (bind-fresh sub :tcp))
           (xpub (sock :xpub :reconnect-ivl 10000)))
      (connect xpub ep)
      (subscribe sub "a")
      ;; The subscribe has arrived but the XPUB has not read it yet.
      (is (wait-until (lambda ()
                        (zmtp::with-socket-lock (xpub)
                          (some (lambda (p) (not (zmtp::mqueue-empty-p (zmtp::pipe-in p))))
                                (zmtp::socket-pipes xpub))))))
      (close sub)
      (is (wait-until (lambda ()
                        (zmtp::with-socket-lock (xpub)
                          (notany #'zmtp::pipe-connected (zmtp::socket-pipes xpub))))))
      (is (= 0 (socket-option xpub :topics-count)))
      (signals zmtp:again (recv xpub :dontwait t)))))

;;; Timing option values

(test handshake-and-heartbeat-option-values
  (with-ctx ()
    (let ((s (sock :dealer)))
      (dolist (v '(0 -1 30000))
        (setf (socket-option s :handshake-ivl) v)
        (is (eql v (socket-option s :handshake-ivl))))
      (dolist (v '(-1 0 nil 5000))
        (setf (socket-option s :heartbeat-timeout) v)
        (is (eql v (socket-option s :heartbeat-timeout))))
      (setf (socket-option s :heartbeat-ivl) 0)
      (setf (socket-option s :heartbeat-ttl) 6553599)
      (signals zmtp:invalid-argument (setf (socket-option s :handshake-ivl) -2))
      (signals zmtp:invalid-argument (setf (socket-option s :handshake-ivl) "100"))
      (signals zmtp:invalid-argument (setf (socket-option s :heartbeat-timeout) -5))
      (signals zmtp:invalid-argument (setf (socket-option s :heartbeat-ivl) -1))
      (signals zmtp:invalid-argument (setf (socket-option s :heartbeat-ttl) 6553600)))))
