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
