;;;; bench/pubsub.lisp -- PUB fan-out cost with many subscribers on distinct topics
;;;;
;;;;   sbcl --non-interactive --eval '(asdf:load-system "zmtp")' --load bench/pubsub.lisp
;;;;
;;;; (or the same with ccl --batch or ecl, which need a final (uiop:quit) to exit).

(defun bench-pub (subscribers n)
  "SUBSCRIBERS inproc SUB sockets, each on its own topic; publish N messages to one topic."
  (zmtp:with-context (ctx :max-sockets (+ subscribers 1))   ; the default is 1023
    (let ((pub (zmtp:make-socket ctx :pub :sndhwm 0 :linger 0))
          (subs '()))
      (zmtp:bind pub "inproc://bench-pub")
      (dotimes (i subscribers)
        (let ((sub (zmtp:make-socket ctx :sub :rcvhwm 0 :linger 0)))
          (zmtp:subscribe sub (format nil "topic-~D/" i))
          (zmtp:connect sub "inproc://bench-pub")
          (push sub subs)))
      (let ((target (first subs)))
        ;; Wait until the subscriptions have reached the PUB socket.
        (loop (zmtp:send pub (format nil "topic-~D/probe" (1- subscribers)))
              (when (ignore-errors (zmtp:recv target :dontwait t)) (return))
              (sleep 0.01))
        (loop while (ignore-errors (zmtp:recv target :dontwait t)))
        (let ((topic (format nil "topic-~D/data" (1- subscribers)))
              (start (get-internal-real-time)))
          (dotimes (i n) (zmtp:send pub topic))
          (let ((secs (/ (- (get-internal-real-time) start) internal-time-units-per-second)))
            (format t "~5D subscribers: ~10:D publishes/s~%" subscribers (round n secs))))
        (dotimes (i n) (zmtp:recv target))))))

(bench-pub 10 200000)
(bench-pub 500 100000)
(bench-pub 2000 50000)
