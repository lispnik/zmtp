;;;; examples/20-back-pressure.lisp -- a fast publisher and a slow subscriber
;;;;
;;;; Every socket queues messages for each peer, up to its high-water mark
;;;; (:sndhwm for sending, :rcvhwm for receiving; 1000 messages by default; over
;;;; inproc the two add up).  When a subscriber reads more slowly than its
;;;; publisher writes, that queue fills, and something has to give.  There are
;;;; three choices, shown here with the same fast publisher and the same slow
;;;; consumer:
;;;;
;;;; a) PUB/SUB as it comes: a PUB never waits.  Messages for a subscriber whose
;;;;    queue is full are dropped, silently, and only for that subscriber.  The
;;;;    publisher runs at full speed; the slow subscriber sees gaps.
;;;; b) XPUB with :xpub-nodrop: instead of dropping, SEND waits until every
;;;;    matching subscriber has room (up to :sndtimeo), or signals ZMTP:AGAIN
;;;;    with :dontwait.  Nothing is lost, but the publisher now runs at the pace
;;;;    of its slowest subscriber.
;;;; c) :conflate on the SUB: its queue holds just one message, the newest.  The
;;;;    consumer skips everything it was too slow for and always reads the
;;;;    current value, never a backlog of stale ones.
;;;;
;;;; When to use which:
;;;; - (a) for streams where a late message is worth little and the publisher
;;;;   must never be slowed by one bad subscriber (market data to many clients,
;;;;   telemetry, logs).  Use sequence numbers if subscribers must notice gaps.
;;;; - (b) when every message matters and the publisher can afford to wait: a
;;;;   pipeline stage feeding a few trusted subscribers.  One stuck subscriber
;;;;   stalls everyone, so keep :sndtimeo finite and decide what to do on AGAIN.
;;;; - (c) for state, where only the latest value counts: a price, a position, a
;;;;   sensor reading, a progress bar.  Single-frame messages and one topic per
;;;;   socket, since conflation keeps only the last message of all.

(in-package #:zmtp-examples)

(defun bp-start-consumer (sub delay last)
  "A thread reading numbers from SUB, taking DELAY seconds over each, until it
sees LAST or one second passes without a message.  It returns the numbers read,
in order, and signals the semaphore (second value) when it hears a \"warm-up\"."
  (let ((heard (sb-thread:make-semaphore)))
    (values
     (sb-thread:make-thread
      (lambda ()
        (setf (zmtp:socket-option sub :rcvtimeo) 1000)
        (let ((seen '()) (warm nil))
          (handler-case
              (loop for text = (zmtp:recv-string sub)
                    do (cond ((string= text "warm-up")
                              (unless warm (setf warm t) (sb-thread:signal-semaphore heard)))
                             (t (push (parse-integer text) seen)
                                (when (= (first seen) last) (return))
                                (sleep delay))))           ; the slow part
            ((or zmtp:again zmtp:terminated zmtp:socket-closed) () nil))
          (nreverse seen)))
      :name "slow consumer")
     heard)))

(defun bp-warm-up (publisher heard)
  "PUB/SUB has no handshake: publish until the subscriber hears something, so we
know its subscription has arrived."
  (loop repeat 300
        do (zmtp:send publisher "warm-up")
        until (sb-thread:wait-on-semaphore heard :timeout 0.01)))

(defun bp-ranges (numbers)
  "NUMBERS (ascending) as a string of runs, e.g. \"1-20, 57, 101-104\"."
  (with-output-to-string (out)
    (loop with start = (first numbers)
          for (a b) on numbers
          unless (eql b (1+ a))
            do (format out "~:[, ~;~]~D~:[-~D~;~*~]" (eql start (first numbers))
                       start (= start a) a)
               (setf start b))))

(defun back-pressure ()
  (zmtp:with-context (ctx)
    (let ((n 300))
      (flet ((publish-all (send)
               ;; N messages in bursts of 50, as fast as SEND lets us.
               (let ((start (get-internal-real-time)))
                 (loop for i from 1 to n
                       do (funcall send (princ-to-string i))
                       when (zerop (mod i 50)) do (sleep 0.005))
                 (round (* 1000 (- (get-internal-real-time) start))
                        internal-time-units-per-second))))

        (format t "~&a) PUB/SUB, :sndhwm 10 and :rcvhwm 10: the PUB drops~%")
        (zmtp:with-socket (publisher ctx :pub :sndhwm 10)
          (zmtp:with-socket (subscriber ctx :sub :rcvhwm 10)
            (zmtp:bind publisher "inproc://bp-drop")
            (zmtp:subscribe subscriber "")
            (zmtp:connect subscriber "inproc://bp-drop")
            (multiple-value-bind (consumer heard) (bp-start-consumer subscriber 0.001 n)
              (bp-warm-up publisher heard)
              (let* ((ms (publish-all (lambda (text) (zmtp:send publisher text))))
                     (seen (sb-thread:join-thread consumer :default nil)))
                (format t "~&   publisher sent ~D in ~D ms, never waiting~%" n ms)
                (format t "~&   consumer got ~D of ~D; the rest were dropped at the HWM~%"
                        (length seen) n)
                (format t "~&   received: ~A~%" (bp-ranges seen))))))

        (format t "~&b) XPUB with :xpub-nodrop: the publisher is held back~%")
        (zmtp:with-socket (publisher ctx :xpub :sndhwm 10 :xpub-nodrop t :sndtimeo 2000)
          (zmtp:with-socket (subscriber ctx :sub :rcvhwm 10)
            (zmtp:bind publisher "inproc://bp-nodrop")
            (zmtp:subscribe subscriber "")
            (zmtp:connect subscriber "inproc://bp-nodrop")
            ;; An XPUB receives each subscription as a message, so no warm-up is
            ;; needed: once it is read, the subscriber is known.
            (zmtp:poll `((,publisher :pollin)) :timeout 2000)
            (let ((msg (handler-case (zmtp:recv publisher :dontwait t) (zmtp:again () nil))))
              (when msg                 ; byte 1 = subscribe, then the topic
                (format t "~&   publisher: a subscriber subscribed to ~S~%"
                        (sb-ext:octets-to-string (subseq msg 1) :external-format :utf-8))))
            (let* ((consumer (bp-start-consumer subscriber 0.001 n))
                   (refused 0)
                   (ms (publish-all
                        (lambda (text)
                          ;; Try without waiting; on AGAIN the subscriber is full,
                          ;; so wait for room (at most :sndtimeo, 2 s).
                          (handler-case (zmtp:send publisher text :dontwait t)
                            (zmtp:again ()
                              (incf refused)
                              (zmtp:send publisher text))))))
                   (seen (sb-thread:join-thread consumer :default nil)))
              (format t "~&   publisher sent ~D in ~D ms; ~D sends got ZMTP:AGAIN and waited~%"
                      n ms refused)
              (format t "~&   consumer got ~D of ~D: ~A~%" (length seen) n (bp-ranges seen)))))

        (format t "~&c) SUB with :conflate: only the newest value~%")
        (zmtp:with-socket (publisher ctx :pub)
          (zmtp:with-socket (subscriber ctx :sub :conflate t)   ; before connect
            (zmtp:bind publisher "inproc://bp-conflate")
            (zmtp:subscribe subscriber "")
            (zmtp:connect subscriber "inproc://bp-conflate")
            ;; A slower consumer this time: 20 ms per value.
            (multiple-value-bind (consumer heard) (bp-start-consumer subscriber 0.02 n)
              (bp-warm-up publisher heard)
              ;; A price that changes N times, about once a millisecond.
              (loop for i from 1 to n
                    do (zmtp:send publisher (princ-to-string i))
                       (sleep 0.001))
              (let ((seen (sb-thread:join-thread consumer :default nil)))
                (format t "~&   publisher sent ~D prices; the consumer read ~D: ~{~D~^ ~}~%"
                        n (length seen) seen)
                (format t "~&   each was the newest when read, and the last one is always ~D~%"
                        n)))))
        t))))
