;;;; examples/02-pub-sub.lisp -- PUB/SUB: broadcast with topic filtering
;;;;
;;;; A PUB socket sends every message to every connected SUB socket whose
;;;; subscriptions match.  A subscription is a byte prefix of the message's first
;;;; frame: subscribing to "weather." gets "weather.london" and "weather.paris" but
;;;; not "sports.football".  Subscribing to "" gets everything.  A SUB with no
;;;; subscriptions gets nothing.
;;;;
;;;; PUB/SUB is fire-and-forget: a publisher never waits for subscribers, and a
;;;; subscriber that is not yet connected (or not yet subscribed) simply misses
;;;; those messages.  That is the "slow joiner" effect shown below.

(in-package #:zmtp-examples)

(defun pub-sub ()
  (zmtp:with-context (ctx)
    (zmtp:with-socket (publisher ctx :pub)
      (zmtp:with-socket (weather ctx :sub)
        (zmtp:with-socket (everything ctx :sub)
          (let ((endpoint (zmtp:bind publisher "tcp://127.0.0.1:*")))
            (zmtp:subscribe weather "weather.")
            (zmtp:subscribe everything "")
            (zmtp:connect weather endpoint)
            (zmtp:connect everything endpoint)
            ;; Subscriptions travel to the publisher over the connection, which
            ;; takes a moment.  Anything published before they arrive is dropped
            ;; for that subscriber.  Real programs either tolerate that or
            ;; synchronise (see the last-value-cache example); here we just wait.
            (sleep 0.3)
            ;; A common convention: the topic in its own frame, the data after it.
            ;; Matching only looks at the first frame.
            (dolist (update '(("weather.london" "12C, rain")
                              ("sports.football" "2-1")
                              ("weather.paris" "18C, sun")))
              (zmtp:send-multipart publisher update))
            ;; The last message, to tell the subscribers we are done.
            (zmtp:send-multipart publisher '("weather.END" ""))
            (flet ((drain (name sub)
                     ;; Receiving with a timeout: :RCVTIMEO is in milliseconds, and
                     ;; a receive that times out signals ZMTP:AGAIN.
                     (setf (zmtp:socket-option sub :rcvtimeo) 2000)
                     (loop
                       ;; A multipart message can be read frame by frame:
                       ;; RECV-STRING's second value says whether more follow.
                       (multiple-value-bind (topic more) (zmtp:recv-string sub)
                         (let ((data (if more (zmtp:recv-string sub) "")))
                           (when (string= topic "weather.END") (return))
                           (format t "~&~A got ~A: ~A~%" name topic data))))))
              (drain "weather sub" weather)
              (drain "everything sub" everything))
            t))))))
