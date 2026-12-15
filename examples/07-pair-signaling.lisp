;;;; examples/07-pair-signaling.lisp -- PAIR over inproc: coordinating threads
;;;;
;;;; A PAIR socket talks to exactly one other PAIR socket.  Over inproc:// that
;;;; makes a tidy, lock-free channel between two threads in one process: no
;;;; shared variables, no mutexes, just messages.  Here a three-stage relay passes
;;;; a "ready" signal down the line.

(in-package #:zmtp-examples)

(defun pair-signaling ()
  (zmtp:with-context (ctx)
    (flet ((stage (name receive-from send-to)
             (sb-thread:make-thread
              (lambda ()
                (zmtp:with-socket (in ctx :pair)
                  (zmtp:bind in receive-from)
                  (zmtp:with-socket (out ctx :pair)
                    (zmtp:connect out send-to)
                    (let ((signal (zmtp:recv-string in)))
                      (format t "~&~A received ~S, passing it on~%" name signal)
                      (zmtp:send out (format nil "~A > ~A" signal name))))))
              :name name)))
      (zmtp:with-socket (last-stage ctx :pair)
        (zmtp:bind last-stage "inproc://step3")
        (let ((threads (list (stage "step 1" "inproc://step1" "inproc://step2")
                             (stage "step 2" "inproc://step2" "inproc://step3"))))
          ;; With inproc, a connect may come before the matching bind: the
          ;; connection completes when the bind happens.
          (zmtp:with-socket (start ctx :pair)
            (zmtp:connect start "inproc://step1")
            (zmtp:send start "go"))
          (format t "~&main thread got: ~A~%" (zmtp:recv-string last-stage))
          (mapc #'sb-thread:join-thread threads)
          t)))))
