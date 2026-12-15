;;;; examples/03-pipeline.lisp -- PUSH/PULL: spreading work across workers
;;;;
;;;; A PUSH socket hands each message to exactly one of its connected PULL peers,
;;;; taking turns (round robin).  A PULL socket receives from all its PUSH peers
;;;; fairly.  Chained together they make a pipeline:
;;;;
;;;;   ventilator (PUSH) --> workers (PULL ... PUSH) --> sink (PULL)
;;;;
;;;; Unlike PUB/SUB, nothing is dropped: if no worker is connected, or all of them
;;;; are busy and their queues are full (see :sndhwm), the PUSH waits.

(in-package #:zmtp-examples)

(defun pipeline (&key (workers 3) (tasks 12))
  (zmtp:with-context (ctx)
    (zmtp:with-socket (ventilator ctx :push)
      (zmtp:with-socket (sink ctx :pull)
        ;; inproc:// connects sockets inside one process (and one context) without
        ;; touching the network.  The endpoint is just a name.
        (zmtp:bind ventilator "inproc://tasks")
        (zmtp:bind sink "inproc://results")
        (let ((threads
                (loop for w below workers
                      collect (let ((w w))
                                (sb-thread:make-thread
                                 (lambda ()
                                   (zmtp:with-socket (in ctx :pull)
                                     (zmtp:with-socket (out ctx :push)
                                       (zmtp:connect in "inproc://tasks")
                                       (zmtp:connect out "inproc://results")
                                       (loop
                                         (let ((task (zmtp:recv-string in)))
                                           (when (string= task "STOP") (return))
                                           ;; The "work": square a number.
                                           (let ((n (parse-integer task)))
                                             (zmtp:send out (format nil "worker ~D: ~D^2 = ~D"
                                                                    w n (* n n)))))))))
                                 :name (format nil "worker ~D" w))))))
          ;; Give every worker time to connect.  Otherwise the first worker to
          ;; connect could be handed all the tasks before the others arrive.
          (sleep 0.2)
          (dotimes (n tasks)
            (zmtp:send ventilator (princ-to-string n)))
          (dotimes (i tasks)
            (format t "~&sink: ~A~%" (zmtp:recv-string sink)))
          ;; One STOP per worker: round robin gives each worker exactly one.
          (dotimes (i workers) (zmtp:send ventilator "STOP"))
          (mapc #'sb-thread:join-thread threads)
          t)))))
