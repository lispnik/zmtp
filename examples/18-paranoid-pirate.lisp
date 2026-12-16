;;;; examples/18-paranoid-pirate.lisp -- a reliable worker queue that survives crashes
;;;;
;;;; The broker in 05-broker.lisp hands requests to workers blindly: if a worker dies
;;;; with a request in hand, that request is lost and its client waits forever.  The
;;;; "paranoid pirate" pattern makes the broker keep track of its workers:
;;;;
;;;;   REQ clients --> ROUTER frontend [ broker ] ROUTER backend <-- DEALER workers
;;;;
;;;; - A worker announces itself with "READY".  The broker keeps a queue of idle
;;;;   workers and hands each job to one of them, so it always knows which worker
;;;;   holds which job.
;;;; - When a worker dies, the broker puts its job back in the queue and another
;;;;   worker does it.  The client never notices.
;;;;
;;;; In the zguide, broker and workers send each other HEARTBEAT messages from the
;;;; application to tell when the other side is gone.  We let the library do that:
;;;;
;;;; - :heartbeat-ivl / :heartbeat-timeout make each connection exchange ZMTP PING
;;;;   and PONG commands, from the connection's own threads.  A peer that goes
;;;;   silent (hung, unplugged, its machine gone) has its connection dropped.
;;;;   Because the application isn't involved, a worker busy on a long job is not
;;;;   mistaken for a dead one, and heartbeats never mix with job messages.
;;;; - :router-notify '(:connect :disconnect) on the backend ROUTER turns every
;;;;   connection and disconnection into a message [worker-id ""], whether the
;;;;   worker closed its socket, crashed, or was dropped for missing heartbeats.
;;;; - :hello-msg "READY" on each worker's DEALER sends READY each time the
;;;;   connection is (re)established, so a worker that reconnects after a broker
;;;;   restart announces itself again without any code of its own.
;;;;
;;;; Here one worker "crashes" mid-job: it closes its socket with :linger 0 and
;;;; never replies.  Watch the broker re-queue that job.

(in-package #:zmtp-examples)

(defun paranoid-pirate-text (octets)
  (sb-ext:octets-to-string octets :external-format :utf-8))

(defun paranoid-pirate (&key (workers '("worker-A" "worker-B" "worker-C"))
                             (crasher "worker-B") (clients 3) (requests 2))
  (let* ((ctx (zmtp:make-context))
         (frontend (zmtp:make-socket ctx :router))
         (backend (zmtp:make-socket ctx :router
                                    :router-notify '(:connect :disconnect)
                                    :heartbeat-ivl 250 :heartbeat-timeout 1000))
         (client-endpoint (zmtp:bind frontend "tcp://127.0.0.1:*"))
         (worker-endpoint (zmtp:bind backend "tcp://127.0.0.1:*"))
         (all-ready (sb-thread:make-semaphore))
         (threads '()))
    (flet ((spawn (name fn) (push (sb-thread:make-thread fn :name name) threads)))
      ;; The broker.
      (spawn
       "broker"
       (lambda ()
         (let ((idle '())                     ; worker ids, longest idle first
               (pending '())                  ; jobs not yet handed out: (client request)
               (busy (make-hash-table :test 'equal)) ; worker id -> job it holds
               (connected (make-hash-table :test 'equal)))
           (handler-case
               (loop
                 ;; Hand out work while there are both jobs and idle workers.
                 (loop while (and pending idle)
                       do (let ((worker (pop idle)) (job (pop pending)))
                            (setf (gethash worker busy) job)
                            (format t "~&broker: ~A -> ~A~%"
                                    (paranoid-pirate-text (second job)) worker)
                            ;; [worker client "" request]; the backend ROUTER uses
                            ;; the first frame to pick the worker.
                            (zmtp:send-multipart backend (list worker (first job) ""
                                                               (second job)))))
                 (dolist (ready (zmtp:poll `((,frontend :pollin) (,backend :pollin))))
                   (if (eq (car ready) frontend)
                       ;; A request: [client "" request].  Queue it.
                       (destructuring-bind (client empty request)
                           (zmtp:recv-multipart frontend)
                         (declare (ignore empty))
                         (setf pending (append pending (list (list client request)))))
                       (let* ((frames (zmtp:recv-multipart backend))
                              (worker (paranoid-pirate-text (first frames))))
                         (cond
                           ;; A reply: [worker client "" reply].  Pass it on; the
                           ;; worker is idle again.
                           ((= (length frames) 4)
                            (zmtp:send-multipart frontend (rest frames))
                            (remhash worker busy)
                            (setf idle (append idle (list worker))))
                           ;; READY, sent by the worker's :hello-msg.
                           ((string= (paranoid-pirate-text (second frames)) "READY")
                            (format t "~&broker: ~A is ready~%" worker)
                            (setf idle (append idle (list worker)))
                            (sb-thread:signal-semaphore all-ready))
                           ;; [worker ""]: a :router-notify event, the worker
                           ;; connecting or, if it was connected, disconnecting.
                           ((not (gethash worker connected))
                            (setf (gethash worker connected) t)
                            (format t "~&broker: ~A connected~%" worker))
                           (t
                            (remhash worker connected)
                            (setf idle (remove worker idle :test #'string=))
                            (let ((job (gethash worker busy)))
                              (cond (job
                                     (remhash worker busy)
                                     (format t "~&broker: ~A disconnected holding ~S, re-queueing it~%"
                                             worker (paranoid-pirate-text (second job)))
                                     ;; Put it at the front: it has waited longest.
                                     (push job pending))
                                    (t
                                     (format t "~&broker: ~A disconnected~%" worker))))))))))
             ;; CONTEXT-TERM, below, ends the broker.
             ((or zmtp:terminated zmtp:socket-closed) () nil)))))
      ;; The workers.
      (dolist (name workers)
        (let ((name name))
          (spawn
           name
           (lambda ()
             (let ((dealer (zmtp:make-socket ctx :dealer :routing-id name :hello-msg "READY"
                                                         :heartbeat-ivl 250
                                                         :heartbeat-timeout 1000)))
               (zmtp:connect dealer worker-endpoint)
               (handler-case
                   (loop
                     ;; A job: [client "" request].  The reply keeps the envelope.
                     (destructuring-bind (client empty request) (zmtp:recv-multipart dealer)
                       (let ((text (paranoid-pirate-text request)))
                         (when (string= name crasher)
                           (format t "~&~A: got ~S... and crashes!~%" name text)
                           ;; Vanish without replying.  :linger 0 drops anything
                           ;; still queued, as a crashed process would.
                           (zmtp:close dealer :linger 0)
                           (return))
                         (sleep 0.05)        ; "work"
                         (zmtp:send-multipart dealer
                                              (list client empty
                                                    (format nil "~A, done by ~A" text name))))))
                 ((or zmtp:terminated zmtp:socket-closed) () nil)))))))
      ;; Start the clients once every worker has said READY, so that each one gets
      ;; a share of the first jobs, the crasher included.
      (dotimes (i (length workers))
        (sb-thread:wait-on-semaphore all-ready :timeout 10))
      (let* ((results (make-array clients :initial-element nil))
             (client-threads
               (loop for c below clients
                     collect (let ((c c))
                               (sb-thread:make-thread
                                (lambda ()
                                  ;; :rcvtimeo only so the example can't hang if
                                  ;; something goes wrong; the broker should
                                  ;; deliver every answer.
                                  (zmtp:with-socket (req ctx :req :rcvtimeo 10000 :linger 0)
                                    (zmtp:connect req client-endpoint)
                                    (setf (aref results c)
                                          (loop for r from 1 to requests
                                                always (handler-case
                                                           (progn
                                                             (zmtp:send req (format nil "job ~D.~D" c r))
                                                             (format t "~&client ~D: ~A~%"
                                                                     c (zmtp:recv-string req))
                                                             t)
                                                         (zmtp:again ()
                                                           (format t "~&client ~D: no answer!~%" c)
                                                           nil))))))
                                :name (format nil "client ~D" c))))))
        (mapc #'sb-thread:join-thread client-threads)
        ;; Wakes the broker and the workers with ZMTP:TERMINATED.
        (zmtp:context-term ctx)
        (mapc #'sb-thread:join-thread threads)
        (every #'identity results)))))

