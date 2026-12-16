;;;; examples/21-graceful-shutdown.lisp -- stopping threads that are blocked in zmtp calls
;;;;
;;;; A program with several threads, each blocked in RECV or POLL on its own
;;;; sockets, needs a way to say "stop now".  Sockets are not thread-safe, so the
;;;; main thread shouldn't close other threads' sockets; each thread should close
;;;; its own.  ZMTP:CONTEXT-SHUTDOWN (libzmq's zmq_ctx_shutdown) makes that easy:
;;;;
;;;; 1. Main calls CONTEXT-SHUTDOWN.  Every call blocked on one of the context's
;;;;    sockets, and every later call except CLOSE, signals ZMTP:TERMINATED.  The
;;;;    sockets themselves stay open.
;;;; 2. Each thread handles ZMTP:TERMINATED: it finishes or abandons what it was
;;;;    doing, closes its own sockets and returns.
;;;; 3. Main joins the threads, then calls CONTEXT-TERM, which has nothing left to
;;;;    do but clean up.
;;;;
;;;; Calling CONTEXT-TERM straight away also wakes blocked calls with TERMINATED,
;;;; but it closes every socket itself, from the main thread, while the threads
;;;; may still be using them: a thread between two calls then gets
;;;; ZMTP:SOCKET-CLOSED instead, and its own cleanup runs on a socket that someone
;;;; else has already torn down.  Shutdown first, join, then term avoids the race.
;;;;
;;;; Closing a socket normally lets queued outgoing messages linger (:linger -1,
;;;; for as long as the peer is connected).  To never wait on unsent messages,
;;;; close with :linger 0, or make the context with :blocky nil, which gives
;;;; every socket :linger 0.  We do the latter.

(in-package #:zmtp-examples)

(defun join-within (thread seconds default)
  "THREAD's result if it finishes within SECONDS, else DEFAULT.  (BT2:JOIN-THREAD
has no timeout, so wait for the thread to end first, then join it.)"
  (loop repeat (round seconds 0.01)
        while (bt2:thread-alive-p thread)
        do (sleep 0.01))
  (if (bt2:thread-alive-p thread)
      default
      (bt2:join-thread thread)))

(defun graceful-shutdown ()
  (let* ((ctx (zmtp:make-context :blocky nil))
         ;; Each worker signals this once it has done its setup and is about to
         ;; block, so main knows when everyone is busy.  (If main called
         ;; CONTEXT-SHUTDOWN earlier, the workers' next calls would signal
         ;; TERMINATED anyway: there is no race to lose.)
         (settled (bt2:make-semaphore))
         ;; Main's own sockets, feeding the workers.
         (jobs (zmtp:make-socket ctx :push))
         (urgent (zmtp:make-socket ctx :push))
         (normal (zmtp:make-socket ctx :push))
         (control (zmtp:make-socket ctx :push))
         (server (zmtp:make-socket ctx :router))   ; receives requests, never answers
         (threads '()))
    (zmtp:bind jobs "inproc://gs-jobs")
    (zmtp:bind urgent "inproc://gs-urgent")
    (zmtp:bind normal "inproc://gs-normal")
    (zmtp:bind control "inproc://gs-control")
    (zmtp:bind server "inproc://gs-server")
    (flet ((spawn (name fn)
             (push (bt2:make-thread
                    (lambda ()
                      (handler-case (funcall fn)
                        (zmtp:terminated ()
                          (format t "~&~A: context is shutting down, closing my sockets~%" name)
                          :stopped)))
                    :name name)
                   threads)))
      ;; 1. Blocked in RECV, between jobs.  WITH-SOCKET closes the socket on the
      ;;    way out, whether the thread returns or TERMINATED unwinds it.
      (spawn "receiver"
             (lambda ()
               (zmtp:with-socket (in ctx :pull)
                 (zmtp:connect in "inproc://gs-jobs")
                 (dotimes (i 3)
                   (format t "~&receiver: did ~A~%" (zmtp:recv-string in)))
                 (bt2:signal-semaphore settled)
                 (zmtp:recv-string in)          ; waits for a 4th job that never comes
                 :finished)))
      ;; 2. Blocked in POLL over two sockets.
      (spawn "poller"
             (lambda ()
               (zmtp:with-socket (hi ctx :pull)
                 (zmtp:with-socket (lo ctx :pull)
                   (zmtp:connect hi "inproc://gs-urgent")
                   (zmtp:connect lo "inproc://gs-normal")
                   (let ((settled-p nil))
                     (loop
                       (dolist (ready (zmtp:poll `((,hi :pollin) (,lo :pollin)) :timeout 1000))
                         (format t "~&poller: got ~A~%" (zmtp:recv-string (car ready))))
                       (unless settled-p
                         (setf settled-p t)
                         (bt2:signal-semaphore settled))))))))
      ;; 3. In the middle of a request: the REQ is waiting for a reply.  On
      ;;    shutdown it abandons the request; there is nobody to retry it for.
      (spawn "requester"
             (lambda ()
               (zmtp:with-socket (req ctx :req)
                 (zmtp:connect req "inproc://gs-server")
                 (zmtp:send req "what is the answer?")
                 (bt2:signal-semaphore settled)
                 (handler-case (zmtp:recv-string req)
                   (zmtp:terminated ()
                     (format t "~&requester: abandoning my unanswered request~%")
                     :abandoned)))))
      ;; 4. Busy computing, not blocked in zmtp at all.  It does a long job in
      ;;    chunks and, between chunks, checks its socket with a zero-timeout POLL.
      ;;    After CONTEXT-SHUTDOWN that check signals TERMINATED, so the worker
      ;;    stops at a clean point and saves its progress.
      (spawn "cruncher"
             (lambda ()
               (zmtp:with-socket (in ctx :pull)
                 (zmtp:connect in "inproc://gs-control")
                 (let ((chunks 0))
                   (handler-case
                       (loop repeat 1000       ; a safety bound: ~10 s of work
                             do (sleep 0.01)   ; one chunk of "work"
                                (incf chunks)
                                (when (= chunks 5) (bt2:signal-semaphore settled))
                                (zmtp:poll `((,in :pollin)) :timeout 0)
                             finally (return :finished))
                     (zmtp:terminated ()
                       (format t "~&cruncher: stopping after chunk ~D, progress saved~%" chunks)
                       :saved))))))
      ;; Give the receiver its three jobs and the poller one message.
      (dotimes (i 3) (zmtp:send jobs (format nil "job ~D" i)))
      (zmtp:send normal "a routine message")
      ;; Wait until all four are under way.
      (dotimes (i 4)
        (bt2:wait-on-semaphore settled :timeout 10))
      (format t "~&main: shutting down~%")
      (zmtp:context-shutdown ctx)
      ;; Every thread now finishes on its own.  Main does the same with its
      ;; sockets: CLOSE is the one call still allowed after the shutdown.
      (dolist (s (list jobs urgent normal control server)) (zmtp:close s))
      (let ((results (loop for thread in (reverse threads)
                           collect (cons (bt2:thread-name thread)
                                         (join-within thread 10 :hung)))))
        (loop for (name . result) in results
              do (format t "~&main: ~A ended: ~(~A~)~%" name result))
        ;; All sockets are closed and all threads joined; this just tidies up.
        (zmtp:context-term ctx)
        (format t "~&main: context terminated~%")
        (notany (lambda (r) (eq (cdr r) :hung)) results)))))
