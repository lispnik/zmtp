;;;; examples/05-broker.lisp -- a request/reply broker built with PROXY
;;;;
;;;; Clients (REQ) should not need to know where the workers (REP) are, and you
;;;; should be able to add workers at any time.  Put a broker in the middle:
;;;;
;;;;   REQ clients --> ROUTER [ proxy ] DEALER --> REP workers
;;;;
;;;; The ROUTER frontend remembers which client each request came from (its
;;;; routing id travels with the request as an envelope frame), the DEALER
;;;; backend spreads requests over the workers, and the reply finds its way back
;;;; along the same path.  ZMTP:PROXY does the shuttling; it runs until the context
;;;; is terminated.

(in-package #:zmtp-examples)

(defun broker (&key (workers 2) (clients 3))
  (let* ((ctx (zmtp:make-context))
         (frontend (zmtp:make-socket ctx :router))
         (backend (zmtp:make-socket ctx :dealer))
         (client-endpoint (zmtp:bind frontend "tcp://127.0.0.1:*"))
         (worker-endpoint (zmtp:bind backend "tcp://127.0.0.1:*"))
         (threads '()))
    (flet ((spawn (name fn) (push (sb-thread:make-thread fn :name name) threads)))
      ;; The broker itself.  PROXY returns (or signals ZMTP:TERMINATED, which we
      ;; ignore) when CONTEXT-TERM is called below.
      (spawn "broker" (lambda ()
                        (handler-case (zmtp:proxy frontend backend)
                          ((or zmtp:terminated zmtp:socket-closed) () nil))))
      ;; Workers: an ordinary REP loop.  They connect to the broker's backend.
      (dotimes (w workers)
        (let ((w w))
          (spawn (format nil "worker ~D" w)
                 (lambda ()
                   (let ((rep (zmtp:make-socket ctx :rep)))
                     (zmtp:connect rep worker-endpoint)
                     (handler-case
                         (loop (let ((request (zmtp:recv-string rep)))
                                 (zmtp:send rep (format nil "~A, handled by worker ~D" request w))))
                       ;; Context termination wakes the blocked RECV.
                       ((or zmtp:terminated zmtp:socket-closed) () nil)))))))
      ;; Clients: an ordinary REQ, connected to the frontend.  They neither know
      ;; nor care how many workers there are.
      (let ((replies
              (loop for c below clients
                    collect (zmtp:with-socket (req ctx :req)
                              (zmtp:connect req client-endpoint)
                              (zmtp:send req (format nil "request from client ~D" c))
                              (zmtp:recv-string req)))))
        (dolist (r replies) (format t "~&~A~%" r))
        ;; CONTEXT-TERM wakes every blocked call with ZMTP:TERMINATED, closes the
        ;; sockets and joins the library's threads.
        (zmtp:context-term ctx)
        (mapc #'sb-thread:join-thread threads)
        t))))
