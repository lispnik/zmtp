;;;; examples/01-hello-world.lisp -- REQ/REP: the smallest useful program
;;;;
;;;; A REP ("reply") socket answers requests from REQ ("request") sockets.  REQ and
;;;; REP enforce strict turn-taking: a REQ must send, then receive, then send ...;
;;;; a REP must receive, then send.  Doing things out of order signals FSM-ERROR.

(in-package #:zmtp-examples)

(defun hello-world ()
  ;; A context owns sockets and their background threads.  WITH-CONTEXT terminates
  ;; it on exit, which closes any sockets still open.
  (zmtp:with-context (ctx)
    (zmtp:with-socket (server ctx :rep)
      ;; Binding to port * picks a free port; BIND returns the actual endpoint,
      ;; e.g. "tcp://127.0.0.1:53114", which is what clients connect to.
      (let ((endpoint (zmtp:bind server "tcp://127.0.0.1:*")))
        ;; The server runs in its own thread, as it would in its own process.
        (let ((thread (sb-thread:make-thread
                       (lambda ()
                         (dotimes (i 3)
                           ;; RECV-STRING decodes the frame as UTF-8.
                           (let ((request (zmtp:recv-string server)))
                             (zmtp:send server (format nil "World (reply to ~A)" request)))))
                       :name "hello server")))
          (zmtp:with-socket (client ctx :req)
            ;; CONNECT returns at once.  The connection is made in the background,
            ;; and messages sent before it completes are queued, so the order of
            ;; bind and connect doesn't matter.
            (zmtp:connect client endpoint)
            (dotimes (i 3)
              (zmtp:send client (format nil "Hello #~D" i))
              (format t "~&client got: ~A~%" (zmtp:recv-string client))))
          (sb-thread:join-thread thread)
          t)))))
