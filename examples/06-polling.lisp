;;;; examples/06-polling.lisp -- POLL: waiting on several sockets at once
;;;;
;;;; A plain RECV blocks on one socket.  To serve several, POLL waits until any of
;;;; them is ready (or a timeout passes) and says which.  Each item is a socket
;;;; followed by the events you care about: :pollin (a message can be received)
;;;; and/or :pollout (a message can be sent without blocking).

(in-package #:zmtp-examples)

(defun polling ()
  (zmtp:with-context (ctx)
    (zmtp:with-socket (commands ctx :pull)
      (zmtp:with-socket (updates ctx :sub)
        (zmtp:with-socket (command-sender ctx :push)
          ;; :linger 0: when closed, drop anything still queued.  We stop at QUIT,
          ;; possibly leaving an update unread, and with the default (:linger -1)
          ;; CLOSE would wait for the subscriber to read it.
          (zmtp:with-socket (publisher ctx :pub :linger 0)
            (zmtp:bind commands "inproc://commands")
            (zmtp:bind publisher "inproc://updates")
            (zmtp:connect command-sender "inproc://commands")
            (zmtp:subscribe updates "")
            (zmtp:connect updates "inproc://updates")
            ;; Some traffic on both sockets.
            (zmtp:send publisher "price 101.5")
            (zmtp:send command-sender "buy 10")
            (zmtp:send publisher "price 101.7")
            (zmtp:send command-sender "QUIT")
            (loop
              ;; Wait at most 1000 ms.  POLL returns the ready items as
              ;; (socket . events), or NIL when the timeout passes.
              (let ((ready (zmtp:poll `((,commands :pollin) (,updates :pollin))
                                      :timeout 1000)))
                (when (null ready)
                  (format t "~&nothing for a second; giving up~%")
                  (return))
                (dolist (item ready)
                  (let ((socket (car item)))
                    ;; Only the sockets that are ready are returned, so these
                    ;; RECVs do not block.
                    (cond ((eq socket updates)
                           (format t "~&update:  ~A~%" (zmtp:recv-string updates)))
                          ((eq socket commands)
                           (let ((command (zmtp:recv-string commands)))
                             (format t "~&command: ~A~%" command)
                             (when (string= command "QUIT")
                               (return-from polling t)))))))))))))))
