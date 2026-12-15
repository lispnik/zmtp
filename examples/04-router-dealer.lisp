;;;; examples/04-router-dealer.lisp -- ROUTER/DEALER: an asynchronous server
;;;;
;;;; REQ/REP is lock-step: one request, one reply.  DEALER and ROUTER drop that rule.
;;;;
;;;; - A DEALER can send any number of messages without waiting for replies.
;;;; - A ROUTER talks to many peers and tells them apart by a ROUTING ID.  Every
;;;;   message it receives arrives with the sender's id as an extra first frame:
;;;;   (id frame ...).  To reply, send (id frame ...); the ROUTER strips the id
;;;;   and delivers the rest to that peer.
;;;;
;;;; A client may choose its id with the :routing-id option; otherwise the ROUTER
;;;; makes one up.

(in-package #:zmtp-examples)

(defun router-dealer ()
  (zmtp:with-context (ctx)
    (zmtp:with-socket (server ctx :router)
      (let* ((endpoint (zmtp:bind server "tcp://127.0.0.1:*"))
             (names '("alice" "bob"))
             (clients (loop for name in names
                            collect (zmtp:make-socket ctx :dealer :routing-id name))))
        (dolist (c clients) (zmtp:connect c endpoint))
        ;; Each client fires off several requests without waiting for a reply.
        (loop for c in clients
              for name in names
              do (dotimes (i 2)
                   (zmtp:send c (format nil "job ~D from ~A" i name))))
        ;; The server sees (routing-id body) and answers whichever client asked.
        (dotimes (i 4)
          (destructuring-bind (id body) (zmtp:recv-multipart server)
            (let ((who (sb-ext:octets-to-string id :external-format :utf-8))
                  (what (sb-ext:octets-to-string body :external-format :utf-8)))
              (format t "~&server: ~S from client ~S~%" what who)
              ;; Replying: the routing id first, then the reply.
              (zmtp:send-multipart server (list id (format nil "done: ~A" what))))))
        ;; Each DEALER gets only the replies meant for it.
        (loop for c in clients
              for name in names
              do (dotimes (i 2)
                   (format t "~&~A got: ~A~%" name (zmtp:recv-string c))))
        (mapc #'zmtp:close clients)
        t))))
