;;;; examples/09-plain-and-zap.lisp -- PLAIN passwords, checked by a ZAP socket
;;;;
;;;; PLAIN sends a username and password in clear text, so use it only on trusted
;;;; networks (or inside something encrypted).  The server sets :plain-server T;
;;;; clients set :plain-username and :plain-password.
;;;;
;;;; Instead of a Lisp function (see curve-security), authentication can be done
;;;; the libzmq way: a socket bound to inproc://zeromq.zap.01 in the same context
;;;; answers ZAP requests (RFC 27).  This is how CZMQ's zauth works with libzmq, and it
;;;; lets one handler serve every socket in a context.
;;;;
;;;; Request:  "1.0" request-id domain address identity mechanism credentials...
;;;; Reply:    "1.0" request-id status-code status-text user-id metadata

(in-package #:zmtp-examples)

(defun plain-and-zap ()
  (let ((passwords '(("admin" . "secret"))))
    (zmtp:with-context (ctx)
      (zmtp:with-socket (zap ctx :rep)
        (zmtp:bind zap "inproc://zeromq.zap.01")
        (let ((handler
                (sb-thread:make-thread
                 (lambda ()
                   (handler-case
                       (loop
                         (destructuring-bind (version id domain address identity mechanism
                                              &optional username password)
                             (mapcar (lambda (f) (sb-ext:octets-to-string f :external-format :utf-8))
                                     (zmtp:recv-multipart zap))
                           (declare (ignore domain identity))
                           (let ((ok (and (string= mechanism "PLAIN")
                                          (equal password (cdr (assoc username passwords
                                                                      :test #'equal))))))
                             (format t "~&ZAP: ~A login by ~S from ~A: ~:[denied~;ok~]~%"
                                     mechanism username address ok)
                             (zmtp:send-multipart zap (list version id
                                                            (if ok "200" "400")
                                                            (if ok "OK" "Bad password")
                                                            (if ok username "")
                                                            "")))))
                     ;; CONTEXT-TERM below ends the loop: the blocked RECV
                     ;; signals TERMINATED, or SOCKET-CLOSED if the socket was
                     ;; closed first.
                     ((or zmtp:terminated zmtp:socket-closed) () nil)))
                 :name "ZAP handler")))
          (zmtp:with-socket (server ctx :rep :plain-server t :rcvtimeo 1000)
            (let ((endpoint (zmtp:bind server "tcp://127.0.0.1:*")))
              (flet ((try (user password)
                       (zmtp:with-socket (client ctx :req :plain-username user
                                                          :plain-password password
                                                          :rcvtimeo 1000 :linger 0
                                                          ;; A refused client keeps
                                                          ;; retrying; slow it down.
                                                          :reconnect-ivl 5000)
                         (zmtp:connect client endpoint)
                         (zmtp:send client "status?")
                         (handler-case
                             (progn
                               (format t "~&server: request from ~S~%"
                                       (progn (zmtp:recv-string server)
                                              (zmtp:message-property server "User-Id")))
                               (zmtp:send server "all systems go")
                               (format t "~&~A got: ~A~%" user (zmtp:recv-string client)))
                           (zmtp:again () (format t "~&~A: no reply~%" user))))))
                (try "admin" "secret")
                (try "admin" "guess"))))
          (zmtp:context-term ctx)
          (sb-thread:join-thread handler)
          t)))))
