;;;; examples/16-metadata-and-notifications.lisp -- knowing who your peers are
;;;;
;;;; A ROUTER sees routing ids, but often you want to know more about a peer, and
;;;; to hear when it arrives or leaves.
;;;;
;;;; - :metadata attaches custom properties to a socket's handshake.  Names must
;;;;   start with "X-".  The other side reads them, together with standard ones
;;;;   such as "Socket-Type" and "Peer-Address", using MESSAGE-PROPERTY on any
;;;;   message received from that connection.
;;;; - :router-notify makes a ROUTER deliver (routing-id "") when a peer connects
;;;;   and/or disconnects.  :hello-msg is sent to every peer when it connects, and
;;;;   :disconnect-msg is delivered to the ROUTER, from the peer, when it leaves.

(in-package #:zmtp-examples)

(defun metadata-and-notifications ()
  (zmtp:with-context (ctx)
    (zmtp:with-socket (server ctx :router :router-notify '(:connect :disconnect)
                                          :hello-msg "welcome!"
                                          :disconnect-msg "(gone)"
                                          :rcvtimeo 2000)
      (let ((endpoint (zmtp:bind server "tcp://127.0.0.1:*")))
        (flet ((next ()
                 (destructuring-bind (id body) (zmtp:recv-multipart server)
                   (values (sb-ext:octets-to-string id :external-format :utf-8)
                           (sb-ext:octets-to-string body :external-format :utf-8)))))
          (let ((worker (zmtp:make-socket ctx :dealer
                                          :routing-id "worker-7"
                                          :metadata '(("X-Service" . "image-resizer")
                                                      ("X-Version" . "2.1")))))
            (zmtp:connect worker endpoint)
            ;; The worker hears the hello message as soon as it is connected.
            (format t "~&worker got: ~A~%" (zmtp:recv-string worker))
            ;; The server first hears that the worker connected: an empty body.
            (multiple-value-bind (id body) (next)
              (format t "~&server: ~A connected (body ~S)~%" id body))
            (zmtp:send worker "ready for work")
            (multiple-value-bind (id body) (next)
              (format t "~&server: ~A says ~S~%" id body)
              ;; Properties of the connection the last message came from.
              (format t "~&  it is a ~A at ~A, running ~A ~A~%"
                      (zmtp:message-property server "Socket-Type")
                      (zmtp:message-property server "Peer-Address")
                      (zmtp:message-property server "X-Service")
                      (zmtp:message-property server "X-Version")))
            ;; The worker leaves: first the notification, then the disconnect
            ;; message, both tagged with the worker's routing id.
            (zmtp:close worker :linger 0)
            (multiple-value-bind (id body) (next)
              (format t "~&server: ~A disconnected (body ~S)~%" id body))
            (multiple-value-bind (id body) (next)
              (format t "~&server: from ~A: ~A~%" id body))
            t))))))
