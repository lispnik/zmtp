;;;; examples/08-curve-security.lisp -- CURVE: encryption and authentication
;;;;
;;;; With CURVE (CurveZMQ), every connection is encrypted and the client verifies
;;;; the server's identity.  Each side has a long-term key pair.
;;;;
;;;; - The server sets :curve-server T and its :curve-secretkey.
;;;; - A client needs the server's PUBLIC key (:curve-serverkey) plus its own key
;;;;   pair (:curve-publickey, :curve-secretkey).  Connecting to a server with a
;;;;   different key fails the handshake.
;;;;
;;;; CURVE alone lets any client in.  To decide WHICH clients may connect, give the
;;;; context a ZAP handler: a function called for every new connection.  It gets
;;;; a plist describing the peer and returns a status: "200" accepts, "400"
;;;; refuses.  An optional second value becomes the peer's "User-Id".

(in-package #:zmtp-examples)

(defun curve-security ()
  ;; CURVE-KEYPAIR returns (values public secret) as 40-character Z85 strings,
  ;; easy to put in a config file.
  (multiple-value-bind (server-public server-secret) (zmtp:curve-keypair)
    (multiple-value-bind (alice-public alice-secret) (zmtp:curve-keypair)
      (multiple-value-bind (mallory-public mallory-secret) (zmtp:curve-keypair)
        (let ((allowed (list (cons alice-public "alice"))))
          (zmtp:with-context
              (ctx :zap-handler
                   (lambda (request)
                     ;; For CURVE, :credentials holds the client's public key (32
                     ;; octets).
                     (let* ((key (zmtp:z85-encode (first (getf request :credentials))))
                            (user (cdr (assoc key allowed :test #'string=))))
                       (format t "~&ZAP: ~A connection from ~A: ~:[refused~;accepted as ~:*~A~]~%"
                               (getf request :mechanism) (getf request :address) user)
                       (if user (values "200" user) "400"))))
            (zmtp:with-socket (server ctx :rep :curve-server t :curve-secretkey server-secret)
              (let ((endpoint (zmtp:bind server "tcp://127.0.0.1:*")))
                ;; Alice is on the list.
                (zmtp:with-socket (alice ctx :req :curve-serverkey server-public
                                                  :curve-publickey alice-public
                                                  :curve-secretkey alice-secret)
                  (zmtp:connect alice endpoint)
                  (zmtp:send alice "hello, securely")
                  (format t "~&server got ~S from user ~S~%"
                          (zmtp:recv-string server)
                          ;; The ZAP handler's user id travels with each message.
                          (zmtp:message-property server "User-Id"))
                  (zmtp:send server "welcome")
                  (format t "~&alice got ~S~%" (zmtp:recv-string alice)))
                ;; Mallory has a valid key pair but is not on the list: the
                ;; handshake is refused and nothing gets through.
                (zmtp:with-socket (mallory ctx :req :curve-serverkey server-public
                                                    :curve-publickey mallory-public
                                                    :curve-secretkey mallory-secret
                                                    :rcvtimeo 500 :linger 0
                                                    ;; A refused client keeps
                                                    ;; retrying; slow it down.
                                                    :reconnect-ivl 5000)
                  (zmtp:connect mallory endpoint)
                  (zmtp:send mallory "let me in")
                  (handler-case (zmtp:recv-string mallory)
                    (zmtp:again ()
                      (format t "~&mallory: no reply (refused)~%"))))
                t))))))))
