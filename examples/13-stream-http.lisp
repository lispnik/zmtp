;;;; examples/13-stream-http.lisp -- STREAM: talking to programs that don't speak ZMTP
;;;;
;;;; A STREAM socket accepts or makes plain TCP connections, with no ZeroMQ framing
;;;; or handshake, so it can serve HTTP, a line protocol, or anything else.  It
;;;; works like a ROUTER:
;;;;
;;;; - every message is (routing-id data);
;;;; - a peer connecting or disconnecting arrives as (routing-id "");
;;;; - data arrives in whatever chunks the network delivers, so a request may come
;;;;   in several pieces (a real server would buffer until it has a whole one);
;;;; - sending (routing-id data) writes the bytes; sending (routing-id "") closes
;;;;   that connection.
;;;;
;;;; Here a STREAM socket serves one HTTP request to an ordinary TCP client.  The
;;;; client is a STREAM socket too, since a STREAM socket that connects is just a
;;;; plain TCP client; curl or a web browser would get the same answer.

(in-package #:zmtp-examples)

(defun http-get (ctx host port path)
  "A minimal HTTP/1.0 client: plain TCP through a STREAM socket, so nothing
ZeroMQ goes over the wire."
  (zmtp:with-socket (client ctx :stream :rcvtimeo 5000)    ; never wait forever
    (zmtp:connect client (format nil "tcp://~A:~D" host port))
    ;; A connecting STREAM socket also announces its connection as (id ""), and
    ;; that id is how we address the server.
    (let ((server (first (zmtp:recv-multipart client))))
      (zmtp:send-multipart client
                           (list server (format nil "GET ~A HTTP/1.0~C~CHost: ~A~C~C~C~C"
                                                path #\Return #\Linefeed host
                                                #\Return #\Linefeed #\Return #\Linefeed)))
      ;; HTTP/1.0: the response ends when the server closes the connection, which
      ;; arrives as (id "").
      (remove #\Return
              (with-output-to-string (out)
                (loop for (nil data) = (zmtp:recv-multipart client)
                      until (zerop (length data))
                      do (write-string (babel:octets-to-string data :encoding :latin-1)
                                       out)))))))

(defun stream-http ()
  (zmtp:with-context (ctx)
    (zmtp:with-socket (server ctx :stream)
      (let* ((endpoint (zmtp:bind server "tcp://127.0.0.1:*"))
             (port (parse-integer endpoint :start (1+ (position #\: endpoint :from-end t))))
             (client (bt2:make-thread (lambda () (http-get ctx "127.0.0.1" port "/hello"))
                                      :name "http client")))
        (loop
          (destructuring-bind (id data) (zmtp:recv-multipart server)
            (cond ((zerop (length data))
                   ;; A connect or disconnect notification.
                   (format t "~&server: connection event for peer ~A~%" id))
                  (t
                   (let ((request (babel:octets-to-string data :encoding :latin-1)))
                     (format t "~&server: received ~S~%"
                             (subseq request 0 (position #\Return request)))
                     (let ((body "Hello from a ZeroMQ STREAM socket!"))
                       (zmtp:send-multipart
                        server
                        (list id (format nil "HTTP/1.0 200 OK~C~CContent-Type: text/plain~C~CContent-Length: ~D~C~C~C~C~A"
                                         #\Return #\Linefeed #\Return #\Linefeed (length body)
                                         #\Return #\Linefeed #\Return #\Linefeed body))))
                     ;; HTTP/1.0: close the connection to end the response.
                     (zmtp:send-multipart server (list id ""))
                     (return))))))
        (format t "~&client got:~%~A~&" (bt2:join-thread client))
        t))))
