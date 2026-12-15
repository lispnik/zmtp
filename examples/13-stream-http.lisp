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
;;;; Here a STREAM socket serves one HTTP request to an ordinary TCP client.

(in-package #:zmtp-examples)

(defun http-get (host port path)
  "A minimal HTTP client using plain sockets, with nothing ZeroMQ about it."
  (let ((socket (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (sb-bsd-sockets:socket-connect socket (sb-bsd-sockets:make-inet-address host) port)
    (let ((stream (sb-bsd-sockets:socket-make-stream socket :input t :output t
                                                            :element-type 'character
                                                            :external-format :latin-1)))
      (unwind-protect
           (progn (format stream "GET ~A HTTP/1.0~C~CHost: ~A~C~C~C~C"
                          path #\Return #\Linefeed host #\Return #\Linefeed #\Return #\Linefeed)
                  (finish-output stream)
                  (with-output-to-string (out)
                    (loop for line = (read-line stream nil) while line
                          do (write-line (string-right-trim '(#\Return) line) out))))
        (close stream)))))

(defun stream-http ()
  (zmtp:with-context (ctx)
    (zmtp:with-socket (server ctx :stream)
      (let* ((endpoint (zmtp:bind server "tcp://127.0.0.1:*"))
             (port (parse-integer endpoint :start (1+ (position #\: endpoint :from-end t))))
             (client (sb-thread:make-thread (lambda () (http-get "127.0.0.1" port "/hello"))
                                            :name "http client")))
        (loop
          (destructuring-bind (id data) (zmtp:recv-multipart server)
            (cond ((zerop (length data))
                   ;; A connect or disconnect notification.
                   (format t "~&server: connection event for peer ~A~%" id))
                  (t
                   (let ((request (sb-ext:octets-to-string data :external-format :latin-1)))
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
        (format t "~&client got:~%~A" (sb-thread:join-thread client))
        t))))
