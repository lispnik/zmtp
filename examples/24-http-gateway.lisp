;;;; examples/24-http-gateway.lisp -- an HTTP front end for ZeroMQ workers
;;;;
;;;; Web browsers speak HTTP, not ZMTP.  A gateway bridges the two: a STREAM socket
;;;; accepts plain TCP connections, and complete requests go to a pool of workers
;;;; over ZeroMQ:
;;;;
;;;;   HTTP clients --> STREAM [ gateway ] DEALER --> REP workers
;;;;
;;;; Three things to notice:
;;;;
;;;; - STREAM delivers bytes in whatever chunks TCP produces, so the gateway keeps a
;;;;   buffer per connection (keyed by routing id) and forwards a request only once
;;;;   it has the blank line that ends the headers.
;;;; - The STREAM socket announces each connection with (id "") when it opens and
;;;;   again when it closes, whoever closed it.  The gateway tells the two apart by
;;;;   whether it already knows the id.
;;;; - For the hop to the workers we use a DEALER talking to REP workers, and send
;;;;   each request as (stream-id "" request).  A REP socket treats everything up to
;;;;   the empty frame as an envelope: it hands the worker only the request, and
;;;;   puts the envelope back on the reply.  So the reply comes back to the gateway
;;;;   as (stream-id "" status body) and says which HTTP connection it is for, and
;;;;   the gateway needs no table of requests in flight.  The workers are ordinary
;;;;   lock-step REP loops that know nothing about HTTP connections.  The DEALER
;;;;   deals requests round-robin; if jobs vary a lot in cost, use a ROUTER backend
;;;;   with workers that say "ready" instead (the load-balancing broker pattern).
;;;;
;;;; Several HTTP clients connect at once, one of them sending its request in
;;;; dribs and drabs, and each checks that it got its own answer.

(in-package #:zmtp-examples)

(defun gw-http-get (port chunks)
  "Send CHUNKS (strings) to 127.0.0.1:PORT, pausing between them, and return the
whole response.  A plain socket client: nothing ZeroMQ about it."
  (let ((socket (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (sb-bsd-sockets:socket-connect socket (sb-bsd-sockets:make-inet-address "127.0.0.1") port)
    (let ((stream (sb-bsd-sockets:socket-make-stream socket :input t :output t
                                                            :element-type 'character
                                                            :external-format :latin-1
                                                            :timeout 5)))
      (unwind-protect
           (progn (dolist (chunk chunks)
                    (write-string chunk stream)
                    (finish-output stream)
                    (sleep 0.05))
                  ;; HTTP/1.0: the response ends when the server closes the connection.
                  (with-output-to-string (out)
                    (loop for line = (read-line stream nil) while line
                          do (write-line (string-right-trim '(#\Return) line) out))))
        (close stream)))))

(defun gw-handle (request worker)
  "The worker's job: turn the text of an HTTP request into (status body)."
  (let* ((line (subseq request 0 (position #\Return request)))   ; "GET /path HTTP/1.0"
         (path (subseq line (1+ (position #\Space line)) (position #\Space line :from-end t)))
         (n (and (eql 0 (search "/square?n=" path))
                 (parse-integer path :start 10 :junk-allowed t))))
    (cond (n (list "200 OK" (format nil "~D squared is ~D (worker ~D)" n (* n n) worker)))
          ((eql 0 (search "/echo/" path))
           (list "200 OK" (format nil "~A (worker ~D)" (subseq path 6) worker)))
          (t (list "404 Not Found" (format nil "no such page: ~A (worker ~D)" path worker))))))

(defun http-gateway (&key (workers 3))
  (let* ((ctx (zmtp:make-context))
         (http (zmtp:make-socket ctx :stream))
         (backend (zmtp:make-socket ctx :dealer))
         (http-endpoint (zmtp:bind http "tcp://127.0.0.1:*"))
         (port (parse-integer http-endpoint :start (1+ (position #\: http-endpoint :from-end t))))
         (worker-endpoint (zmtp:bind backend "inproc://http-workers"))
         (end-of-headers (coerce '(13 10 13 10) '(vector (unsigned-byte 8))))
         (threads '()))
    (labels ((spawn (name fn) (push (sb-thread:make-thread fn :name name) threads))
             (name (id) (format nil "~{~2,'0X~}" (coerce id 'list)))
             (octets->string (octets) (sb-ext:octets-to-string octets :external-format :latin-1))
             (respond (id status body)
               (zmtp:send-multipart
                http (list id (format nil "HTTP/1.0 ~A~C~CContent-Type: text/plain~C~C~
                                           Content-Length: ~D~C~C~C~C~A"
                                      status #\Return #\Linefeed #\Return #\Linefeed
                                      (length body) #\Return #\Linefeed #\Return #\Linefeed body)))
               ;; HTTP/1.0: closing the connection ends the response.
               (zmtp:send-multipart http (list id ""))))
      ;; The workers: ordinary REP loops.
      (dotimes (w workers)
        (let ((w w))
          (spawn (format nil "worker ~D" w)
                 (lambda ()
                   (zmtp:with-socket (rep ctx :rep)
                     (zmtp:connect rep worker-endpoint)
                     (handler-case
                         (loop (zmtp:send-multipart rep (gw-handle (zmtp:recv-string rep) w)))
                       ((or zmtp:terminated zmtp:socket-closed) () nil)))))))
      ;; The gateway: one thread owns both sockets and polls them together.
      (spawn "gateway"
             (lambda ()
               ;; Routing id -> the octets received so far, or :FORWARDED once the
               ;; request has gone to a worker.  Ids are octet vectors, hence EQUALP.
               (let ((connections (make-hash-table :test #'equalp)))
                 (handler-case
                     (loop
                       (let ((ready (zmtp:poll `((,http :pollin) (,backend :pollin)))))
                         (when (assoc http ready)
                           (destructuring-bind (id data) (zmtp:recv-multipart http)
                             (let ((buffer (gethash id connections)))
                               (cond ((and (zerop (length data)) (null buffer))
                                      ;; (id "") for an id we don't know: a new connection.
                                      (format t "~&gateway: ~A connected~%" (name id))
                                      (setf (gethash id connections)
                                            (make-array 0 :element-type '(unsigned-byte 8)
                                                          :adjustable t :fill-pointer 0)))
                                     ((zerop (length data))
                                      ;; (id "") for an id we know: the connection is gone.
                                      (format t "~&gateway: ~A disconnected~%" (name id))
                                      (remhash id connections))
                                     ((eq buffer :forwarded)) ; bytes after the request: ignored
                                     (t
                                      ;; Part of a request: keep it until the headers end.
                                      (loop for octet across data do (vector-push-extend octet buffer))
                                      (format t "~&gateway: ~A sent ~D bytes~%" (name id) (length data))
                                      (when (search end-of-headers buffer)
                                        (format t "~&gateway: ~A's request is complete: ~S~%" (name id)
                                                (let ((text (octets->string buffer)))
                                                  (subseq text 0 (position #\Return text))))
                                        ;; The STREAM routing id travels as the envelope.
                                        (zmtp:send-multipart backend (list id "" (subseq buffer 0)))
                                        (setf (gethash id connections) :forwarded)))))))
                         (when (assoc backend ready)
                           ;; The reply brings its envelope back: (id "" status body).
                           (destructuring-bind (id empty status body) (zmtp:recv-multipart backend)
                             (declare (ignore empty))
                             (handler-case (respond id (octets->string status) (octets->string body))
                               ;; The client hung up while a worker was busy with it.
                               (zmtp:host-unreachable ()
                                 (format t "~&gateway: ~A has gone, reply dropped~%" (name id))))))))
                   ((or zmtp:terminated zmtp:socket-closed) () nil)))))
      ;; Several HTTP clients at once, each with the answer it should get.  The last
      ;; one sends its request in pieces, splitting even the request line.
      (let* ((crlf (format nil "~C~C" #\Return #\Linefeed))
             (requests
               `(("/square?n=7" "49" ,(format nil "GET /square?n=7 HTTP/1.0~A~A" crlf crlf))
                 ("/square?n=12" "144" ,(format nil "GET /square?n=12 HTTP/1.0~A~A" crlf crlf))
                 ("/echo/hello" "hello" ,(format nil "GET /echo/hello HTTP/1.0~A~A" crlf crlf))
                 ("/missing" "404" ,(format nil "GET /missing HTTP/1.0~A~A" crlf crlf))
                 ("/square?n=9" "81" "GE" "T /square?n=9 HTT"
                                     ,(format nil "P/1.0~AHost: local" crlf)
                                     ,(format nil "host~A~A" crlf crlf))))
             (clients (loop for (path nil . chunks) in requests
                            collect (let ((chunks chunks))
                                      (sb-thread:make-thread
                                       (lambda ()
                                         (handler-case (gw-http-get port chunks)
                                           (error (e) (format nil "client failed: ~A" e))))
                                       :name path))))
             (responses (mapcar #'sb-thread:join-thread clients))
             (all-right t))
        (loop for (path expected) in requests
              for response in responses
              for status = (subseq response 0 (position #\Newline response))
              for body = (let ((blank (search (format nil "~%~%") response)))
                           (if blank (string-trim '(#\Newline) (subseq response blank)) ""))
              for right = (search expected response)
              do (format t "~&client ~A got ~S, ~S~:[ -- WRONG~;~]~%" path status body right)
                 (unless right (setf all-right nil)))
        ;; Shut down: CONTEXT-TERM wakes the gateway and the workers with ZMTP:TERMINATED.
        (zmtp:context-term ctx)
        (mapc #'sb-thread:join-thread threads)
        all-right))))
