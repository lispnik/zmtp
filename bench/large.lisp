;;;; bench/large.lisp -- large-message throughput and how much each byte gets copied
;;;;
;;;;   sbcl --non-interactive --eval '(asdf:load-system "zmtp")' --load bench/large.lisp
;;;;
;;;; "alloc/byte" is the memory allocated per byte transferred, sender and receiver
;;;; together.  The receiver must allocate each message once (1.0); anything above
;;;; that is copying (or garbage) inside the library.  It is unaffected by machine
;;;; load, unlike the MB/s figure.

(defun bench-large (endpoint n size &key maxmsgsize)
  (zmtp:with-context (ctx)
    (zmtp:with-socket (pull ctx :pull :maxmsgsize (or maxmsgsize -1))
      (zmtp:with-socket (push ctx :push)
        (zmtp:connect push (zmtp:bind pull endpoint))
        (let ((payload (make-array size :element-type '(unsigned-byte 8) :initial-element 7)))
          ;; Warm up the connection.
          (zmtp:send push payload)
          (zmtp:recv pull)
          (sb-ext:gc :full t)
          (let* ((consed-before (sb-ext:get-bytes-consed))
                 (start (get-internal-real-time))
                 (sender (sb-thread:make-thread
                          (lambda () (dotimes (i n) (zmtp:send push payload))))))
            (dotimes (i n) (zmtp:recv pull))
            (sb-thread:join-thread sender)
            (let ((secs (/ (- (get-internal-real-time) start) internal-time-units-per-second))
                  (consed (- (sb-ext:get-bytes-consed) consed-before)))
              (format t "~22A ~5D x ~10:D B~:[~; (maxmsgsize)~]: ~8,1F MB/s  alloc/byte ~5,2F~%"
                      (subseq endpoint 0 (position #\: endpoint :from-end t))
                      n size maxmsgsize (/ (* n size) secs 1e6) (/ consed (* n size))))))))))

(dolist (endpoint (list "tcp://127.0.0.1:*"
                        (format nil "ipc:///tmp/zmtp-bench-~D.sock" (sb-posix:getpid))))
  (bench-large endpoint 4000 (* 64 1024))
  (bench-large endpoint 400 (* 1024 1024))
  (bench-large endpoint 40 (* 16 1024 1024))
  ;; With a :maxmsgsize, a frame within it is read in one piece: no chunk joining.
  (bench-large endpoint 40 (* 16 1024 1024) :maxmsgsize (* 64 1024 1024)))
