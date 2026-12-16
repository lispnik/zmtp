;;;; bench/large.lisp -- large-message throughput and how much each byte gets copied
;;;;
;;;;   sbcl --non-interactive --eval '(asdf:load-system "zmtp")' --load bench/large.lisp
;;;;
;;;; (or the same with ccl --batch or ecl, which need a final (uiop:quit) to exit).
;;;;
;;;; "alloc/byte" is the memory allocated per byte transferred, sender and receiver
;;;; together.  The receiver must allocate each message once (1.0); anything above
;;;; that is copying (or garbage) inside the library.  It is unaffected by machine
;;;; load, unlike the MB/s figure.  Counting allocation has no portable interface,
;;;; hence the implementation-specific BYTES-ALLOCATED.

(defun full-gc ()
  #+sbcl (sb-ext:gc :full t)
  #+ccl (ccl:gc)
  #+ecl (ext:gc t))

(defun bytes-allocated ()
  "Bytes allocated so far by this Lisp (all threads), or NIL if unknown."
  #+sbcl (sb-ext:get-bytes-consed)
  #+ecl (values (si:gc-stats t))
  ;; CCL's own total misses what other threads allocate, so it would mislead.
  #-(or sbcl ecl) nil)

(defun bench-large (endpoint n size &key maxmsgsize)
  (zmtp:with-context (ctx)
    (zmtp:with-socket (pull ctx :pull :maxmsgsize (or maxmsgsize -1))
      (zmtp:with-socket (push ctx :push)
        (zmtp:connect push (zmtp:bind pull endpoint))
        (let ((payload (make-array size :element-type '(unsigned-byte 8) :initial-element 7)))
          ;; Warm up the connection.
          (zmtp:send push payload)
          (zmtp:recv pull)
          (full-gc)
          (let* ((consed-before (bytes-allocated))
                 (start (get-internal-real-time))
                 (sender (bt2:make-thread
                          (lambda () (dotimes (i n) (zmtp:send push payload))))))
            (dotimes (i n) (zmtp:recv pull))
            (bt2:join-thread sender)
            (let ((secs (/ (- (get-internal-real-time) start) internal-time-units-per-second))
                  (consed (and consed-before (- (bytes-allocated) consed-before))))
              (format t "~22A ~5D x ~10:D B~:[~; (maxmsgsize)~]: ~8,1F MB/s  alloc/byte ~:[  n/a~;~:*~5,2F~]~%"
                      (subseq endpoint 0 (position #\: endpoint :from-end t))
                      n size maxmsgsize (/ (* n size) secs 1e6)
                      (and consed (/ consed (* n size)))))))))))

(dolist (endpoint (list "tcp://127.0.0.1:*"
                        (format nil "ipc:///tmp/zmtp-bench-~36R.sock"
                                (random (expt 2 40) (make-random-state t)))))
  (bench-large endpoint 4000 (* 64 1024))
  (bench-large endpoint 400 (* 1024 1024))
  (bench-large endpoint 40 (* 16 1024 1024))
  ;; With a :maxmsgsize, a frame within it is read in one piece: no chunk joining.
  (bench-large endpoint 40 (* 16 1024 1024) :maxmsgsize (* 64 1024 1024)))
