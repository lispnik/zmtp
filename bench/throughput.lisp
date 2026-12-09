;;;; bench/throughput.lisp -- rough PUSH->PULL throughput per transport
;;;;
;;;;   sbcl --non-interactive --eval '(asdf:load-system "zmtp")' --load bench/throughput.lisp

(defun bench (endpoint n size)
  (zmtp:with-context (ctx)
    (zmtp:with-socket (pull ctx :pull)
      (zmtp:with-socket (push ctx :push)
        (zmtp:connect push (zmtp:bind pull endpoint))
        (let* ((payload (make-array size :element-type '(unsigned-byte 8) :initial-element 7))
               (start (get-internal-real-time))
               (sender (sb-thread:make-thread
                        (lambda () (dotimes (i n) (zmtp:send push payload))))))
          (dotimes (i n) (zmtp:recv pull))
          (sb-thread:join-thread sender)
          (let ((secs (/ (- (get-internal-real-time) start) internal-time-units-per-second)))
            (format t "~28A ~7D x ~5D B: ~10:D msg/s~%" endpoint n size (round n secs))))))))

(dolist (endpoint '("inproc://bench" "tcp://127.0.0.1:*"))
  (bench endpoint 500000 16)
  (bench endpoint 200000 4096))
