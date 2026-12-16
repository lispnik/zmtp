;;;; bench/throughput.lisp -- rough PUSH->PULL throughput per transport, and CURVE
;;;;
;;;;   sbcl --non-interactive --eval '(asdf:load-system "zmtp")' --load bench/throughput.lisp
;;;;
;;;; (or the same with ccl --batch or ecl, which need a final (uiop:quit) to exit).

(defun bench (endpoint n size &key curve)
  (multiple-value-bind (server-public server-secret) (zmtp:curve-keypair)
    (multiple-value-bind (client-public client-secret) (zmtp:curve-keypair)
      (zmtp:with-context (ctx)
        (zmtp:with-socket (pull ctx :pull)
          (zmtp:with-socket (push ctx :push)
            (when curve
              (setf (zmtp:socket-option pull :curve-server) t
                    (zmtp:socket-option pull :curve-secretkey) server-secret
                    (zmtp:socket-option push :curve-serverkey) server-public
                    (zmtp:socket-option push :curve-publickey) client-public
                    (zmtp:socket-option push :curve-secretkey) client-secret))
            (zmtp:connect push (zmtp:bind pull endpoint))
            (let* ((payload (make-array size :element-type '(unsigned-byte 8) :initial-element 7))
                   (start (get-internal-real-time))
                   (sender (bt2:make-thread
                            (lambda () (dotimes (i n) (zmtp:send push payload))))))
              (dotimes (i n) (zmtp:recv pull))
              (bt2:join-thread sender)
              (let ((secs (/ (- (get-internal-real-time) start) internal-time-units-per-second)))
                (format t "~28A~:[      ~;CURVE ~] ~7D x ~5D B: ~10:D msg/s ~8,1F MB/s~%"
                        endpoint curve n size (round n secs) (/ (* n size) secs 1e6))))))))))

(defun connect-time (curve)
  "Milliseconds from CONNECT to the first message arriving over a fresh TCP connection."
  (multiple-value-bind (server-public server-secret) (zmtp:curve-keypair)
    (multiple-value-bind (client-public client-secret) (zmtp:curve-keypair)
      (zmtp:with-context (ctx)
        (zmtp:with-socket (rep ctx :rep)
          (zmtp:with-socket (req ctx :req)
            (when curve
              (setf (zmtp:socket-option rep :curve-server) t
                    (zmtp:socket-option rep :curve-secretkey) server-secret
                    (zmtp:socket-option req :curve-serverkey) server-public
                    (zmtp:socket-option req :curve-publickey) client-public
                    (zmtp:socket-option req :curve-secretkey) client-secret))
            (let ((endpoint (zmtp:bind rep "tcp://127.0.0.1:*"))
                  (start (get-internal-real-time)))
              (zmtp:connect req endpoint)
              (zmtp:send req "x")
              (zmtp:recv rep)
              (/ (- (get-internal-real-time) start) (/ internal-time-units-per-second 1000)))))))))

(defun bench-handshakes (n)
  (dolist (curve '(nil t))
    (let ((times (sort (loop repeat n collect (connect-time curve)) #'<)))
      (format t "~:[NULL ~;CURVE~] connect to first message, median of ~D: ~,1F ms~%"
              curve n (float (nth (floor n 2) times))))))

(dolist (endpoint '("inproc://bench" "tcp://127.0.0.1:*"))
  (bench endpoint 500000 16)
  (bench endpoint 200000 4096))
(bench "tcp://127.0.0.1:*" 200000 16 :curve t)
(bench "tcp://127.0.0.1:*" 100000 4096 :curve t)
(bench-handshakes 30)
