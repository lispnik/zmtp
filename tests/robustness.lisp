;;;; tests/robustness.lisp -- the engine under hostile or awkward peers and
;;;; conditions: heartbeat timing, slow frames, PING floods, oversized
;;;; handshake frames, resource exhaustion and teardown races

(in-package #:zmtp-tests)

(def-suite :zmtp/robustness :in :zmtp)
(in-suite :zmtp/robustness)

(defun raw-peer-read-greeting (st)
  "Read the 64-octet greeting our socket sends a raw peer."
  (let ((g (make-array 64 :element-type '(unsigned-byte 8))))
    (assert (= 64 (read-sequence g st)))
    g))

(defun read-available-p (raw ms)
  "True if RAW becomes readable (data or EOF) within MS milliseconds."
  (zmtp::wait-fd (zmtp::raw-fd raw) :input (/ ms 1000.0)))

;;; Heartbeats

(test heartbeat-timeout-runs-from-the-ping
  ;; A peer whose PONGs take 20 ms, then 150 ms, alternately, with a 200 ms
  ;; heartbeat interval and timeout: every PING is answered well within the
  ;; timeout, but the gap between two answers (up to ~330 ms) exceeds it.  The
  ;; connection must survive (libzmq times each PING, not the silence).
  (with-ctx ()
    (let* ((pair (sock :pair :heartbeat-ivl 200)) (ep (bind-fresh pair :tcp)))
      (multiple-value-bind (st raw) (raw-null-peer ep :pair)
        (declare (ignore raw))
        (unwind-protect
             (let* ((start (zmtp::now-ms))
                    (pings 0)
                    (peer (bt2:make-thread
                           (lambda ()
                             (handler-case
                                 (let ((reader (zmtp::stream-reader st)))
                                   (raw-peer-read-greeting st)
                                   (loop
                                     (multiple-value-bind (body more command) (zmtp::read-frame reader)
                                       (declare (ignore more))
                                       (when (and command (zmtp::command-name-p body "PING"))
                                         (sleep (if (evenp (incf pings)) 0.15 0.02))
                                         (zmtp::write-frame st (zmtp::make-command "PONG") :command t)
                                         (when (> (- (zmtp::now-ms) start) 1500)
                                           (zmtp::write-frame st (str "alive"))
                                           (finish-output st)
                                           (return :ok))
                                         (finish-output st)))))
                               (error () :eof))))))
               (is (eq :ok (bt2:join-thread peer)))
               (is (string= "alive" (recv-string pair)))
               (is (>= pings 5)))
          (close-raw-stream st))))))

(test heartbeat-timeout-drops-a-silent-peer
  ;; A peer that never answers is dropped about one interval plus one timeout in.
  (with-ctx ()
    (let* ((pair (sock :pair :heartbeat-ivl 100 :heartbeat-timeout 200)) (ep (bind-fresh pair :tcp)))
      (multiple-value-bind (st raw) (raw-null-peer ep :pair)
        (declare (ignore raw))
        (unwind-protect
             (let ((start (zmtp::now-ms)))
               (raw-peer-read-greeting st)
               (is (null (ignore-errors (loop (unless (read-byte st nil nil) (return nil))))))
               (let ((elapsed (- (zmtp::now-ms) start)))
                 (is (<= 250 elapsed 2000) "dropped after ~~300 ms, not ~D ms" elapsed)))
          (close-raw-stream st))))))
