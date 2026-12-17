;;;; tests/engine-robustness.lisp -- the engine under hostile or awkward peers and
;;;; conditions: heartbeat timing, slow frames, PING floods, oversized
;;;; handshake frames, resource exhaustion and teardown races

(in-package #:zmtp-tests)

(def-suite :zmtp/engine-robustness :in :zmtp)
(in-suite :zmtp/engine-robustness)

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

;;; Option values libzmq gives a special meaning

(test handshake-ivl-zero-disables-the-limit
  ;; libzmq: 0 means no handshake time limit (it used to fail every handshake at once).
  (with-ctx ()
    (let* ((a (sock :pair :handshake-ivl 0)) (ep (bind-fresh a :tcp))
           (b (sock :pair :handshake-ivl 0)))
      (connect b ep)
      (send b "x")
      (is (string= "x" (recv-string a)))))
  ;; ... so a silent peer is not dropped for it.
  (with-ctx ()
    (let* ((a (sock :pair :handshake-ivl 0)) (ep (bind-fresh a :tcp)))
      (multiple-value-bind (st raw) (raw-tcp-client ep)
        (unwind-protect
             (progn (raw-peer-read-greeting st)
                    (is (not (read-available-p raw 400)) "still open, nothing sent"))
          (close-raw-stream st))))))

(test heartbeat-timeout-minus-one-means-the-interval
  ;; libzmq's default :heartbeat-timeout is -1, "use :heartbeat-ivl".
  (with-ctx ()
    (let* ((a (sock :pair :heartbeat-ivl 50 :heartbeat-timeout -1)) (ep (bind-fresh a :tcp))
           (b (sock :pair :heartbeat-ivl 50 :heartbeat-timeout 0))
           (mon (monitored b)))
      (connect b ep)
      (send b "x")
      (is (string= "x" (recv-string a)))
      (sleep 0.5)
      (send a "still here")
      (is (string= "still here" (recv-string b)))
      (let ((events (mapcar #'first (loop for ev = (handler-case (multiple-value-list (zmtp:recv-event mon :dontwait t))
                                                      (zmtp:again () nil))
                                          while ev collect ev))))
        (is (member :handshake-succeeded events))
        (is (not (member :disconnected events)) "never dropped: ~S" events)))))

;;; PING floods

(defun ping-command (ttl-ds context)
  (zmtp::make-command "PING" (zmtp::put-u16be (zmtp::make-octets 2) 0 ttl-ds) context))

(test ping-flood-keeps-one-short-pong
  ;; Each PING's PONG replaces an unsent older one, and echoes at most 16
  ;; octets of context (RFC 37), so a flood of PINGs cannot pile up PONGs.
  (let ((e (make-instance 'zmtp::engine :sig (zmtp::make-signaler "test"))))
    (dotimes (i 1000)
      (zmtp::engine-handle-command
       e (ping-command 0 (make-array 1000 :element-type '(unsigned-byte 8) :initial-element (mod i 256)))))
    (let ((pong (zmtp::engine-pop-control e)))
      (multiple-value-bind (name context) (zmtp::parse-command pong)
        (is (string= "PONG" name))
        (is (equalp (make-array 16 :element-type '(unsigned-byte 8) :initial-element (mod 999 256))
                    context))))
    (is (null (zmtp::engine-pop-control e)) "only the newest PONG was kept"))
  ;; Other control frames queue in order.
  (let ((e (make-instance 'zmtp::engine :sig (zmtp::make-signaler "test"))))
    (dotimes (i 5) (zmtp::engine-queue-control e (octs i)))
    (is (equalp (list (octs 0) (octs 1) (octs 2)) (loop repeat 3 collect (zmtp::engine-pop-control e))))
    (zmtp::engine-queue-control e (octs 5))
    (is (equalp (list (octs 3) (octs 4) (octs 5) nil) (loop repeat 4 collect (zmtp::engine-pop-control e))))
    (zmtp::engine-queue-control e (octs 6))
    (is (equalp (octs 6) (zmtp::engine-pop-control e)))))

(test pong-echoes-at-most-16-octets-of-context
  (with-ctx ()
    (let* ((pair (sock :pair)) (ep (bind-fresh pair :tcp)))
      (multiple-value-bind (st raw) (raw-null-peer ep :pair)
        (declare (ignore raw))
        (unwind-protect
             (let ((context (make-array 100 :element-type '(unsigned-byte 8))))
               (dotimes (i 100) (setf (aref context i) i))
               (raw-peer-read-greeting st)
               (zmtp::write-frame st (ping-command 0 context) :command t)
               (finish-output st)
               (let ((reader (zmtp::stream-reader st)))
                 (loop
                   (multiple-value-bind (body more command) (zmtp::read-frame reader)
                     (declare (ignore more))
                     (when (and command (zmtp::command-name-p body "PONG"))
                       (is (equalp (subseq context 0 16) (nth-value 1 (zmtp::parse-command body))))
                       (return))))))
          (close-raw-stream st))))))

;;; Memory a peer can pin before authenticating

(test handshake-rejects-large-commands
  ;; Before the handshake is done a command may not exceed 256 KiB: a peer that
  ;; declares more is dropped at once rather than given a buffer to fill.
  (with-ctx ()
    (let* ((pair (sock :pair)) (ep (bind-fresh pair :tcp)))
      (multiple-value-bind (st raw) (raw-tcp-client ep)
        (unwind-protect
             (progn
               (write-sequence (zmtp::make-greeting "NULL" nil) st)
               ;; A long command frame header claiming 262145 octets, and no body.
               (write-sequence (octs 6 0 0 0 0 0 4 0 1) st)
               (finish-output st)
               (raw-peer-read-greeting st)
               (let ((start (zmtp::now-ms)))
                 (is (read-available-p raw 2000))
                 (is (null (ignore-errors (loop (unless (read-byte st nil nil) (return nil))))))
                 (is (< (- (zmtp::now-ms) start) 2000) "dropped, not left waiting")))
          (close-raw-stream st))))))

;;; Slow frames

(test slow-large-frame-is-not-a-heartbeat-timeout
  ;; A 1 MiB frame trickling in over about a second, in 64 KiB pieces 60 ms
  ;; apart, with a 200 ms heartbeat timeout: the data arriving is the peer
  ;; being alive, even though no frame completes for much longer than that.
  (with-ctx ()
    (let* ((pair (sock :pair :heartbeat-ivl 200)) (ep (bind-fresh pair :tcp))
           (size (* 1024 1024))
           (body (make-array size :element-type '(unsigned-byte 8) :initial-element 9)))
      (multiple-value-bind (st raw) (raw-null-peer ep :pair)
        (declare (ignore raw))
        (unwind-protect
             (let ((peer (bt2:make-thread
                          (lambda ()
                            (ignore-errors
                             (write-sequence (zmtp::frame-header size nil nil) st)
                             (loop for pos from 0 below size by 65536
                                   do (write-sequence body st :start pos :end (+ pos 65536))
                                      (finish-output st)
                                      (sleep 0.06))
                             t)))))
               (is (eq t (bt2:join-thread peer)))
               (let ((msg (recv pair)))
                 (is (equalp body msg))))
          (close-raw-stream st))))))

;;; Teardown

(defmacro with-redefined-function ((name replacement) &body body)
  "Run BODY with the global function NAME replaced by REPLACEMENT, a function
of the original and NAME's arguments."
  (let ((orig (gensym "ORIG")))
    `(let ((,orig (fdefinition ',name)))
       (unwind-protect
            (progn (setf (fdefinition ',name)
                         (lambda (&rest args) (apply ,replacement ,orig args)))
                   ,@body)
         (setf (fdefinition ',name) ,orig)))))

(test writer-thread-failure-closes-the-connection
  ;; If the writer thread can't be started, the accepted connection is closed
  ;; (its fds used to leak, and the peer waited forever).
  (with-ctx ()
    (let* ((pair (sock :pair)) (ep (bind-fresh pair :tcp)))
      (with-redefined-function (zmtp::context-spawn
                                (lambda (orig ctx name fn)
                                  (if (search "writer" name)
                                      (error "Simulated thread creation failure")
                                      (funcall orig ctx name fn))))
        (multiple-value-bind (st raw) (raw-tcp-client ep)
          (unwind-protect
               (progn
                 (let ((closed (read-available-p raw 2000)))
                   (is-true closed "the connection was closed")
                   (when closed
                     (is (null (read-byte st nil nil))))))
            (close-raw-stream st)))))))

(test storage-condition-closes-only-the-connection
  ;; Running out of memory is a STORAGE-CONDITION, not an ERROR.  In an engine
  ;; thread it must take that connection down, not the thread (or the image)
  ;; into the debugger; the socket carries on.
  (with-ctx ()
    (let* ((pull (sock :pull)) (ep (bind-fresh pull :tcp)))
      (with-redefined-function (zmtp::parse-command
                                (lambda (orig body)
                                  (multiple-value-bind (name data) (funcall orig body)
                                    (if (string= name "BOOM")
                                        (error 'storage-condition)
                                        (values name data)))))
        (multiple-value-bind (st raw) (raw-null-peer ep :push)
          (unwind-protect
               (progn
                 (raw-peer-read-greeting st)
                 (zmtp::write-frame st (zmtp::make-command "BOOM") :command t)
                 (finish-output st)
                 (let ((closed (read-available-p raw 2000)))
                   (is-true closed)
                   (when closed
                     (is (null (ignore-errors
                                (loop (unless (read-byte st nil nil) (return nil)))))))))
            (close-raw-stream st))))
      (let ((push (sock :push)))
        (connect push ep)
        (send push "still serving")
        (is (string= "still serving" (recv-string pull)))))))

(defun fd-still-open-p (fd)
  (handler-case (progn (zmtp::sys-close (zmtp::sys-dup fd)) t)
    (zmtp::os-error () nil)))

(test stuck-writer-closes-its-own-fd
  ;; When the writer thread outlives the join timeout, the reader closes only its
  ;; own fd; the writer's is closed by the writer as it exits, so its number
  ;; can't be handed to a new connection while the writer may still write to it.
  (flet ((connected-conn ()
           (multiple-value-bind (listener port) (tcp-listen)
             (let* ((client (tcp-connect #(127 0 0 1) port))
                    (server (raw-accept-wait listener)))
               (raw-close listener)
               (values (zmtp::make-conn server) client)))))
    (multiple-value-bind (conn client) (connected-conn)
      (let ((in-fd (zmtp::raw-fd (zmtp::conn-raw conn)))
            (out-fd (zmtp::conn-out-fd conn)))
        (is-true (zmtp::conn-leave-out-to-writer conn))
        (zmtp::conn-close conn)
        (is (not (fd-still-open-p in-fd)) "the reader's fd is closed")
        (is (fd-still-open-p out-fd) "the writer's fd is left open")
        (zmtp::conn-writer-exited conn)
        (is (not (fd-still-open-p out-fd)) "the writer closed it")
        (raw-close client)))
    ;; A writer that already ended can't take it over: CONN-CLOSE closes both.
    (multiple-value-bind (conn client) (connected-conn)
      (let ((out-fd (zmtp::conn-out-fd conn)))
        (zmtp::conn-writer-exited conn)
        (is-false (zmtp::conn-leave-out-to-writer conn))
        (zmtp::conn-close conn)
        (is (not (fd-still-open-p out-fd)))
        (raw-close client)))))

;;; Greeting

(test two-plain-servers-fail-at-once
  ;; Both sides PLAIN servers: each would wait for a HELLO until :handshake-ivl.
  (with-ctx ()
    (let* ((a (sock :pair :plain-server t)) (ep (bind-fresh a :tcp))
           (b (sock :pair :plain-server t :reconnect-ivl 10000))
           (mon (monitored b))
           (start (zmtp::now-ms)))
      (connect b ep)
      (is (eq :handshake-failed-protocol
              (first (car (last (events-until mon :handshake-failed-protocol))))))
      (is (< (- (zmtp::now-ms) start) 3000)))))

(test plain-server-accepts-a-client-greeting-without-the-role-bit
  ;; libzmq's greeting never sets as-server; a client's is clear anyway.  Our
  ;; PLAIN server must go on to wait for HELLO, not reject it.
  (with-ctx ()
    (let* ((a (sock :pair :plain-server t)) (ep (bind-fresh a :tcp)))
      (multiple-value-bind (st raw) (raw-tcp-client ep)
        (unwind-protect
             (progn
               (write-sequence (zmtp::make-greeting "PLAIN" nil) st)
               (finish-output st)
               (raw-peer-read-greeting st)
               (is (not (read-available-p raw 400)) "still waiting for HELLO"))
          (close-raw-stream st))))))

(test handshake-command-buffer-grows-as-data-arrives
  ;; Within the handshake limit, a command's declared size is not trusted: the
  ;; buffer starts at 64 KiB whatever the header says.
  (let* ((requests '())
         (inner (zmtp::vector-reader (octs 6 0 0 0 0 0 3 0 0)))
         (reader (lambda (n &rest into) (push n requests) (apply inner n into))))
    (signals end-of-file (zmtp::read-frame reader :max-size (* 256 1024) :trust-max-size nil))
    (is (= (* 64 1024) (first requests)))))
