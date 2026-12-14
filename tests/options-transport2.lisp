;;;; tests/options-transport2.lisp -- :backlog :tcp-maxrt :use-fd and the
;;;; :connect-delayed :bind-failed :close-failed monitor events

(in-package #:zmtp-tests)

(def-suite :zmtp/options-transport2 :in :zmtp)
(in-suite :zmtp/options-transport2)

(defun t2-event (mon event)
  "The next EVENT on MON as (event value endpoint), or NIL if it does not come."
  (find event (events-until mon event) :key #'first))

(defun t2-queued-events (mon)
  "Every event already queued on MON (after a short quiet period), as keywords."
  (settle)
  (loop for e = (handler-case (zmtp:recv-event mon :dontwait t)
                  (zmtp:again () nil))
        while e collect e))

(defun t2-port (endpoint)
  (parse-integer endpoint :start (1+ (position #\: endpoint :from-end t))))

(defun t2-listening-tcp-socket (&optional (backlog 5))
  "A loopback TCP socket of our own, bound to a free port and listening."
  (let ((raw (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (sb-bsd-sockets:socket-bind raw #(127 0 0 1) 0)
    (sb-bsd-sockets:socket-listen raw backlog)
    raw))

(defun t2-hand-over (raw)
  "Give RAW's fd away (to :use-fd): the Lisp object must no longer close it."
  (sb-ext:cancel-finalization raw)
  (sb-bsd-sockets:socket-file-descriptor raw))

(defun t2-fd-open-p (fd)
  (and (zmtp::local-sockaddr fd) t))

(defun t2-exchange (pull ep)
  "Connect a PUSH socket to EP and check a message gets to PULL."
  (let ((pusher (sock :push)))
    (connect pusher ep)
    (send pusher "over the handed-over fd")
    (is (string= "over the handed-over fd" (recv-string pull)))))

#+linux
(defun t2-listen-backlog (port)
  "The accept-queue limit of the listening TCP socket on PORT, as ss(8) shows it
(the Send-Q of a LISTEN socket), or NIL if ss is missing or does not list it."
  (let ((out (ignore-errors (uiop:run-program '("ss" "-ltn") :output :string
                                              :ignore-error-status t)))
        (suffix (format nil ":~D" port)))
    (when out
      (dolist (line (uiop:split-string out :separator '(#\Newline)))
        (let ((fields (remove "" (uiop:split-string line :separator '(#\Space #\Tab))
                              :test #'string=)))
          (when (and (>= (length fields) 4)
                     (string= (first fields) "LISTEN")
                     (let ((local (fourth fields)))
                       (and (> (length local) (length suffix))
                            (string= suffix local :start2 (- (length local) (length suffix))))))
            (return (ignore-errors (parse-integer (third fields))))))))))

;;; Validation

(test transport2-option-defaults-and-validation
  (with-ctx ()
    (let ((s (sock :dealer)))
      (is (= 100 (socket-option s :backlog)))
      (is (= 0 (socket-option s :tcp-maxrt)))
      (is (= -1 (socket-option s :use-fd)))
      (signals zmtp:invalid-argument (setf (socket-option s :backlog) "many"))
      (signals zmtp:invalid-argument (setf (socket-option s :tcp-maxrt) -1))
      (signals zmtp:invalid-argument (setf (socket-option s :tcp-maxrt) 1.5))
      (signals zmtp:invalid-argument (setf (socket-option s :use-fd) -2))
      (setf (socket-option s :backlog) 7 (socket-option s :tcp-maxrt) 2500 (socket-option s :use-fd) 3)
      (is (equal '(7 2500 3) (mapcar (lambda (k) (socket-option s k)) '(:backlog :tcp-maxrt :use-fd)))))))

;;; :backlog

(test backlog-is-passed-to-listen
  (with-ctx ()
    (let* ((pull (sock :pull :backlog 7))
           (ep (bind-fresh pull :tcp)))
      #+linux
      (let ((got (t2-listen-backlog (t2-port ep))))
        (if got
            (is (= 7 got))
            (skip "ss(8) does not show the listening socket on port ~D" (t2-port ep))))
      (t2-exchange pull ep)))
  ;; A backlog of 1 still serves several peers, over tcp and ipc.
  (dolist (transport '(:tcp :ipc))
    (with-ctx ()
      (let* ((pull (sock :pull :backlog 1))
             (ep (bind-fresh pull transport))
             (pushers (loop repeat 3 collect (sock :push))))
        (dolist (p pushers) (connect p ep))
        (loop for p in pushers for i from 0 do (send p (format nil "m~D" i)))
        (is (equal '("m0" "m1" "m2")
                   (sort (loop repeat 3 collect (recv-string pull)) #'string<)))))))

;;; :tcp-maxrt

(test tcp-maxrt-reaches-both-ends
  (if (null zmtp::+tcp-maxrt-option+)
      (skip ":tcp-maxrt is ignored on this OS")
      (with-ctx ()
        (let* ((rep (sock :rep :tcp-maxrt 1500))
               (req (sock :req :tcp-maxrt 1500))
               (rmon (monitored rep)) (qmon (monitored req)))
          (connect req (bind-fresh rep :tcp))
          (send req "ping")
          (is (string= "ping" (recv-string rep)))
          (dolist (e (list (t2-event rmon :accepted) (t2-event qmon :connected)))
            (is (integerp (second e)))
            (when e
              (is (eql #+darwin 2 #-darwin 1500 ; macOS counts whole seconds, rounded up
                       (zmtp::getsockopt-int (second e) zmtp::+ipproto-tcp+
                                             zmtp::+tcp-maxrt-option+)))))))))

(test tcp-maxrt-zero-leaves-the-os-default
  (if (null zmtp::+tcp-maxrt-option+)
      (skip ":tcp-maxrt is ignored on this OS")
      (let ((a (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp))
            (b (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
        (unwind-protect
             (with-ctx ()
               (zmtp::apply-tcp-options (sock :push) a)
               (flet ((maxrt (raw) (zmtp::getsockopt-int (sb-bsd-sockets:socket-file-descriptor raw)
                                                         zmtp::+ipproto-tcp+ zmtp::+tcp-maxrt-option+)))
                 (is (eql (maxrt b) (maxrt a)))))
          (sb-bsd-sockets:socket-close a)
          (sb-bsd-sockets:socket-close b)))))

;;; :use-fd

(test use-fd-tcp
  (with-ctx ()
    (let* ((raw (t2-listening-tcp-socket))
           (port (nth-value 1 (sb-bsd-sockets:socket-name raw)))
           (fd (t2-hand-over raw))
           (pull (sock :pull :use-fd fd))
           (mon (monitored pull))
           ;; The endpoint's port is not used: the fd is already bound.
           (ep (bind pull "tcp://127.0.0.1:*")))
      (is (string= (format nil "tcp://127.0.0.1:~D" port) ep))
      (is (string= ep (socket-option pull :last-endpoint)))
      (let ((e (t2-event mon :listening)))
        (is (eql fd (second e))))
      (t2-exchange pull ep)
      ;; Unbinding closes the fd, as in libzmq.
      (unbind pull ep)
      (is (eq :closed (first (t2-event mon :closed))))
      (is (not (t2-fd-open-p fd))))))

(test use-fd-tcp-family-must-match
  (let* ((raw (t2-listening-tcp-socket))
         (fd (sb-bsd-sockets:socket-file-descriptor raw))
         (handed-over nil))
    (unwind-protect
         (with-ctx ()
           (let ((pull (sock :pull :use-fd fd)))
             (signals zmtp:invalid-argument (bind pull "tcp://[::1]:5555"))
             (signals zmtp:invalid-argument (bind pull "ipc:///tmp/zmtp-t2-not-unix.sock"))
             ;; A refused fd is left open for its owner.
             (is (t2-fd-open-p fd))
             ;; The wildcard matches any family.
             (t2-hand-over raw)
             (setf handed-over t)
             (is (search "tcp://127.0.0.1:" (bind pull "tcp://*:*")))))
      (unless handed-over
        (sb-bsd-sockets:socket-close raw)))))

(test use-fd-ipc
  (with-ctx ()
    (let* ((path (format nil "/tmp/zmtp-t2-~D-~D.sock" (sb-posix:getpid) (incf *counter*)))
           (raw (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
      (when (probe-file path) (delete-file path))
      (sb-bsd-sockets:socket-bind raw path)
      (sb-bsd-sockets:socket-listen raw 5)
      (unwind-protect
           (let* ((pull (sock :pull :use-fd (t2-hand-over raw)))
                  (ep (bind pull "ipc://ignored-name")))
             (is (string= (format nil "ipc://~A" path) ep))
             (t2-exchange pull ep)
             (unbind pull ep)
             (settle)
             ;; The socket file belongs to whoever created it.
             (is (probe-file path)))
        (ignore-errors (delete-file path))))))

(test use-fd-not-a-socket
  (with-ctx ()
    (let ((fd (sb-posix:open "/dev/null" sb-posix:o-rdonly)))
      (unwind-protect
           (signals zmtp:invalid-argument (bind (sock :pull :use-fd fd) "tcp://127.0.0.1:*"))
        (sb-posix:close fd)))))

;;; Monitor events

(test connect-delayed-on-tcp-connect
  (with-ctx ()
    (let* ((pull (sock :pull))
           (ep (bind-fresh pull :tcp))
           (pusher (sock :push))
           (mon (monitored pusher)))
      (connect pusher ep)
      (let ((events (events-until mon :connected)))
        (is (equal (list :connect-delayed zmtp::+einprogress+ ep)
                   (find :connect-delayed events :key #'first)))
        (is (< (position :connect-delayed events :key #'first)
               (position :connected events :key #'first)))))))

(test bind-failed-on-an-address-in-use
  (with-ctx ()
    (let* ((first-pull (sock :pull))
           (ep (bind-fresh first-pull :tcp))
           (pull (sock :pull))
           (mon (monitored pull)))
      (signals zmtp:address-in-use (bind pull ep))
      (is (equal (list :bind-failed zmtp::+eaddrinuse+ ep) (t2-event mon :bind-failed)))
      ;; A bad address fails the same way, with EINVAL.
      (signals zmtp:invalid-argument (bind pull "tcp://127.0.0.1%lo0:5555"))
      (is (equal (list :bind-failed zmtp::+einval+ "tcp://127.0.0.1%lo0:5555")
                 (t2-event mon :bind-failed)))
      (is (null (member :listening (t2-queued-events mon)))))))

(test close-failed-when-the-ipc-file-cannot-be-removed
  (if (zerop (sb-posix:getuid))
      (skip "root can always remove the file")
      (with-ctx ()
        (let* ((dir (format nil "/tmp/zmtp-t2-dir-~D-~D/" (sb-posix:getpid) (incf *counter*)))
               (ep (format nil "ipc://~Ax.sock" dir)))
          (ensure-directories-exist dir)
          (unwind-protect
               (let* ((pull (sock :pull))
                      (mon (monitored pull)))
                 (bind pull ep)
                 (sb-posix:chmod dir #o555)
                 (unbind pull ep)
                 (let ((e (t2-event mon :close-failed)))
                   (is (eq :close-failed (first e)))
                   (is (string= ep (third e)))))
            (sb-posix:chmod dir #o755)
            (ignore-errors (delete-file (format nil "~Ax.sock" dir)))
            (ignore-errors (sb-posix:rmdir dir)))))))

(test closed-not-close-failed-normally
  (with-ctx ()
    (let* ((pull (sock :pull))
           (mon (monitored pull))
           (ep (bind-fresh pull :ipc)))
      (unbind pull ep)
      (is (eq :closed (first (car (last (events-until mon :closed))))))
      (is (null (member :close-failed (t2-queued-events mon)))))))
