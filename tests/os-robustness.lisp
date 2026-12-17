;;;; tests/os-robustness.lisp -- the OS layer and transports under failure: GC while
;;;; blocked, fd exhaustion, failed connection setup, cancelled ipc connects,
;;;; slow host name lookups, close-on-exec, dual-stack IPv6, awkward ipc paths

(in-package #:zmtp-tests)

(def-suite :zmtp/os-robustness :in :zmtp)
(in-suite :zmtp/os-robustness)

(defun octet-buffer (n) (make-array n :element-type '(unsigned-byte 8) :initial-element 0))

;;; A thread blocked reading a socket must not keep the GC from running (on CCL,
;;; pinning a vector for a foreign call turns the GC off).

#+ccl
(test blocked-read-does-not-stop-gc
  (multiple-value-bind (listener port) (tcp-listen)
    (let* ((client (tcp-connect #(127 0 0 1) port))
           (server (raw-accept-wait listener))
           (reader (bt2:make-thread
                    (lambda () (ignore-errors (zmtp::raw-receive server (octet-buffer 100))))
                    :name "blocked reader")))
      (unwind-protect
           (progn
             (sleep 0.2)
             (let* ((before (ccl::%get-gc-count))
                    (gc (bt2:make-thread (lambda () (ccl:gc)) :name "gc")))
               (is (zmtp::join-thread-within gc 5) "GC ran while a thread was blocked reading")
               (is (> (ccl::%get-gc-count) before))))
        (zmtp::raw-shutdown server)
        (zmtp::join-thread-within reader 5)
        (raw-close server)
        (raw-close client)
        (raw-close listener)))))

;;; Close-on-exec: programs the process runs must not inherit zmtp's descriptors.

(defun cloexec-p (fd)
  (let ((flags (cffi:foreign-funcall "fcntl" :int fd :int zmtp::+f-getfd+ :int)))
    (and (>= flags 0) (logtest flags zmtp::+fd-cloexec+))))

(test descriptors-are-close-on-exec
  (multiple-value-bind (listener port) (tcp-listen)
    (let* ((client (tcp-connect #(127 0 0 1) port))
           (server (raw-accept-wait listener))
           (dup (zmtp::sys-dup (zmtp::raw-fd client))))
      (unwind-protect
           (multiple-value-bind (r w) (zmtp::sys-pipe)
             (unwind-protect
                  (progn
                    (is (cloexec-p (zmtp::raw-fd listener)))
                    (is (cloexec-p (zmtp::raw-fd client)))
                    (is (cloexec-p (zmtp::raw-fd server)) "accepted socket")
                    (is (cloexec-p dup) "dup")
                    (is (cloexec-p r) "pipe read end")
                    (is (cloexec-p w) "pipe write end"))
               (zmtp::sys-close r)
               (zmtp::sys-close w)))
        (zmtp::sys-close dup)
        (raw-close server)
        (raw-close client)
        (raw-close listener))))
  (with-ctx ()
    (let* ((pull (sock :pull))
           (push (sock :push)))
      (connect push (bind-fresh pull :ipc))
      (send push "x")
      (is (string= "x" (recv-string pull)))
      (let ((l (find-if (lambda (e) (typep e 'zmtp::listener)) (zmtp::socket-endpoints pull))))
        (is (cloexec-p (zmtp::raw-fd (zmtp::listener-raw l))) "ipc listener")
        (is (cloexec-p (zmtp::wakeup-read-fd (zmtp::listener-wakeup l))) "wakeup pipe")))))

;;; IPv6 sockets are dual-stack, as in libzmq, whatever the OS default.

(test ipv6-listener-is-dual-stack
  (if (not (ipv6-loopback-p))
      (skip "No IPv6 loopback")
      (with-ctx ()
        (let* ((pull (sock :pull :ipv6 t))
               (ep (bind pull "tcp://*:*"))
               (l (find-if (lambda (e) (typep e 'zmtp::listener)) (zmtp::socket-endpoints pull)))
               (fd (zmtp::raw-fd (zmtp::listener-raw l))))
          (is (eql 0 (zmtp::getsockopt-int fd zmtp::+ipproto-ipv6+ zmtp::+ipv6-v6only+)))
          ;; An IPv4 peer reaches the IPv6 wildcard.
          (let ((push (sock :push)))
            (connect push (format nil "tcp://127.0.0.1:~D" (endpoint-port-number ep)))
            (send push "over v4")
            (is (string= "over v4" (recv-string pull))))))))

;;; ipc paths are file names as is, not Lisp pathnames: * ? [ are ordinary characters.

(defun file-exists-p (path)
  (zerop (cffi:foreign-funcall "access" :string path :int 0 :int)))

(test ipc-path-with-wildcard-characters
  (let* ((path (format nil "/tmp/zmtp-t[~D]*?-~D.sock" (getpid) (incf *counter*)))
         (ep (format nil "ipc://~A" path)))
    (unwind-protect
         (progn
           ;; A stale file at the path, as an earlier run might leave.
           (let ((raw (zmtp::make-raw-socket :local)))
             (zmtp::raw-bind raw (zmtp::make-sockaddr-un path))
             (raw-close raw))
           (is (file-exists-p path))
           (with-ctx ()
             (let ((pull (sock :pull))
                   (push (sock :push)))
               (is (string= ep (bind pull ep)))
               (connect push ep)
               (send push "odd path")
               (is (string= "odd path" (recv-string pull)))
               (unbind pull ep)
               (is (wait-until (lambda () (not (file-exists-p path))) :timeout 2000)
                   "unbind removed the ipc file"))))
      (zmtp::sys-unlink path))))

;;; Running out of file descriptors, for real: the soft RLIMIT_NOFILE is lowered to
;;; just above the descriptors in use, and what is left is taken up with dups.

(defconstant +rlimit-nofile+ #+linux 7 #-linux 8)

(defun fd-soft-limit ()
  (cffi:with-foreign-object (r :uint64 2)
    (assert (zerop (cffi:foreign-funcall "getrlimit" :int +rlimit-nofile+ :pointer r :int)))
    (cffi:mem-aref r :uint64 0)))

(defun set-fd-soft-limit (n)
  (cffi:with-foreign-object (r :uint64 2)
    (assert (zerop (cffi:foreign-funcall "getrlimit" :int +rlimit-nofile+ :pointer r :int)))
    (setf (cffi:mem-aref r :uint64 0) n)
    (zerop (cffi:foreign-funcall "setrlimit" :int +rlimit-nofile+ :pointer r :int))))

(defun call-with-fds-exhausted (spare fn)
  "Call FN while this process can open only SPARE more descriptors."
  (multiple-value-bind (r w) (zmtp::sys-pipe)
    (let ((old (fd-soft-limit))
          (dups '()))
      (unwind-protect
           (progn
             (let ((probe (zmtp::sys-dup r)))
               (zmtp::sys-close probe)
               (set-fd-soft-limit (+ probe 32)))
             (loop repeat 10000
                   do (let ((fd (cffi:foreign-funcall "dup" :int r :int)))
                        (if (minusp fd) (return) (push fd dups))))
             (loop repeat spare while dups do (zmtp::sys-close (pop dups)))
             (funcall fn))
        (mapc #'zmtp::sys-close dups)
        (set-fd-soft-limit old)
        (zmtp::sys-close r)
        (zmtp::sys-close w)))))

(defmacro with-fds-exhausted ((&key (spare 0)) &body body)
  `(call-with-fds-exhausted ,spare (lambda () ,@body)))

(defun collect-events (mon ms)
  "Every event arriving on MON within MS milliseconds, as (event value endpoint) lists."
  (let ((deadline (+ (zmtp::now-ms) ms)) (events '()))
    (loop while (< (zmtp::now-ms) deadline)
          do (let ((e (handler-case (multiple-value-list (zmtp:recv-event mon :dontwait t))
                        (zmtp:again () nil))))
               (if e (push e events) (sleep 0.01))))
    (nreverse events)))

(test accept-failure-reports-errno-and-backs-off
  (with-ctx ()
    (let* ((pull (sock :pull))
           (mon (monitored pull))
           (ep (bind-fresh pull :tcp))
           (client (tcp-socket)))
      (events-until mon :listening)
      (unwind-protect
           (let ((failures '()))
             (with-fds-exhausted ()
               ;; The connection waits in the backlog: accept(2) has no descriptor for it.
               (multiple-value-bind (done errno)
                   (zmtp::raw-connect-blocking client (zmtp::make-sockaddr #(127 0 0 1)
                                                                          (endpoint-port-number ep)))
                 (is (and done (eql errno 0))))
               (setf failures (remove :accept-failed (collect-events mon 500)
                                      :key #'first :test-not #'eq)))
             (is (plusp (length failures)))
             (is (<= (length failures) 15) "~D accept failures in 0.5 s: no back-off"
                 (length failures))
             (is (every (lambda (e) (member (second e) (list zmtp::+emfile+ zmtp::+enfile+)))
                        failures)
                 "accept-failed carries the errno: ~S" (mapcar #'second failures))
             ;; With descriptors to spare again, the listener still takes connections.
             ;; (Linux kept the first one queued; macOS dropped it.)
             (let ((push (sock :push)))
               (connect push ep)
               (send push "still listening")
               (is (string= "still listening" (recv-string pull)))))
        (raw-close client)))))

(test listener-survives-failed-connection-setup
  (with-ctx ()
    (let* ((pull (sock :pull))
           (mon (monitored pull))
           (ep (bind-fresh pull :tcp))
           (client (tcp-socket)))
      (events-until mon :listening)
      (unwind-protect
           (let ((events '()))
             ;; One descriptor to spare: accept(2) gets it, so the engine's dup() fails.
             (with-fds-exhausted (:spare 1)
               (zmtp::raw-connect-blocking client (zmtp::make-sockaddr #(127 0 0 1)
                                                                      (endpoint-port-number ep)))
               (setf events (collect-events mon 500)))
             (is (find :accept-failed events :key #'first) "events: ~S" events)
             (is (null (zmtp::listener-engines
                        (find-if (lambda (e) (typep e 'zmtp::listener))
                                 (zmtp::socket-endpoints pull))))
                 "the failed connection's engine is forgotten")
             (let ((push (sock :push)))
               (connect push ep)
               (send push "still listening")
               (is (string= "still listening" (recv-string pull)))))
        (raw-close client)))))

(test session-retries-after-failed-connection-setup
  (with-ctx ()
    (let* ((pull (sock :pull))
           (ep (bind-fresh pull :tcp))
           (push (sock :push :reconnect-ivl 50))
           (mon (monitored push))
           (events '()))
      ;; One descriptor to spare: the session's socket(2) gets it, so its dup() fails.
      (with-fds-exhausted (:spare 1)
        (connect push ep)
        (setf events (collect-events mon 400)))
      (is (find :connected events :key #'first) "events: ~S" events)
      (is (find :connect-retried events :key #'first) "events: ~S" events)
      ;; With descriptors again, the session reconnects.
      (send push "reconnected")
      (is (string= "reconnected" (recv-string pull))))))

;;; An ipc connect that cannot complete must not keep the socket's thread from ending.

(defun session-threads-alive (ctx)
  (remove-if-not (lambda (th) (and (zmtp::thread-alive-p th)
                                   (search "session" (zmtp::thread-name th))))
                 (zmtp::context-threads ctx)))

(test ipc-connect-to-a-full-backlog-is-cancelled-by-close
  (let* ((path (format nil "/tmp/zmtp-test-full-~D-~D.sock" (getpid) (incf *counter*)))
         (listener (zmtp::make-raw-socket :local))
         (fillers '()))
    (unwind-protect
         (progn
           (zmtp::raw-bind listener (zmtp::make-sockaddr-un path))
           (zmtp::raw-listen listener 1)
           ;; Fill the backlog of a listener that never accepts.  Linux then makes a
           ;; blocking connect wait (a non-blocking one fails with EAGAIN); macOS
           ;; refuses.
           (loop repeat 50
                 do (let ((raw (zmtp::make-raw-socket :local)))
                      (push raw fillers)
                      (zmtp::raw-nonblocking raw t)
                      (unless (zmtp::raw-connect raw (zmtp::make-sockaddr-un path))
                        (return))))
           (with-ctx ()
             (let ((push (sock :push :reconnect-ivl 50)))
               (connect push (format nil "ipc://~A" path))
               (sleep 0.3)
               (close push)
               (is (wait-until (lambda () (null (session-threads-alive *ctx*))) :timeout 2000)
                   "the connecting thread ended"))))
      (mapc #'raw-close fillers)
      (raw-close listener)
      (zmtp::sys-unlink path))))

;;; A host name lookup runs beside the connecting thread, so a slow one does not hold
;;; up close.  The resolver is replaced by one that answers for a made-up name.

(defmacro with-host-lookup ((fn) &body body)
  "Run BODY with FN as the host name resolver, for every thread (session threads
do not see dynamic bindings)."
  (let ((old (gensym)))
    `(let ((,old zmtp::*host-lookup*))
       (setf zmtp::*host-lookup* ,fn)
       (unwind-protect (progn ,@body)
         (setf zmtp::*host-lookup* ,old)))))

(test host-lookup-runs-on-a-helper-thread
  (with-host-lookup ((lambda (host)
                       (if (string= host "zmtp-test-host.invalid")
                           (values (list (vector 127 0 0 1)) '())
                           (zmtp::lookup-host host))))
    (with-ctx ()
      (let ((pull (sock :pull))
            (push (sock :push)))
        (let ((port (endpoint-port (bind pull "tcp://127.0.0.1:*"))))
          (connect push (format nil "tcp://zmtp-test-host.invalid:~D" port))
          (send push "via the stub")
          (is (string= "via the stub" (recv-string pull))))))))

(test slow-host-lookup-is-cancelled-by-close
  (let ((started nil) (finished nil))
    (with-host-lookup ((lambda (host)
                         (declare (ignore host))
                         (setf started t)
                         (sleep 3)
                         (setf finished t)
                         (values (list (vector 127 0 0 1)) '())))
      (let ((t0 nil))
        (with-ctx ()
          (let ((push (sock :push :linger 0)))
            (connect push "tcp://zmtp-test-slow.invalid:5555")
            (is (wait-until (lambda () started) :timeout 2000) "the lookup started")
            (setf t0 (get-internal-real-time))
            (close push)
            (is (wait-until (lambda () (null (session-threads-alive *ctx*))) :timeout 1000)
                "the connecting thread ended")))
        ;; Context-term joined the session thread without waiting for the lookup.
        (is (< (/ (- (get-internal-real-time) t0) internal-time-units-per-second) 1.5)
            "close and context-term returned promptly")
        (is (not finished) "the lookup was still running")))))

;;; A bind that fails after its socket is open closes it (and removes the ipc file).

(test failed-bind-releases-socket-and-ipc-file
  (with-ctx ()
    (let ((pull (sock :pull))
          (path (format nil "/tmp/zmtp-test-nofd-~D-~D.sock" (getpid) (incf *counter*))))
      (unwind-protect
           (dolist (ep (list "tcp://127.0.0.1:*" (format nil "ipc://~A" path)))
             ;; One descriptor to spare: the listening socket gets it, so the
             ;; listener's wakeup pipe cannot be made.
             (with-fds-exhausted (:spare 1)
               (is-true (handler-case (progn (bind pull ep) nil)
                          (error () t))
                        "bind ~A failed" ep)
               (let ((raw (ignore-errors (zmtp::make-raw-socket :inet))))
                 (is (not (null raw)) "the descriptor ~A took was released" ep)
                 (raw-close raw)))
             (is (not (file-exists-p path)) "no ipc file is left"))
        (zmtp::sys-unlink path)))))

;;; Writing to a peer that has gone is an error, not a fatal SIGPIPE (Linux has no
;;; SO_NOSIGPIPE, and a pipe raises SIGPIPE everywhere).

(test write-to-a-closed-pipe-is-an-error-not-a-signal
  (multiple-value-bind (r w) (zmtp::sys-pipe)
    (zmtp::sys-close r)
    (let* ((out (zmtp::make-fd-output-stream w))
           (results '())
           (thread (bt2:make-thread
                    (lambda ()
                      (push (handler-case (zmtp::sys-write w (octet-buffer 1))
                              (zmtp::os-error (c) (zmtp::os-error-errno c)))
                            results)
                      (push (handler-case (progn (write-byte 1 out) (finish-output out) :written)
                              (error () :stream-error))
                            results)
                      (sleep 0.2)
                      (push :survived results))
                    :name "writer")))
      (unwind-protect
           (progn
             (is (zmtp::join-thread-within thread 5))
             (is (equal (list :survived :stream-error 32) results)))
        (handler-case (cl:close out :abort t)
          (error () (zmtp::sys-close w)))))))
