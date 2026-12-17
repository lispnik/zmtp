;;;; tests/robustness.lisp -- the OS layer and transports under failure: GC while
;;;; blocked, fd exhaustion, failed connection setup, cancelled ipc connects,
;;;; close-on-exec, dual-stack IPv6, awkward ipc paths

(in-package #:zmtp-tests)

(def-suite :zmtp/robustness :in :zmtp)
(in-suite :zmtp/robustness)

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
