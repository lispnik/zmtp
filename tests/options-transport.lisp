;;;; tests/options-transport.lisp -- :sndbuf :rcvbuf :tos :bindtodevice
;;;; :tcp-accept-filter :ipc-filter-uid/-gid/-pid :reconnect-stop

(in-package #:zmtp-tests)

(def-suite :zmtp/options-transport :in :zmtp)
(in-suite :zmtp/options-transport)

(defun event-fd (mon event)
  "The value (a file descriptor) of the next EVENT on MON, or NIL."
  (second (find event (events-until mon event) :key #'first)))

(defun buffer-size-p (got requested)
  "Linux reports twice the requested buffer size (it counts its bookkeeping); BSDs don't."
  (and got (or (= got requested) (= got (* 2 requested)))))

(defun closed-tcp-port ()
  "A loopback port nobody listens on (just released by a throwaway socket)."
  (let ((raw (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect
         (progn (sb-bsd-sockets:socket-bind raw #(127 0 0 1) 0)
                (nth-value 1 (sb-bsd-sockets:socket-name raw)))
      (sb-bsd-sockets:socket-close raw))))

(defun pending-events (mon)
  "Every event already queued on MON (after a short quiet period), as keywords."
  (settle)
  (loop for e = (handler-case (zmtp:recv-event mon :dontwait t)
                  (zmtp:again () nil))
        while e collect e))

;;; Validation

(test transport-option-defaults-and-validation
  (with-ctx ()
    (let ((s (sock :dealer)))
      (is (= -1 (socket-option s :sndbuf)))
      (is (= -1 (socket-option s :rcvbuf)))
      (is (= 0 (socket-option s :tos)))
      (dolist (key '(:bindtodevice :tcp-accept-filter :ipc-filter-uid :ipc-filter-gid
                     :ipc-filter-pid :reconnect-stop))
        (is (null (socket-option s key))))
      (signals zmtp:invalid-argument (setf (socket-option s :sndbuf) "big"))
      (signals zmtp:invalid-argument (setf (socket-option s :tos) 256))
      (signals zmtp:invalid-argument (setf (socket-option s :tcp-accept-filter) '("10.0.0.0/33")))
      (signals zmtp:invalid-argument (setf (socket-option s :tcp-accept-filter) '("not-an-address")))
      (signals zmtp:invalid-argument (setf (socket-option s :tcp-accept-filter) "127.0.0.1"))
      (signals zmtp:invalid-argument (setf (socket-option s :ipc-filter-uid) '("root")))
      (signals zmtp:invalid-argument (setf (socket-option s :reconnect-stop) '(:sometimes)))
      (setf (socket-option s :tcp-accept-filter) '("10.0.0.0/8" "::1" "fe80::/10"))
      (is (equal '("10.0.0.0/8" "::1" "fe80::/10") (socket-option s :tcp-accept-filter)))
      (setf (socket-option s :reconnect-stop) '(:conn-refused :handshake-failed :after-disconnect))
      (is (= 3 (length (socket-option s :reconnect-stop)))))))

(test accept-filter-masks
  (flet ((match (address mask)
           (zmtp::address-matches-mask-p (or (zmtp::parse-ipv4 address) (zmtp::parse-ipv6 address))
                                         (zmtp::parse-address-mask mask))))
    (is (match "10.1.2.3" "10.0.0.0/8"))
    (is (not (match "11.1.2.3" "10.0.0.0/8")))
    (is (match "192.168.1.77" "192.168.1.64/26"))
    (is (not (match "192.168.1.128" "192.168.1.64/26")))
    (is (match "127.0.0.1" "127.0.0.1"))
    (is (not (match "127.0.0.2" "127.0.0.1")))
    (is (match "8.8.8.8" "0.0.0.0/0"))
    (is (match "::1" "::1"))
    (is (not (match "::2" "::1")))
    (is (match "fe80::1:2" "fe80::/10"))
    (is (not (match "127.0.0.1" "::1")) "families do not mix")
    (is (match "::ffff:127.0.0.1" "127.0.0.0/8") "IPv4-mapped peers match IPv4 masks")))

;;; Buffer sizes and type of service reach the kernel

(test buffer-sizes-and-tos-take-effect-on-tcp
  (with-ctx ()
    (let* ((rep (sock :rep :sndbuf 37000 :rcvbuf 41000 :tos #x28))
           (req (sock :req :sndbuf 37000 :rcvbuf 41000 :tos #x28))
           (rmon (monitored rep)) (qmon (monitored req)))
      (connect req (bind-fresh rep :tcp))
      (dolist (fd (list (event-fd rmon :accepted) (event-fd qmon :connected)))
        (is (integerp fd))
        (when fd
          (is (buffer-size-p (zmtp::getsockopt-int fd zmtp::+sol-socket+ zmtp::+so-sndbuf+) 37000))
          ;; macOS grows a TCP receive buffer as soon as data flows (even the greeting),
          ;; whatever SO_RCVBUF said, so there only the unconnected socket is checked below.
          #-darwin
          (is (buffer-size-p (zmtp::getsockopt-int fd zmtp::+sol-socket+ zmtp::+so-rcvbuf+) 41000))
          (is (eql #x28 (zmtp::getsockopt-int fd zmtp::+ipproto-ip+ zmtp::+ip-tos+)))))
      (send req "ping")
      (is (string= "ping" (recv-string rep)))
      (send rep "pong")
      (is (string= "pong" (recv-string req))))))

(test buffer-sizes-and-tos-on-an-unconnected-tcp-socket
  (let ((raw (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect
         (with-ctx ()
           (zmtp::apply-buffer-and-tos-options (sock :push :sndbuf 37000 :rcvbuf 41000 :tos #x28) raw)
           (let ((fd (sb-bsd-sockets:socket-file-descriptor raw)))
             (is (buffer-size-p (zmtp::getsockopt-int fd zmtp::+sol-socket+ zmtp::+so-sndbuf+) 37000))
             (is (buffer-size-p (zmtp::getsockopt-int fd zmtp::+sol-socket+ zmtp::+so-rcvbuf+) 41000))
             (is (eql #x28 (zmtp::getsockopt-int fd zmtp::+ipproto-ip+ zmtp::+ip-tos+)))))
      (sb-bsd-sockets:socket-close raw))))

(test tos-on-ipv6-sets-traffic-class
  (let ((raw (ignore-errors
              (make-instance 'sb-bsd-sockets:inet6-socket :type :stream :protocol :tcp))))
    (if (null raw)
        (skip "No IPv6 sockets on this host")
        (unwind-protect
             (with-ctx ()
               (zmtp::apply-buffer-and-tos-options (sock :push :tos #x48) raw)
               (is (eql #x48 (zmtp::getsockopt-int (sb-bsd-sockets:socket-file-descriptor raw)
                                                   zmtp::+ipproto-ipv6+ zmtp::+ipv6-tclass+))))
          (sb-bsd-sockets:socket-close raw)))))

(test buffer-sizes-take-effect-on-ipc
  (with-ctx ()
    (let* ((pull (sock :pull :sndbuf 23000 :rcvbuf 29000))
           (pusher (sock :push :sndbuf 23000 :rcvbuf 29000))
           (pmon (monitored pull)) (qmon (monitored pusher)))
      (connect pusher (bind-fresh pull :ipc))
      (send pusher "hello")
      (is (string= "hello" (recv-string pull)))
      (dolist (fd (list (event-fd pmon :accepted) (event-fd qmon :connected)))
        (is (integerp fd))
        (when fd
          (is (buffer-size-p (zmtp::getsockopt-int fd zmtp::+sol-socket+ zmtp::+so-sndbuf+) 23000))
          (is (buffer-size-p (zmtp::getsockopt-int fd zmtp::+sol-socket+ zmtp::+so-rcvbuf+) 29000)))))))

(test default-buffer-sizes-leave-the-os-alone
  (let ((a (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp))
        (b (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect
         (with-ctx ()
           (zmtp::apply-buffer-and-tos-options (sock :push) a)
           (flet ((sockopt (raw name) (zmtp::getsockopt-int (sb-bsd-sockets:socket-file-descriptor raw)
                                                        zmtp::+sol-socket+ name)))
             (is (eql (sockopt a zmtp::+so-sndbuf+) (sockopt b zmtp::+so-sndbuf+)))
             (is (eql (sockopt a zmtp::+so-rcvbuf+) (sockopt b zmtp::+so-rcvbuf+)))
             (is (eql 0 (zmtp::getsockopt-int (sb-bsd-sockets:socket-file-descriptor a)
                                              zmtp::+ipproto-ip+ zmtp::+ip-tos+)))))
      (sb-bsd-sockets:socket-close a)
      (sb-bsd-sockets:socket-close b))))

;;; :bindtodevice

(test bindtodevice
  (with-ctx ()
    (cond
      ((not (zmtp::bindtodevice-supported-p))
       (signals zmtp:not-supported (sock :push :bindtodevice "lo0")))
      (t
       ;; An unknown interface fails the bind (on Linux even without privileges).
       (signals zmtp:zmtp-error
         (bind (sock :pull :bindtodevice "nosuchif0") "tcp://127.0.0.1:*"))
       ;; Binding to the loopback interface needs root on Linux (CAP_NET_RAW).
       (when (or (member :darwin *features*) (zerop (sb-posix:getuid)))
         (let* ((device (if (member :darwin *features*) "lo0" "lo"))
                (pull (sock :pull :bindtodevice device))
                (pusher (sock :push :bindtodevice device))
                (qmon (monitored pusher)))
           (connect pusher (bind-fresh pull :tcp))
           (send pusher "via loopback")
           (is (string= "via loopback" (recv-string pull)))
           (let ((fd (event-fd qmon :connected)))
             (is (integerp fd))
             (when (and fd zmtp::+ip-bound-if+)
               (is (eql (zmtp::scope-index device)
                        (zmtp::getsockopt-int fd zmtp::+ipproto-ip+ zmtp::+ip-bound-if+)))))))))))

;;; :tcp-accept-filter

(test tcp-accept-filter-rejects-and-accepts
  (with-ctx ()
    (let* ((pull (sock :pull :tcp-accept-filter '("10.0.0.0/8" "::1")))
           (pmon (monitored pull))
           (ep (bind-fresh pull :tcp))
           (pusher (sock :push :reconnect-ivl 20)))
      (connect pusher ep)
      (send pusher "let me in")
      ;; 127.0.0.1 is outside the filter: the connection is closed at once.
      (is (eq :accept-failed (first (car (last (events-until pmon :accept-failed))))))
      (signals zmtp:again (progn (settle) (recv pull :dontwait t)))
      (is (= 0 (zmtp::socket-accepted-count pull)))
      ;; A new filter applies to the next connection; the pusher keeps retrying.
      (setf (socket-option pull :tcp-accept-filter) '("10.0.0.0/8" "127.0.0.0/8"))
      (is (string= "let me in" (recv-string pull)))))
  (with-ctx ()
    (let* ((pull (sock :pull :tcp-accept-filter '("127.0.0.1")))
           (pusher (sock :push)))
      (connect pusher (bind-fresh pull :tcp))
      (send pusher "exact address")
      (is (string= "exact address" (recv-string pull)))
      ;; nil lets everyone in again.
      (setf (socket-option pull :tcp-accept-filter) nil)
      (is (null (socket-option pull :tcp-accept-filter))))))

;;; IPC peer credential filters

(test ipc-filter-uid-rejects-and-accepts
  (if (not (zmtp::ipc-credentials-supported-p))
      (skip "No peer credentials on this OS")
      (with-ctx ()
        (let* ((uid (sb-posix:getuid))
               (pull (sock :pull :ipc-filter-uid (list (1+ uid))))
               (pmon (monitored pull))
               (ep (bind-fresh pull :ipc))
               (pusher (sock :push :reconnect-ivl 20)))
          (connect pusher ep)
          (send pusher "uid check")
          (is (eq :accept-failed (first (car (last (events-until pmon :accept-failed))))))
          (signals zmtp:again (progn (settle) (recv pull :dontwait t)))
          (setf (socket-option pull :ipc-filter-uid) (list (1+ uid) uid))
          (is (string= "uid check" (recv-string pull)))))))

(test ipc-filter-gid-and-pid
  (if (not (zmtp::ipc-credentials-supported-p))
      (skip "No peer credentials on this OS")
      (with-ctx ()
        (multiple-value-bind (uid gid pid)
            (let* ((pull (sock :pull)) (ep (bind-fresh pull :ipc))
                   (raw (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
              (unwind-protect
                   (progn (sb-bsd-sockets:socket-connect raw (subseq ep 6))
                          (zmtp::ipc-peer-credentials raw))
                (sb-bsd-sockets:socket-close raw)))
          (is (eql (sb-posix:getuid) uid))
          (is (eql (sb-posix:getegid) gid))
          (if (zmtp::ipc-pid-supported-p)
              (is (eql (sb-posix:getpid) pid))
              (progn (is (null pid))
                     (signals zmtp:not-supported (sock :pull :ipc-filter-pid '(1))))))
        ;; Any one matching filter lets the peer in.
        (let* ((pull (sock :pull :ipc-filter-uid (list (1+ (sb-posix:getuid)))
                                 :ipc-filter-gid (list (sb-posix:getegid))))
               (pusher (sock :push)))
          (connect pusher (bind-fresh pull :ipc))
          (send pusher "gid ok")
          (is (string= "gid ok" (recv-string pull))))
        (when (zmtp::ipc-pid-supported-p)
          (let* ((pull (sock :pull :ipc-filter-pid (list (1+ (sb-posix:getpid)))))
                 (pmon (monitored pull))
                 (ep (bind-fresh pull :ipc))
                 (pusher (sock :push :reconnect-ivl 20)))
            (connect pusher ep)
            (send pusher "pid check")
            (is (eq :accept-failed (first (car (last (events-until pmon :accept-failed))))))
            (setf (socket-option pull :ipc-filter-pid) (list (sb-posix:getpid)))
            (is (string= "pid check" (recv-string pull))))))))

;;; :reconnect-stop

(test reconnect-stop-conn-refused
  (with-ctx ()
    (let* ((ep (format nil "tcp://127.0.0.1:~D" (closed-tcp-port)))
           (stopper (sock :push :reconnect-ivl 20 :reconnect-stop '(:conn-refused)))
           (smon (monitored stopper))
           (retrier (sock :push :reconnect-ivl 20))
           (rmon (monitored retrier)))
      (connect stopper ep)
      (connect retrier ep)
      ;; Without the option the session keeps trying ...
      (is (eq :connect-retried (first (car (last (events-until rmon :connect-retried)))))
          "default: keeps reconnecting")
      ;; ... with it, the session gives up and its pipe is gone.
      (is (wait-until (lambda () (null (zmtp::socket-pipes stopper)))))
      (settle)
      (is (null (member :connect-retried (pending-events smon)))))))

(test reconnect-stop-handshake-failed
  ;; A listener whose accept filter shuts us out ends every handshake early.
  (with-ctx ()
    (let* ((pull (sock :pull :tcp-accept-filter '("10.0.0.0/8")))
           (ep (bind-fresh pull :tcp))
           (stopper (sock :push :reconnect-ivl 20 :reconnect-stop '(:handshake-failed)))
           (smon (monitored stopper)))
      (connect stopper ep)
      (is (wait-until (lambda () (null (zmtp::socket-pipes stopper)))))
      (let ((events (pending-events smon)))
        (is (member :connected events))
        (is (null (member :connect-retried events)))))))

(test reconnect-stop-ignores-other-failures
  ;; :handshake-failed alone does not stop retries on a refused connection.
  (with-ctx ()
    (let* ((ep (format nil "tcp://127.0.0.1:~D" (closed-tcp-port)))
           (pusher (sock :push :reconnect-ivl 20 :reconnect-stop '(:handshake-failed)))
           (mon (monitored pusher)))
      (connect pusher ep)
      (is (eq :connect-retried (first (car (last (events-until mon :connect-retried))))))
      (is (= 1 (length (zmtp::socket-pipes pusher)))))))
