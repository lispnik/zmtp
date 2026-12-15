;;;; transport.lisp -- endpoints: tcp/ipc listeners and reconnecting sessions, inproc links

(in-package #:zmtp)

;;; Endpoint parsing

(defun parse-endpoint (endpoint)
  "Returns (:tcp host port) | (:ipc path) | (:inproc name)."
  (let ((pos (search "://" endpoint)))
    (unless pos
      (zerror 'invalid-argument "Malformed endpoint ~S" endpoint))
    (let ((scheme (subseq endpoint 0 pos))
          (rest (subseq endpoint (+ pos 3))))
      (cond ((string-equal scheme "tcp")
             (let ((colon (position #\: rest :from-end t)))
               (unless colon
                 (zerror 'invalid-argument "TCP endpoint needs host:port: ~S" endpoint))
               (let ((host (subseq rest 0 colon))
                     (port-string (subseq rest (1+ colon))))
                 ;; IPv6 literals are bracketed, optionally with a scope:
                 ;; tcp://[::1]:5555, tcp://[fe80::1%en0]:5555
                 (when (and (plusp (length host)) (char= (char host 0) #\[))
                   (unless (and (> (length host) 2)
                                (char= (char host (1- (length host))) #\])
                                (parse-ipv6 (split-scope (subseq host 1 (1- (length host))))))
                     (zerror 'invalid-argument "Bad IPv6 address in ~S" endpoint))
                   (setf host (subseq host 1 (1- (length host)))))
                 (list :tcp host
                       (if (string= port-string "*")
                           0
                           (or (ignore-errors (parse-integer port-string))
                               (zerror 'invalid-argument "Bad port in ~S" endpoint)))))))
            ((string-equal scheme "ipc")
             (when (zerop (length rest))
               (zerror 'invalid-argument "Empty IPC path"))
             (list :ipc rest))
            ((string-equal scheme "inproc")
             (when (zerop (length rest))
               (zerror 'invalid-argument "Empty inproc name"))
             (list :inproc rest))
            (t (zerror 'not-supported "Unsupported transport ~S" scheme))))))

(defun parse-ipv4 (host)
  (let ((parts (ignore-errors
                (loop with start = 0
                      for dot = (position #\. host :start start)
                      collect (parse-integer host :start start :end dot)
                      while dot do (setf start (1+ dot))))))
    (when (and (= (length parts) 4) (every (lambda (p) (<= 0 p 255)) parts))
      (coerce parts '(vector (unsigned-byte 8))))))

(defun parse-ipv6 (host)
  "HOST as a 16-element address vector if it is an IPv6 literal (no scope id), else NIL."
  (and (find #\: host)
       (every (lambda (c) (or (digit-char-p c 16) (find c ":."))) host)
       (ignore-errors (sb-bsd-sockets:make-inet6-address host))))

(defun split-scope (host)
  "Split an IPv6 literal's zone: \"fe80::1%en0\" -> (values \"fe80::1\" \"en0\")."
  (let ((p (position #\% host)))
    (if p
        (values (subseq host 0 p) (subseq host (1+ p)))
        (values host nil))))

(defun scope-index (name)
  "Interface index for an IPv6 scope NAME (an interface name or a number)."
  (or (ignore-errors (parse-integer name))
      (let ((index (sb-alien:alien-funcall
                    (sb-alien:extern-alien "if_nametoindex"
                                           (function sb-alien:unsigned sb-alien:c-string))
                    name)))
        (and (plusp index) index))
      (zerror 'invalid-argument "Unknown network interface ~S" name)))

(defun order-addresses (v4-addresses v6-addresses ipv6)
  "A name lookup's addresses in the order to try them: the preferred family first
(IPv6 when IPV6 is set, else IPv4), then the other."
  (if ipv6
      (append v6-addresses v4-addresses)
      (append v4-addresses v6-addresses)))

(defun lookup-host (host)
  "Resolve the name HOST.  Returns (values ipv4-addresses ipv6-addresses), either possibly empty."
  (multiple-value-bind (v4 v6) (sb-bsd-sockets:get-host-by-name host)
    (values (and v4 (sb-bsd-sockets:host-ent-addresses v4))
            (and v6 (sb-bsd-sockets:host-ent-addresses v6)))))

(defun resolve-addresses (host &optional ipv6)
  "The addresses HOST stands for, in the order to try them, as a list of
(address-vector . scope-id).  An address vector has 4 elements for IPv4 and 16 for
IPv6.  IPV6 is the :ipv6 socket option: it makes the wildcard the IPv6 one and puts
a name's IPv6 addresses first."
  (multiple-value-bind (bare scope) (split-scope host)
    (let ((literal (or (parse-ipv4 bare) (parse-ipv6 bare))))
      (cond ((or (string= bare "*") (string= bare ""))
             (list (cons (if ipv6 (make-array 16 :initial-element 0) (vector 0 0 0 0)) 0)))
            (literal
             (when (and scope (/= (length literal) 16))
               (zerror 'invalid-argument "Only IPv6 addresses take a scope: ~S" host))
             (list (cons literal (if scope (scope-index scope) 0))))
            (t
             (multiple-value-bind (v4 v6) (handler-case (lookup-host bare)
                                            (error () (values nil nil)))
               (or (mapcar (lambda (a) (cons a 0)) (order-addresses v4 v6 ipv6))
                   (zerror 'invalid-argument "Cannot resolve host ~S" host))))))))

(defun resolve-host (host &optional ipv6)
  "The first address of RESOLVE-ADDRESSES: (values address-vector scope-id)."
  (destructuring-bind (address . scope-id) (first (resolve-addresses host ipv6))
    (values address scope-id)))

(defun make-tcp-socket (address)
  (make-instance (if (= (length address) 16)
                     'sb-bsd-sockets:inet6-socket
                     'sb-bsd-sockets:inet-socket)
                 :type :stream :protocol :tcp))

(defun format-tcp-address (address port &optional scope)
  (if (= (length address) 16)
      (format nil "[~A~@[%~A~]]:~D" (sb-bsd-sockets::unparse-inet6-address address) scope port)
      (format nil "~{~D~^.~}:~D" (coerce address 'list) port)))

;;; Direct system calls
;;;
;;; sb-bsd-sockets cannot connect without blocking the thread, cannot set an
;;; IPv6 scope id, and only exposes the keepalive tuning options on Linux, so
;;; those go through connect(2), bind(2), getsockopt(2) and setsockopt(2)
;;; directly.  Constants and the sockaddr layout differ per OS.

(defconstant +ipproto-tcp+ 6)
(defconstant +af-inet+ 2)

(defparameter +af-inet6+ #+linux 10 #+darwin 30 #+freebsd 28 #-(or linux darwin freebsd) nil)
(defparameter +einprogress+ #+linux 115 #+(or darwin freebsd) 36 #-(or linux darwin freebsd) nil)
(defparameter +eaddrinuse+ #+linux 98 #+(or darwin freebsd) 48 #-(or linux darwin freebsd) nil)
(defparameter +econnrefused+ #+linux 111 #+(or darwin freebsd) 61 #-(or linux darwin freebsd) nil)
(defparameter +sol-socket+ #+linux 1 #+(or darwin freebsd) #xffff #-(or linux darwin freebsd) nil)
(defparameter +so-error+ #+linux 4 #+(or darwin freebsd) #x1007 #-(or linux darwin freebsd) nil)

(defparameter +tcp-keepalive-options+
  #+linux '(:idle 4 :intvl 5 :cnt 6)
  #+darwin '(:idle #x10 :intvl #x101 :cnt #x102)
  #+freebsd '(:idle 256 :intvl 512 :cnt 1024)
  #-(or linux darwin freebsd) '()
  "setsockopt names for the keepalive idle time, probe interval and probe count.")

(defparameter +tcp-maxrt-option+ #+linux 18 #+darwin #x80 #-(or linux darwin) nil
  "TCP_USER_TIMEOUT (Linux, in ms) or TCP_RXT_CONNDROPTIME (macOS, in seconds), for :tcp-maxrt.")
(defconstant +einval+ 22)

(defun raw-calls-supported-p ()
  (and +af-inet6+ +einprogress+ +sol-socket+ +so-error+ t))

(defun setsockopt-int (fd level name value)
  "Set an int socket option.  Returns T on success."
  (sb-alien:with-alien ((v sb-alien:int value))
    (zerop (sb-alien:alien-funcall
            (sb-alien:extern-alien "setsockopt"
                                   (function sb-alien:int sb-alien:int sb-alien:int sb-alien:int
                                             (* sb-alien:int) sb-alien:unsigned-int))
            fd level name (sb-alien:addr v) (sb-alien:alien-size sb-alien:int :bytes)))))

(defun getsockopt-int (fd level name)
  "Read an int socket option, or NIL if it cannot be read."
  (sb-alien:with-alien ((v sb-alien:int 0)
                        (len sb-alien:unsigned-int (sb-alien:alien-size sb-alien:int :bytes)))
    (and (zerop (sb-alien:alien-funcall
                 (sb-alien:extern-alien "getsockopt"
                                        (function sb-alien:int sb-alien:int sb-alien:int sb-alien:int
                                                  (* sb-alien:int) (* sb-alien:unsigned-int)))
                 fd level name (sb-alien:addr v) (sb-alien:addr len)))
         v)))

(defun set-tcp-keepalive-option (raw which value)
  "Set keepalive parameter WHICH (:idle :intvl :cnt) on RAW.  Returns T on success."
  (let ((name (getf +tcp-keepalive-options+ which)))
    (and name (setsockopt-int (sb-bsd-sockets:socket-file-descriptor raw) +ipproto-tcp+ name value))))

(defun tcp-keepalive-option (raw which)
  "Current value of keepalive parameter WHICH on RAW, or NIL if it cannot be read."
  (let ((name (getf +tcp-keepalive-options+ which)))
    (and name (getsockopt-int (sb-bsd-sockets:socket-file-descriptor raw) +ipproto-tcp+ name))))

(defun apply-tcp-maxrt (s raw)
  "Limit how long unacknowledged data (or a SYN) is retransmitted before the
connection is dropped, as :tcp-maxrt (ms) asks.  0 leaves the OS default; on
systems without such an option it is ignored."
  (let ((ms (opt s :tcp-maxrt)))
    (when (and +tcp-maxrt-option+ (integerp ms) (plusp ms) (inet-socket-p raw))
      (setsockopt-int (sb-bsd-sockets:socket-file-descriptor raw) +ipproto-tcp+ +tcp-maxrt-option+
                      #+darwin (ceiling ms 1000) #-darwin ms))))

(defvar *connect-endpoint* ""
  "The endpoint a session is connecting to, for the :connect-delayed event.")

(defun put-host-order (v offset n size)
  "Store the SIZE-octet integer N at OFFSET in the machine's own byte order."
  (dotimes (i size v)
    (setf (aref v (+ offset #+big-endian (- size 1 i) #-big-endian i))
          (ldb (byte 8 (* 8 i)) n))))

(defun make-sockaddr (address port &optional (scope-id 0))
  "A struct sockaddr_in or sockaddr_in6, as octets, for ADDRESS (4 or 16 octets) and PORT."
  (let* ((v6 (= (length address) 16))
         (size (if v6 28 16))
         (family (if v6 +af-inet6+ +af-inet+))
         (sa (make-octets size)))
    ;; BSDs start with a length octet and a one-octet family; Linux has a two-octet family.
    #+(or darwin freebsd) (setf (aref sa 0) size (aref sa 1) family)
    #-(or darwin freebsd) (put-host-order sa 0 family 2)
    (put-u16be sa 2 port)
    (if v6
        (progn (replace sa address :start1 8)
               (put-host-order sa 24 scope-id 4))
        (replace sa address :start1 4))
    sa))

(defmacro define-sockaddr-call (lisp-name c-name)
  `(defun ,lisp-name (fd sockaddr)
     "Returns (values success-p errno)."
     (sb-sys:with-pinned-objects (sockaddr)
       (let ((result (sb-alien:alien-funcall
                      (sb-alien:extern-alien ,c-name
                                             (function sb-alien:int sb-alien:int
                                                       sb-sys:system-area-pointer sb-alien:unsigned-int))
                      fd (sb-sys:vector-sap sockaddr) (length sockaddr))))
         (if (zerop result)
             (values t 0)
             (values nil (sb-alien:get-errno)))))))

(define-sockaddr-call %sys-connect "connect")
(define-sockaddr-call %sys-bind "bind")

(defun tcp-connect (s address scope-id port stopped-p)
  "Connect a fresh TCP socket to ADDRESS:PORT.  The connect runs in non-blocking mode,
so it gives up when STOPPED-P returns true or after :connect-timeout ms (0: only when
the OS does).  Returns the connected sb-bsd-sockets socket."
  (let* ((raw (make-tcp-socket address))
         (fd (sb-bsd-sockets:socket-file-descriptor raw))
         (ok nil))
    (flet ((fail (fmt &rest args)
             (error 'host-unreachable :message (apply #'format nil fmt args)))
           (fail-errno (errno)
             (error (if (eql errno +econnrefused+) 'connection-refused 'host-unreachable)
                    :message (format nil "connect: ~A" (if errno (sb-int:strerror errno) "failed")))))
      (unwind-protect
           (progn
             ;; Buffer sizes before the SYN, so the window scale reflects :rcvbuf.
             (apply-buffer-and-tos-options s raw)
             (apply-bindtodevice s raw)
             (apply-tcp-maxrt s raw)
             (if (not (raw-calls-supported-p))
                 (handler-case (sb-bsd-sockets:socket-connect raw address port)
                   (sb-bsd-sockets:connection-refused-error (c)
                     (error 'connection-refused :message (princ-to-string c))))
                 (progn
                   (setf (sb-bsd-sockets:non-blocking-mode raw) t)
                   (multiple-value-bind (done errno) (%sys-connect fd (make-sockaddr address port scope-id))
                     (unless done
                       (unless (eql errno +einprogress+)
                         (fail-errno errno))
                       (socket-event s :connect-delayed errno *connect-endpoint*)
                       (let* ((timeout (opt s :connect-timeout))
                              (deadline (and timeout (plusp timeout) (+ (now-ms) timeout))))
                         (loop
                           (when (funcall stopped-p)
                             (error 'socket-closed :message "Connect cancelled"))
                           (when (and deadline (>= (now-ms) deadline))
                             (fail "connect timed out after ~D ms" timeout))
                           (when (sb-sys:wait-until-fd-usable fd :output 0.1)
                             (return))))
                       (let ((err (getsockopt-int fd +sol-socket+ +so-error+)))
                         (unless (eql err 0)
                           (fail-errno err)))))
                   (setf (sb-bsd-sockets:non-blocking-mode raw) nil)))
             ;; Again, as macOS resets the buffer sizes when the connection is set up.
             (apply-buffer-and-tos-options s raw)
             (apply-tcp-options s raw)
             (setf ok t)
             raw)
        (unless ok
          (ignore-errors (sb-bsd-sockets:socket-close raw)))))))

(defun tcp-bind (raw address scope-id port endpoint)
  "Bind RAW to ADDRESS:PORT, signalling ADDRESS-IN-USE or INVALID-ARGUMENT."
  (if (zerop scope-id)
      (handler-case (sb-bsd-sockets:socket-bind raw address port)
        (sb-bsd-sockets:address-in-use-error ()
          (error 'address-in-use :errno +eaddrinuse+
                                 :message (format nil "Address in use: ~A" endpoint)))
        (error (c)
          (error 'invalid-argument :errno (os-error-errno c)
                                   :message (format nil "Cannot bind ~A: ~A" endpoint c))))
      (multiple-value-bind (done errno)
          (%sys-bind (sb-bsd-sockets:socket-file-descriptor raw) (make-sockaddr address port scope-id))
        (cond (done)
              ((eql errno +eaddrinuse+)
               (error 'address-in-use :errno errno :message (format nil "Address in use: ~A" endpoint)))
              (t (error 'invalid-argument :errno errno
                                          :message (format nil "Cannot bind ~A: ~A"
                                                           endpoint (sb-int:strerror errno))))))))

(defun os-error-errno (c)
  "The errno of an sb-bsd-sockets error C, else NIL."
  (and (typep c 'sb-bsd-sockets:socket-error)
       (sb-bsd-sockets::socket-error-errno c)))

(defun apply-tcp-options (s raw)
  "TCP_NODELAY, the :tcp-keepalive* options (-1 leaves the OS default alone) and :tcp-maxrt."
  (when (typep raw '(or sb-bsd-sockets:inet-socket sb-bsd-sockets:inet6-socket))
    (ignore-errors (setf (sb-bsd-sockets:sockopt-tcp-nodelay raw) t))
    (let ((keepalive (opt s :tcp-keepalive)))
      (when (member keepalive '(0 1))
        (ignore-errors (setf (sb-bsd-sockets:sockopt-keep-alive raw) (= keepalive 1))))
      (when (eql keepalive 1)
        (flet ((positive (key) (let ((v (opt s key))) (and (integerp v) (plusp v) v))))
          (let ((idle (positive :tcp-keepalive-idle))
                (cnt (positive :tcp-keepalive-cnt))
                (intvl (positive :tcp-keepalive-intvl)))
            (when idle (set-tcp-keepalive-option raw :idle idle))
            (when cnt (set-tcp-keepalive-option raw :cnt cnt))
            (when intvl (set-tcp-keepalive-option raw :intvl intvl))))))
    (apply-tcp-maxrt s raw)))

(defun tcp-connect-host (s host port stopped-p)
  "TCP-CONNECT to HOST:PORT, trying each address of a host name in turn."
  (let ((last-error nil))
    (dolist (candidate (resolve-addresses host (opt s :ipv6))
                       (error last-error))
      (handler-case
          (return (tcp-connect s (car candidate) (cdr candidate) port stopped-p))
        (socket-closed (c) (error c))
        (error (c) (setf last-error c))))))
;;; Buffer sizes, type of service, interface binding, accept filters and IPC peer
;;; credentials (:sndbuf :rcvbuf :tos :bindtodevice :tcp-accept-filter :ipc-filter-*)

(defconstant +ipproto-ip+ 0)
(defconstant +ipproto-ipv6+ 41)

(defparameter +so-sndbuf+ #+linux 7 #+(or darwin freebsd) #x1001 #-(or linux darwin freebsd) nil)
(defparameter +so-rcvbuf+ #+linux 8 #+(or darwin freebsd) #x1002 #-(or linux darwin freebsd) nil)
(defparameter +ip-tos+ #+linux 1 #+(or darwin freebsd) 3 #-(or linux darwin freebsd) nil)
(defparameter +ipv6-tclass+ #+linux 67 #+darwin 36 #+freebsd 61 #-(or linux darwin freebsd) nil)
(defparameter +so-bindtodevice+ #+linux 25 #-linux nil)
(defparameter +ip-bound-if+ #+darwin 25 #-darwin nil)
(defparameter +ipv6-bound-if+ #+darwin 125 #-darwin nil)
(defparameter +so-peercred+ #+linux 17 #-linux nil)
(defparameter +local-peerpid+ #+darwin 2 #-darwin nil
  "getsockopt name (at level SOL_LOCAL, 0) for the pid of a unix-domain peer.")

(defun bindtodevice-supported-p ()
  (and (or +so-bindtodevice+ +ip-bound-if+) t))

(defun ipc-credentials-supported-p ()
  #+(or linux darwin freebsd) t
  #-(or linux darwin freebsd) nil)

(defun ipc-pid-supported-p ()
  (and (or +so-peercred+ +local-peerpid+) t))

(define-condition connection-refused (host-unreachable) ()
  (:documentation "A connect attempt was actively refused (ECONNREFUSED)."))

(defun setsockopt-octets (fd level name octets)
  "Set a socket option from the bytes of OCTETS.  Returns T on success."
  (sb-sys:with-pinned-objects (octets)
    (zerop (sb-alien:alien-funcall
            (sb-alien:extern-alien "setsockopt"
                                   (function sb-alien:int sb-alien:int sb-alien:int sb-alien:int
                                             sb-sys:system-area-pointer sb-alien:unsigned-int))
            fd level name (sb-sys:vector-sap octets) (length octets)))))

(defun getsockopt-octets (fd level name size)
  "Read up to SIZE bytes of a socket option, or NIL if it cannot be read."
  (let ((buf (make-octets size)))
    (sb-alien:with-alien ((len sb-alien:unsigned-int size))
      (sb-sys:with-pinned-objects (buf)
        (and (zerop (sb-alien:alien-funcall
                     (sb-alien:extern-alien "getsockopt"
                                            (function sb-alien:int sb-alien:int sb-alien:int sb-alien:int
                                                      sb-sys:system-area-pointer (* sb-alien:unsigned-int)))
                     fd level name (sb-sys:vector-sap buf) (sb-alien:addr len)))
             (subseq buf 0 (min len size)))))))

(defun get-host-order (v offset size)
  "The SIZE-octet unsigned integer at OFFSET in V, in the machine's own byte order."
  (let ((n 0))
    (dotimes (i size n)
      (setf n (logior n (ash (aref v (+ offset #+big-endian (- size 1 i) #-big-endian i))
                             (* 8 i)))))))

(defun parse-address-mask (string)
  "Parse an accept-filter entry, \"10.0.0.0/8\", \"::1\" or the like, into
(address-vector . prefix-bits), or NIL if it is malformed."
  (when (stringp string)
    (let* ((slash (position #\/ string))
           (address (let ((a (subseq string 0 slash))) (or (parse-ipv4 a) (parse-ipv6 a))))
           (max-bits (and address (* 8 (length address))))
           (bits (if slash
                     (and (< (1+ slash) (length string))
                          (every #'digit-char-p (subseq string (1+ slash)))
                          (parse-integer string :start (1+ slash)))
                     max-bits)))
      (and address bits (<= 0 bits max-bits) (cons address bits)))))

(defun v4-mapped (address)
  "The IPv4 address inside an IPv4-mapped IPv6 address (::ffff:a.b.c.d), else NIL."
  (and (= (length address) 16)
       (every #'zerop (subseq address 0 10))
       (= 255 (aref address 10) (aref address 11))
       (subseq address 12)))

(defun address-matches-mask-p (address mask)
  (destructuring-bind (net . bits) mask
    (let ((address (if (and (= (length net) 4) (= (length address) 16))
                       (v4-mapped address)
                       address)))
      (and address
           (= (length address) (length net))
           (multiple-value-bind (whole rest) (floor bits 8)
             (and (loop for i below whole always (= (aref address i) (aref net i)))
                  (or (zerop rest)
                      (let ((m (logand #xff (ash #xff (- 8 rest)))))
                        (= (logand m (aref address whole)) (logand m (aref net whole)))))))))))

(defun check-transport-option (key value)
  "Signal INVALID-ARGUMENT or NOT-SUPPORTED for a bad value of a transport option."
  (flet ((bad () (zerror 'invalid-argument "Bad value for ~S: ~S" key value))
         (int-list-p (v) (and (listp v) (every #'integerp v))))
    (case key
      ((:sndbuf :rcvbuf) (unless (integerp value) (bad)))
      (:tos (unless (and (integerp value) (<= 0 value 255)) (bad)))
      (:bindtodevice
       (when value
         (unless (and (stringp value) (plusp (length value))) (bad))
         (unless (bindtodevice-supported-p)
           (zerror 'not-supported ":bindtodevice is only supported on Linux and macOS"))))
      (:tcp-accept-filter
       (unless (and (listp value) (every #'parse-address-mask value)) (bad)))
      ((:ipc-filter-uid :ipc-filter-gid :ipc-filter-pid)
       (unless (int-list-p value) (bad))
       (when (and value (not (ipc-credentials-supported-p)))
         (zerror 'not-supported "~S needs peer credentials, unavailable on this OS" key))
       (when (and value (eq key :ipc-filter-pid) (not (ipc-pid-supported-p)))
         (zerror 'not-supported ":ipc-filter-pid is only supported on Linux and macOS")))
      (:backlog (unless (integerp value) (bad)))
      (:tcp-maxrt (unless (and (integerp value) (>= value 0)) (bad)))
      (:use-fd (unless (and (integerp value) (>= value -1)) (bad)))
      (:reconnect-stop
       (unless (and (listp value)
                    (every (lambda (k) (member k '(:conn-refused :handshake-failed :after-disconnect)))
                           value))
         (bad))))))

(defun inet-socket-p (raw)
  (typep raw '(or sb-bsd-sockets:inet-socket sb-bsd-sockets:inet6-socket)))

(defun apply-buffer-and-tos-options (s raw)
  "Set SO_SNDBUF/SO_RCVBUF (tcp and ipc) and IP_TOS/IPV6_TCLASS (tcp) on RAW, as
:sndbuf, :rcvbuf and :tos ask.  Failures are ignored, as the OS may clamp or refuse."
  (let ((fd (sb-bsd-sockets:socket-file-descriptor raw)))
    (flet ((buffer (key name)
             (let ((v (opt s key)))
               (when (and name (integerp v) (>= v 0))
                 (setsockopt-int fd +sol-socket+ name v)))))
      (buffer :sndbuf +so-sndbuf+)
      (buffer :rcvbuf +so-rcvbuf+))
    (let ((tos (opt s :tos)))
      (when (and (inet-socket-p raw) (integerp tos) (plusp tos))
        ;; Like libzmq: IP_TOS (which also covers IPv4-mapped traffic on a dual-stack
        ;; socket), then IPV6_TCLASS on an IPv6 socket.
        (when +ip-tos+ (setsockopt-int fd +ipproto-ip+ +ip-tos+ tos))
        (when (and +ipv6-tclass+ (typep raw 'sb-bsd-sockets:inet6-socket))
          (setsockopt-int fd +ipproto-ipv6+ +ipv6-tclass+ tos))))))

(defun apply-bindtodevice (s raw)
  "Bind RAW (a TCP socket not yet bound or connected) to the :bindtodevice interface."
  (let ((device (opt s :bindtodevice)))
    (when (and device (inet-socket-p raw))
      (let ((fd (sb-bsd-sockets:socket-file-descriptor raw)))
        (cond (+so-bindtodevice+
               (unless (setsockopt-octets fd +sol-socket+ +so-bindtodevice+
                                          (concat-octets (to-octets device) (octets 0)))
                 (zerror 'invalid-argument "Cannot bind to device ~S: ~A"
                         device (sb-int:strerror (sb-alien:get-errno)))))
              (+ip-bound-if+
               (let ((index (sb-alien:alien-funcall
                             (sb-alien:extern-alien "if_nametoindex"
                                                    (function sb-alien:unsigned sb-alien:c-string))
                             device)))
                 (when (zerop index)
                   (zerror 'invalid-argument "Unknown network interface ~S" device))
                 (unless (if (typep raw 'sb-bsd-sockets:inet6-socket)
                             (setsockopt-int fd +ipproto-ipv6+ +ipv6-bound-if+ index)
                             (setsockopt-int fd +ipproto-ip+ +ip-bound-if+ index))
                   (zerror 'invalid-argument "Cannot bind to device ~S: ~A"
                           device (sb-int:strerror (sb-alien:get-errno))))))
              (t (zerror 'not-supported ":bindtodevice is not supported on this OS")))))))

(defun ipc-peer-credentials (raw)
  "The peer of the unix-domain socket RAW: (values uid gid pid), each NIL if unknown."
  (let ((fd (sb-bsd-sockets:socket-file-descriptor raw)))
    (declare (ignorable fd))
    #+linux
    (let ((cred (getsockopt-octets fd +sol-socket+ +so-peercred+ 12)))
      ;; struct ucred { pid_t pid; uid_t uid; gid_t gid; }
      (if (and cred (= (length cred) 12))
          (values (get-host-order cred 4 4) (get-host-order cred 8 4) (get-host-order cred 0 4))
          (values nil nil nil)))
    #+(or darwin freebsd)
    (sb-alien:with-alien ((uid sb-alien:unsigned-int 0) (gid sb-alien:unsigned-int 0))
      (if (zerop (sb-alien:alien-funcall
                  (sb-alien:extern-alien "getpeereid"
                                         (function sb-alien:int sb-alien:int
                                                   (* sb-alien:unsigned-int) (* sb-alien:unsigned-int)))
                  fd (sb-alien:addr uid) (sb-alien:addr gid)))
          (values uid gid (and +local-peerpid+ (getsockopt-int fd 0 +local-peerpid+)))
          (values nil nil nil)))
    #-(or linux darwin freebsd)
    (values nil nil nil)))

(defun accept-permitted-p (s raw)
  "Whether the accepted connection RAW passes S's :tcp-accept-filter (TCP) or
:ipc-filter-uid/-gid/-pid (IPC).  An empty filter lets everything in; otherwise
the peer must match one entry of any filter that is set, as in libzmq."
  (if (inet-socket-p raw)
      (let ((masks (opt s :tcp-accept-filter)))
        (or (null masks)
            (let ((peer (ignore-errors (sb-bsd-sockets:socket-peername raw))))
              (and peer
                   (some (lambda (m)
                           (let ((mask (parse-address-mask m)))
                             (and mask (address-matches-mask-p peer mask))))
                         masks)))))
      (let ((uids (opt s :ipc-filter-uid))
            (gids (opt s :ipc-filter-gid))
            (pids (opt s :ipc-filter-pid)))
        (or (not (or uids gids pids))
            (multiple-value-bind (uid gid pid) (ipc-peer-credentials raw)
              (or (and uid (member uid uids))
                  (and gid (member gid gids))
                  (and pid (member pid pids))))))))

(defun open-raw-connection (s address &optional (stopped-p (constantly nil)))
  "Connect to a parsed :tcp/:ipc address; returns an sb-bsd-sockets socket.  For a
host name each of its addresses is tried in turn.  With :socks-proxy set, a tcp
connection is made through that SOCKS5 proxy."
  (ecase (first address)
    (:tcp
     (destructuring-bind (host port) (rest address)
       (let ((proxy (socks-proxy-address s)))
         (if (not proxy)
             (tcp-connect-host s host port stopped-p)
             (let ((raw (tcp-connect-host s (car proxy) (cdr proxy) stopped-p))
                   (ok nil))
               (unwind-protect
                    (progn (socks-handshake s raw host port stopped-p)
                           (setf ok t)
                           raw)
                 (unless ok
                   (ignore-errors (sb-bsd-sockets:socket-close raw)))))))))
    (:ipc
     (let ((raw (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
       (handler-case
           (progn (apply-buffer-and-tos-options s raw)
                  (sb-bsd-sockets:socket-connect raw (second address))
                  raw)
         (sb-bsd-sockets:connection-refused-error (c)
           (ignore-errors (sb-bsd-sockets:socket-close raw))
           (error 'connection-refused :message (princ-to-string c)))
         (error (c)
           (ignore-errors (sb-bsd-sockets:socket-close raw))
           (error c)))))))

(defun register-endpoint (s ep)
  "Record EP on S; if S was closed meanwhile, stop EP and signal."
  (let ((closed nil))
    (with-socket-lock (s)
      (if (socket-closed-p s)
          (setf closed t)
          (push ep (socket-endpoints s))))
    (when closed
      (endpoint-stop ep)
      (zerror 'socket-closed "Socket closed"))
    ep))

;;; SOCKS5 client (RFC 1928, with RFC 1929 username/password authentication)
;;;
;;; As in libzmq, the proxy is reached by an ordinary TCP connect, then asked to
;;; CONNECT to the endpoint's host, sent as a domain name unless it is an address
;;; literal so the proxy does the name lookup.  The ZMTP handshake follows on the
;;; same connection.  Any failure fails the connection attempt, so the session
;;; retries with its usual backoff.

(defun socks-proxy-address (s)
  "The :socks-proxy option as (host . port), or NIL when no proxy is set."
  (let ((proxy (opt s :socks-proxy)))
    (unless (or (null proxy) (equal proxy ""))
      (let ((address (and (stringp proxy)
                          (ignore-errors (parse-endpoint (format nil "tcp://~A" proxy))))))
        (unless (and address
                     (plusp (third address))
                     (not (member (second address) '("" "*") :test #'string=)))
          (zerror 'invalid-argument "Bad :socks-proxy ~S, expected \"host:port\"" proxy))
        (cons (second address) (third address))))))

(defun socks-credential (s key)
  "The :socks-username or :socks-password option as octets (NIL counts as empty)."
  (let ((v (handler-case (to-octets (opt s key))
             (error () (zerror 'invalid-argument "Bad ~S: ~S" key (opt s key))))))
    (when (> (length v) 255)
      (zerror 'invalid-argument "~S is longer than 255 octets" key))
    v))

(defun socks-check-options (s)
  "Signal INVALID-ARGUMENT now for SOCKS options that could never work."
  (when (socks-proxy-address s)
    (socks-credential s :socks-username)
    (socks-credential s :socks-password)))

(defun socks-connect-request (host port)
  "A SOCKS5 CONNECT request for HOST:PORT: ATYP 1 or 4 for an IPv4 or IPv6 literal
(any IPv6 scope is dropped), else ATYP 3 with HOST as a domain name."
  (let* ((bare (split-scope host))
         (v4 (parse-ipv4 bare))
         (v6 (and (not v4) (parse-ipv6 bare)))
         (port-octets (make-octets 2)))
    (put-u16be port-octets 0 port)
    (concat-octets (octets 5 1 0)
                   (cond (v4 (concat-octets (octets 1) v4))
                         (v6 (concat-octets (octets 4) v6))
                         (t (let ((name (to-octets host)))
                              (unless (<= 1 (length name) 255)
                                (error 'host-unreachable
                                       :message (format nil "SOCKS: host name ~S too long" host)))
                              (concat-octets (octets 3 (length name)) name))))
                   port-octets)))

(defparameter +socks-replies+
  #("succeeded" "general SOCKS server failure" "connection not allowed by ruleset"
    "network unreachable" "host unreachable" "connection refused" "TTL expired"
    "command not supported" "address type not supported"))

(defun socks-handshake (s raw host port stopped-p)
  "Ask the SOCKS5 proxy connected on RAW to CONNECT to HOST:PORT.  Gives up when
STOPPED-P returns true, or after :handshake-ivl ms (else :connect-timeout ms; when
both are 0, only when the proxy closes the connection)."
  (let* ((fd (sb-bsd-sockets:socket-file-descriptor raw))
         (timeout (find-if (lambda (v) (and (integerp v) (plusp v)))
                           (list (opt s :handshake-ivl) (opt s :connect-timeout))))
         (deadline (and timeout (+ (now-ms) timeout)))
         (username (socks-credential s :socks-username))
         (password (socks-credential s :socks-password)))
    (labels ((fail (fmt &rest args)
               (error 'host-unreachable
                      :message (format nil "SOCKS proxy: ~?" fmt args)))
             (wait (direction)
               (loop
                 (when (funcall stopped-p)
                   (error 'socket-closed :message "Connect cancelled"))
                 (when (and deadline (>= (now-ms) deadline))
                   (fail "no answer within ~D ms" timeout))
                 (when (sb-sys:wait-until-fd-usable fd direction 0.1)
                   (return))))
             (send-all (v)
               (let ((sent 0))
                 (loop while (< sent (length v))
                       do (wait :output)
                          (let ((n (handler-case
                                       (sb-bsd-sockets:socket-send raw (subseq v sent) nil)
                                     (error (c) (fail "send: ~A" c)))))
                            (when n (incf sent n))))))
             (recv-n (n)
               (let ((v (make-octets n)) (buf (make-octets n)) (got 0))
                 (loop while (< got n)
                       do (wait :input)
                          (let ((k (handler-case
                                       (nth-value 1 (sb-bsd-sockets:socket-receive
                                                     raw buf (- n got) :dontwait t))
                                     (error (c) (fail "receive: ~A" c)))))
                            (cond ((null k))
                                  ((zerop k) (fail "connection closed during the handshake"))
                                  (t (replace v buf :start1 got :end2 k)
                                     (incf got k)))))
                 v))
             (recv-u8 () (aref (recv-n 1) 0)))
      ;; Method selection: no authentication, plus username/password when a
      ;; username is set.
      (let ((auth (plusp (length username))))
        (send-all (if auth (octets 5 2 0 2) (octets 5 1 0)))
        (let ((reply (recv-n 2)))
          (unless (= (aref reply 0) 5)
            (fail "not a SOCKS5 server (version ~D)" (aref reply 0)))
          (case (aref reply 1)
            (0)
            (2 (unless auth (fail "chose username/password authentication, which was not offered"))
             (send-all (concat-octets (octets 1 (length username)) username
                                 (octets (length password)) password))
             (let ((status (recv-n 2)))
               (unless (zerop (aref status 1))
                 (fail "username/password rejected"))))
            (#xff (fail "no acceptable authentication method"))
            (t (fail "chose unoffered authentication method ~D" (aref reply 1))))))
      ;; CONNECT
      (send-all (socks-connect-request host port))
      (let ((reply (recv-n 4)))
        (unless (= (aref reply 0) 5)
          (fail "bad reply version ~D" (aref reply 0)))
        (unless (zerop (aref reply 1))
          (let ((code (aref reply 1)))
            (fail "CONNECT to ~A:~D refused: ~A" host port
                  (if (< code (length +socks-replies+))
                      (aref +socks-replies+ code)
                      (format nil "error ~D" code)))))
        ;; Consume the bound address so the ZMTP stream starts clean.
        (recv-n (+ 2 (case (aref reply 3)
                    (1 4)
                    (4 16)
                    (3 (recv-u8))
                    (t (fail "bad address type ~D in reply" (aref reply 3)))))))
      raw)))

;;; Listener (bind side of tcp/ipc)

(defclass listener ()
  ((socket :initarg :socket :reader listener-socket)
   (raw :initarg :raw :reader listener-raw)
   (name :initarg :name :reader endpoint-name)
   (requested :initarg :requested :reader listener-requested)
   (ipc-path :initarg :ipc-path :initform nil)
   (thread :initform nil :accessor listener-thread)
   (stopping :initform nil :accessor listener-stopping)
   (waiting :initform nil :accessor listener-waiting
            :documentation "True only while the accept thread is blocked waiting for a connection.")
   (mutex :initform (sb-thread:make-mutex :name "zmtp listener") :reader listener-mutex)
   (engines :initform '() :accessor listener-engines)))

(defun make-listener (s endpoint address)
  (let ((fd (opt s :use-fd)))
    (if (and (integerp fd) (>= fd 0))
        (adopt-listener s endpoint address fd)
        (%make-listener s endpoint address))))

(defun %make-listener (s endpoint address)
  (let (raw name ipc-path)
    (ecase (first address)
      (:tcp
       (destructuring-bind (host port) (rest address)
         (multiple-value-bind (addr scope-id) (resolve-host host (opt s :ipv6))
           (setf raw (make-tcp-socket addr))
           (setf (sb-bsd-sockets:sockopt-reuse-address raw) t)
           ;; Set on the listening socket so accepted ones start with them too.
           (handler-case (progn (apply-buffer-and-tos-options s raw)
                                (apply-bindtodevice s raw)
                                (tcp-bind raw addr scope-id port endpoint))
             (error (c)
               (sb-bsd-sockets:socket-close raw)
               (error c)))
           (multiple-value-bind (bound-addr bound-port) (sb-bsd-sockets:socket-name raw)
             (setf name (format nil "tcp://~A"
                                (format-tcp-address bound-addr bound-port
                                                    (nth-value 1 (split-scope host)))))))))
      (:ipc
       (setf ipc-path (second address)
             raw (make-instance 'sb-bsd-sockets:local-socket :type :stream)
             name endpoint)
       (when (probe-file ipc-path)
         (ignore-errors (delete-file ipc-path)))
       (apply-buffer-and-tos-options s raw)
       (handler-case (sb-bsd-sockets:socket-bind raw ipc-path)
         (error (c)
           (sb-bsd-sockets:socket-close raw)
           (error 'address-in-use :errno (os-error-errno c)
                                  :message (format nil "Cannot bind ~A: ~A" endpoint c))))))
    (sb-bsd-sockets:socket-listen raw (opt s :backlog))
    (setf (sb-bsd-sockets:non-blocking-mode raw) t)
    (make-instance 'listener :socket s :raw raw :name name :requested endpoint :ipc-path ipc-path)))

(defparameter +af-unix+ 1)
(defparameter +so-type+ #+linux 3 #+(or darwin freebsd) #x1008 #-(or linux darwin freebsd) nil)
(defparameter +so-acceptconn+ #+linux 30 #+(or darwin freebsd) 2 #-(or linux darwin freebsd) nil)
(defconstant +sock-stream+ 1)

(defun local-sockaddr (fd)
  "The local address of FD from getsockname(2), as raw sockaddr octets, or NIL."
  (let ((buf (make-octets 128)))
    (sb-alien:with-alien ((len sb-alien:unsigned-int 128))
      (sb-sys:with-pinned-objects (buf)
        (and (zerop (sb-alien:alien-funcall
                     (sb-alien:extern-alien "getsockname"
                                            (function sb-alien:int sb-alien:int
                                                      sb-sys:system-area-pointer (* sb-alien:unsigned-int)))
                     fd (sb-sys:vector-sap buf) (sb-alien:addr len)))
             (subseq buf 0 (min len 128)))))))

(defun sockaddr-family (sa)
  #+(or darwin freebsd) (aref sa 1)
  #-(or darwin freebsd) (get-host-order sa 0 2))

(defun adopt-listener (s endpoint address fd)
  "A listener on FD, the :use-fd option: a socket the caller already bound (and
normally put into listening), e.g. one passed in by systemd socket activation.
ENDPOINT names the transport, and for tcp the address family must match FD's."
  (flet ((bad (fmt &rest args)
           (error 'invalid-argument :errno +einval+
                                    :message (format nil ":use-fd ~D: ~?" fd fmt args))))
    (let* ((sa (or (local-sockaddr fd) (bad "not a socket")))
           (family (sockaddr-family sa))
           (raw nil) (name nil))
      (unless (eql (and +so-type+ (getsockopt-int fd +sol-socket+ +so-type+)) +sock-stream+)
        (bad "not a stream socket"))
      (ecase (first address)
        (:tcp
         (let ((host (second address)))
           (unless (or (eql family +af-inet+) (eql family +af-inet6+))
             (bad "not a TCP socket"))
           (unless (member (split-scope host) '("*" "") :test #'string=)
             (unless (find (if (eql family +af-inet6+) 16 4)
                           (resolve-addresses host (opt s :ipv6))
                           :key (lambda (a) (length (car a))))
               (bad "~A is an IPv~D socket, but ~A is not" endpoint
                    (if (eql family +af-inet6+) 6 4) host)))
           (setf raw (make-instance (if (eql family +af-inet6+)
                                        'sb-bsd-sockets:inet6-socket
                                        'sb-bsd-sockets:inet-socket)
                                    :type :stream :protocol :tcp :descriptor fd))
           (multiple-value-bind (bound-addr bound-port) (sb-bsd-sockets:socket-name raw)
             (setf name (format nil "tcp://~A"
                                (format-tcp-address bound-addr bound-port
                                                    (nth-value 1 (split-scope host))))))))
        (:ipc
         (unless (eql family +af-unix+)
           (bad "not a unix-domain socket"))
         (let* ((end (or (position 0 sa :start 2) (length sa)))
                (path (and (> end 2) (sb-ext:octets-to-string sa :start 2 :end end))))
           (setf raw (make-instance 'sb-bsd-sockets:local-socket :type :stream :descriptor fd)
                 name (if path (format nil "ipc://~A" path) endpoint)))))
      (handler-bind ((error (lambda (c)
                              (declare (ignore c))
                              ;; The fd stays the caller's: never close it on a GC.
                              (sb-ext:cancel-finalization raw))))
        (unless (eql (and +so-acceptconn+ (getsockopt-int fd +sol-socket+ +so-acceptconn+)) 1)
          (sb-bsd-sockets:socket-listen raw (opt s :backlog)))
        (setf (sb-bsd-sockets:non-blocking-mode raw) t))
      ;; No ipc path: the file belongs to whoever made the socket, so unbinding leaves it.
      (make-instance 'listener :socket s :raw raw :name name :requested endpoint))))

(defun close-listener-raw (l)
  "Close L's socket (and remove its ipc file).  Returns NIL, or the errno of a failure."
  (let ((path (slot-value l 'ipc-path))
        (failed nil))
    (handler-case (sb-bsd-sockets:socket-close (listener-raw l))
      (error (c) (setf failed (or (os-error-errno c) (sb-alien:get-errno)))))
    (when (and path (probe-file path))
      (handler-case (delete-file path)
        (error () (setf failed (or failed (sb-alien:get-errno))))))
    failed))

(defun listener-accept-loop (l)
  (let* ((raw (listener-raw l))
         (fd (sb-bsd-sockets:socket-file-descriptor raw))
         (s (listener-socket l))
         (ctx (socket-context s)))
    ;; ENDPOINT-STOP wakes this thread by interrupting it.  Interrupts are only
    ;; let in while it waits for a connection, so they can never cut an accept
    ;; or an engine start short.  The timeout is only a safety net.
    (sb-sys:without-interrupts
      (unwind-protect
           (catch 'listener-stop
             (loop until (listener-stopping l)
                   do (when (progn
                              (setf (listener-waiting l) t)
                              (unwind-protect
                                   (sb-sys:with-local-interrupts
                                     (sb-sys:wait-until-fd-usable fd :input 5))
                                (setf (listener-waiting l) nil)))
                        (let ((new (ignore-errors (sb-bsd-sockets:socket-accept raw))))
                          (unless new
                            (socket-event s :accept-failed 0 (endpoint-name l)))
                          (when new
                            (if (listener-stopping l)
                                (sb-bsd-sockets:socket-close new)
                                (listener-start-engine l ctx new)))))))
        (let ((errno (ignore-errors (close-listener-raw l))))
          (if errno
              (socket-event s :close-failed errno (endpoint-name l))
              (socket-event s :closed fd (endpoint-name l))))))))

(defun claim-connection-slot (s)
  "Count one more accepted connection on S, or return NIL if :max-connections are
already open (each costs a reader and a writer thread)."
  (with-socket-lock (s)
    (let ((max (opt s :max-connections)))
      (when (or (not (integerp max)) (minusp max) (< (socket-accepted-count s) max))
        (incf (socket-accepted-count s))
        t))))

(defun release-connection-slot (s)
  (with-socket-lock (s)
    (decf (socket-accepted-count s))))

(defun listener-start-engine (l ctx new)
  (let ((s (listener-socket l)))
    (if (and (accept-permitted-p s new) (claim-connection-slot s))
        (let ((started nil))
          ;; Once the engine thread runs, it releases the slot when it ends.
          (unwind-protect (progn (%listener-start-engine l ctx new) (setf started t))
            (unless started (release-connection-slot s))))
        (progn
          (ignore-errors (sb-bsd-sockets:socket-close new))
          (socket-event s :accept-failed 0 (endpoint-name l))))))

(defun %listener-start-engine (l ctx new)
  (setf (sb-bsd-sockets:non-blocking-mode new) nil)
  (apply-buffer-and-tos-options (listener-socket l) new)
  (apply-tcp-options (listener-socket l) new)
  (socket-event (listener-socket l) :accepted (sb-bsd-sockets:socket-file-descriptor new)
                (endpoint-name l))
  (let ((e (make-instance 'engine :socket (listener-socket l) :conn (make-conn new)
                                  :sig (make-signaler "engine")
                                  :endpoint (endpoint-name l))))
    (sb-thread:with-mutex ((listener-mutex l))
      (push e (listener-engines l)))
    (context-spawn ctx "zmtp connection"
                   (lambda ()
                     (unwind-protect (engine-run e)
                       (release-connection-slot (listener-socket l))
                       (sb-thread:with-mutex ((listener-mutex l))
                         (setf (listener-engines l) (delete e (listener-engines l)))))))))

(defmethod endpoint-stop-accepting ((l listener))
  "Stop accepting and close the listening socket (freeing its port or ipc file), but
leave the connections already accepted running."
  (setf (listener-stopping l) t)
  (let ((thread (listener-thread l)))
    (when (and thread (not (eq thread sb-thread:*current-thread*)))
      (ignore-errors
       (sb-thread:interrupt-thread thread (lambda ()
                                            (when (listener-waiting l)
                                              (throw 'listener-stop nil)))))
      (sb-thread:join-thread thread :default nil :timeout 6))))

(defmethod endpoint-stop ((l listener))
  (endpoint-stop-accepting l)
  (dolist (e (sb-thread:with-mutex ((listener-mutex l)) (copy-list (listener-engines l))))
    (engine-stop e)))

(defun bind-failure-errno (c)
  (or (and (typep c 'zmtp-error) (zmtp-error-errno c))
      (os-error-errno c)
      (if (typep c 'address-in-use) +eaddrinuse+ +einval+)))

(defun listen-endpoint (s endpoint address)
  (let ((l (handler-case (make-listener s endpoint address)
             (error (c)
               (socket-event s :bind-failed (bind-failure-errno c) endpoint)
               (error c)))))
    (setf (listener-thread l)
          (context-spawn (socket-context s) "zmtp listener" (lambda () (listener-accept-loop l))))
    (register-endpoint s l)
    (socket-event s :listening (sb-bsd-sockets:socket-file-descriptor (listener-raw l))
                  (endpoint-name l))
    (endpoint-name l)))

;;; Session (connect side of tcp/ipc): owns a persistent pipe, reconnects.

(defclass session ()
  ((socket :initarg :socket :reader session-socket)
   (name :initarg :name :reader endpoint-name)
   (address :initarg :address :reader session-address)
   (sig :initform (make-signaler "session") :reader session-sig)
   (pipe :initform nil :accessor session-pipe)
   (stopping :initform nil :accessor session-stopping)
   (engine :initform nil :accessor session-engine)
   (connected-once :initform nil :accessor session-connected-once)))

(defun session-sleep (session ms)
  (with-signaler-locked ((session-sig session))
    (signaler-wait (session-sig session) (lambda () (session-stopping session)) (deadline-after ms))))

(defun session-run (session)
  (let* ((*connect-endpoint* (endpoint-name session))
         (s (session-socket session))
         (ivl (max 1 (or (opt s :reconnect-ivl) 100)))
         (backoff ivl))
    (loop until (session-stopping session)
          do (let* ((stop-reason nil)   ; why :reconnect-stop may end the session
                    (raw (handler-case (open-raw-connection s (session-address session)
                                                            (lambda () (session-stopping session)))
                           (error (c)
                             (debug-log "connect ~A: ~A" (endpoint-name session) c)
                             (when (typep c 'connection-refused)
                               (setf stop-reason :conn-refused))
                             nil))))
               (when raw
                 (socket-event s :connected (sb-bsd-sockets:socket-file-descriptor raw)
                               (endpoint-name session))
                 (let ((e (make-instance 'engine :socket s :conn (make-conn raw)
                                                 :sig (session-sig session)
                                                 :pipe (session-pipe session)
                                                 :session session
                                                 :endpoint (endpoint-name session))))
                   (with-signaler-locked ((session-sig session))
                     (setf (session-engine session) e))
                   (if (session-stopping session)
                       (conn-close (engine-conn e))
                       (if (engine-run e)
                           (setf backoff ivl)
                           (setf stop-reason :handshake-failed)))
                   (with-signaler-locked ((session-sig session))
                     (setf (session-engine session) nil
                           (engine-stopping e) t))))
               (when (eql (opt s :reconnect-ivl) -1)
                 (return))
               (when (and stop-reason (member stop-reason (opt s :reconnect-stop))
                          (not (session-stopping session)))
                 ;; Give up for good, as libzmq does: the session's pipe goes away
                 ;; (its unsent messages with it), the endpoint stays registered.
                 (debug-log "~A: not reconnecting (~(~A~))" (endpoint-name session) stop-reason)
                 (socket-terminate-pipe s (session-pipe session))
                 (return))
               (unless (session-stopping session)
                 (socket-event s :connect-retried backoff (endpoint-name session))
                 (session-sleep session backoff)
                 (let ((max-ivl (opt s :reconnect-ivl-max)))
                   (when (and max-ivl (> max-ivl ivl))
                     (setf backoff (min max-ivl (* 2 backoff))))))))))

(defmethod endpoint-stop ((session session))
  (let (engine)
    (with-signaler-locked ((session-sig session))
      (setf (session-stopping session) t
            engine (session-engine session))
      (notify (session-sig session)))
    (when engine (engine-stop engine))
    (when (session-pipe session)
      (socket-terminate-pipe (session-socket session) (session-pipe session)))))

(defun connect-endpoint (s endpoint address &key routing-id)
  "ROUTING-ID is the :connect-routing-id for this connection (kept across reconnects)."
  (when (eq (first address) :tcp)
    (socks-check-options s))
  (let* ((session (make-instance 'session :socket s :name endpoint :address address))
         (pipe (socket-make-pipe s (session-sig session) :immediate t)))
    (setf (pipe-owner pipe) session
          (pipe-endpoint pipe) endpoint
          (pipe-connect-routing-id pipe) routing-id
          (session-pipe session) pipe)
    (unless (socket-attach-pipe s pipe)
      (zerror 'not-supported "~A socket cannot accept another peer" (socket-type s)))
    (register-endpoint s session)
    (context-spawn (socket-context s) "zmtp session" (lambda () (session-run session)))
    endpoint))

;;; inproc
;;;
;;; Two sockets share a pair of queues.  The connecting side's pipe exists
;;; from CONNECT on (messages queue before the bind); the link completes when
;;; the name is bound.

(defclass inproc-link ()
  ((name :initarg :name :reader inproc-link-name)
   (connecter :initarg :connecter :reader link-connecter)
   (cpipe :initarg :cpipe :reader link-cpipe)
   (binder :initform nil :accessor link-binder)
   (bpipe :initform nil :accessor link-bpipe)))

(defclass inproc-end ()
  ((link :initarg :link :reader end-link)
   (side :initarg :side :reader end-side)))

(defmethod owner-shares-queues-p ((link inproc-link)) t)

(defmethod endpoint-name ((end inproc-end))
  (format nil "inproc://~A" (inproc-link-name (end-link end))))

(defmethod endpoint-stop ((end inproc-end))
  "Called by the socket on END-SIDE when it closes or disconnects: terminate the peer's pipe."
  (let ((link (end-link end)))
    (if (eq (end-side end) :connecter)
        (when (link-binder link)
          (socket-terminate-pipe (link-binder link) (link-bpipe link)))
        (socket-terminate-pipe (link-connecter link) (link-cpipe link)))))

(defclass inproc-binding ()
  ((name :initarg :name :reader inproc-binding-name)
   (socket :initarg :socket :reader inproc-binding-socket)))

(defmethod endpoint-name ((b inproc-binding))
  (format nil "inproc://~A" (inproc-binding-name b)))

(defmethod endpoint-stop ((b inproc-binding))
  (let ((ctx (socket-context (inproc-binding-socket b))))
    (sb-thread:with-mutex ((context-mutex ctx))
      (when (eq (gethash (inproc-binding-name b) (context-inproc-binds ctx))
                (inproc-binding-socket b))
        (remhash (inproc-binding-name b) (context-inproc-binds ctx))))))

(defun inproc-metadata (s)
  (list* (cons "Socket-Type" (to-octets (socket-type-name (socket-type s))))
         (cons "Identity" (or (opt s :routing-id) (make-octets 0)))
         (loop for (name . value) in (opt s :metadata)
               collect (cons name (to-octets value)))))

(defun sum-hwm (a b)
  (if (or (zerop a) (zerop b)) 0 (+ a b)))

(defun inproc-complete (link binder)
  (let* ((connecter (link-connecter link))
         (cpipe (link-cpipe link))
         (bpipe (make-pipe :in (pipe-out cpipe) :out (pipe-in cpipe) :owner link)))
    (setf (mqueue-reader-signal (pipe-out cpipe)) (socket-sig binder)
          (mqueue-writer-signal (pipe-in cpipe)) (socket-sig binder)
          (mqueue-hwm (pipe-in cpipe)) (sum-hwm (opt binder :sndhwm) (opt connecter :rcvhwm))
          (mqueue-hwm (pipe-out cpipe)) (sum-hwm (opt connecter :sndhwm) (opt binder :rcvhwm))
          (mqueue-conflate (pipe-in cpipe)) (or (mqueue-conflate (pipe-in cpipe))
                                                (socket-conflate-p binder))
          (mqueue-conflate (pipe-out cpipe)) (or (mqueue-conflate (pipe-out cpipe))
                                                 (socket-conflate-p binder))
          (link-binder link) binder
          (link-bpipe link) bpipe)
    (let ((ok (and (compatible-socket-types-p (socket-type binder) (socket-type connecter))
                   (socket-attach-pipe binder bpipe))))
      (when ok
        (handler-case (register-endpoint binder (make-instance 'inproc-end :link link :side :binder))
          (socket-closed () (setf ok nil))))
      (if (and ok
               (socket-pipe-ready binder bpipe (inproc-metadata connecter))
               (socket-pipe-ready connecter cpipe (inproc-metadata binder)))
          t
          (progn
            (socket-terminate-pipe binder bpipe)
            (socket-terminate-pipe connecter cpipe)
            nil)))))

(defun inproc-bind (s endpoint name)
  (let ((ctx (socket-context s))
        pending)
    (sb-thread:with-mutex ((context-mutex ctx))
      (when (gethash name (context-inproc-binds ctx))
        (zerror 'address-in-use "inproc name already bound: ~A" name))
      (setf (gethash name (context-inproc-binds ctx)) s
            pending (gethash name (context-inproc-pending ctx)))
      (remhash name (context-inproc-pending ctx)))
    (register-endpoint s (make-instance 'inproc-binding :name name :socket s))
    (dolist (link (reverse pending))
      (unless (socket-closed-p (link-connecter link))
        (inproc-complete link s)))
    (setf (socket-last-endpoint s) endpoint)
    endpoint))

(defun inproc-connect (s endpoint name &key routing-id)
  (let* ((ctx (socket-context s))
         (conflate (socket-conflate-p s))
         (q-out (make-mqueue :hwm (opt s :sndhwm) :writer-signal (socket-sig s) :conflate conflate))
         (q-in (make-mqueue :hwm (opt s :rcvhwm) :reader-signal (socket-sig s) :conflate conflate))
         (cpipe (make-pipe :in q-in :out q-out :endpoint endpoint :connect-routing-id routing-id))
         (link (make-instance 'inproc-link :name name :connecter s :cpipe cpipe))
         binder)
    (setf (pipe-owner cpipe) link)
    ;; Inproc does not reconnect, so a binder that would refuse us (a PAIR that
    ;; already has its peer) is reported now rather than leaving a dead pipe that
    ;; silently swallows what we send.
    (let ((b (sb-thread:with-mutex ((context-mutex ctx)) (gethash name (context-inproc-binds ctx)))))
      (when (and b (not (with-socket-lock (b) (xaccepts-peer-p b nil))))
        (zerror 'not-supported "~A at ~A takes no further peer" (socket-type b) endpoint)))
    (unless (socket-attach-pipe s cpipe)
      (zerror 'not-supported "~A socket cannot accept another peer" (socket-type s)))
    (register-endpoint s (make-instance 'inproc-end :link link :side :connecter))
    (sb-thread:with-mutex ((context-mutex ctx))
      (setf binder (gethash name (context-inproc-binds ctx)))
      (unless binder
        (push link (gethash name (context-inproc-pending ctx)))))
    (when binder
      (inproc-complete link binder))
    endpoint))
