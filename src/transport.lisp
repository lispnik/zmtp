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

(defun split-scope (host)
  "Split an IPv6 literal's zone: \"fe80::1%en0\" -> (values \"fe80::1\" \"en0\")."
  (let ((p (position #\% host)))
    (if p
        (values (subseq host 0 p) (subseq host (1+ p)))
        (values host nil))))

(defun scope-index (name)
  "Interface index for an IPv6 scope NAME (an interface name or a number)."
  (or (ignore-errors (parse-integer name))
      (let ((index (interface-index name)))
        (and (plusp index) index))
      (zerror 'invalid-argument "Unknown network interface ~S" name)))

(defun order-addresses (v4-addresses v6-addresses ipv6)
  "A name lookup's addresses in the order to try them: the preferred family first
(IPv6 when IPV6 is set, else IPv4), then the other."
  (if ipv6
      (append v6-addresses v4-addresses)
      (append v4-addresses v6-addresses)))

(defvar *host-lookup* 'lookup-host
  "The function that looks up a host name: given the name, it returns (values
ipv4-addresses ipv6-addresses), like LOOKUP-HOST.  Tests replace it.")

(defun lookup-host-name (host stopped-p)
  "Look HOST up with *HOST-LOOKUP*: (values ipv4-addresses ipv6-addresses), or NILs
if the lookup fails.  With STOPPED-P, the lookup runs on a thread of its own, so a
slow one ends (signalling SOCKET-CLOSED) as soon as STOPPED-P returns true."
  (let ((lookup *host-lookup*))
    (handler-case
        (if stopped-p
            (multiple-value-bind (results done)
                (call-until-stopped (lambda () (funcall lookup host)) stopped-p
                                    :name "zmtp lookup")
              (unless done
                (error 'socket-closed :message "Connect cancelled"))
              (values-list results))
            (funcall lookup host))
      (socket-closed (c) (error c))
      (error () (values nil nil)))))

(defun resolve-addresses (host &optional ipv6 stopped-p)
  "The addresses HOST stands for, in the order to try them, as a list of
(address-vector . scope-id).  An address vector has 4 elements for IPv4 and 16 for
IPv6.  IPV6 is the :ipv6 socket option: it makes the wildcard the IPv6 one and puts
a name's IPv6 addresses first.  With STOPPED-P, a name lookup gives up (signalling
SOCKET-CLOSED) once STOPPED-P returns true."
  (multiple-value-bind (bare scope) (split-scope host)
    (let ((literal (or (parse-ipv4 bare) (parse-ipv6 bare))))
      (cond ((or (string= bare "*") (string= bare ""))
             (list (cons (if ipv6 (make-array 16 :initial-element 0) (vector 0 0 0 0)) 0)))
            (literal
             (when (and scope (/= (length literal) 16))
               (zerror 'invalid-argument "Only IPv6 addresses take a scope: ~S" host))
             (list (cons literal (if scope (scope-index scope) 0))))
            (t
             (multiple-value-bind (v4 v6) (lookup-host-name bare stopped-p)
               (or (mapcar (lambda (a) (cons a 0)) (order-addresses v4 v6 ipv6))
                   (zerror 'invalid-argument "Cannot resolve host ~S" host))))))))

(defun resolve-host (host &optional ipv6)
  "The first address of RESOLVE-ADDRESSES: (values address-vector scope-id)."
  (destructuring-bind (address . scope-id) (first (resolve-addresses host ipv6))
    (values address scope-id)))

(defun make-tcp-socket (address)
  (make-raw-socket (if (= (length address) 16) :inet6 :inet)))

(defun format-tcp-address (address port &optional scope)
  (if (= (length address) 16)
      (format nil "[~A~@[%~A~]]:~D" (unparse-ipv6 address) scope port)
      (format nil "~{~D~^.~}:~D" (coerce address 'list) port)))

;;; TCP options that differ per OS (see sys.lisp for the common constants)

(defparameter +tcp-keepalive-options+
  #+linux '(:idle 4 :intvl 5 :cnt 6)
  #+darwin '(:idle #x10 :intvl #x101 :cnt #x102)
  #+freebsd '(:idle 256 :intvl 512 :cnt 1024)
  #-(or linux darwin freebsd) '()
  "setsockopt names for the keepalive idle time, probe interval and probe count.")

(defparameter +tcp-maxrt-option+ #+linux 18 #+darwin #x80 #-(or linux darwin) nil
  "TCP_USER_TIMEOUT (Linux, in ms) or TCP_RXT_CONNDROPTIME (macOS, in seconds), for :tcp-maxrt.")
(defun raw-calls-supported-p ()
  (and +af-inet6+ +einprogress+ +sol-socket+ +so-error+ +o-nonblock+ t))

(defun set-tcp-keepalive-option (raw which value)
  "Set keepalive parameter WHICH (:idle :intvl :cnt) on RAW.  Returns T on success."
  (let ((name (getf +tcp-keepalive-options+ which)))
    (and name (setsockopt-int (raw-fd raw) +ipproto-tcp+ name value))))

(defun tcp-keepalive-option (raw which)
  "Current value of keepalive parameter WHICH on RAW, or NIL if it cannot be read."
  (let ((name (getf +tcp-keepalive-options+ which)))
    (and name (getsockopt-int (raw-fd raw) +ipproto-tcp+ name))))

(defun apply-tcp-maxrt (s raw)
  "Limit how long unacknowledged data (or a SYN) is retransmitted before the
connection is dropped, as :tcp-maxrt (ms) asks.  0 leaves the OS default; on
systems without such an option it is ignored."
  (let ((ms (opt s :tcp-maxrt)))
    (when (and +tcp-maxrt-option+ (integerp ms) (plusp ms) (inet-socket-p raw))
      (setsockopt-int (raw-fd raw) +ipproto-tcp+ +tcp-maxrt-option+
                      #+darwin (ceiling ms 1000) #-darwin ms))))

(defvar *connect-endpoint* ""
  "The endpoint a session is connecting to, for the :connect-delayed event.")

(defun connect-failed (errno what)
  (error (if (eql errno +econnrefused+) 'connection-refused 'host-unreachable)
         :errno errno
         :message (format nil "~A: ~A" what (if errno (strerror errno) "failed"))))

(defun nonblocking-connect (s raw sockaddr stopped-p what)
  "Connect the non-blocking RAW to SOCKADDR.  Waits for a connect under way until it
completes, STOPPED-P returns true (signalling SOCKET-CLOSED) or :connect-timeout ms
pass (0: only when the OS gives up).  Failures signal CONNECTION-REFUSED or
HOST-UNREACHABLE, with WHAT in the message."
  (multiple-value-bind (done errno) (raw-connect raw sockaddr)
    (unless done
      ;; A connect interrupted by a signal goes on in the background, like one in
      ;; progress.  Anything else failed, including EAGAIN (Linux, when a unix
      ;; socket's listen backlog is full): the caller retries later, as libzmq does.
      (unless (or (eql errno +einprogress+) (eql errno +eintr+))
        (connect-failed errno what))
      (socket-event s :connect-delayed errno *connect-endpoint*)
      (let* ((fd (raw-fd raw))
             (timeout (opt s :connect-timeout))
             (deadline (and timeout (plusp timeout) (+ (now-ms) timeout))))
        (loop
          (when (funcall stopped-p)
            (error 'socket-closed :message "Connect cancelled"))
          (when (and deadline (>= (now-ms) deadline))
            (error 'host-unreachable
                   :message (format nil "connect timed out after ~D ms" timeout)))
          (when (wait-fd fd :output 0.1)
            (return)))
        (let ((err (getsockopt-int fd +sol-socket+ +so-error+)))
          (unless (eql err 0)
            (connect-failed err what)))))))

(defun tcp-connect (s address scope-id port stopped-p)
  "Connect a fresh TCP socket to ADDRESS:PORT.  The connect runs in non-blocking mode,
so it gives up when STOPPED-P returns true or after :connect-timeout ms (0: only when
the OS does).  Returns the connected RAW-SOCKET."
  (let ((raw (make-tcp-socket address))
        (ok nil))
    (unwind-protect
         (progn
           ;; Buffer sizes before the SYN, so the window scale reflects :rcvbuf.
           (apply-buffer-and-tos-options s raw)
           (apply-bindtodevice s raw)
           (apply-tcp-maxrt s raw)
           (raw-nonblocking raw t)
           (nonblocking-connect s raw (make-sockaddr address port scope-id) stopped-p "connect")
           (raw-nonblocking raw nil)
           ;; Again, as macOS resets the buffer sizes when the connection is set up.
           (apply-buffer-and-tos-options s raw)
           (apply-tcp-options s raw)
           (setf ok t)
           raw)
      (unless ok
        (raw-close raw)))))

(defun ipc-connect (s path stopped-p)
  "Connect a fresh unix-domain socket to PATH, like TCP-CONNECT."
  (let ((raw (make-raw-socket :local))
        (ok nil))
    (unwind-protect
         (progn
           (apply-buffer-and-tos-options s raw)
           (raw-nonblocking raw t)
           (nonblocking-connect s raw (make-sockaddr-un path) stopped-p
                                (format nil "connect ~A" path))
           (raw-nonblocking raw nil)
           (setf ok t)
           raw)
      (unless ok
        (raw-close raw)))))

(defun tcp-bind (raw address scope-id port endpoint)
  "Bind RAW to ADDRESS:PORT, signalling ADDRESS-IN-USE or INVALID-ARGUMENT."
  (handler-case (raw-bind raw (make-sockaddr address port scope-id))
    (os-error (c)
      (let ((errno (os-error-errno c)))
        (if (eql errno +eaddrinuse+)
            (error 'address-in-use :errno errno :message (format nil "Address in use: ~A" endpoint))
            (error 'invalid-argument :errno errno
                                     :message (format nil "Cannot bind ~A: ~A" endpoint (strerror errno))))))))

(defun apply-tcp-options (s raw)
  "TCP_NODELAY, the :tcp-keepalive* options (-1 leaves the OS default alone) and :tcp-maxrt."
  (when (inet-socket-p raw)
    (raw-set-nodelay raw)
    (let ((keepalive (opt s :tcp-keepalive)))
      (when (member keepalive '(0 1))
        (raw-set-keepalive raw (= keepalive 1)))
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
    (dolist (candidate (resolve-addresses host (opt s :ipv6) stopped-p)
                       (error last-error))
      (handler-case
          (return (tcp-connect s (car candidate) (cdr candidate) port stopped-p))
        (socket-closed (c) (error c))
        (error (c) (setf last-error c))))))
;;; Buffer sizes, type of service, interface binding, accept filters and IPC peer
;;; credentials (:sndbuf :rcvbuf :tos :bindtodevice :tcp-accept-filter :ipc-filter-*)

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

(defun apply-buffer-and-tos-options (s raw)
  "Set SO_SNDBUF/SO_RCVBUF (tcp and ipc) and IP_TOS/IPV6_TCLASS (tcp) on RAW, as
:sndbuf, :rcvbuf and :tos ask.  Failures are ignored, as the OS may clamp or refuse."
  (let ((fd (raw-fd raw)))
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
        (when (and +ipv6-tclass+ (inet6-socket-p raw))
          (setsockopt-int fd +ipproto-ipv6+ +ipv6-tclass+ tos))))))

(defun apply-bindtodevice (s raw)
  "Bind RAW (a TCP socket not yet bound or connected) to the :bindtodevice interface."
  (let ((device (opt s :bindtodevice)))
    (when (and device (inet-socket-p raw))
      (let ((fd (raw-fd raw)))
        (cond (+so-bindtodevice+
               (unless (setsockopt-octets fd +sol-socket+ +so-bindtodevice+
                                          (concat-octets (to-octets device) (octets 0)))
                 (zerror 'invalid-argument "Cannot bind to device ~S: ~A" device (strerror (errno)))))
              (+ip-bound-if+
               (let ((index (interface-index device)))
                 (when (zerop index)
                   (zerror 'invalid-argument "Unknown network interface ~S" device))
                 (unless (if (inet6-socket-p raw)
                             (setsockopt-int fd +ipproto-ipv6+ +ipv6-bound-if+ index)
                             (setsockopt-int fd +ipproto-ip+ +ip-bound-if+ index))
                   (zerror 'invalid-argument "Cannot bind to device ~S: ~A"
                           device (strerror (errno))))))
              (t (zerror 'not-supported ":bindtodevice is not supported on this OS")))))))

(defun ipc-peer-credentials (raw)
  "The peer of the unix-domain socket RAW: (values uid gid pid), each NIL if unknown."
  (let ((fd (raw-fd raw)))
    (declare (ignorable fd))
    #+linux
    (let ((cred (getsockopt-octets fd +sol-socket+ +so-peercred+ 12)))
      ;; struct ucred { pid_t pid; uid_t uid; gid_t gid; }
      (if (and cred (= (length cred) 12))
          (values (get-host-order cred 4 4) (get-host-order cred 8 4) (get-host-order cred 0 4))
          (values nil nil nil)))
    #+(or darwin freebsd)
    (multiple-value-bind (uid gid) (peer-eid fd)
      (if uid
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
            (let ((peer (ignore-errors (raw-peer-address raw))))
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
  "Connect to a parsed :tcp/:ipc address; returns a RAW-SOCKET.  For a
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
                   (raw-close raw))))))))
    (:ipc
     (ipc-connect s (second address) stopped-p))))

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
  (let* ((fd (raw-fd raw))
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
                 (when (wait-fd fd direction 0.1)
                   (return))))
             (send-all (v)
               (let ((sent 0))
                 (loop while (< sent (length v))
                       do (wait :output)
                          (let ((n (handler-case
                                       (raw-send raw (subseq v sent))
                                     (error (c) (fail "send: ~A" c)))))
                            (when n (incf sent n))))))
             (recv-n (n)
               (let ((v (make-octets n)) (got 0))
                 (loop while (< got n)
                       do (wait :input)
                          (let* ((buf (make-octets (- n got)))
                                 (k (handler-case (raw-receive raw buf :dontwait t)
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
   (wakeup :initform (make-wakeup) :reader listener-wakeup
           :documentation "Poked by ENDPOINT-STOP-ACCEPTING to wake the accept thread.")
   (mutex :initform (make-mutex "zmtp listener") :reader listener-mutex)
   (engines :initform '() :accessor listener-engines)))

(defun make-listener (s endpoint address)
  (let ((fd (opt s :use-fd)))
    (if (and (integerp fd) (>= fd 0))
        (adopt-listener s endpoint address fd)
        (%make-listener s endpoint address))))

(defun %make-listener (s endpoint address)
  (let (raw name ipc-path (bound nil) (ok nil))
    (unwind-protect
         (progn
           (ecase (first address)
             (:tcp
              (destructuring-bind (host port) (rest address)
                (multiple-value-bind (addr scope-id) (resolve-host host (opt s :ipv6))
                  (setf raw (make-tcp-socket addr))
                  (raw-set-reuse-address raw)
                  ;; Set on the listening socket so accepted ones start with them too.
                  (apply-buffer-and-tos-options s raw)
                  (apply-bindtodevice s raw)
                  (tcp-bind raw addr scope-id port endpoint)
                  (multiple-value-bind (bound-addr bound-port) (raw-local-address raw)
                    (setf name (format nil "tcp://~A"
                                       (format-tcp-address bound-addr bound-port
                                                           (nth-value 1 (split-scope host)))))))))
             (:ipc
              (setf ipc-path (second address)
                    raw (make-raw-socket :local)
                    name endpoint)
              ;; A file left behind by an earlier run would make bind fail.  The
              ;; path is used as is, not as a Lisp pathname (where * ? [ are
              ;; wildcards and relative names follow *default-pathname-defaults*).
              (sys-unlink ipc-path)
              (apply-buffer-and-tos-options s raw)
              (handler-case (raw-bind raw (make-sockaddr-un ipc-path))
                (os-error (c)
                  (error 'address-in-use :errno (os-error-errno c)
                                         :message (format nil "Cannot bind ~A: ~A" endpoint c))))
              (setf bound t)))
           (raw-listen raw (opt s :backlog))
           (raw-nonblocking raw t)
           ;; Making the listener opens its wakeup pipe, which can fail too.
           (prog1 (make-instance 'listener :socket s :raw raw :name name :requested endpoint
                                           :ipc-path ipc-path)
             (setf ok t)))
      (unless ok
        (when raw (raw-close raw))
        (when bound (sys-unlink ipc-path))))))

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
           (setf raw (adopt-raw-socket fd (if (eql family +af-inet6+) :inet6 :inet)))
           (multiple-value-bind (bound-addr bound-port) (raw-local-address raw)
             (setf name (format nil "tcp://~A"
                                (format-tcp-address bound-addr bound-port
                                                    (nth-value 1 (split-scope host))))))))
        (:ipc
         (unless (eql family +af-unix+)
           (bad "not a unix-domain socket"))
         (let ((path (sockaddr-un-path sa)))
           (setf raw (adopt-raw-socket fd :local)
                 name (if path (format nil "ipc://~A" path) endpoint)))))
      ;; On failure the fd stays the caller's: it is not closed.
      (unless (eql (and +so-acceptconn+ (getsockopt-int fd +sol-socket+ +so-acceptconn+)) 1)
        (raw-listen raw (opt s :backlog)))
      (raw-nonblocking raw t)
      ;; No ipc path: the file belongs to whoever made the socket, so unbinding leaves it.
      (make-instance 'listener :socket s :raw raw :name name :requested endpoint))))

(defun close-listener-raw (l)
  "Close L's socket (and remove its ipc file).  Returns NIL, or the errno of a failure."
  (let ((path (slot-value l 'ipc-path))
        (failed (raw-close (listener-raw l))))
    (when path
      (let ((errno (sys-unlink path)))
        (when errno (setf failed (or failed errno)))))
    failed))

(defun listener-accept-loop (l)
  (let* ((raw (listener-raw l))
         (fd (raw-fd raw))
         (wakeup (listener-wakeup l))
         (s (listener-socket l))
         (ctx (socket-context s)))
    ;; ENDPOINT-STOP-ACCEPTING wakes this thread through L's wakeup pipe.  The
    ;; timeout is only a safety net.
    (unwind-protect
         (loop until (listener-stopping l)
               do (let ((revents (os-poll (list (cons fd +pollin+)
                                                (cons (wakeup-read-fd wakeup) +pollin+))
                                          5000)))
                    (when (and (plusp (first revents)) (not (listener-stopping l)))
                      (multiple-value-bind (new errno)
                          (handler-case (raw-accept raw)
                            (error (c) (values nil (or (os-error-errno c) 0))))
                        (cond ((and (null new) (null errno))) ; gone before we got to it
                              ((null new)
                               (socket-event s :accept-failed errno (endpoint-name l))
                               ;; Out of descriptors or memory: the connection stays
                               ;; queued and the socket readable, so polling again at
                               ;; once would spin.  Wait a little (a stop still wakes us).
                               (when (resource-shortage-errno-p errno)
                                 (os-poll (list (cons (wakeup-read-fd wakeup) +pollin+)) 100)))
                              ((listener-stopping l)
                               (raw-close new))
                              (t (listener-start-engine l ctx new)))))))
      (let ((errno (ignore-errors (close-listener-raw l))))
        (wakeup-close wakeup)
        (if errno
            (socket-event s :close-failed errno (endpoint-name l))
            (socket-event s :closed fd (endpoint-name l)))))))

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

(defun condition-errno (c)
  "The errno behind the condition C, or 0 if it has none."
  (or (os-error-errno c)
      (and (typep c 'zmtp-error) (zmtp-error-errno c))
      0))

(defun listener-start-engine (l ctx new)
  "Start an engine for the accepted connection NEW, or close NEW and report
:accept-failed.  Never signals: one failed connection must not stop the listener."
  (let ((s (listener-socket l)))
    (handler-case
        (if (and (accept-permitted-p s new) (claim-connection-slot s))
            (let ((started nil))
              ;; Once the engine thread runs, it releases the slot when it ends.
              (unwind-protect (progn (%listener-start-engine l ctx new) (setf started t))
                (unless started (release-connection-slot s))))
            (progn
              (raw-close new)
              (socket-event s :accept-failed 0 (endpoint-name l))))
      (error (c)
        (debug-log "~A: setting up an accepted connection: ~A" (endpoint-name l) c)
        (ignore-errors (raw-close new))
        (socket-event s :accept-failed (condition-errno c) (endpoint-name l))))))

(defun %listener-start-engine (l ctx new)
  "Start an engine thread for NEW.  If that fails, whatever was set up for it is
undone (NEW closed, the engine forgotten) before the error is passed on."
  (let ((s (listener-socket l)))
    (apply-buffer-and-tos-options s new)
    (apply-tcp-options s new)
    (socket-event s :accepted (raw-fd new) (endpoint-name l))
    (let ((conn (make-conn new))        ; closes NEW if it fails
          (e nil)
          (started nil))
      (unwind-protect
           (progn
             (setf e (make-instance 'engine :socket s :conn conn
                                            :sig (make-signaler "engine")
                                            :endpoint (endpoint-name l)))
             (with-mutex ((listener-mutex l))
               (push e (listener-engines l)))
             (context-spawn ctx "zmtp connection"
                            (lambda ()
                              (unwind-protect (engine-run e)
                                (release-connection-slot s)
                                (with-mutex ((listener-mutex l))
                                  (setf (listener-engines l) (delete e (listener-engines l)))))))
             (setf started t))
        (unless started
          (when e
            (with-mutex ((listener-mutex l))
              (setf (listener-engines l) (delete e (listener-engines l)))))
          (ignore-errors (conn-close conn)))))))

(defmethod endpoint-stop-accepting ((l listener))
  "Stop accepting and close the listening socket (freeing its port or ipc file), but
leave the connections already accepted running."
  (setf (listener-stopping l) t)
  (wakeup-poke (listener-wakeup l))
  (let ((thread (listener-thread l)))
    (when (and thread (not (eq thread (current-thread))))
      (join-thread-within thread 6))))

(defmethod endpoint-stop ((l listener))
  (endpoint-stop-accepting l)
  (dolist (e (with-mutex ((listener-mutex l)) (copy-list (listener-engines l))))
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
    (let ((ok nil))
      (unwind-protect
           (progn
             (setf (listener-thread l)
                   (context-spawn (socket-context s) "zmtp listener"
                                  (lambda () (listener-accept-loop l))))
             (setf ok t))
        ;; No thread to close the socket (and remove the ipc file) when it ends.
        (unless ok
          (ignore-errors (close-listener-raw l))
          (ignore-errors (wakeup-close (listener-wakeup l))))))
    (register-endpoint s l)
    (socket-event s :listening (raw-fd (listener-raw l))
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
                 (socket-event s :connected (raw-fd raw)
                               (endpoint-name session)))
               (let ((e (and raw
                             ;; Failing to set the connection up (dup() out of
                             ;; descriptors, say) counts as a failed connect.
                             (handler-case
                                 (make-instance 'engine :socket s :conn (make-conn raw)
                                                        :sig (session-sig session)
                                                        :pipe (session-pipe session)
                                                        :session session
                                                        :endpoint (endpoint-name session))
                               (error (c)
                                 (debug-log "connect ~A: ~A" (endpoint-name session) c)
                                 (ignore-errors (raw-close raw))
                                 nil)))))
                 (when e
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
    (with-mutex ((context-mutex ctx))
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

(defun inproc-deliver-orphan (link binder)
  "The connecter of the pending LINK closed before BINDER bound its name.  As with a
peer that closes after connecting, what it sent is already BINDER's: attach its
pipe so BINDER can read the messages, then let it go once they are drained."
  (let* ((connecter (link-connecter link))
         (cpipe (link-cpipe link)))
    (unless (mqueue-empty-p (pipe-out cpipe))
      (let ((bpipe (make-pipe :in (pipe-out cpipe) :out (pipe-in cpipe) :owner link)))
        (setf (mqueue-reader-signal (pipe-out cpipe)) (socket-sig binder)
              (mqueue-writer-signal (pipe-in cpipe)) (socket-sig binder)
              (link-binder link) binder
              (link-bpipe link) bpipe)
        (when (and (compatible-socket-types-p (socket-type binder) (socket-type connecter))
                   (socket-attach-pipe binder bpipe))
          (socket-pipe-ready binder bpipe (inproc-metadata connecter))
          (socket-terminate-pipe binder bpipe))))))

(defun inproc-bind (s endpoint name)
  (let ((ctx (socket-context s))
        pending)
    (with-mutex ((context-mutex ctx))
      (when (gethash name (context-inproc-binds ctx))
        (zerror 'address-in-use "inproc name already bound: ~A" name))
      (setf (gethash name (context-inproc-binds ctx)) s
            pending (gethash name (context-inproc-pending ctx)))
      (remhash name (context-inproc-pending ctx)))
    (register-endpoint s (make-instance 'inproc-binding :name name :socket s))
    (dolist (link (reverse pending))
      (if (socket-closed-p (link-connecter link))
          (inproc-deliver-orphan link s)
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
    (let ((b (with-mutex ((context-mutex ctx)) (gethash name (context-inproc-binds ctx)))))
      (when (and b (not (with-socket-lock (b) (xaccepts-peer-p b nil))))
        (zerror 'not-supported "~A at ~A takes no further peer" (socket-type b) endpoint)))
    (unless (socket-attach-pipe s cpipe)
      (zerror 'not-supported "~A socket cannot accept another peer" (socket-type s)))
    (register-endpoint s (make-instance 'inproc-end :link link :side :connecter))
    (with-mutex ((context-mutex ctx))
      (setf binder (gethash name (context-inproc-binds ctx)))
      (unless binder
        (push link (gethash name (context-inproc-pending ctx)))))
    (when binder
      (inproc-complete link binder))
    endpoint))
