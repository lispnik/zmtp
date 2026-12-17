;;;; socket.lisp -- contexts, sockets, options, pipe lifecycle, blocking send/recv

(in-package #:zmtp)

;;; Context

(defparameter +default-context-options+
  '(:max-sockets 1023 :ipv6 nil :blocky t :max-msgsz -1 :thread-name-prefix nil)
  "Context options (libzmq's zmq_ctx_set) and their defaults, as in libzmq.")

(defclass context ()
  ((mutex :initform (make-mutex "zmtp context") :reader context-mutex)
   (sockets :initform '() :accessor context-sockets)
   (inproc-binds :initform (make-hash-table :test #'equal) :reader context-inproc-binds)
   (inproc-pending :initform (make-hash-table :test #'equal) :reader context-inproc-pending)
   (terminated :initform nil :accessor context-terminated)
   (zap-handler :initarg :zap-handler :initform nil :accessor context-zap-handler
                :documentation "ZAP hook: (lambda (request-plist)) -> (values status user-id metadata).")
   (options :initform (copy-list +default-context-options+) :accessor context-options)
   (threads :initform '() :accessor context-threads)))

(defun make-context (&rest options &key zap-handler &allow-other-keys)
  "Make a context.  OPTIONS are context options (see CONTEXT-OPTION):
:max-sockets (1023), :ipv6 (NIL), :blocky (T), :max-msgsz (-1 = no limit) and
:thread-name-prefix (NIL), plus :zap-handler."
  (let ((ctx (make-instance 'context :zap-handler zap-handler)))
    (loop for (k v) on options by #'cddr
          unless (eq k :zap-handler)
            do (setf (context-option ctx k) v))
    ctx))

(defun context-option (ctx key)
  "The value of context option KEY (like zmq_ctx_get): :max-sockets, :ipv6, :blocky,
:max-msgsz, :thread-name-prefix, or :zap-handler."
  (case key
    (:zap-handler (context-zap-handler ctx))
    (t (multiple-value-bind (indicator value)
           (get-properties (context-options ctx) (list key))
         (unless indicator
           (zerror 'invalid-argument "Unknown context option ~S" key))
         value))))

(defun (setf context-option) (value ctx key)
  "Set context option KEY (like zmq_ctx_set).
:max-sockets   most sockets the context may have open at once (closed sockets
               still sending in the background do not count); MAKE-SOCKET beyond
               it signals TOO-MANY-SOCKETS.
:ipv6          the :ipv6 option of sockets created afterwards.
:blocky        NIL gives sockets created afterwards :linger 0, so neither CLOSE
               nor CONTEXT-TERM ever waits to send queued messages.
:max-msgsz     a limit on message size for every socket, on top of each socket's
               own :maxmsgsize (the smaller applies); -1 for none.
:thread-name-prefix  a string put in front of the names of threads started
               afterwards (\"PREFIX/zmtp connection\"), to tell contexts apart.
:zap-handler   the ZAP hook (see MAKE-CONTEXT)."
  (flet ((bad () (zerror 'invalid-argument "Bad value for context option ~S: ~S" key value)))
    (case key
      (:zap-handler (setf (context-zap-handler ctx) value)
       (return-from context-option value))
      (:max-sockets (unless (and (integerp value) (plusp value)) (bad)))
      (:max-msgsz (unless (and (integerp value) (>= value -1)) (bad)))
      (:thread-name-prefix (unless (or (null value) (stringp value)) (bad)))
      ((:ipv6 :blocky))
      (t (zerror 'invalid-argument "Unknown context option ~S" key)))
    (with-mutex ((context-mutex ctx))
      (setf (getf (context-options ctx) key) value))))

(defun context-spawn (ctx name fn)
  "Start a background thread tracked by CTX so CONTEXT-TERM can join it."
  (let* ((prefix (getf (context-options ctx) :thread-name-prefix))
         (name (if prefix (format nil "~A/~A" prefix name) name))
         (thread (spawn name (lambda ()
                                   ;; Out of memory is not an ERROR; don't leave the
                                   ;; thread to the debugger (fatal without one).
                                   (handler-case (with-ignored-errors (name) (funcall fn))
                                     (storage-condition (c) (debug-log "~A: ~A" name c)))))))
    (with-mutex ((context-mutex ctx))
      (setf (context-threads ctx)
            (cons thread (delete-if-not #'thread-alive-p (context-threads ctx)))))
    thread))

;;; Socket

(defparameter +default-options+
  '(:sndhwm 1000 :rcvhwm 1000 :linger -1 :rcvtimeo -1 :sndtimeo -1
    :routing-id nil :reconnect-ivl 100 :reconnect-ivl-max 0
    :heartbeat-ivl 0 :heartbeat-timeout -1 :heartbeat-ttl 0 :handshake-ivl 30000
    :maxmsgsize -1 :router-mandatory nil :xpub-verbose nil
    :plain-server nil :plain-username nil :plain-password nil
    :curve-server nil :curve-publickey nil :curve-secretkey nil :curve-serverkey nil
    :zap-domain "" :metadata nil
    :immediate nil :conflate nil :ipv6 nil :connect-timeout 0 :stream-notify t
    :max-connections 1024
    :router-notify nil :hello-msg nil :disconnect-msg nil :hiccup-msg nil
    :router-handover nil :req-correlate nil :req-relaxed nil :xpub-nodrop nil
    :xpub-manual nil :xpub-welcome-msg nil :xpub-verboser nil :invert-matching nil
    :xpub-manual-last-value nil :only-first-subscribe nil
    :probe-router nil :connect-routing-id nil :zap-enforce-domain nil
    :socks-proxy nil :socks-username nil :socks-password nil
    ;; Unlike libzmq (which leaves keepalive to the OS, normally off), TCP keepalive
    ;; is on, so a peer that vanishes without closing (power loss, pulled cable) is
    ;; dropped after about 2 minutes instead of holding its threads and fds forever.
    ;; -1 for any of these leaves the OS setting alone.
    :tcp-keepalive 1 :tcp-keepalive-idle 60 :tcp-keepalive-cnt 6 :tcp-keepalive-intvl 10
    ;; Transport-level options (see transport.lisp); -1 buffer sizes leave the OS default.
    :sndbuf -1 :rcvbuf -1 :tos 0 :bindtodevice nil :tcp-accept-filter nil
    :ipc-filter-uid nil :ipc-filter-gid nil :ipc-filter-pid nil :reconnect-stop nil
    ;; listen(2) backlog, TCP retransmission limit in ms (0: OS default), and an
    ;; already-listening fd for BIND to adopt (-1: none).
    :backlog 100 :tcp-maxrt 0 :use-fd -1
    ;; Old libzmq name, kept for code written against it: ZMQ_AFFINITY picks which
    ;; of libzmq's I/O threads serve the socket.  There are none here (each
    ;; connection has its own threads), so it is stored and otherwise ignored.
    :affinity 0))

(defclass socket ()
  ((context :initarg :context :reader socket-context)
   (type :initarg :type :reader socket-type)
   (sig :initform (make-signaler "socket") :reader socket-sig)
   (pipes :initform '() :accessor socket-pipes)
   (options :initform (make-synchronized-hash-table :test #'eq) :reader socket-options)
   (closed :initform nil :accessor socket-closed-p)
   (terminated :initform nil :accessor socket-terminated)
   (send-buffer :initform '() :accessor socket-send-buffer)
   (recv-pending :initform '() :accessor socket-recv-pending)
   (rcvmore :initform nil :accessor socket-rcvmore)
   (last-recv-pipe :initform nil :accessor socket-last-recv-pipe) ; set by XRECV implementations
   (recv-metadata :initform nil :accessor socket-recv-metadata)    ; of the message RECV is reading
   (wakeup :initform nil :accessor socket-wakeup)                  ; behind the :fd option
   (endpoints :initform '() :accessor socket-endpoints)
   (accepted-count :initform 0 :accessor socket-accepted-count) ; live accepted connections
   (last-endpoint :initform nil :accessor socket-last-endpoint)
   (monitor :initform nil :accessor socket-monitor-state
            :documentation "NIL, or (pair-socket . event-list) while SOCKET-MONITOR is active.")
   (in-cursor :initform 0 :accessor socket-in-cursor)
   (reap-needed :initform nil :accessor socket-reap-needed
                :documentation "True while some terminated pipe is still in PIPES, waiting to drain.")
   (out-cursor :initform 0 :accessor socket-out-cursor)))

(defmethod print-object ((s socket) stream)
  (print-unreadable-object (s stream :type t :identity t)
    (format stream "~A~@[ closed~]" (socket-type s) (socket-closed-p s))))

(defun opt (s key)
  (multiple-value-bind (v found) (gethash key (socket-options s))
    (if found v (getf +default-options+ key))))

(defgeneric socket-class-for-type (type))

(defun make-socket (context type &rest options)
  "Create a socket of TYPE (:pair :pub :sub :xpub :xsub :req :rep :dealer :router :push :pull
:stream).
OPTIONS is a plist of socket options, e.g. :sndhwm 100 :subscribe \"\"."
  (when (context-terminated context)
    (zerror 'terminated "Context terminated"))
  (let ((s (make-instance (socket-class-for-type type) :context context :type type))
        (copts (context-options context)))
    ;; Context-wide defaults first, so the caller's options override them.
    (when (getf copts :ipv6)
      (setf (gethash :ipv6 (socket-options s)) t))
    (unless (getf copts :blocky)
      (setf (gethash :linger (socket-options s)) 0))
    ;; Take a slot under :max-sockets before setting options (some, like :fd,
    ;; allocate resources), and give it back if an option is refused.
    (with-mutex ((context-mutex context))
      (let ((max (getf (context-options context) :max-sockets)))
        (when (>= (count-if-not #'socket-closed-p (context-sockets context)) max)
          (zerror 'too-many-sockets "The context already has ~D sockets (:max-sockets)" max)))
      (push s (context-sockets context)))
    (let ((ok nil))
      (unwind-protect
           (progn (loop for (k v) on options by #'cddr
                        do (setf (socket-option s k) v))
                  (setf ok t))
        (unless ok
          (close s :linger 0))))
    s))

(defun effective-maxmsgsize (s)
  "The message size limit for S: the smaller of its :maxmsgsize and its context's
:max-msgsz, or NIL if neither is set."
  (let ((limits (remove-if-not (lambda (v) (and (integerp v) (>= v 0)))
                               (list (opt s :maxmsgsize)
                                     (getf (context-options (socket-context s)) :max-msgsz)))))
    (and limits (reduce #'min limits))))

(defun check-socket (s)
  (when (socket-closed-p s)
    (zerror 'socket-closed "Socket is closed"))
  (when (socket-terminated s)
    (zerror 'terminated "Context terminated")))

(defmacro with-socket-lock ((s) &body body)
  `(with-signaler-locked ((socket-sig ,s)) ,@body))

;;; Pattern protocol (implemented in patterns.lisp)

(defgeneric xattach (s pipe) (:method (s pipe) (declare (ignore s pipe)) t))
(defgeneric xaccepts-peer-p (s pipe)
  (:documentation "Whether S would take a new peer now, checked before the handshake.
PIPE is the connection's own pipe (connect side) or NIL.  XATTACH still decides.")
  (:method (s pipe) (declare (ignore s pipe)) t))
(defgeneric xpipe-ready (s pipe) (:method (s pipe) (declare (ignore s pipe)) t))
(defgeneric xpipe-lost (s pipe) (:method (s pipe) (declare (ignore s pipe)) nil))
(defgeneric xhiccup (s pipe) (:method (s pipe) (declare (ignore s pipe)) nil))
(defgeneric xdetach (s pipe) (:method (s pipe) (declare (ignore s pipe)) nil))
(defgeneric xsend (s msg))
(defgeneric xrecv (s))
(defgeneric xhas-in (s))
(defgeneric xhas-out (s))
(defgeneric xsetsockopt (s key value)
  (:method (s key value) (declare (ignore s key value)) nil))

;;; Options

;;; Old libzmq option names, kept so code written against older libzmq versions and
;;; guides works unchanged:
;;;   :identity    ZMQ_IDENTITY, the old name of :routing-id
;;;   :ipv4only    ZMQ_IPV4ONLY, the inverse of :ipv6
;;;   :router-raw  ZMQ_ROUTER_RAW, which made a ROUTER behave as STREAM before STREAM
;;;                existed (write-only)
;;;   :affinity    ZMQ_AFFINITY, accepted and ignored (in +DEFAULT-OPTIONS+)

(defun set-router-raw (s value)
  "ZMQ_ROUTER_RAW: turn the ROUTER S into a STREAM socket.  As in libzmq, the raw
router reports no connects or disconnects (:stream-notify NIL)."
  (unless (member (socket-type s) '(:router :stream))
    (zerror 'invalid-argument ":router-raw applies to ROUTER sockets only"))
  (when (and value (eq (socket-type s) :router))
    (with-socket-lock (s)
      (check-socket s)
      (when (or (socket-endpoints s) (socket-pipes s))
        (zerror 'invalid-argument ":router-raw must be set before bind or connect"))
      (change-class s 'stream-socket)
      (setf (slot-value s 'type) :stream
            (gethash :stream-notify (socket-options s)) nil))))

(defun socket-option (s key)
  (case key
    (:identity (socket-option s :routing-id))
    (:ipv4only (not (socket-option s :ipv6)))
    (:router-raw (zerror 'invalid-argument ":router-raw is write-only"))
    (:type (socket-type s))
    (:last-endpoint (socket-last-endpoint s))
    (:rcvmore (socket-rcvmore s))
    (:mechanism (mechanism-option-name (lambda (k) (with-socket-lock (s) (opt s k)))))
    (:thread-safe nil)                  ; as libzmq for its non-draft types
    (:topics-count (with-socket-lock (s) (topics-count s)))
    (:events (with-socket-lock (s)
               ;; Drain first: anything that changes after this pokes :fd again.
               (when (socket-wakeup s) (wakeup-drain (socket-wakeup s)))
               (append (and (or (socket-recv-pending s) (xhas-in s)) '(:pollin))
                       (and (xhas-out s) '(:pollout)))))
    (:fd (with-socket-lock (s)
           (check-socket s)
           (unless (socket-wakeup s)
             (setf (socket-wakeup s) (make-wakeup)
                   (signaler-wakeup (socket-sig s)) (socket-wakeup s)))
           (wakeup-read-fd (socket-wakeup s))))
    (t (when (eq (getf +default-options+ key :missing) :missing)
         (zerror 'invalid-argument "Unknown socket option ~S" key))
       (with-socket-lock (s) (opt s key)))))

(defun metadata-property-name-p (name)
  "A ZMTP property name (1-255 of alnum and -_.+) starting with X-, as ZMQ_METADATA requires."
  (and (stringp name)
       (<= 3 (length name) 255)
       (string-equal "X-" name :end2 2)
       (every (lambda (c) (or (and (char< c (code-char 128)) (alphanumericp c))
                              (find c "-_.+")))
              name)))

(defun validate-metadata-option (value)
  "VALUE is an alist of (name . value) strings (values may also be octets).
Returns a fresh copy, or signals INVALID-ARGUMENT."
  (unless (listp value)
    (zerror 'invalid-argument ":metadata must be an alist of (name . value), not ~S" value))
  (loop for entry in value
        unless (and (consp entry)
                    (metadata-property-name-p (car entry))
                    (typep (cdr entry) '(or string (vector (unsigned-byte 8)))))
          do (zerror 'invalid-argument
                     ":metadata entry ~S needs an X- property name (alnum and -_.+, ~
                      at most 255 characters) and a string value" entry)
        collect (cons (copy-seq (car entry)) (copy-seq (cdr entry)))))

(defun (setf socket-option) (value s key)
  (case key
    (:subscribe (subscribe s value))
    (:unsubscribe (unsubscribe s value))
    (:identity (setf (socket-option s :routing-id) value))
    (:ipv4only (setf (socket-option s :ipv6) (not value)))
    (:router-raw (set-router-raw s value))
    (t
     (when (eq (getf +default-options+ key :missing) :missing)
       (zerror 'invalid-argument "Unknown socket option ~S" key))
     (when (member key '(:curve-publickey :curve-secretkey :curve-serverkey))
       (when value (key-octets value key)))
     (when (and (eq key :affinity) (not (typep value '(unsigned-byte 64))))
       (zerror 'invalid-argument ":affinity must be a 64-bit bitmask, not ~S" value))
     (when (eq key :connect-routing-id)
       ;; "" clears it, like NIL.
       (setf value (and value (plusp (length (to-octets value))) (to-octets value)))
       (when (and value (> (length value) 255))
         (zerror 'invalid-argument ":connect-routing-id is longer than 255 octets")))
     (case key
       ;; As in libzmq, :handshake-ivl 0 means no handshake timeout and a
       ;; :heartbeat-timeout of 0 or -1 (or NIL) means "use :heartbeat-ivl";
       ;; -1 for :handshake-ivl is also taken as no timeout.
       ((:handshake-ivl :heartbeat-timeout)
        (unless (or (null value) (and (integerp value) (>= value -1)))
          (zerror 'invalid-argument "~S must be an integer of at least -1, not ~S" key value)))
       (:heartbeat-ivl
        (unless (or (null value) (and (integerp value) (>= value 0)))
          (zerror 'invalid-argument ":heartbeat-ivl must be a non-negative integer, not ~S" value)))
       (:heartbeat-ttl
        ;; Sent in deciseconds in a 16-bit field, as libzmq limits it.
        (unless (or (null value) (and (integerp value) (<= 0 value 6553599)))
          (zerror 'invalid-argument ":heartbeat-ttl must be an integer from 0 to 6553599, not ~S"
                  value)))
       (:router-notify
        ;; A list of :connect and/or :disconnect (a lone keyword is taken as a list).
        (setf value (if (listp value) value (list value)))
        (unless (every (lambda (k) (member k '(:connect :disconnect))) value)
          (zerror 'invalid-argument ":router-notify takes a list of :connect and :disconnect, not ~S"
                  value)))
       ((:hello-msg :disconnect-msg :hiccup-msg)
        ;; "" clears it, like NIL.
        (setf value (and value (plusp (length (to-octets value))) (to-octets value)))))
     (check-transport-option key value)
     (when (eq key :metadata)
       (setf value (validate-metadata-option value)))
     (with-socket-lock (s)
       (setf (gethash key (socket-options s))
             (if (member key '(:routing-id :connect-routing-id)) (and value (to-octets value)) value))
       (xsetsockopt s key value))))
  value)

;;; Pipe lifecycle

(defun socket-conflate-p (s)
  "ZMQ_CONFLATE applies to the same socket types as in libzmq."
  (and (opt s :conflate)
       (member (socket-type s) '(:dealer :push :pull :pub :sub))
       t))

(defun socket-make-pipe (s other-signal &key immediate)
  "A pipe whose far end is served by something firing/waiting on OTHER-SIGNAL."
  (let ((conflate (socket-conflate-p s)))
    (make-pipe :in (make-mqueue :hwm (opt s :rcvhwm) :reader-signal (socket-sig s)
                                :writer-signal other-signal :conflate conflate)
               :out (make-mqueue :hwm (opt s :sndhwm) :reader-signal other-signal
                                 :writer-signal (socket-sig s) :conflate conflate)
               :immediate (and immediate (opt s :immediate) t))))

(defun %remove-pipe (s pipe)
  (setf (socket-pipes s) (delete pipe (socket-pipes s) :test #'eq))
  (xdetach s pipe))

(defun socket-attach-pipe (s pipe)
  "Add PIPE to S.  Returns T, or NIL if the socket refuses it."
  (with-socket-lock (s)
    (when (or (socket-closed-p s) (socket-terminated s))
      (return-from socket-attach-pipe nil))
    (setf (socket-pipes s) (append (socket-pipes s) (list pipe)))
    (if (xattach s pipe)
        (progn (notify (socket-sig s)) t)
        (progn (setf (socket-pipes s) (delete pipe (socket-pipes s) :test #'eq)) nil))))

(defun socket-pipe-ready (s pipe metadata &key reconnect)
  "Peer handshake for PIPE completed.  Returns T, or NIL if the socket rejects the peer."
  (with-socket-lock (s)
    (when (and (pipe-terminated pipe) (pipe-revivable pipe) (not (socket-closed-p s)))
      (revive-pipe s pipe))
    (when (or (socket-closed-p s) (pipe-terminated pipe))
      (return-from socket-pipe-ready nil))
    (setf (pipe-peer-metadata pipe) metadata
          (pipe-connected pipe) t)
    (cond ((xpipe-ready s pipe)
           (when reconnect (xhiccup s pipe))
           (notify (socket-sig s))
           t)
          (t (setf (pipe-connected pipe) nil)
             nil))))

(defun revive-pipe (s pipe)
  "With S locked: give a session's pipe that a ROUTER handover terminated (see
PIPE-REVIVABLE) back to its session for a new connection, emptied and without
its old routing id, as if fresh.  Leaves it terminated if S refuses it."
  (setf (pipe-terminated pipe) nil
        (pipe-revivable pipe) nil
        (pipe-routing-id pipe) nil
        (pipe-peer-metadata pipe) nil)
  (mqueue-clear (pipe-in pipe))
  (mqueue-clear (pipe-out pipe))
  (unless (member pipe (socket-pipes s))
    (setf (socket-pipes s) (append (socket-pipes s) (list pipe)))
    (unless (xattach s pipe)
      (setf (socket-pipes s) (delete pipe (socket-pipes s) :test #'eq)
            (pipe-terminated pipe) t))))

(defun socket-pipe-lost (s pipe)
  "The connection behind a persistent (connect-side) pipe dropped."
  (with-socket-lock (s)
    (when (pipe-connected pipe)
      (setf (pipe-connected pipe) nil)
      (xpipe-lost s pipe)
      (deliver-hiccup-msg s pipe))
    ;; ZMQ_IMMEDIATE: nothing stays queued for a peer that is not there.
    (when (pipe-immediate pipe)
      (mqueue-clear (pipe-out pipe)))
    (notify (socket-sig s))))

(defun socket-terminate-pipe (s pipe)
  "PIPE will carry no more traffic; it is removed once its inbound queue is drained."
  (with-socket-lock (s)
    (%terminate-pipe s pipe)))

(defun %terminate-pipe (s pipe)
  "SOCKET-TERMINATE-PIPE with S's lock already held."
  (progn
    ;; Terminating a pipe again makes it final, even one a handover made revivable.
    (setf (pipe-revivable pipe) nil)
    (unless (pipe-terminated pipe)
      (setf (pipe-terminated pipe) t)
      (when (pipe-connected pipe)
        (setf (pipe-connected pipe) nil)
        (xpipe-lost s pipe))
      (mqueue-clear (pipe-out pipe))
      ;; Wake whoever serves the far end (an engine's writer stops on seeing this).
      (notify (mqueue-reader-signal (pipe-out pipe)))
      (when (member pipe (socket-pipes s))
        (if (mqueue-empty-p (pipe-in pipe))
            (%remove-pipe s pipe)
            (setf (socket-reap-needed s) t))))
    (notify (socket-sig s))))

(defun reap-pipes (s)
  "Remove terminated pipes that have drained.  Free unless some pipe was terminated."
  (when (socket-reap-needed s)
    (dolist (p (socket-pipes s))
      (when (pipe-dead-p p)
        (%remove-pipe s p)))
    (setf (socket-reap-needed s) (some #'pipe-terminated (socket-pipes s)))))

;;; Waiting

(defun socket-wait (s fn dontwait timeout-ms)
  "With S locked, call FN until it returns non-NIL; honour DONTWAIT/timeouts/termination."
  (let* ((deadline (if dontwait (now-ms) (deadline-after timeout-ms)))
         (result (signaler-wait (socket-sig s)
                                (lambda ()
                                  (if (or (socket-terminated s) (socket-closed-p s))
                                      :stop
                                      (funcall fn)))
                                deadline)))
    (cond ((eq result :stop)
           (if (socket-closed-p s)
               (zerror 'socket-closed "Socket closed while waiting")
               (zerror 'terminated "Context terminated")))
          ((null result) (zerror 'again "Resource temporarily unavailable"))
          (t result))))

;;; Core send / recv

(defun send-message-locked (s frames dontwait)
  "With S locked, hand the message made of the frames buffered by SEND :MORE
followed by FRAMES (octet vectors) to S's pattern, waiting as SEND does.  The
buffer is emptied once the message is taken.  If AGAIN is signalled (DONTWAIT,
or :sndtimeo expired) the buffer is left as it was, so the caller may retry the
same final frame(s); on any other error it is discarded, so no stale frames are
put in front of the next message."
  (let ((msg (append (reverse (socket-send-buffer s)) frames)))
    (handler-bind ((error (lambda (c)
                            (unless (typep c 'again)
                              (setf (socket-send-buffer s) '())))))
      (socket-wait s (lambda () (xsend s msg)) dontwait (opt s :sndtimeo)))
    (setf (socket-send-buffer s) '())
    t))

(defun send (s data &key more dontwait)
  "Send one frame.  DATA is an octet vector, string (UTF-8) or NIL.  With MORE the
frame is held until the final frame of the message is sent.  Signals AGAIN when
the message cannot be queued (DONTWAIT, or :sndtimeo expired); the frames sent
with MORE are then kept, and the final frame can be retried (as with libzmq).
Any other error on the final frame (e.g. HOST-UNREACHABLE, FSM-ERROR) discards
the whole message, frames sent with MORE included."
  (let ((frame (to-octets data)))
    (with-socket-lock (s)
      (check-socket s)
      (if more
          (push frame (socket-send-buffer s))
          (send-message-locked s (list frame) dontwait))
      t)))

(defun recv-into (s buffer &key (start 0) end dontwait)
  "Receive one frame into BUFFER, an octet vector, from START to END (default: its
length), like zmq_recv.  Returns (values size more-p): SIZE is the frame's full
length.  If that is more than the space given, only what fits is stored and the
rest is discarded; compare SIZE with the space to detect it.  Lets a program
reuse one buffer instead of keeping a fresh array per frame."
  (unless (typep buffer '(vector (unsigned-byte 8)))
    (zerror 'invalid-argument "RECV-INTO needs an octet vector, not ~S" (type-of buffer)))
  (let ((end (or end (length buffer))))
    (unless (<= 0 start end (length buffer))
      (zerror 'invalid-argument "Bad bounds ~D..~D for a buffer of ~D octets"
              start end (length buffer)))
    (multiple-value-bind (frame more) (recv s :dontwait dontwait)
      (replace buffer frame :start1 start :end1 end)
      (values (length frame) more))))

(defun message-metadata (s)
  "The properties of the connection the message last received by RECV on S came
from, as an alist of (name . octets): the peer's handshake metadata (Socket-Type,
Identity, ...), Peer-Address, User-Id and any metadata the ZAP handler returned.
NIL for messages that came from no connection (e.g. an XPUB's own events)."
  (with-socket-lock (s) (socket-recv-metadata s)))

(defun message-property (s name)
  "One property (case-insensitive NAME) of the message last received on S, as a
string, or NIL; like zmq_msg_gets.  See MESSAGE-METADATA."
  (let ((v (metadata-get (message-metadata s) name)))
    (and v (octets-to-string (to-octets v) :replace-invalid t))))

(defun recv (s &key dontwait)
  "Receive one frame.  Returns (values octets more-p)."
  (with-socket-lock (s)
    (check-socket s)
    (unless (socket-recv-pending s)
      (setf (socket-last-recv-pipe s) nil)
      (setf (socket-recv-pending s)
            (socket-wait s (lambda () (xrecv s)) dontwait (opt s :rcvtimeo)))
      (let ((p (socket-last-recv-pipe s)))
        (setf (socket-recv-metadata s) (and p (pipe-peer-metadata p)))))
    (let ((frame (pop (socket-recv-pending s))))
      (setf (socket-rcvmore s) (and (socket-recv-pending s) t))
      (values frame (socket-rcvmore s)))))

;;; Endpoints (listeners, sessions, inproc links) -- see transport.lisp

(defgeneric endpoint-stop (endpoint)
  (:documentation "Stop accepting/connecting and tear down connections."))

(defgeneric endpoint-name (endpoint))

(defgeneric endpoint-stop-accepting (endpoint)
  (:documentation "Stop taking new connections (closing a listening socket) while
leaving established ones alone.  CLOSE calls this at once and ENDPOINT-STOP only
when lingering is over.")
  (:method (endpoint) (declare (ignore endpoint)) nil))

;;; Close

(defgeneric owner-shares-queues-p (owner)
  (:documentation "True if a pipe owned by OWNER shares its queues with the peer socket
(inproc), so a queued message is already the peer's and needs no flushing.")
  (:method (owner) (declare (ignore owner)) nil))

(defun socket-flushed-p (s)
  "With S's lock held: has every connected tcp/ipc pipe handed over what is queued?"
  (every (lambda (p)
           (or (pipe-terminated p) (not (pipe-connected p))
               (owner-shares-queues-p (pipe-owner p))
               (and (mqueue-empty-p (pipe-out p))
                    (zerop (pipe-in-flight p)))))
         (socket-pipes s)))

(defun close (s &key (linger nil linger-p))
  "Close S.  Like zmq_close this returns at once: S can no longer be used, and
messages already queued for connected tcp/ipc peers are still sent in the
background for up to LINGER ms (default: the :linger option; -1 = for as long as
those peers stay connected; 0 = discard them).  Messages queued over inproc are
already the peer's and stay readable.  CONTEXT-TERM waits for lingering sockets
(up to its :timeout)."
  (let ((linger (if linger-p linger (opt s :linger)))
        (flushed nil))
    (with-socket-lock (s)
      (when (socket-closed-p s)
        (return-from close nil))
      ;; From here on SEND, RECV, BIND, ... signal SOCKET-CLOSED, blocked calls wake
      ;; up, and no new peer is attached; existing connections keep running.
      (setf (socket-closed-p s) t
            flushed (or (eql linger 0) (socket-flushed-p s)))
      (notify (socket-sig s)))
    ;; Release listening ports, ipc files and inproc names now, as libzmq does, so
    ;; they can be bound again while the socket lingers.
    (dolist (ep (with-socket-lock (s) (copy-list (socket-endpoints s))))
      (with-ignored-errors ("endpoint-stop-accepting") (endpoint-stop-accepting ep)))
    (let ((ctx (socket-context s)))
      (with-mutex ((context-mutex ctx))
        (maphash (lambda (k v) (when (eq v s) (remhash k (context-inproc-binds ctx))))
                 (context-inproc-binds ctx))))
    (if flushed
        (finish-close s)
        (context-spawn (socket-context s) "linger"
                       (lambda ()
                         (unwind-protect
                              (with-socket-lock (s)
                                (signaler-wait (socket-sig s)
                                               (lambda () (socket-flushed-p s))
                                               (deadline-after linger)))
                           (finish-close s)))))
    t))

(defun finish-close (s)
  "Tear down closed socket S: stop its endpoints and drop its pipes."
  (let ((endpoints (with-socket-lock (s)
                     (prog1 (socket-endpoints s)
                       (setf (socket-endpoints s) '())))))
    (dolist (ep endpoints)
      (with-ignored-errors ("endpoint-stop") (endpoint-stop ep))))
  (with-socket-lock (s)
    (dolist (p (socket-pipes s))
      (setf (pipe-terminated p) t)
      (mqueue-watch (pipe-in p) nil))   ; S no longer reads it (see PUB-WATCH-PIPE)
    (setf (socket-pipes s) '()))
  (with-ignored-errors ("monitor stop") (stop-socket-monitor s))
  (let ((w (with-socket-lock (s)
             (prog1 (socket-wakeup s)
               (setf (signaler-wakeup (socket-sig s)) nil
                     (socket-wakeup s) nil)))))
    (when w (wakeup-close w)))
  (let ((ctx (socket-context s)))
    (with-mutex ((context-mutex ctx))
      (setf (context-sockets ctx) (delete s (context-sockets ctx)))
      (maphash (lambda (k v) (when (eq v s) (remhash k (context-inproc-binds ctx))))
               (context-inproc-binds ctx)))))

(defmacro with-socket ((var context type &rest options) &body body)
  `(let ((,var (make-socket ,context ,type ,@options)))
     (unwind-protect (progn ,@body)
       (close ,var))))

;;; Context termination

(defun context-shutdown (ctx)
  "Like zmq_ctx_shutdown: every call blocked on one of CTX's sockets, and every later
call on them except CLOSE, signals TERMINATED, and no new socket can be made, but
the sockets stay open.  Threads can then notice, close their own sockets and exit
before CONTEXT-TERM, which also does this, cleans up.  Idempotent."
  (let (sockets)
    (with-mutex ((context-mutex ctx))
      (setf (context-terminated ctx) t
            sockets (copy-list (context-sockets ctx))))
    (dolist (s sockets)
      (with-socket-lock (s)
        (setf (socket-terminated s) t)
        (notify (socket-sig s))))
    sockets))

(defun context-term (ctx &key (timeout 5000))
  "Terminate CTX: blocking calls on its sockets signal TERMINATED, all sockets are
closed, and background threads, including those still sending a closed socket's
queued messages (see CLOSE and :linger), are joined for up to TIMEOUT ms."
  (let ((sockets (context-shutdown ctx)))
    (dolist (s sockets)
      (with-ignored-errors ("close on term") (close s)))
    (let ((deadline (+ (now-ms) timeout)))
      (dolist (thread (with-mutex ((context-mutex ctx)) (context-threads ctx)))
        (unless (eq thread (current-thread))
          (let ((remaining (- deadline (now-ms))))
            (when (plusp remaining)
              (join-thread-within thread (/ remaining 1000.0)))))))
    t))

(defmacro with-context ((var &rest args) &body body)
  `(let ((,var (make-context ,@args)))
     (unwind-protect (progn ,@body)
       (context-term ,var))))
