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
                 (when (and (plusp (length host)) (char= (char host 0) #\[))
                   (zerror 'not-supported "IPv6 endpoints are not supported: ~S" endpoint))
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

(defun resolve-host (host)
  (cond ((or (string= host "*") (string= host "")) (vector 0 0 0 0))
        ((parse-ipv4 host))
        (t (handler-case (sb-bsd-sockets:host-ent-address (sb-bsd-sockets:get-host-by-name host))
             (error () (zerror 'invalid-argument "Cannot resolve host ~S" host))))))

(defun open-raw-connection (address)
  "Connect to a parsed :tcp/:ipc address; returns an sb-bsd-sockets socket."
  (ecase (first address)
    (:tcp
     (destructuring-bind (host port) (rest address)
       (let ((raw (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
         (handler-case
             (progn
               (sb-bsd-sockets:socket-connect raw (resolve-host host) port)
               (setf (sb-bsd-sockets:sockopt-tcp-nodelay raw) t)
               raw)
           (error (c)
             (ignore-errors (sb-bsd-sockets:socket-close raw))
             (error c))))))
    (:ipc
     (let ((raw (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
       (handler-case
           (progn (sb-bsd-sockets:socket-connect raw (second address)) raw)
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

;;; Listener (bind side of tcp/ipc)

(defclass listener ()
  ((socket :initarg :socket :reader listener-socket)
   (raw :initarg :raw :reader listener-raw)
   (name :initarg :name :reader endpoint-name)
   (requested :initarg :requested :reader listener-requested)
   (ipc-path :initarg :ipc-path :initform nil)
   (thread :initform nil :accessor listener-thread)
   (stopping :initform nil :accessor listener-stopping)
   (mutex :initform (sb-thread:make-mutex :name "zmtp listener") :reader listener-mutex)
   (engines :initform '() :accessor listener-engines)))

(defun make-listener (s endpoint address)
  (let (raw name ipc-path)
    (ecase (first address)
      (:tcp
       (destructuring-bind (host port) (rest address)
         (setf raw (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp))
         (setf (sb-bsd-sockets:sockopt-reuse-address raw) t)
         (handler-case (sb-bsd-sockets:socket-bind raw (resolve-host host) port)
           (sb-bsd-sockets:address-in-use-error ()
             (sb-bsd-sockets:socket-close raw)
             (zerror 'address-in-use "Address in use: ~A" endpoint))
           (error (c)
             (sb-bsd-sockets:socket-close raw)
             (zerror 'invalid-argument "Cannot bind ~A: ~A" endpoint c)))
         (multiple-value-bind (addr bound-port) (sb-bsd-sockets:socket-name raw)
           (setf name (format nil "tcp://~{~D~^.~}:~D" (coerce addr 'list) bound-port)))))
      (:ipc
       (setf ipc-path (second address)
             raw (make-instance 'sb-bsd-sockets:local-socket :type :stream)
             name endpoint)
       (when (probe-file ipc-path)
         (ignore-errors (delete-file ipc-path)))
       (handler-case (sb-bsd-sockets:socket-bind raw ipc-path)
         (error (c)
           (sb-bsd-sockets:socket-close raw)
           (zerror 'address-in-use "Cannot bind ~A: ~A" endpoint c)))))
    (sb-bsd-sockets:socket-listen raw 128)
    (setf (sb-bsd-sockets:non-blocking-mode raw) t)
    (make-instance 'listener :socket s :raw raw :name name :requested endpoint :ipc-path ipc-path)))

(defun listener-accept-loop (l)
  (let* ((raw (listener-raw l))
         (fd (sb-bsd-sockets:socket-file-descriptor raw))
         (s (listener-socket l))
         (ctx (socket-context s)))
    (unwind-protect
         (loop until (listener-stopping l)
               do (when (sb-sys:wait-until-fd-usable fd :input 0.2)
                    (let ((new (ignore-errors (sb-bsd-sockets:socket-accept raw))))
                      (when new
                        (if (listener-stopping l)
                            (sb-bsd-sockets:socket-close new)
                            (listener-start-engine l ctx new))))))
      (ignore-errors (sb-bsd-sockets:socket-close raw))
      (when (slot-value l 'ipc-path)
        (ignore-errors (delete-file (slot-value l 'ipc-path)))))))

(defun listener-start-engine (l ctx new)
  (setf (sb-bsd-sockets:non-blocking-mode new) nil)
  (when (typep new 'sb-bsd-sockets:inet-socket)
    (ignore-errors (setf (sb-bsd-sockets:sockopt-tcp-nodelay new) t)))
  (let ((e (make-instance 'engine :socket (listener-socket l) :conn (make-conn new)
                                  :sig (make-signaler "engine"))))
    (sb-thread:with-mutex ((listener-mutex l))
      (push e (listener-engines l)))
    (context-spawn ctx "zmtp connection"
                   (lambda ()
                     (unwind-protect (engine-run e)
                       (sb-thread:with-mutex ((listener-mutex l))
                         (setf (listener-engines l) (delete e (listener-engines l)))))))))

(defmethod endpoint-stop ((l listener))
  (setf (listener-stopping l) t)
  (when (listener-thread l)
    (sb-thread:join-thread (listener-thread l) :default nil :timeout 2))
  (dolist (e (sb-thread:with-mutex ((listener-mutex l)) (copy-list (listener-engines l))))
    (engine-stop e)))

(defun listen-endpoint (s endpoint address)
  (let ((l (make-listener s endpoint address)))
    (setf (listener-thread l)
          (context-spawn (socket-context s) "zmtp listener" (lambda () (listener-accept-loop l))))
    (register-endpoint s l)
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
  (let* ((s (session-socket session))
         (ivl (max 1 (or (opt s :reconnect-ivl) 100)))
         (backoff ivl))
    (loop until (session-stopping session)
          do (let ((raw (handler-case (open-raw-connection (session-address session))
                          (error (c) (debug-log "connect ~A: ~A" (endpoint-name session) c) nil))))
               (when raw
                 (let ((e (make-instance 'engine :socket s :conn (make-conn raw)
                                                 :sig (session-sig session)
                                                 :pipe (session-pipe session)
                                                 :session session)))
                   (with-signaler-locked ((session-sig session))
                     (setf (session-engine session) e))
                   (if (session-stopping session)
                       (conn-close (engine-conn e))
                       (when (engine-run e)
                         (setf backoff ivl)))
                   (with-signaler-locked ((session-sig session))
                     (setf (session-engine session) nil
                           (engine-stopping e) t))))
               (when (eql (opt s :reconnect-ivl) -1)
                 (return))
               (unless (session-stopping session)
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

(defun connect-endpoint (s endpoint address)
  (let* ((session (make-instance 'session :socket s :name endpoint :address address))
         (pipe (socket-make-pipe s (session-sig session))))
    (setf (pipe-owner pipe) session
          (pipe-endpoint pipe) endpoint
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
  (list (cons "Socket-Type" (to-octets (socket-type-name (socket-type s))))
        (cons "Identity" (or (opt s :routing-id) (make-octets 0)))))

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

(defun inproc-connect (s endpoint name)
  (let* ((ctx (socket-context s))
         (q-out (make-mqueue :hwm (opt s :sndhwm) :writer-signal (socket-sig s)))
         (q-in (make-mqueue :hwm (opt s :rcvhwm) :reader-signal (socket-sig s)))
         (cpipe (make-pipe :in q-in :out q-out :endpoint endpoint))
         (link (make-instance 'inproc-link :name name :connecter s :cpipe cpipe))
         binder)
    (setf (pipe-owner cpipe) link)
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
