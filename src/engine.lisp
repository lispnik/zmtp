;;;; engine.lisp -- one ZMTP connection over a stream socket
;;;;
;;;; Each engine has a reader thread (the one calling ENGINE-RUN: greeting,
;;;; handshake, then inbound frames) and a writer thread (handshake watchdog,
;;;; then outbound messages, control commands and heartbeats).  Only the
;;;; reader writes during the handshake; only the writer writes afterwards.

(in-package #:zmtp)

;;; The largest command a peer may send before the handshake is done.  Its
;;; buffer grows only as the data arrives (READ-FRAME's TRUST-MAX-SIZE is off),
;;; so a quiet connection holds at most 64 KiB; the limit still leaves room
;;; for large metadata in READY or INITIATE.
(defconstant +handshake-max-frame+ (* 256 1024))

;;; Raw socket I/O
;;;
;;; The input stream owns the socket's fd, the output stream owns a dup() of
;;; it, so the two threads never share a Lisp stream object.  Closing the
;;; streams closes the fds.

(defstruct (conn (:constructor %make-conn))
  raw in out
  (out-fd -1)                           ; the dup() the output stream owns
  (lock (make-mutex "zmtp conn"))
  (closed nil)
  ;; NIL while a writer thread may be using OUT; :EXITED once it has stopped;
  ;; :CLOSES-OUT when it did not stop in time and must close OUT itself on exit.
  (writer-state nil)
  (peer-address ""))

(defun peer-address-string (raw)
  (or (ignore-errors
       (when (inet-socket-p raw)
         (multiple-value-bind (addr port) (raw-peer-address raw)
           (and addr (format-tcp-address addr port)))))
      ""))

(defun make-conn (raw)
  (let* ((fd (raw-fd raw))
         (dup (handler-case (sys-dup fd)
                (os-error (c)
                  (raw-close raw)
                  (error 'protocol-error :message "dup() failed"
                                         :errno (os-error-errno c))))))
    (%make-conn :raw raw
                :in (make-fd-input-stream fd)
                :out (make-fd-output-stream dup)
                :out-fd dup
                :peer-address (peer-address-string raw))))

(defun conn-shutdown (conn)
  "Wake any thread blocked on CONN.  Safe to call repeatedly and from any thread."
  (with-mutex ((conn-lock conn))
    (unless (conn-closed conn)
      (ignore-errors (raw-shutdown (conn-raw conn))))))

(defun close-fd-stream (stream fd)
  "Close STREAM, which owns FD.  Returns NIL, or an errno (possibly 0) on failure."
  (handler-case (progn (cl:close stream :abort t) nil)
    (error ()
      ;; Some Lisps (ECL, after a write to a closed peer failed) signal here
      ;; without closing the descriptor: close it.
      (prog1 (errno)
        #+ecl (sys-close fd)
        #-ecl fd))))

(defun conn-close (conn)
  "Close CONN's fds (the output one is left to the writer thread if it has been
handed over, see CONN-LEAVE-OUT-TO-WRITER).  Returns NIL, or an errno (possibly
0 when unknown) if closing one of them failed."
  (with-mutex ((conn-lock conn))
    (unless (conn-closed conn)
      (setf (conn-closed conn) t)
      (ignore-errors (raw-shutdown (conn-raw conn)))
      ;; The streams close the fds; the raw socket must not close them again.
      (setf (raw-socket-closed (conn-raw conn)) t)
      (let ((out-failed (unless (eq (conn-writer-state conn) :closes-out)
                          (close-fd-stream (conn-out conn) (conn-out-fd conn))))
            (in-failed (close-fd-stream (conn-in conn) (raw-fd (conn-raw conn)))))
        (or out-failed in-failed)))))

(defun conn-leave-out-to-writer (conn)
  "The writer thread did not stop in time: rather than close the output fd under
it (its number could be reused by a new connection while it still writes), let
it close that fd as it exits.  Returns T if handed over, NIL if it already exited."
  (with-mutex ((conn-lock conn))
    (unless (eq (conn-writer-state conn) :exited)
      (setf (conn-writer-state conn) :closes-out)
      t)))

(defun conn-writer-exited (conn)
  "Called by the writer thread as it ends."
  (with-mutex ((conn-lock conn))
    (when (eq (conn-writer-state conn) :closes-out)
      (close-fd-stream (conn-out conn) (conn-out-fd conn)))
    (setf (conn-writer-state conn) :exited)))

;;; Engine

(defclass engine ()
  ((socket :initarg :socket :reader engine-socket)
   (conn :initarg :conn :reader engine-conn)
   (sig :initarg :sig :reader engine-sig)
   (pipe :initarg :pipe :initform nil :accessor engine-pipe)
   (session :initarg :session :initform nil :reader engine-session)
   (endpoint :initarg :endpoint :initform "" :reader engine-endpoint)
   (mechanism :initform nil :accessor engine-mechanism)
   (peer-minor :initform 1 :accessor engine-peer-minor)
   (state :initform :handshake :accessor engine-state)
   (stopping :initform nil :accessor engine-stopping)
   ;; Outbound control frames: a FIFO of (head . last-cons), plus at most one
   ;; PONG (a newer PING's replaces an unsent one, as in libzmq).
   (control :initform (cons nil nil) :reader engine-control)
   (pong :initform nil :accessor engine-pong)
   (last-recv :initform (now-ms) :accessor engine-last-recv)
   (last-ping :initform (now-ms) :accessor engine-last-ping)
   ;; When the oldest PING still awaiting an answer went out, or NIL.  The writer
   ;; sets it (before sending); the reader clears it on any inbound data.
   (ping-sent :initform nil :accessor engine-ping-sent)
   (remote-ttl :initform nil :accessor engine-remote-ttl)
   (writer :initform nil :accessor engine-writer)
   (attached :initform nil :accessor engine-attached)))

(defun engine-opt (e key) (opt (engine-socket e) key))

(defun engine-stop (e)
  (with-signaler-locked ((engine-sig e))
    (setf (engine-stopping e) t)
    (notify (engine-sig e)))
  (conn-shutdown (engine-conn e)))

(defun engine-event (e event &optional (value 0))
  (socket-event (engine-socket e) event value (engine-endpoint e)))

(defun engine-send-command (e body)
  "Write a command frame from the reader thread (handshake only)."
  (write-frame (conn-out (engine-conn e)) body :command t))

(defun engine-handshake (e)
  (let* ((conn (engine-conn e))
         (in (conn-in conn))
         (out (conn-out conn))
         (reader (stream-reader in))
         (s (engine-socket e))
         (m (make-mechanism (lambda (k) (opt s k))
                            :socket-type (socket-type s)
                            :routing-id (opt s :routing-id)
                            :zap-handler (effective-zap-handler (socket-context s))
                            :peer-address (conn-peer-address conn))))
    (setf (engine-mechanism e) m)
    (unless (with-socket-lock (s) (xaccepts-peer-p s (engine-pipe e)))
      (error 'handshake-error :message (format nil "~A socket takes no further peer now" (socket-type s))))
    (write-sequence (make-greeting (mechanism-name m) (mechanism-as-server-p m)) out)
    (finish-output out)
    (multiple-value-bind (major minor mechanism as-server) (parse-greeting (funcall reader +greeting-size+))
      (declare (ignore major))
      (setf (engine-peer-minor e) minor)
      (unless (string= mechanism (mechanism-name m))
        (error 'handshake-error :message (format nil "Security mechanism mismatch: we use ~A, peer uses ~A"
                                                 (mechanism-name m) mechanism)))
      ;; RFC 24/26: two servers can't talk; fail now rather than wait out
      ;; :handshake-ivl.  libzmq never sets the as-server bit (and ignores it),
      ;; so a clear bit proves nothing and only a second server is rejected;
      ;; NULL has no roles.
      (when (and as-server (mechanism-as-server-p m))
        (error 'handshake-error :message (format nil "~A peer is a server too" mechanism))))
    (handler-bind ((handshake-error
                     (lambda (c)
                       (when (handshake-error-reply c)
                         (ignore-errors
                          (engine-send-command e (handshake-error-reply c))
                          (finish-output out))))))
      (dolist (cmd (mechanism-start m))
        (engine-send-command e cmd))
      (finish-output out)
      (loop
        (multiple-value-bind (body more command)
            (read-frame reader :max-size +handshake-max-frame+ :trust-max-size nil)
          (declare (ignore more))
          (unless command
            (error 'handshake-error :message "Data frame received during handshake"))
          (multiple-value-bind (replies done) (mechanism-process m body)
            (dolist (cmd replies)
              (engine-send-command e cmd))
            (finish-output out)
            (when done (return))))))
    (setf (engine-last-recv e) (now-ms))))

(defun zap-metadata-alist (metadata)
  "A ZAP handler's metadata, given as an alist of (name . value) or as octets in
the ZMTP metadata encoding (as libzmq's ZAP replies carry it), as (name . octets)."
  (cond ((null metadata) '())
        ((typep metadata '(vector (unsigned-byte 8)))
         (handler-case (decode-metadata (to-octets metadata))
           (error () (debug-log "ignoring malformed ZAP metadata") '())))
        ((listp metadata)
         (loop for (name . value) in metadata
               collect (cons (string name) (to-octets (if (stringp value) value (to-octets value))))))
        (t '())))

(defun engine-peer-metadata (e)
  "The peer's properties: its handshake metadata, then Peer-Address, User-Id and
the ZAP handler's metadata (as zmq_msg_gets reports them)."
  (let ((m (engine-mechanism e)))
    (append (and m (mechanism-peer-metadata m))
            (list (cons "Peer-Address" (to-octets (conn-peer-address (engine-conn e)))))
            (and m (plusp (length (mechanism-user-id m)))
                 (list (cons "User-Id" (to-octets (mechanism-user-id m)))))
            (and m (zap-metadata-alist (mechanism-zap-metadata m))))))

(defun engine-attach (e)
  "Connect the engine to its socket after a successful handshake."
  (let* ((s (engine-socket e))
         (metadata (engine-peer-metadata e))
         (session (engine-session e)))
    (cond (session
           (unless (socket-pipe-ready s (engine-pipe e) metadata
                                      :reconnect (session-connected-once session))
             (error 'protocol-error :message "Socket rejected peer"))
           (setf (session-connected-once session) t))
          (t
           (let ((pipe (socket-make-pipe s (engine-sig e))))
             (setf (pipe-owner pipe) e
                   (engine-pipe e) pipe)
             (unless (socket-attach-pipe s pipe)
               (error 'protocol-error :message "Socket refused connection"))
             (unless (socket-pipe-ready s pipe metadata)
               (socket-terminate-pipe s pipe)
               (error 'protocol-error :message "Socket rejected peer")))))
    (setf (engine-attached e) t)
    (with-signaler-locked ((engine-sig e))
      (setf (engine-state e) :active)
      (notify (engine-sig e)))))

(defun engine-deliver (e msg)
  "Queue an inbound message for the socket, waiting while the pipe is at its HWM."
  (let ((in (pipe-in (engine-pipe e))))
    (unless (mqueue-push in msg)
      (with-signaler-locked ((engine-sig e))
        (signaler-wait (engine-sig e)
                       (lambda () (or (engine-stopping e) (mqueue-push in msg)))
                       nil)))
    (when (engine-stopping e)
      (error 'protocol-error :message "Engine stopping"))))

(defconstant +ping-max-context+ 16
  "RFC 37: a PING's context is at most 16 octets; a PONG echoes no more.")

(defun engine-queue-control (e body)
  "Queue a control frame for the writer (O(1))."
  (with-signaler-locked ((engine-sig e))
    (let ((q (engine-control e))
          (cell (list body)))
      (if (car q)
          (setf (cddr q) cell)
          (setf (car q) cell))
      (setf (cdr q) cell))
    (notify (engine-sig e))))

(defun engine-pop-control (e)
  "The next queued control frame, or NIL.  Call with the engine's signaler locked."
  (or (shiftf (engine-pong e) nil)
      (let ((q (engine-control e)))
        (when (car q)
          (prog1 (pop (car q))
            (unless (car q) (setf (cdr q) nil)))))))

(defun engine-control-pending-p (e)
  (or (engine-pong e) (car (engine-control e))))

(defun engine-queue-pong (e context)
  "Answer a PING with CONTEXT (at most +PING-MAX-CONTEXT+ octets).  However fast PINGs arrive, at most one PONG waits to be sent."
  (let ((pong (make-command "PONG" context)))
    (with-signaler-locked ((engine-sig e))
      (setf (engine-pong e) pong)
      (notify (engine-sig e)))))

(defun engine-handle-command (e body)
  (multiple-value-bind (name data) (parse-command body)
    (cond ((string= name "PING")
           (when (>= (length data) 2)
             (let ((ttl (logior (ash (aref data 0) 8) (aref data 1))))
               (setf (engine-remote-ttl e) (and (plusp ttl) (* ttl 100))))
             (engine-queue-pong e (sub-octets data 2 (min (length data) (+ 2 +ping-max-context+))))))
          ((string= name "PONG") nil)
          ;; Subscriptions mean something only to a publisher; other sockets
          ;; ignore them rather than hand them up as data.
          ((or (string= name "SUBSCRIBE") (string= name "CANCEL"))
           (when (typep (engine-socket e) 'pub-socket)
             (engine-deliver e (subscription-message (string= name "SUBSCRIBE") data))))
          ((string= name "ERROR")
           (error 'protocol-error :message "Peer sent ERROR"))
          (t nil))))

(defun engine-note-recv (e)
  "Called by the reader as inbound data arrives: the peer is alive."
  (setf (engine-last-recv e) (now-ms)
        (engine-ping-sent e) nil))

(defun engine-read-loop (e)
  (let* ((reader (stream-reader (conn-in (engine-conn e)) (lambda () (engine-note-recv e))))
         (m (engine-mechanism e))
         (max (effective-maxmsgsize (engine-socket e)))
         (frame-limit (and max (+ max 64)))
         (frames '())
         (total 0))
    (loop
      (multiple-value-bind (body more command) (read-frame reader :max-size frame-limit)
        (engine-note-recv e)
        (multiple-value-setq (body more command) (mechanism-decode m body more command))
        (if command
            (engine-handle-command e body)
            (progn
              (push body frames)
              (incf total (length body))
              (when (and max (> total max))
                (error 'protocol-error :message "Message exceeds maxmsgsize"))
              (unless more
                (engine-deliver e (nreverse frames))
                (setf frames '() total 0))))))))

;;; Writer

(defun engine-raw-p (e)
  "True for a STREAM socket's connection: raw bytes, no ZMTP framing or handshake."
  (eq (socket-type (engine-socket e)) :stream))

(defun engine-heartbeat-ivl (e)
  (let ((ivl (engine-opt e :heartbeat-ivl)))
    (and ivl (plusp ivl) (>= (engine-peer-minor e) 1) (not (engine-raw-p e)) ivl)))

(defun engine-heartbeat-timeout (e)
  "The :heartbeat-timeout, or (when unset or not positive, as libzmq's default -1)
the heartbeat interval."
  (let ((timeout (engine-opt e :heartbeat-timeout)))
    (if (and (integerp timeout) (plusp timeout))
        timeout
        (engine-heartbeat-ivl e))))

(defun engine-handshake-deadline (e)
  "When the handshake must be done by, or NIL: :handshake-ivl 0 (or less) disables
the limit, as in libzmq."
  (let ((ivl (engine-opt e :handshake-ivl)))
    (and (integerp ivl) (plusp ivl) (deadline-after ivl))))

(defun engine-timer-deadline (e)
  "When ENGINE-CHECK-TIMERS next has something to do (absolute ms), or NIL.  Once
it has passed, the check acts on it, so the writer never spins on a stale deadline."
  (let ((ivl (engine-heartbeat-ivl e))
        (ttl (engine-remote-ttl e))
        (sent (engine-ping-sent e))
        (deadlines '()))
    (when ivl
      (push (+ (engine-last-ping e) ivl) deadlines)
      ;; As in libzmq, the timeout runs from the PING, not from the last data:
      ;; a connection is dead when a PING goes unanswered (by anything) for that long.
      (when sent
        (push (+ sent (engine-heartbeat-timeout e)) deadlines)))
    (when ttl
      (push (+ (engine-last-recv e) ttl) deadlines))
    (and deadlines (reduce #'min deadlines))))

(defun engine-write-frame (e body more command)
  (multiple-value-bind (wb wm wc) (mechanism-encode (engine-mechanism e) body more command)
    (write-frame (conn-out (engine-conn e)) wb :more wm :command wc)))

(defun engine-write-message (e msg)
  (if (engine-raw-p e)
      (engine-write-raw e msg)
      (loop for (frame . rest) on msg
            do (engine-write-frame e frame (and rest t) nil))))

;;; Raw (STREAM) connections
;;;
;;; The socket sees each connection as a routing id.  Inbound, every chunk the
;;; kernel hands over is one single-frame message; connecting and disconnecting
;;; are signalled (with :stream-notify) by the two-frame message (empty-frame id),
;;; which STREAM's XRECV turns into (id empty-frame) like libzmq.  Outbound, the
;;; data is written as is, and an empty message closes the connection.

(defun engine-write-raw (e msg)
  (let ((out (conn-out (engine-conn e))))
    (if (every (lambda (f) (zerop (length f))) msg)
        (progn (finish-output out)
               (engine-stop e))
        (dolist (f msg) (write-sequence f out)))))

(defun engine-raw-notify (e)
  "Tell a STREAM socket that this connection opened or closed."
  (when (engine-opt e :stream-notify)
    (let ((pipe (engine-pipe e)))
      (mqueue-push (pipe-in pipe) (list +empty-frame+ (or (pipe-routing-id pipe) +empty-frame+))
                   :force t))))

(defun engine-raw-read-loop (e)
  (let ((raw (conn-raw (engine-conn e)))
        (buf (make-octets 65536)))
    (loop
      (let ((n (ignore-errors (raw-receive raw buf))))
        (when (or (null n) (zerop n))
          (return))
        (engine-note-recv e)
        (engine-deliver e (list (subseq buf 0 n)))))))

(defun engine-check-timers (e)
  (let ((now (now-ms))
        (ivl (engine-heartbeat-ivl e))
        (ttl (engine-remote-ttl e))
        (sent (engine-ping-sent e)))
    (when (and ivl sent (>= now (+ sent (engine-heartbeat-timeout e))))
      (error 'protocol-error :message "Heartbeat timeout"))
    (when (and ttl (>= now (+ (engine-last-recv e) ttl)))
      (error 'protocol-error :message "Peer heartbeat TTL expired"))
    (when (and ivl (>= now (+ (engine-last-ping e) ivl)))
      ;; Start the timeout before the PING goes out, so an answer can't beat it;
      ;; an older unanswered PING keeps its earlier start.
      (unless (engine-ping-sent e)
        (setf (engine-ping-sent e) now))
      (let ((ttl-ds (min #xFFFF (floor (or (engine-opt e :heartbeat-ttl) 0) 100))))
        (engine-write-frame e (make-command "PING" (put-u16be (make-octets 2) 0 ttl-ds)) nil t)
        (finish-output (conn-out (engine-conn e)))
        (setf (engine-last-ping e) now)))))

(defun engine-next-work (e)
  (cond ((engine-stopping e) :stop)
        ;; The socket dropped this accepted connection's pipe (e.g. a ROUTER
        ;; handing its routing id over to a newer connection): close it.  A
        ;; session's pipe outlives its connections and is handled by the session.
        ((and (null (engine-session e)) (pipe-terminated (engine-pipe e))) :stop)
        ((engine-control-pending-p e) (list :command (engine-pop-control e)))
        (t (let ((pipe (engine-pipe e)))
             ;; Count before popping so a lingering CLOSE never sees an empty
             ;; queue with nothing in flight while a message is in our hands.
             (incf (pipe-in-flight pipe))
             (multiple-value-bind (msg found) (mqueue-pop (pipe-out pipe))
               (if found
                   (list :message msg)
                   (progn (decf (pipe-in-flight pipe)) nil)))))))

(defun engine-writer-loop (e)
  (let ((sig (engine-sig e))
        (out (conn-out (engine-conn e))))
    ;; Phase 1: handshake watchdog.
    (let ((ok (with-signaler-locked (sig)
                (signaler-wait sig (lambda () (or (engine-stopping e) (eq (engine-state e) :active)))
                               (engine-handshake-deadline e)))))
      (unless ok
        (error 'protocol-error :message "Handshake timeout"))
      (when (engine-stopping e)
        (return-from engine-writer-loop)))
    (setf (engine-last-ping e) (now-ms))
    ;; Phase 2: drain outbound traffic.
    (loop
      (let ((work (with-signaler-locked (sig)
                    (signaler-wait sig (lambda () (engine-next-work e)) (engine-timer-deadline e)))))
        (cond ((eq work :stop) (return))
              ((null work))
              ((eq (first work) :command)
               (engine-write-frame e (second work) nil t))
              (t (engine-write-message e (second work))))
        (when (or (null work)
                  (and (not (engine-control-pending-p e)) (mqueue-empty-p (pipe-out (engine-pipe e)))))
          (finish-output out)
          (let ((pipe (engine-pipe e)))
            (unless (zerop (pipe-in-flight pipe))
              (setf (pipe-in-flight pipe) 0)
              ;; Let a lingering CLOSE know everything reached the kernel.
              (notify (mqueue-writer-signal (pipe-out pipe))))))
        (engine-check-timers e)))))

(defun engine-start-writer (e ctx)
  (setf (engine-writer e)
        (context-spawn ctx "zmtp writer"
                       (lambda ()
                         (unwind-protect
                              (handler-case (engine-writer-loop e)
                                (error (c) (debug-log "writer: ~A" c))
                                ;; See ENGINE-RUN.
                                (storage-condition (c) (debug-log "writer: ~A" c)))
                           (engine-stop e)
                           (conn-writer-exited (engine-conn e)))))))

(defun engine-run (e)
  "Run the connection on the calling thread until it ends.  Returns T if the handshake completed."
  (let ((ctx (socket-context (engine-socket e))))
    (unwind-protect
         (handler-case
             (progn
               ;; Inside the cleanup's reach: if the thread can't be made, the
               ;; connection's fds are still closed.
               (engine-start-writer e ctx)
               (if (engine-raw-p e)
                   (progn
                     (engine-attach e)
                     (engine-raw-notify e)
                     (engine-raw-read-loop e))
                   (progn
                     (handler-case (engine-handshake e)
                       (error (c)
                         (engine-event e (typecase c
                                           (handshake-error (if (handshake-error-auth c)
                                                                :handshake-failed-auth
                                                                :handshake-failed-protocol))
                                           (protocol-error :handshake-failed-protocol)
                                           (t :handshake-failed-no-detail))
                                       (handshake-error-value c))
                         (error c)))
                     (engine-attach e)
                     (engine-event e :handshake-succeeded)
                     (engine-read-loop e))))
           (end-of-file () nil)
           (error (c) (debug-log "reader: ~A" c))
           ;; Out of memory (not an ERROR): take this connection down, which
           ;; drops what it holds, rather than leave the thread to the debugger.
           ;; Only here, at the top of the engine's own threads, is that safe to do.
           (storage-condition (c) (debug-log "reader: ~A" c)))
      (engine-stop e)
      (let ((writer (engine-writer e)))
        (if (and writer (not (join-thread-within writer 5)))
            (progn
              (debug-log "writer did not stop; it will close its fd itself")
              (conn-leave-out-to-writer (engine-conn e)))
            ;; Only once the writer has stopped: wiping keys it is still using
            ;; would have it encrypt under an all-zero key.
            (let ((m (engine-mechanism e)))
              (when m (ignore-errors (mechanism-wipe m))))))
      (let ((errno (conn-close (engine-conn e))))
        (when errno
          (engine-event e :close-failed errno)))
      (engine-event e :disconnected)
      (when (and (engine-attached e) (engine-raw-p e))
        (ignore-errors (engine-raw-notify e)))
      (when (engine-attached e)
        (if (engine-session e)
            (socket-pipe-lost (engine-socket e) (engine-pipe e))
            (socket-terminate-pipe (engine-socket e) (engine-pipe e)))))
    (engine-attached e)))
