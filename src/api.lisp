;;;; api.lisp -- bind/connect, multipart helpers, poll, proxy

(in-package #:zmtp)

(defun stream-transport-check (s address)
  "ADDRESS's transport, after checking that S can use it: STREAM is tcp/ipc only."
  (when (and (eq (socket-type s) :stream) (eq (first address) :inproc))
    (zerror 'not-supported "STREAM sockets work over tcp and ipc, not inproc"))
  (first address))

(defun bind (s endpoint)
  "Bind S to ENDPOINT (tcp://host:port, tcp://*:*, ipc://path, inproc://name).
Returns the resolved endpoint (also available as the :last-endpoint option)."
  (with-socket-lock (s) (check-socket s))
  (let* ((address (parse-endpoint endpoint))
         (name (ecase (stream-transport-check s address)
                 ((:tcp :ipc) (listen-endpoint s endpoint address))
                 (:inproc (inproc-bind s endpoint (second address))))))
    (with-socket-lock (s)
      (setf (socket-last-endpoint s) name))
    name))

(defun connect (s endpoint)
  "Connect S to ENDPOINT.  Returns immediately; the connection is made (and remade)
in the background and messages queue meanwhile."
  (with-socket-lock (s) (check-socket s))
  (let* ((address (parse-endpoint endpoint))
         (transport (stream-transport-check s address))
         (routing-id (with-socket-lock (s) (take-connect-routing-id s)))
         (done nil))
    (unwind-protect
         (prog1 (ecase transport
                  ((:tcp :ipc) (connect-endpoint s endpoint address :routing-id routing-id))
                  (:inproc (inproc-connect s endpoint (second address) :routing-id routing-id)))
           (setf done t))
      ;; A connect that failed leaves :connect-routing-id for the next one.
      (when (and routing-id (not done))
        (with-socket-lock (s)
          (unless (nth-value 1 (gethash :connect-routing-id (socket-options s)))
            (setf (gethash :connect-routing-id (socket-options s)) routing-id)))))))

(defun take-endpoints (s predicate)
  (with-socket-lock (s)
    (check-socket s)
    (let ((matching (remove-if-not predicate (socket-endpoints s))))
      (setf (socket-endpoints s) (set-difference (socket-endpoints s) matching))
      matching)))

(defun unbind (s endpoint)
  "Stop listening on ENDPOINT (as given to BIND or as returned by it) and drop its connections."
  (let ((eps (take-endpoints s (lambda (ep)
                                 (or (and (typep ep 'listener)
                                          (or (string= endpoint (endpoint-name ep))
                                              (string= endpoint (listener-requested ep))))
                                     (and (typep ep 'inproc-binding)
                                          (string= endpoint (endpoint-name ep))))))))
    (unless eps
      (zerror 'invalid-argument "Not bound to ~A" endpoint))
    (mapc #'endpoint-stop eps)
    t))

(defun disconnect (s endpoint)
  "Disconnect from ENDPOINT; queued outbound messages for it are discarded."
  (let ((eps (take-endpoints s (lambda (ep)
                                 (or (and (typep ep 'session) (string= endpoint (endpoint-name ep)))
                                     (and (typep ep 'inproc-end) (eq (end-side ep) :connecter)
                                          (string= endpoint (endpoint-name ep))))))))
    (unless eps
      (zerror 'invalid-argument "Not connected to ~A" endpoint))
    (dolist (ep eps)
      (endpoint-stop ep)
      (when (typep ep 'inproc-end)
        (socket-terminate-pipe s (link-cpipe (end-link ep)))))
    t))

;;; Convenience

(defun recv-string (s &key dontwait)
  "Receive one frame decoded as UTF-8.  Returns (values string more-p)."
  (multiple-value-bind (frame more) (recv s :dontwait dontwait)
    (values (octets-to-string frame) more)))

(defun send-multipart (s frames &key dontwait)
  "Send FRAMES (strings or octet vectors) as one message, all or nothing: on any
error (AGAIN included) none of FRAMES has been sent or kept, so the call can
simply be repeated.  Frames already given to SEND with :MORE go in front."
  (when (null frames)
    (zerror 'invalid-argument "Empty message"))
  (let ((octets (mapcar #'to-octets frames)))
    (with-socket-lock (s)
      (check-socket s)
      (send-message-locked s octets dontwait))))

(defun recv-multipart (s &key dontwait)
  "Receive all frames of the next message as a list of octet vectors."
  (let ((frames '()))
    (loop
      (multiple-value-bind (frame more) (recv s :dontwait (and dontwait (null frames)))
        (push frame frames)
        (unless more (return (nreverse frames)))))))

;;; Poll

(defun socket-ready-events (s events)
  "Which of EVENTS S is ready for.  Signals SOCKET-CLOSED for a closed socket (as
zmq_poll fails with ENOTSOCK), so a poll on it cannot wait forever."
  (with-socket-lock (s)
    (cond ((socket-closed-p s) (zerror 'socket-closed "Polling a closed socket"))
          (t (append (and (member :pollin events)
                          (or (socket-recv-pending s) (xhas-in s))
                          '(:pollin))
                     (and (member :pollout events) (xhas-out s) '(:pollout)))))))

(defun poll (items &key (timeout -1))
  "ITEMS is a list of (socket . events) or (fd . events), where FD is a raw file
descriptor (an integer) and events a list of :pollin, :pollout and, for file
descriptors, :pollerr.  Waits up to TIMEOUT ms (-1 = forever) for any to become
ready.  Returns a list of (socket-or-fd . ready-events) for the ready items (NIL
on timeout).  Signals SOCKET-CLOSED if one of the sockets is or gets closed, and
TERMINATED if its context is terminated."
  (let ((psig (make-signaler "poller"))
        (deadline (deadline-after timeout))
        (sockets (loop for (x) in items unless (integerp x) collect x))
        (fds (loop for (x . events) in items when (integerp x) collect (cons x events))))
    (labels ((ready-sockets ()
               (loop for (s . events) in items
                     for ready = (unless (integerp s)
                                   (when (socket-terminated s)
                                     (zerror 'terminated "Context terminated"))
                                   (socket-ready-events s events))
                     when ready collect (cons s ready)))
             (fd-mask (events)
               (logior (if (member :pollin events) +pollin+ 0)
                       (if (member :pollout events) +pollout+ 0)))
             (fd-ready (fd events revents)
               (let ((ready (append (and (member :pollin events)
                                         (logtest revents (logior +pollin+ +pollhup+ +pollerr+))
                                         '(:pollin))
                                    (and (member :pollout events)
                                         (logtest revents (logior +pollout+ +pollerr+))
                                         '(:pollout))
                                    (and (member :pollerr events)
                                         (logtest revents (logior +pollerr+ +pollhup+ +pollnval+))
                                         '(:pollerr)))))
                 (and ready (cons fd ready))))
             (remaining ()
               (if deadline (max 0 (- deadline (now-ms))) -1))
             (collect-ready (wakeup wait-ms)
               ;; Wait in poll(2) on the file descriptors and the sockets' wakeup.
               (let* ((polled (append (and wakeup (list (cons (wakeup-read-fd wakeup) +pollin+)))
                                      (loop for (fd . events) in fds collect (cons fd (fd-mask events)))))
                      (revents (os-poll polled wait-ms))
                      (fd-revents (if wakeup (rest revents) revents)))
                 (loop for (fd . events) in fds for r in fd-revents
                       when (fd-ready fd events r) collect it))))
      (dolist (s sockets) (add-watcher (socket-sig s) psig))
      (unwind-protect
           (if (null fds)
               (loop
                 (let ((gen (with-mutex ((signaler-mutex psig)) (signaler-generation psig)))
                       (ready (ready-sockets)))
                   (when ready
                     (return ready))
                   (when (and deadline (>= (now-ms) deadline))
                     (return nil))
                   (with-mutex ((signaler-mutex psig))
                     (signaler-wait psig (lambda () (/= gen (signaler-generation psig))) deadline))))
               (let ((wakeup (and sockets (make-wakeup))))
                 (setf (signaler-wakeup psig) wakeup)
                 (unwind-protect
                      (loop
                        (when wakeup (wakeup-drain wakeup))
                        (let ((ready (append (ready-sockets) (collect-ready nil 0))))
                          (when ready
                            (return ready)))
                        (let ((wait (remaining)))
                          (when (zerop wait)
                            (return nil))
                          ;; Returns when an fd is ready, a socket's signaler fired
                          ;; (poking WAKEUP), or the time is up; then check again.
                          (collect-ready wakeup wait)))
                   (setf (signaler-wakeup psig) nil)
                   (when wakeup (wakeup-close wakeup)))))
        (dolist (s sockets) (remove-watcher (socket-sig s) psig))))))

;;; ZAP over inproc (RFC 27)
;;;
;;; Without a Lisp :zap-handler, a socket bound to inproc://zeromq.zap.01 in the
;;; same context authenticates peers the way libzmq's ZAP handlers do: each
;;; handshake sends it a request and waits for the reply.

(defparameter +zap-endpoint+ "inproc://zeromq.zap.01")

(defun effective-zap-handler (ctx)
  "The ZAP handler a handshake on CTX should use: the Lisp hook, else a function
that asks the handler bound at inproc://zeromq.zap.01, else NIL (accept)."
  (or (context-zap-handler ctx)
      (and (with-mutex ((context-mutex ctx))
             (gethash "zeromq.zap.01" (context-inproc-binds ctx)))
           (lambda (request) (zap-inproc-request ctx request)))))

(defun zap-address (peer-address)
  "The peer's IP address without the port, as libzmq puts it in a ZAP request."
  (let* ((colon (position #\: peer-address :from-end t))
         (host (if colon (subseq peer-address 0 colon) peer-address)))
    (string-trim "[]" host)))

(defun zap-inproc-request (ctx request)
  "Ask the ZAP handler at inproc://zeromq.zap.01; returns (values status user-id metadata)."
  (let ((id (format nil "~D" (bt2:atomic-integer-incf (load-time-value (bt2:make-atomic-integer :value 0)))))
        (req (make-socket ctx :req :linger 0 :rcvtimeo 10000 :sndtimeo 10000)))
    (unwind-protect
         (handler-case
             (progn
               (connect req +zap-endpoint+)
               (send-multipart req (list* "1.0" id
                                          (getf request :domain)
                                          (zap-address (getf request :address))
                                          (getf request :routing-id)
                                          (getf request :mechanism)
                                          (getf request :credentials)))
               (let ((reply (recv-multipart req)))
                 ;; The status goes back as octets for ZAP-AUTHENTICATE to validate;
                 ;; the user id may be any octets, so bad UTF-8 is replaced.
                 (if (and (= (length reply) 6)
                          (octets= (first reply) (ascii-octets "1.0"))
                          (octets= (second reply) (ascii-octets id)))
                     (values (third reply)
                             (octets-to-string (fifth reply) :replace-invalid t)
                             (sixth reply))
                     (progn (debug-log "malformed ZAP reply ~S" reply)
                            "500"))))
           (error (c)
             (debug-log "ZAP request failed: ~A" c)
             "500"))
      (close req :linger 0))))

;;; Proxy

(defun forward-message (from to capture stats in-key out-key)
  (let ((frames (recv-multipart from))
        (bytes 0))
    (dolist (f frames) (incf bytes (length f)))
    (when capture
      (send-multipart capture frames))
    (send-multipart to frames)
    (incf (getf (car stats) in-key 0))
    (incf (getf (cdr stats) in-key 0) bytes)
    (incf (getf (car stats) out-key 0))
    (incf (getf (cdr stats) out-key 0) bytes)))

(defun proxy-poll-items (frontend backend)
  "Poll items for PROXY: a socket is read only while the other one can take a
message (as libzmq's proxy forwards only to a writable socket), so a blocked
destination does not block the proxy; meanwhile the proxy waits for that socket
to become writable instead."
  (if (eq frontend backend)
      (list (cons frontend (and (socket-ready-events frontend '(:pollout)) '(:pollin))))
      (let ((front-writable (socket-ready-events frontend '(:pollout)))
            (back-writable (socket-ready-events backend '(:pollout))))
        (list (cons frontend (append (and back-writable '(:pollin))
                                     (and (not front-writable) '(:pollout))))
              (cons backend (append (and front-writable '(:pollin))
                                    (and (not back-writable) '(:pollout))))))))

(defun proxy-statistics (stats)
  "libzmq's STATISTICS reply: 8 frames of 64-bit host-order (little-endian here)
counts: frontend messages in, bytes in, messages out, bytes out, then the same
for the backend."
  (loop for key in '(:frontend-in :frontend-out :backend-in :backend-out)
        nconc (loop for n in (list (getf (car stats) key 0) (getf (cdr stats) key 0))
                    collect (let ((v (make-octets 8)))
                              (dotimes (i 8 v) (setf (aref v i) (ldb (byte 8 (* 8 i)) n)))))))

(defun proxy (frontend backend &key capture control)
  "Shuttle messages between FRONTEND and BACKEND until the context is terminated
(TERMINATED is signalled), a socket is closed, or CONTROL says TERMINATE.
A message is only taken from one socket when the other can take it (as in
libzmq), so a destination at its high-water mark or without peers holds up only
that direction.  CAPTURE, if given, receives a copy of every message.  CONTROL, if given, makes
the proxy steerable (zmq_proxy_steerable): messages \"PAUSE\", \"RESUME\",
\"TERMINATE\" and \"STATISTICS\" on it; STATISTICS is answered on CONTROL (so it
can be a REP) with 8 frames of 64-bit little-endian counts.  Returns :terminated
when stopped through CONTROL, else NIL."
  ;; STATS is (messages . bytes), each a plist keyed :frontend-in, :frontend-out,
  ;; :backend-in and :backend-out.
  (let ((stats (cons (list) (list)))
        (paused nil))
    (handler-case
        (loop
          (let ((items (append (unless paused (proxy-poll-items frontend backend))
                               (and control (list (cons control '(:pollin)))))))
            (dolist (ready (poll items))
              (let ((s (car ready)))
                (cond ((eq s control)
                       (let ((command (octets-to-string (first (recv-multipart control)))))
                         (cond ((string= command "PAUSE") (setf paused t))
                               ((string= command "RESUME") (setf paused nil))
                               ((string= command "TERMINATE") (return-from proxy :terminated))
                               ((string= command "STATISTICS")
                                (send-multipart control (proxy-statistics stats)))
                               (t (debug-log "proxy: unknown control command ~S" command)))))
                      ((or paused (not (member :pollin (cdr ready)))))
                      ((eq s frontend)
                       (forward-message frontend backend capture stats :frontend-in :backend-out))
                      (t
                       (forward-message backend frontend capture stats :backend-in :frontend-out)))))))
      ((or terminated socket-closed) () nil))))

;;; Capabilities (zmq_has)

(defparameter *capabilities*
  `(;; libzmq's zmq_has names
    (:ipc . t) (:curve . t) (:draft . nil) (:pgm . nil) (:tipc . nil) (:norm . nil)
    (:vmci . nil) (:gssapi . nil) (:ws . nil) (:wss . nil)
    ;; this library's own, some of which depend on the OS
    (:plain . t) (:stream . t) (:socks . t)
    (:nonblocking-connect . ,#'raw-calls-supported-p)
    (:ipv6-scope . ,#'raw-calls-supported-p)
    (:tcp-keepalive-tuning . ,(lambda () (and +tcp-keepalive-options+ t)))
    (:tcp-maxrt . ,(lambda () (and +tcp-maxrt-option+ t)))
    (:bindtodevice . ,#'bindtodevice-supported-p)
    (:ipc-filter . ,#'ipc-credentials-supported-p)
    (:ipc-filter-pid . ,#'ipc-pid-supported-p))
  "Capability name -> T, NIL or a function of no arguments that decides.")

(defun has (capability)
  "Whether this build supports CAPABILITY, like libzmq's zmq_has.  CAPABILITY is a
keyword or string, case-insensitive: libzmq's names (\"ipc\", \"curve\", \"draft\",
\"pgm\", \"tipc\", \"norm\", \"vmci\", \"gssapi\", \"ws\", \"wss\") plus :plain, :stream, :socks,
:nonblocking-connect, :ipv6-scope, :tcp-keepalive-tuning, :tcp-maxrt, :bindtodevice,
:ipc-filter and :ipc-filter-pid, which depend on the OS.  Unknown names give NIL.
With no match the second value is NIL, telling an unknown name from a missing one.
(capabilities :all t) lists every known name."
  (let ((entry (find (string capability) *capabilities*
                     :key (lambda (e) (symbol-name (car e))) :test #'string-equal)))
    (values (and entry
                 (let ((v (cdr entry))) (if (functionp v) (and (funcall v) t) v)))
            (and entry t))))

(defun capabilities (&key all)
  "The capability names HAS reports as supported, as keywords.  With ALL, every
known name instead, as (name . supported-p) pairs."
  ;; Each name once, as HAS sees it (the first entry wins).
  (loop for name in (remove-duplicates (mapcar #'car *capabilities*) :from-end t)
        for supported = (has name)
        if all collect (cons name supported)
        else if supported collect name))
