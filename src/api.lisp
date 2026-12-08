;;;; api.lisp -- bind/connect, multipart helpers, poll, proxy

(in-package #:zmtp)

(defun bind (s endpoint)
  "Bind S to ENDPOINT (tcp://host:port, tcp://*:*, ipc://path, inproc://name).
Returns the resolved endpoint (also available as the :last-endpoint option)."
  (with-socket-lock (s) (check-socket s))
  (let* ((address (parse-endpoint endpoint))
         (name (ecase (first address)
                 ((:tcp :ipc) (listen-endpoint s endpoint address))
                 (:inproc (inproc-bind s endpoint (second address))))))
    (with-socket-lock (s)
      (setf (socket-last-endpoint s) name))
    name))

(defun connect (s endpoint)
  "Connect S to ENDPOINT.  Returns immediately; the connection is made (and remade)
in the background and messages queue meanwhile."
  (with-socket-lock (s) (check-socket s))
  (let ((address (parse-endpoint endpoint)))
    (ecase (first address)
      ((:tcp :ipc) (connect-endpoint s endpoint address))
      (:inproc (inproc-connect s endpoint (second address))))))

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
  "Send FRAMES (strings or octet vectors) as one message."
  (when (null frames)
    (zerror 'invalid-argument "Empty message"))
  (loop for (frame . rest) on frames
        do (send s frame :more (and rest t) :dontwait dontwait))
  t)

(defun recv-multipart (s &key dontwait)
  "Receive all frames of the next message as a list of octet vectors."
  (let ((frames '()))
    (loop
      (multiple-value-bind (frame more) (recv s :dontwait (and dontwait (null frames)))
        (push frame frames)
        (unless more (return (nreverse frames)))))))

;;; Poll

(defun socket-ready-events (s events)
  (with-socket-lock (s)
    (cond ((socket-closed-p s) '())
          (t (append (and (member :pollin events)
                          (or (socket-recv-pending s) (xhas-in s))
                          '(:pollin))
                     (and (member :pollout events) (xhas-out s) '(:pollout)))))))

(defun poll (items &key (timeout -1))
  "ITEMS is a list of (socket . events), events a list of :pollin/:pollout.
Waits up to TIMEOUT ms (-1 = forever) for any to become ready.  Returns a list of
(socket . ready-events) for the ready sockets (NIL on timeout)."
  (let ((psig (make-signaler "poller"))
        (deadline (deadline-after timeout))
        (sockets (mapcar #'car items)))
    (dolist (s sockets) (add-watcher (socket-sig s) psig))
    (unwind-protect
         (loop
           (let ((gen (sb-thread:with-mutex ((signaler-mutex psig)) (signaler-generation psig)))
                 (ready '()))
             (loop for (s . events) in items
                   do (when (socket-terminated s)
                        (zerror 'terminated "Context terminated"))
                      (let ((r (socket-ready-events s events)))
                        (when r (push (cons s r) ready))))
             (when ready
               (return (nreverse ready)))
             (when (and deadline (>= (now-ms) deadline))
               (return nil))
             (sb-thread:with-mutex ((signaler-mutex psig))
               (signaler-wait psig (lambda () (/= gen (signaler-generation psig))) deadline))))
      (dolist (s sockets) (remove-watcher (socket-sig s) psig)))))

;;; Proxy

(defun forward-message (from to &optional capture)
  (let ((frames (recv-multipart from)))
    (when capture
      (send-multipart capture frames))
    (send-multipart to frames)))

(defun proxy (frontend backend &key capture)
  "Shuttle messages between FRONTEND and BACKEND until the context is terminated
(TERMINATED is signalled) or a socket is closed.  CAPTURE, if given, receives a copy."
  (handler-case
      (loop
        (dolist (ready (poll (list (cons frontend '(:pollin)) (cons backend '(:pollin)))))
          (if (eq (car ready) frontend)
              (forward-message frontend backend capture)
              (forward-message backend frontend capture))))
    ((or terminated socket-closed) () nil)))
