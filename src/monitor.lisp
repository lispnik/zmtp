;;;; monitor.lisp -- socket monitor events
;;;;
;;;; SOCKET-MONITOR binds an internal PAIR socket to an inproc endpoint and
;;;; publishes connection events on it.  The messages use libzmq's
;;;; zmq_socket_monitor(3) layout: a 6-byte frame (u16 event id, u32 value,
;;;; little-endian) followed by the endpoint as a string frame.

(in-package #:zmtp)

(defparameter +monitor-events+
  '((:connected . #x0001) (:connect-delayed . #x0002) (:connect-retried . #x0004)
    (:listening . #x0008) (:bind-failed . #x0010) (:accepted . #x0020)
    (:accept-failed . #x0040) (:closed . #x0080) (:close-failed . #x0100)
    (:disconnected . #x0200) (:monitor-stopped . #x0400)
    (:handshake-failed-no-detail . #x0800) (:handshake-succeeded . #x1000)
    (:handshake-failed-protocol . #x2000) (:handshake-failed-auth . #x4000))
  "Event keywords and their libzmq ZMQ_EVENT_* numbers.")

(defun encode-monitor-event (event value)
  (let ((v (make-octets 6))
        (id (or (cdr (assoc event +monitor-events+))
                (zerror 'invalid-argument "Unknown monitor event ~S" event)))
        (value (logand (if (integerp value) value 0) #xFFFFFFFF)))
    (setf (aref v 0) (ldb (byte 8 0) id)
          (aref v 1) (ldb (byte 8 8) id))
    (dotimes (i 4 v)
      (setf (aref v (+ 2 i)) (ldb (byte 8 (* 8 i)) value)))))

(defun decode-monitor-event (frame)
  "Returns (values event-keyword value) for the first frame of a monitor message."
  (unless (= (length frame) 6)
    (zerror 'protocol-error "Malformed monitor event frame"))
  (let ((id (logior (aref frame 0) (ash (aref frame 1) 8)))
        (value 0))
    (dotimes (i 4)
      (setf value (logior value (ash (aref frame (+ 2 i)) (* 8 i)))))
    (values (or (car (rassoc id +monitor-events+)) id) value)))

(defun monitor-send (m event value endpoint)
  "Queue one event as a single two-frame message.  Events are emitted from several
threads, so this bypasses SEND's per-socket frame buffer.  Dropped if nobody is
connected to the monitor endpoint."
  (ignore-errors
   (with-socket-lock (m)
     (unless (socket-closed-p m)
       (xsend m (list (encode-monitor-event event value) (to-octets (or endpoint ""))))))))

(defun socket-event (s event &optional (value 0) (endpoint ""))
  "Publish EVENT on S's monitor, if it has one that wants it.  Never blocks or signals.
Must not be called with a socket lock held."
  (let ((state (socket-monitor-state s)))
    (when (and state (member event (cdr state)))
      (monitor-send (car state) event value endpoint)))
  nil)

(defun socket-monitor (s endpoint &key (events :all))
  "Publish S's connection events on ENDPOINT, an inproc:// address.  Connect a :PAIR
socket to it and read events with RECV-EVENT.  EVENTS is :ALL or a list of event
keywords (see +MONITOR-EVENTS+).  ENDPOINT NIL stops monitoring."
  (stop-socket-monitor s)
  (when endpoint
    (unless (eq (first (parse-endpoint endpoint)) :inproc)
      (zerror 'not-supported "Monitor endpoints must use inproc://"))
    (let ((events (if (eq events :all) (mapcar #'car +monitor-events+) events)))
      (dolist (e events)
        (unless (assoc e +monitor-events+)
          (zerror 'invalid-argument "Unknown monitor event ~S" e)))
      ;; No HWM: events are small and must not be dropped while the reader is slow.
      (let ((m (make-socket (socket-context s) :pair :linger 0 :sndhwm 0)))
        (handler-case (bind m endpoint)
          (error (c) (close m) (error c)))
        (with-socket-lock (s)
          (check-socket s)
          (setf (socket-monitor-state s) (cons m events))))))
  t)

(defun stop-socket-monitor (s)
  (let ((state (with-socket-lock (s)
                 (prog1 (socket-monitor-state s)
                   (setf (socket-monitor-state s) nil)))))
    (when state
      (let ((m (car state)))
        (when (member :monitor-stopped (cdr state))
          (monitor-send m :monitor-stopped 0 ""))
        (close m)))
    t))

(defun recv-event (monitor &key dontwait)
  "Read one event from a :PAIR socket connected to a SOCKET-MONITOR endpoint.
Returns (values event value endpoint): EVENT is a keyword, VALUE an integer whose
meaning depends on the event (a file descriptor, a retry interval in ms, or 0)
and ENDPOINT the affected endpoint as a string."
  (let ((frames (recv-multipart monitor :dontwait dontwait)))
    (multiple-value-bind (event value) (decode-monitor-event (first frames))
      (values event value (if (second frames) (octets-to-string (second frames)) "")))))
