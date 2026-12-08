;;;; patterns.lisp -- socket types: routing strategies and per-pattern state machines
;;;;
;;;; All methods here run with the socket's signaler mutex held.  XSEND returns
;;;; T when the message was consumed (delivered or deliberately dropped) and NIL
;;;; when the caller should wait; XRECV returns a message (list of frames) or NIL.

(in-package #:zmtp)

(defparameter +empty-frame+ (make-octets 0))

;;; Routing helpers

(defun lb-send (s msg)
  "Load-balance: queue MSG on the next writable pipe (round robin).  Returns the pipe or NIL."
  (let* ((pipes (coerce (socket-pipes s) 'vector))
         (n (length pipes)))
    (dotimes (i n nil)
      (let* ((idx (mod (+ (socket-out-cursor s) i) n))
             (p (aref pipes idx)))
        (when (and (pipe-writable-p p) (mqueue-push (pipe-out p) msg))
          (setf (socket-out-cursor s) (mod (1+ idx) n))
          (return p))))))

(defun fq-recv (s)
  "Fair-queue: take the next message from the pipes in round robin.  Returns (values msg pipe)."
  (reap-pipes s)
  (let* ((pipes (coerce (socket-pipes s) 'vector))
         (n (length pipes)))
    (dotimes (i n nil)
      (let* ((idx (mod (+ (socket-in-cursor s) i) n))
             (p (aref pipes idx)))
        (multiple-value-bind (msg found) (mqueue-pop (pipe-in p))
          (when found
            (setf (socket-in-cursor s) (mod (1+ idx) n))
            (return (values msg p))))))))

(defun any-readable-p (s)
  (some #'pipe-readable-p (socket-pipes s)))

(defun any-writable-p (s)
  (some #'pipe-writable-p (socket-pipes s)))

(defun dist-send (s msg &key (only-connected t) force)
  "Queue MSG on every live pipe; pipes at their HWM drop it (unless FORCE)."
  (dolist (p (socket-pipes s))
    (when (and (not (pipe-terminated p))
               (or (not only-connected) (pipe-connected p)))
      (mqueue-push (pipe-out p) msg :force force))))

(defun not-supported (s op)
  (zerror 'not-supported "~A sockets do not support ~A" (socket-type s) op))

;;; Subscription sets: alists of (topic-octets . refcount)

(defun sub-add (subs topic)
  "Returns (values new-subs first-p)."
  (let ((cell (assoc topic subs :test #'octets=)))
    (if cell
        (progn (incf (cdr cell)) (values subs nil))
        (values (append subs (list (cons topic 1))) t))))

(defun sub-remove (subs topic)
  "Returns (values new-subs last-p)."
  (let ((cell (assoc topic subs :test #'octets=)))
    (cond ((null cell) (values subs nil))
          ((> (cdr cell) 1) (decf (cdr cell)) (values subs nil))
          (t (values (remove cell subs :test #'eq) t)))))

(defun sub-match-p (subs frame)
  (some (lambda (cell) (starts-with-octets frame (car cell))) subs))

(defun subscription-message-p (msg)
  (let ((f (first msg)))
    (and (null (rest msg)) (plusp (length f)) (<= (aref f 0) 1))))

(defun subscription-message (subscribe-p topic)
  (list (concat-octets (octets (if subscribe-p 1 0)) topic)))

;;; PAIR

(defclass pair-socket (socket) ())

(defmethod xattach ((s pair-socket) pipe)
  (notany (lambda (p) (and (not (eq p pipe)) (not (pipe-terminated p)))) (socket-pipes s)))

(defmethod xsend ((s pair-socket) msg)
  (let ((p (find-if-not #'pipe-terminated (socket-pipes s))))
    (and p (pipe-writable-p p) (mqueue-push (pipe-out p) msg))))

(defmethod xrecv ((s pair-socket)) (fq-recv s))
(defmethod xhas-in ((s pair-socket)) (any-readable-p s))
(defmethod xhas-out ((s pair-socket)) (any-writable-p s))

;;; PUSH / PULL

(defclass push-socket (socket) ())
(defmethod xsend ((s push-socket) msg) (and (lb-send s msg) t))
(defmethod xrecv ((s push-socket)) (not-supported s "recv"))
(defmethod xhas-in ((s push-socket)) nil)
(defmethod xhas-out ((s push-socket)) (any-writable-p s))

(defclass pull-socket (socket) ())
(defmethod xsend ((s pull-socket) msg) (declare (ignore msg)) (not-supported s "send"))
(defmethod xrecv ((s pull-socket)) (fq-recv s))
(defmethod xhas-in ((s pull-socket)) (any-readable-p s))
(defmethod xhas-out ((s pull-socket)) nil)

;;; DEALER

(defclass dealer-socket (socket) ())
(defmethod xsend ((s dealer-socket) msg) (and (lb-send s msg) t))
(defmethod xrecv ((s dealer-socket)) (fq-recv s))
(defmethod xhas-in ((s dealer-socket)) (any-readable-p s))
(defmethod xhas-out ((s dealer-socket)) (any-writable-p s))

;;; REQ

(defclass req-socket (socket)
  ((state :initform :send)
   (reply-pipe :initform nil)))

(defmethod xsend ((s req-socket) msg)
  (with-slots (state reply-pipe) s
    (unless (eq state :send)
      (zerror 'fsm-error "REQ socket must receive the reply before sending again"))
    (let ((p (lb-send s (cons +empty-frame+ msg))))
      (when p
        (setf reply-pipe p state :recv)
        t))))

(defmethod xrecv ((s req-socket))
  (with-slots (state reply-pipe) s
    (unless (eq state :recv)
      (zerror 'fsm-error "REQ socket must send a request before receiving"))
    ;; Replies from peers other than the one we asked are discarded.
    (dolist (p (socket-pipes s))
      (unless (eq p reply-pipe)
        (loop while (nth-value 1 (mqueue-pop (pipe-in p))))))
    (reap-pipes s)
    (loop
      (multiple-value-bind (msg found) (if reply-pipe (mqueue-pop (pipe-in reply-pipe)) (values nil nil))
        (unless found (return nil))
        (when (and (rest msg) (zerop (length (first msg))))
          (setf state :send reply-pipe nil)
          (return (rest msg)))))))

(defmethod xhas-in ((s req-socket))
  (with-slots (state reply-pipe) s
    (and (eq state :recv) reply-pipe (pipe-readable-p reply-pipe))))

(defmethod xhas-out ((s req-socket))
  (and (eq (slot-value s 'state) :send) (any-writable-p s)))

;;; REP

(defclass rep-socket (socket)
  ((state :initform :recv)
   (reply-pipe :initform nil)
   (envelope :initform nil)))

(defmethod xrecv ((s rep-socket))
  (with-slots (state reply-pipe envelope) s
    (unless (eq state :recv)
      (zerror 'fsm-error "REP socket must send a reply before receiving again"))
    (loop
      (multiple-value-bind (msg p) (fq-recv s)
        (unless msg (return nil))
        (let ((delim (position-if (lambda (f) (zerop (length f))) msg)))
          ;; Messages without a delimiter or without a body are malformed: drop them.
          (when (and delim (nthcdr (1+ delim) msg))
            (setf envelope (subseq msg 0 (1+ delim))
                  reply-pipe p
                  state :send)
            (return (nthcdr (1+ delim) msg))))))))

(defmethod xsend ((s rep-socket) msg)
  (with-slots (state reply-pipe envelope) s
    (unless (eq state :send)
      (zerror 'fsm-error "REP socket must receive a request before sending"))
    (when (and reply-pipe (not (pipe-terminated reply-pipe)))
      (mqueue-push (pipe-out reply-pipe) (append envelope msg)))
    (setf state :recv reply-pipe nil envelope nil)
    t))

(defmethod xhas-in ((s rep-socket))
  (and (eq (slot-value s 'state) :recv) (any-readable-p s)))

(defmethod xhas-out ((s rep-socket))
  (eq (slot-value s 'state) :send))

;;; ROUTER

(defclass router-socket (socket)
  ((next-id :initform (random #xFFFFFFFF))))

(defun find-routable-pipe (s id)
  (find-if (lambda (p)
             (and (pipe-connected p) (not (pipe-terminated p))
                  (pipe-routing-id p) (octets= (pipe-routing-id p) id)))
           (socket-pipes s)))

(defmethod xpipe-ready ((s router-socket) pipe)
  (let ((id (metadata-get (pipe-peer-metadata pipe) "Identity")))
    (cond ((and id (plusp (length id)))
           (let ((existing (find-routable-pipe s id)))
             (when (and existing (not (eq existing pipe)))
               (return-from xpipe-ready nil)))
           (setf (pipe-routing-id pipe) id))
          (t
           (with-slots (next-id) s
             (setf (pipe-routing-id pipe)
                   (put-u32be (make-octets 5) 1 next-id)
                   next-id (logand (1+ next-id) #xFFFFFFFF)))))
    t))

(defmethod xrecv ((s router-socket))
  (multiple-value-bind (msg p) (fq-recv s)
    (when msg
      (cons (or (pipe-routing-id p) +empty-frame+) msg))))

(defmethod xsend ((s router-socket) msg)
  (let* ((id (first msg))
         (body (rest msg))
         (p (find-routable-pipe s id))
         (mandatory (opt s :router-mandatory)))
    (cond ((null body) t)
          ((null p)
           (if mandatory
               (zerror 'host-unreachable "No peer with routing id ~S" id)
               t))
          ((mqueue-push (pipe-out p) body) t)
          (mandatory nil)
          (t t))))

(defmethod xhas-in ((s router-socket)) (any-readable-p s))
(defmethod xhas-out ((s router-socket)) t)

;;; PUB / XPUB

(defclass pub-socket (socket) ())

(defclass xpub-socket (pub-socket)
  ((up-queue :initform '())
   (topics :initform '())))

(defgeneric note-subscription (s pipe subscribe-p topic msg))

(defmethod note-subscription ((s pub-socket) pipe subscribe-p topic msg)
  (declare (ignore msg))
  (setf (pipe-subscriptions pipe)
        (if subscribe-p
            (sub-add (pipe-subscriptions pipe) topic)
            (sub-remove (pipe-subscriptions pipe) topic))))

(defmethod note-subscription ((s xpub-socket) pipe subscribe-p topic msg)
  (with-slots (up-queue topics) s
    (let ((verbose (opt s :xpub-verbose)))
      (if subscribe-p
          (multiple-value-bind (new first-p) (sub-add topics topic)
            (setf topics new)
            (when (or first-p verbose)
              (setf up-queue (append up-queue (list msg)))))
          (when (assoc topic (pipe-subscriptions pipe) :test #'octets=)
            (multiple-value-bind (new last-p) (sub-remove topics topic)
              (setf topics new)
              (when last-p
                (setf up-queue (append up-queue (list msg))))))))
    (call-next-method)))

(defun process-subscriptions (s)
  "Consume subscribe/cancel messages that peers have sent to a PUB/XPUB socket."
  (dolist (p (socket-pipes s))
    (loop
      (multiple-value-bind (msg found) (mqueue-pop (pipe-in p))
        (unless found (return))
        (if (subscription-message-p msg)
            (let ((f (first msg)))
              (note-subscription s p (= (aref f 0) 1) (sub-octets f 1) msg))
            (when (typep s 'xpub-socket)
              (setf (slot-value s 'up-queue)
                    (append (slot-value s 'up-queue) (list msg))))))))
  (reap-pipes s))

(defun drop-pipe-subscriptions (s pipe)
  (when (typep s 'xpub-socket)
    (with-slots (up-queue topics) s
      (loop for (topic . count) in (pipe-subscriptions pipe)
            do (dotimes (i count)
                 (multiple-value-bind (new last-p) (sub-remove topics topic)
                   (setf topics new)
                   (when last-p
                     (setf up-queue (append up-queue (list (subscription-message nil topic))))))))))
  (setf (pipe-subscriptions pipe) '()))

(defmethod xpipe-lost ((s pub-socket) pipe) (drop-pipe-subscriptions s pipe))
(defmethod xdetach ((s pub-socket) pipe) (drop-pipe-subscriptions s pipe))

(defmethod xsend ((s pub-socket) msg)
  (process-subscriptions s)
  (let ((topic-frame (first msg)))
    (dolist (p (socket-pipes s))
      (when (and (pipe-connected p) (not (pipe-terminated p))
                 (sub-match-p (pipe-subscriptions p) topic-frame))
        (mqueue-push (pipe-out p) msg))))
  t)

(defmethod xrecv ((s pub-socket)) (not-supported s "recv"))
(defmethod xhas-in ((s pub-socket)) nil)
(defmethod xhas-out ((s pub-socket)) t)

(defmethod xrecv ((s xpub-socket))
  (process-subscriptions s)
  (with-slots (up-queue) s
    (when up-queue (pop up-queue))))

(defmethod xhas-in ((s xpub-socket))
  (process-subscriptions s)
  (and (slot-value s 'up-queue) t))

;;; SUB / XSUB

(defclass sub-socket (socket)
  ((subscriptions :initform '())))

(defclass xsub-socket (sub-socket) ())

(defun send-all-subscriptions (s pipe)
  (loop for (topic . count) in (slot-value s 'subscriptions)
        do (mqueue-push (pipe-out pipe) (subscription-message t topic) :force t)))

(defmethod xattach ((s sub-socket) pipe)
  (send-all-subscriptions s pipe)
  t)

(defmethod xhiccup ((s sub-socket) pipe)
  (send-all-subscriptions s pipe))

(defun %subscribe (s subscribe-p topic)
  (with-slots (subscriptions) s
    (multiple-value-bind (new edge-p)
        (if subscribe-p (sub-add subscriptions topic) (sub-remove subscriptions topic))
      (setf subscriptions new)
      (when edge-p
        (dist-send s (subscription-message subscribe-p topic) :only-connected nil :force t)))))

(defun subscribe (s topic)
  "Subscribe a SUB/XSUB socket to messages whose first frame starts with TOPIC (\"\" = all)."
  (unless (typep s 'sub-socket) (not-supported s "subscribe"))
  (with-socket-lock (s)
    (check-socket s)
    (%subscribe s t (to-octets topic)))
  t)

(defun unsubscribe (s topic)
  (unless (typep s 'sub-socket) (not-supported s "unsubscribe"))
  (with-socket-lock (s)
    (check-socket s)
    (%subscribe s nil (to-octets topic)))
  t)

(defmethod xrecv ((s sub-socket))
  (loop
    (let ((msg (fq-recv s)))
      (unless msg (return nil))
      (when (sub-match-p (slot-value s 'subscriptions) (first msg))
        (return msg)))))

(defmethod xhas-in ((s sub-socket))
  (let ((subs (slot-value s 'subscriptions)))
    (dolist (p (socket-pipes s) nil)
      (loop
        (multiple-value-bind (msg found) (mqueue-peek (pipe-in p))
          (cond ((not found) (return))
                ((sub-match-p subs (first msg)) (return-from xhas-in t))
                (t (mqueue-pop (pipe-in p)))))))))

(defmethod xsend ((s sub-socket) msg)
  (declare (ignore msg))
  (not-supported s "send"))

(defmethod xhas-out ((s sub-socket)) nil)

(defmethod xsend ((s xsub-socket) msg)
  (if (subscription-message-p msg)
      (let ((f (first msg)))
        (setf (slot-value s 'subscriptions)
              (if (= (aref f 0) 1)
                  (sub-add (slot-value s 'subscriptions) (sub-octets f 1))
                  (sub-remove (slot-value s 'subscriptions) (sub-octets f 1))))
        (dist-send s msg :only-connected nil :force t))
      (dist-send s msg))
  t)

(defmethod xhas-out ((s xsub-socket)) t)

;;; Type -> class

(defmethod socket-class-for-type (type)
  (ecase type
    (:pair 'pair-socket) (:push 'push-socket) (:pull 'pull-socket)
    (:dealer 'dealer-socket) (:req 'req-socket) (:rep 'rep-socket)
    (:router 'router-socket) (:pub 'pub-socket) (:xpub 'xpub-socket)
    (:sub 'sub-socket) (:xsub 'xsub-socket)))
