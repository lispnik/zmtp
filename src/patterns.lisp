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
  (let* ((pipes (socket-pipes s))
         (n (length pipes))
         (start (if (< (socket-out-cursor s) n) (socket-out-cursor s) 0)))
    (loop for i from 0 below n
          for cell = (nthcdr start pipes) then (or (cdr cell) pipes)
          for p = (car cell)
          do (when (and (pipe-writable-p p) (mqueue-push (pipe-out p) msg))
               (setf (socket-out-cursor s) (mod (+ start i 1) n))
               (return p)))))

(defun fq-recv (s)
  "Fair-queue: take the next message from the pipes in round robin.  Returns (values msg pipe)."
  (let* ((pipes (socket-pipes s))
         (n (length pipes))
         (start (if (< (socket-in-cursor s) n) (socket-in-cursor s) 0))
         (dead nil))
    (multiple-value-prog1
        (loop for i from 0 below n
              for cell = (nthcdr start pipes) then (or (cdr cell) pipes)
              for p = (car cell)
              do (multiple-value-bind (msg found) (mqueue-pop (pipe-in p))
                   (cond (found
                          (setf (socket-in-cursor s) (mod (+ start i 1) n))
                          (return (values msg p)))
                         ((pipe-terminated p) (setf dead t)))))
      (when dead (reap-pipes s)))))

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

;;; Subscription sets
;;;
;;; A byte trie with a reference count on each subscribed topic, so matching a
;;; message costs at most one step per byte of its first frame however many
;;; topics are subscribed.  A node keeps its children in an alist until there
;;; are more than +TRIE-ALIST-MAX+ of them, then in a 256-entry vector.
;;;
;;; A PUB socket also keeps one trie for all its peers whose nodes list the
;;; pipes subscribed to exactly that prefix (libzmq's mtrie), so a message is
;;; matched against every peer in one walk of its first frame.

(defconstant +trie-alist-max+ 8)

(defstruct (subs (:constructor make-subs ()))
  (count 0 :type fixnum)        ; subscriptions to exactly this prefix
  (pipes '() :type list)        ; PUB's shared trie: pipes subscribed to exactly this prefix
  (children nil)                ; alist (byte . node) or simple-vector of 256
  (size 0 :type fixnum))        ; root only: number of distinct topics

(declaim (inline subs-child))
(defun subs-child (node byte)
  (let ((children (subs-children node)))
    (if (listp children)
        (cdr (assoc byte children))
        (svref children byte))))

(defun subs-add-child (node byte child)
  (let ((children (subs-children node)))
    (cond ((simple-vector-p children)
           (setf (svref children byte) child))
          ((< (length children) +trie-alist-max+)
           (push (cons byte child) (subs-children node)))
          (t
           (let ((v (make-array 256 :initial-element nil)))
             (loop for (b . n) in children do (setf (svref v b) n))
             (setf (svref v byte) child
                   (subs-children node) v))))
    child))

(defun subs-remove-child (node byte)
  (let ((children (subs-children node)))
    (if (listp children)
        (setf (subs-children node) (delete byte children :key #'car))
        (setf (svref children byte) nil))))

(defun subs-childless-p (node)
  (let ((children (subs-children node)))
    (if (listp children) (null children) (every #'null children))))

(defun sub-add (subs topic)
  "Add one reference to TOPIC.  Returns T if TOPIC was not subscribed before."
  (let ((node subs))
    (loop for byte across topic
          do (setf node (or (subs-child node byte)
                            (subs-add-child node byte (make-subs)))))
    (when (= 1 (incf (subs-count node)))
      (incf (subs-size subs))
      t)))

(defun sub-remove (subs topic)
  "Drop one reference to TOPIC.  Returns T if that was the last one."
  (let ((path (list subs)))
    (loop for byte across topic
          do (let ((child (subs-child (first path) byte)))
               (unless child (return-from sub-remove nil))
               (push child path)))
    (let ((node (first path)))
      (when (zerop (subs-count node))
        (return-from sub-remove nil))
      (when (zerop (decf (subs-count node)))
        (decf (subs-size subs))
        ;; Prune the now-useless tail of the path.
        (loop for i from (1- (length topic)) downto 0
              for (child parent) on path
              while (and (zerop (subs-count child)) (null (subs-pipes child))
                         (subs-childless-p child))
              do (subs-remove-child parent (aref topic i)))
        t))))

(defun sub-count (subs topic)
  "Number of references held on exactly TOPIC."
  (let ((node subs))
    (loop for byte across topic
          do (setf node (subs-child node byte))
             (unless node (return-from sub-count 0)))
    (subs-count node)))

(defun subs-node (subs topic &key create)
  "The node for exactly TOPIC, or NIL (CREATE makes the missing nodes)."
  (let ((node subs))
    (loop for byte across topic
          do (setf node (or (subs-child node byte)
                            (and create (subs-add-child node byte (make-subs)))))
             (unless node (return-from subs-node nil)))
    node))

(defun mtrie-add (mtrie topic pipe)
  (push pipe (subs-pipes (subs-node mtrie topic :create t))))

(defun mtrie-remove (mtrie topic pipe)
  "Remove PIPE from TOPIC's node, pruning nodes that no longer lead anywhere."
  (let ((path (list mtrie)))
    (loop for byte across topic
          do (let ((child (subs-child (first path) byte)))
               (unless child (return-from mtrie-remove nil))
               (push child path)))
    (setf (subs-pipes (first path)) (delete pipe (subs-pipes (first path)) :test #'eq))
    (loop for i from (1- (length topic)) downto 0
          for (child parent) on path
          while (and (zerop (subs-count child)) (null (subs-pipes child))
                     (subs-childless-p child))
          do (subs-remove-child parent (aref topic i)))
    t))

(defun mtrie-map-matches (fn mtrie frame)
  "Call FN on every pipe subscribed to a prefix of FRAME (a pipe subscribed to
several such prefixes is passed once for each)."
  (let ((node mtrie))
    (dolist (p (subs-pipes node)) (funcall fn p))
    (loop for byte across frame
          do (setf node (subs-child node byte))
             (unless node (return))
             (dolist (p (subs-pipes node)) (funcall fn p)))))

(defun sub-match-p (subs frame)
  "True if some subscribed topic is a prefix of FRAME."
  (let ((node subs))
    (or (plusp (subs-count node))
        (loop for byte across frame
              do (setf node (subs-child node byte))
                 (cond ((null node) (return nil))
                       ((plusp (subs-count node)) (return t)))))))

(defun sub-empty-p (subs)
  (zerop (subs-size subs)))

(defun map-subs (fn subs)
  "Call FN with (topic refcount) for every subscribed topic."
  (let ((prefix (make-array 16 :element-type 'octet :adjustable t :fill-pointer 0)))
    (labels ((walk (node)
               (when (plusp (subs-count node))
                 (funcall fn (coerce prefix 'octets) (subs-count node)))
               (let ((children (subs-children node)))
                 (if (listp children)
                     (loop for (byte . child) in children do (descend byte child))
                     (loop for byte from 0 below 256
                           for child = (svref children byte)
                           do (when child (descend byte child))))))
             (descend (byte child)
               (vector-push-extend byte prefix)
               (walk child)
               (vector-pop prefix)))
      (walk subs))))

(defun pipe-subs (pipe)
  "PIPE's subscription set, created on first use."
  (or (pipe-subscriptions pipe)
      (setf (pipe-subscriptions pipe) (make-subs))))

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

(defclass pub-socket (socket)
  ((mtrie :initform (make-subs) :reader pub-mtrie)
   (send-mark :initform 0 :type fixnum)))

(defclass xpub-socket (pub-socket)
  ((up-queue :initform '())
   (topics :initform (make-subs))))

(defgeneric note-subscription (s pipe subscribe-p topic msg))

(defmethod note-subscription ((s pub-socket) pipe subscribe-p topic msg)
  (declare (ignore msg))
  ;; The pipe's own trie counts references; the shared trie changes on the edges.
  (if subscribe-p
      (when (sub-add (pipe-subs pipe) topic)
        (mtrie-add (pub-mtrie s) topic pipe))
      (when (sub-remove (pipe-subs pipe) topic)
        (mtrie-remove (pub-mtrie s) topic pipe))))

(defmethod note-subscription ((s xpub-socket) pipe subscribe-p topic msg)
  (with-slots (up-queue topics) s
    (let ((verbose (opt s :xpub-verbose)))
      (if subscribe-p
          (let ((first-p (sub-add topics topic)))
            (when (or first-p verbose)
              (setf up-queue (append up-queue (list msg)))))
          (when (plusp (sub-count (pipe-subs pipe) topic))
            (when (sub-remove topics topic)
              (setf up-queue (append up-queue (list msg)))))))
    (call-next-method)))

(defun process-subscriptions (s)
  "Consume subscribe/cancel messages that peers have sent to a PUB/XPUB socket."
  (dolist (p (socket-pipes s))
    ;; Reading the count without the queue's lock is safe: a message that lands
    ;; just after the check is picked up on the next call, as it would have been
    ;; had it arrived a moment later.
    (unless (mqueue-empty-p (pipe-in p))
     (loop
      (multiple-value-bind (msg found) (mqueue-pop (pipe-in p))
        (unless found (return))
        (if (subscription-message-p msg)
            (let ((f (first msg)))
              (note-subscription s p (= (aref f 0) 1) (sub-octets f 1) msg))
            (when (typep s 'xpub-socket)
              (setf (slot-value s 'up-queue)
                    (append (slot-value s 'up-queue) (list msg)))))))))
  (reap-pipes s))

(defun drop-pipe-subscriptions (s pipe)
  (when (pipe-subscriptions pipe)
    (map-subs (lambda (topic count)
                (declare (ignore count))
                (mtrie-remove (pub-mtrie s) topic pipe))
              (pipe-subscriptions pipe)))
  (when (and (typep s 'xpub-socket) (pipe-subscriptions pipe))
    (with-slots (up-queue topics) s
      (map-subs (lambda (topic count)
                  (dotimes (i count)
                    (when (sub-remove topics topic)
                      (setf up-queue (append up-queue (list (subscription-message nil topic)))))))
                (pipe-subscriptions pipe))))
  (setf (pipe-subscriptions pipe) nil))

(defmethod xpipe-lost ((s pub-socket) pipe) (drop-pipe-subscriptions s pipe))
(defmethod xdetach ((s pub-socket) pipe) (drop-pipe-subscriptions s pipe))

(defmethod xsend ((s pub-socket) msg)
  (process-subscriptions s)
  (let ((mark (setf (slot-value s 'send-mark)
                    (logand (1+ (slot-value s 'send-mark)) most-positive-fixnum))))
    (mtrie-map-matches (lambda (p)
                         (when (and (/= (pipe-match-mark p) mark)
                                    (pipe-connected p) (not (pipe-terminated p)))
                           (setf (pipe-match-mark p) mark)
                           (mqueue-push (pipe-out p) msg)))
                       (pub-mtrie s) (first msg)))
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
  ((subscriptions :initform (make-subs))))

(defclass xsub-socket (sub-socket) ())

(defun send-all-subscriptions (s pipe)
  (map-subs (lambda (topic count)
              (declare (ignore count))
              (mqueue-push (pipe-out pipe) (subscription-message t topic) :force t))
            (slot-value s 'subscriptions)))

(defmethod xattach ((s sub-socket) pipe)
  (send-all-subscriptions s pipe)
  t)

(defmethod xhiccup ((s sub-socket) pipe)
  (send-all-subscriptions s pipe))

(defun %subscribe (s subscribe-p topic)
  (with-slots (subscriptions) s
    (when (if subscribe-p (sub-add subscriptions topic) (sub-remove subscriptions topic))
      (dist-send s (subscription-message subscribe-p topic) :only-connected nil :force t))))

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
        (if (= (aref f 0) 1)
            (sub-add (slot-value s 'subscriptions) (sub-octets f 1))
            (sub-remove (slot-value s 'subscriptions) (sub-octets f 1)))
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
