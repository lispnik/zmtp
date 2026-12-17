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
                          (setf (socket-in-cursor s) (mod (+ start i 1) n)
                                (socket-last-recv-pipe s) p)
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
;;; A path-compressed byte trie (radix tree) with a reference count on each
;;; subscribed topic.  Each node holds the run of bytes on the edge into it, so a
;;; topic costs one or two nodes plus its own bytes however long it is, and
;;; matching a message costs at most one step per byte of its first frame however
;;; many topics are subscribed.  A node keeps its children, keyed by the first
;;; byte of their label, in an alist until there are more than +TRIE-ALIST-MAX+
;;; of them, then in a 256-entry vector.  Removal prunes empty leaves and merges
;;; a node left with a single child and nothing of its own into that child, so
;;; the trie stays as small as its topics.  Every walk is a loop, never a
;;; recursion, so no topic is too long to handle.
;;;
;;; A PUB socket also keeps one trie for all its peers whose nodes list the
;;; pipes subscribed to exactly that prefix (libzmq's mtrie), so a message is
;;; matched against every peer in one walk of its first frame.

(defconstant +trie-alist-max+ 8)

(defstruct (subs (:constructor make-subs (&optional (label (make-octets 0)))))
  (label (make-octets 0) :type octets) ; bytes on the edge into this node; empty at the root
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

(defun subs-replace-child (node byte child)
  (let ((children (subs-children node)))
    (if (listp children)
        (setf (cdr (assoc byte children)) child)
        (setf (svref children byte) child))))

(defun subs-remove-child (node byte)
  (let ((children (subs-children node)))
    (if (listp children)
        (setf (subs-children node) (delete byte children :key #'car))
        (setf (svref children byte) nil))))

(defun map-subs-children (fn node)
  (let ((children (subs-children node)))
    (if (listp children)
        (loop for (nil . child) in children do (funcall fn child))
        (loop for child across children do (when child (funcall fn child))))))

(defun subs-only-child (node)
  "NODE's child if it has exactly one, else NIL."
  (let ((children (subs-children node)))
    (if (listp children)
        (and children (null (rest children)) (cdr (first children)))
        (let ((found nil))
          (loop for child across children
                do (when child
                     (when found (return-from subs-only-child nil))
                     (setf found child)))
          found))))

(defun subs-childless-p (node)
  (let ((children (subs-children node)))
    (if (listp children) (null children) (every #'null children))))

(declaim (inline label-matches-p))
(defun label-matches-p (label v start)
  "True if LABEL occurs in V at START."
  (declare (type octets label) (type (simple-array octet (*)) v) (type fixnum start))
  (and (<= (+ start (length label)) (length v))
       (loop for i of-type fixnum below (length label)
             always (= (aref label i) (aref v (+ start i))))))

(defun subs-find (subs topic)
  "The node for exactly TOPIC and the list of its ancestors, nearest first; or NIL."
  (let ((node subs) (path '()) (i 0))
    (loop while (< i (length topic))
          do (let ((child (subs-child node (aref topic i))))
               (unless (and child (label-matches-p (subs-label child) topic i))
                 (return-from subs-find nil))
               (push node path)
               (setf i (+ i (length (subs-label child)))
                     node child)))
    (values node path)))

(defun subs-ensure (subs topic)
  "The node for exactly TOPIC, splitting or adding nodes as needed."
  (let ((node subs) (i 0) (len (length topic)))
    (loop
      (when (= i len)
        (return node))
      (let ((child (subs-child node (aref topic i))))
        (when (null child)
          (return (subs-add-child node (aref topic i) (make-subs (sub-octets topic i)))))
        (let* ((label (subs-label child))
               (m (or (loop for k from 0 below (min (length label) (- len i))
                            unless (= (aref label k) (aref topic (+ i k))) return k)
                      (min (length label) (- len i)))))
          (when (< m (length label))
            ;; TOPIC leaves CHILD's label after M bytes: split the edge there.
            (let ((mid (make-subs (subseq label 0 m))))
              (setf (subs-label child) (subseq label m))
              (subs-add-child mid (aref label m) child)
              (subs-replace-child node (aref topic i) mid)
              (setf child mid)))
          (setf node child
                i (+ i m)))))))

(defun subs-prune (node path)
  "After NODE lost a reference or pipe: remove nodes left empty and merge a node
left with one child and nothing of its own into that child, up towards the root."
  (loop for parent = (first path)
        while parent
        do (cond ((or (plusp (subs-count node)) (subs-pipes node))
                  (return))
                 ((subs-childless-p node)
                  (subs-remove-child parent (aref (subs-label node) 0))
                  (setf node parent
                        path (rest path)))
                 (t
                  (let ((child (subs-only-child node)))
                    (when child
                      (setf (subs-label node) (concat-octets (subs-label node) (subs-label child))
                            (subs-count node) (subs-count child)
                            (subs-pipes node) (subs-pipes child)
                            (subs-children node) (subs-children child))))
                  (return)))))

(defun sub-add (subs topic)
  "Add one reference to TOPIC.  Returns T if TOPIC was not subscribed before."
  (let ((node (subs-ensure subs topic)))
    (when (= 1 (incf (subs-count node)))
      (incf (subs-size subs))
      t)))

(defun sub-remove (subs topic)
  "Drop one reference to TOPIC.  Returns T if that was the last one."
  (multiple-value-bind (node path) (subs-find subs topic)
    (when (and node (plusp (subs-count node)))
      (when (zerop (decf (subs-count node)))
        (decf (subs-size subs))
        (subs-prune node path)
        t))))

(defun sub-count (subs topic)
  "Number of references held on exactly TOPIC."
  (let ((node (subs-find subs topic)))
    (if node (subs-count node) 0)))

(defun subs-node (subs topic &key create)
  "The node for exactly TOPIC, or NIL (CREATE makes the missing nodes)."
  (if create (subs-ensure subs topic) (values (subs-find subs topic))))

(defun mtrie-add (mtrie topic pipe)
  "Add PIPE to TOPIC's node.  The root's SIZE counts the topics held by any pipe."
  (let ((node (subs-ensure mtrie topic)))
    (unless (subs-pipes node) (incf (subs-size mtrie)))
    (push pipe (subs-pipes node))))

(defun mtrie-remove (mtrie topic pipe)
  "Remove PIPE from TOPIC's node, pruning nodes that no longer lead anywhere."
  (multiple-value-bind (node path) (subs-find mtrie topic)
    (when node
      (when (and (subs-pipes node)
                 (null (setf (subs-pipes node) (delete pipe (subs-pipes node) :test #'eq))))
        (decf (subs-size mtrie)))
      (subs-prune node path)
      t)))

(defmacro do-prefix-nodes ((node subs frame) &body body)
  "Run BODY with NODE bound to each node whose prefix is a prefix of FRAME, root first."
  (let ((f (gensym "FRAME")) (i (gensym "I")) (child (gensym "CHILD")))
    `(let ((,node ,subs) (,f ,frame) (,i 0))
       (declare (type (simple-array octet (*)) ,f) (type fixnum ,i))
       (loop
         ,@body
         (when (>= ,i (length ,f)) (return))
         (let ((,child (subs-child ,node (aref ,f ,i))))
           (unless (and ,child (label-matches-p (subs-label ,child) ,f ,i)) (return))
           (setf ,i (+ ,i (length (subs-label ,child)))
                 ,node ,child))))))

(defun mtrie-map-matches (fn mtrie frame)
  "Call FN on every pipe subscribed to a prefix of FRAME (a pipe subscribed to
several such prefixes is passed once for each)."
  (do-prefix-nodes (node mtrie frame)
    (dolist (p (subs-pipes node)) (funcall fn p))))

(defun sub-match-p (subs frame)
  "True if some subscribed topic is a prefix of FRAME."
  (do-prefix-nodes (node subs frame)
    (when (plusp (subs-count node))
      (return-from sub-match-p t)))
  nil)

(defun sub-empty-p (subs)
  (zerop (subs-size subs)))

(defun map-subs (fn subs)
  "Call FN with (topic refcount) for every subscribed topic.  Iterative, so the
depth of the trie (the length of a topic) does not matter."
  (let ((prefix (make-array 16 :element-type 'octet :adjustable t :fill-pointer 0))
        (stack (list (cons subs 0))))   ; (node . length of the prefix above it)
    (loop while stack
          do (destructuring-bind (node . depth) (pop stack)
               (setf (fill-pointer prefix) depth)
               (loop for b across (subs-label node) do (vector-push-extend b prefix))
               (when (plusp (subs-count node))
                 (funcall fn (coerce prefix 'octets) (subs-count node)))
               (let ((below (fill-pointer prefix)) (kids '()))
                 (map-subs-children (lambda (child) (push (cons child below) kids)) node)
                 (setf stack (nconc (nreverse kids) stack)))))))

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

(defun pair-free-p (s pipe)
  (notany (lambda (p) (and (not (eq p pipe)) (not (pipe-terminated p)))) (socket-pipes s)))

(defmethod xattach ((s pair-socket) pipe) (pair-free-p s pipe))

;; Refusing a second peer before its handshake, rather than after, means the peer
;; never thinks it is connected: what it has queued stays queued, and it keeps
;; retrying until this socket's current peer goes.
(defmethod xaccepts-peer-p ((s pair-socket) pipe) (pair-free-p s pipe))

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
(defmethod xpipe-ready ((s dealer-socket) pipe) (send-hello-msg s pipe) t)
(defmethod xsend ((s dealer-socket) msg) (and (lb-send s msg) t))
(defmethod xrecv ((s dealer-socket)) (fq-recv s))
(defmethod xhas-in ((s dealer-socket)) (any-readable-p s))
(defmethod xhas-out ((s dealer-socket)) (any-writable-p s))

;;; ZMQ_HELLO_MSG, ZMQ_HICCUP_MSG
;;;
;;; :hello-msg (ROUTER, DEALER) is sent to the peer, ahead of anything already
;;; queued for it, each time a connection to it is established.  :hiccup-msg
;;; (DEALER) is handed to the application, as if the peer had sent it, when a
;;; connection this socket made drops and will be retried.

(defun send-hello-msg (s pipe)
  (let ((hello (opt s :hello-msg)))
    (when hello
      (mqueue-push-front (pipe-out pipe) (list hello)))))

(defun deliver-hiccup-msg (s pipe)
  "Called with S locked when the connection behind PIPE (a connect-side pipe) dropped."
  (let ((hiccup (opt s :hiccup-msg))
        (owner (pipe-owner pipe)))
    (when (and hiccup
               (eq (socket-type s) :dealer)
               (not (pipe-terminated pipe))
               (not (eql (opt s :reconnect-ivl) -1))
               (not (and (typep owner 'session) (session-stopping owner))))
      (mqueue-push (pipe-in pipe) (list hiccup) :force t))))

;;; ZMQ_PROBE_ROUTER: ROUTER, DEALER and REQ announce themselves to each new peer
;;; with an empty message, so a ROUTER peer learns their routing id at once.

(defmethod xpipe-ready :around ((s socket) pipe)
  (let ((ok (call-next-method)))
    (when (and ok (opt s :probe-router) (member (socket-type s) '(:router :dealer :req)))
      (mqueue-push (pipe-out pipe) (list +empty-frame+) :force t))
    ok))

;;; REQ

(defclass req-socket (socket)
  ((state :initform :send)
   (reply-pipe :initform nil)
   (request-id :initform (random-u32))))  ; :req-correlate: id of the current request

(defmethod xsend ((s req-socket) msg)
  (with-slots (state reply-pipe request-id) s
    ;; :req-relaxed allows a new request before the reply to the last one; that
    ;; reply is then discarded (reliably so with :req-correlate).
    (unless (or (eq state :send) (opt s :req-relaxed))
      (zerror 'fsm-error "REQ socket must receive the reply before sending again"))
    (let* ((correlate (opt s :req-correlate))
           (id (and correlate (put-u32be (make-octets 4) 0 (setf request-id (logand (1+ request-id) #xFFFFFFFF)))))
           (p (lb-send s (if correlate (list* id +empty-frame+ msg) (cons +empty-frame+ msg)))))
      (when p
        (setf reply-pipe p state :recv)
        t))))

(defmethod xrecv ((s req-socket))
  (with-slots (state reply-pipe request-id) s
    (unless (eq state :recv)
      (zerror 'fsm-error "REQ socket must send a request before receiving"))
    ;; Replies from peers other than the one we asked are discarded.
    (dolist (p (socket-pipes s))
      (unless (eq p reply-pipe)
        (loop while (nth-value 1 (mqueue-pop (pipe-in p))))))
    (reap-pipes s)
    (let ((correlate (opt s :req-correlate)))
      (loop
        (multiple-value-bind (msg found) (if reply-pipe (mqueue-pop (pipe-in reply-pipe)) (values nil nil))
          (unless found (return nil))
          (let ((body (if correlate
                          ;; [request-id, "", body...] with the current request's id
                          (and (cddr msg)
                               (= (length (first msg)) 4)
                               (= (u32be (first msg) 0) request-id)
                               (zerop (length (second msg)))
                               (cddr msg))
                          (and (rest msg) (zerop (length (first msg))) (rest msg)))))
            (when body
              (setf (socket-last-recv-pipe s) reply-pipe
                    state :send reply-pipe nil)
              (return body))))))))

(defmethod xhas-in ((s req-socket))
  (with-slots (state reply-pipe) s
    (and (eq state :recv) reply-pipe (pipe-readable-p reply-pipe))))

(defmethod xhas-out ((s req-socket))
  (and (or (eq (slot-value s 'state) :send) (opt s :req-relaxed)) (any-writable-p s)))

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
  ;; Generated routing ids are 0x00 followed by this counter, which starts at a
  ;; random value as in libzmq, so ids do not repeat across restarts.
  ((next-id :initform (random-u32))
   ;; :router-notify: (routing-id . pipe) for peers whose first connect is still to be
   ;; reported; those go out before anything the peer queued (see ROUTER-NOTE-READY).
   (pending-connects :initform '())))

(defun find-routable-pipe (s id)
  (find-if (lambda (p)
             (and (pipe-connected p) (not (pipe-terminated p))
                  (pipe-routing-id p) (octets= (pipe-routing-id p) id)))
           (socket-pipes s)))

(defun random-u32 ()
  "A 32-bit integer from the same random source as CURVE keys (not *RANDOM-STATE*,
which starts out the same in every process on some Lisps)."
  (u32be (random-octets 4) 0))

(defun generate-routing-id (s)
  "A routing id no pipe of S has: 0x00 and a 32-bit counter, like libzmq's.  As in
libzmq, peers may declare ids starting with 0x00 too, so ids taken are skipped."
  (with-slots (next-id) s
    (loop
      (let ((id (put-u32be (make-octets 5) 1 next-id)))
        (setf next-id (logand (1+ next-id) #xFFFFFFFF))
        (unless (find-if (lambda (p) (and (pipe-routing-id p) (octets= (pipe-routing-id p) id)))
                         (socket-pipes s))
          (return id))))))

(defmethod xpipe-ready ((s router-socket) pipe)
  ;; A connection made with :connect-routing-id keeps that id, whatever the peer
  ;; declares, on every reconnect.
  (let ((id (or (pipe-connect-routing-id pipe)
                (metadata-get (pipe-peer-metadata pipe) "Identity"))))
    (cond ((and id (plusp (length id)))
           (let ((existing (find-routable-pipe s id)))
             (when (and existing (not (eq existing pipe)))
               (unless (opt s :router-handover)
                 (return-from xpipe-ready nil))
               ;; ROUTER_HANDOVER: the newcomer takes the id; the old connection
               ;; gets a throwaway one and is closed.  A connect-side (session)
               ;; pipe outlives its connections, so, as libzmq gives the session a
               ;; fresh pipe, its next connection gets this one back (REVIVE-PIPE).
               (setf (pipe-routing-id existing) (generate-routing-id s))
               (%terminate-pipe s existing)
               (when (typep (pipe-owner existing) 'session)
                 (setf (pipe-revivable existing) t))))
           (router-note-ready s pipe id))
          (t
           (router-note-ready s pipe (generate-routing-id s))))
    t))

;;; ZMQ_ROUTER_NOTIFY and ZMQ_DISCONNECT_MSG
;;;
;;; Messages a ROUTER makes up for a peer ([id, ""] when it connects or
;;; disconnects, [id, disconnect-msg] when it disconnects) travel in the peer's
;;; inbound queue as (:local id . frames), so they keep their place among the
;;; peer's own messages and keep the id the peer had then (a connect-side pipe
;;; gets a new one when it reconnects).  A peer's first connect is held apart in
;;; PENDING-CONNECTS instead, because an inproc peer can have queued messages
;;; before the bind.

(defun router-local-p (s)
  "Whether S is a ROUTER proper (not a STREAM, which has its own notifications)."
  (eq (socket-type s) :router))

(defun router-note-ready (s pipe id)
  "Give PIPE its routing ID; with :router-notify :connect, queue [ID, \"\"]."
  (let ((first-time (null (pipe-routing-id pipe))))
    (setf (pipe-routing-id pipe) id)
    (when (router-local-p s)
      (send-hello-msg s pipe)
      (when (member :connect (opt s :router-notify))
        (if first-time
            (with-slots (pending-connects) s
              (setf pending-connects (nconc pending-connects (list (cons id pipe)))))
            (mqueue-push (pipe-in pipe) (list :local id +empty-frame+) :force t))))))

(defmethod xpipe-lost ((s router-socket) pipe)
  (when (router-local-p s)
    (let ((id (or (pipe-routing-id pipe) +empty-frame+)))
      (when (member :disconnect (opt s :router-notify))
        (mqueue-push (pipe-in pipe) (list :local id +empty-frame+) :force t))
      (let ((msg (opt s :disconnect-msg)))
        (when msg
          (mqueue-push (pipe-in pipe) (list :local id msg) :force t))))))

(defmethod xrecv ((s router-socket))
  (with-slots (pending-connects) s
    (when pending-connects
      (destructuring-bind (id . pipe) (pop pending-connects)
        (setf (socket-last-recv-pipe s) pipe)
        (return-from xrecv (list id +empty-frame+)))))
  (multiple-value-bind (msg p) (fq-recv s)
    (when msg
      (if (eq (first msg) :local)
          (rest msg)
          (cons (or (pipe-routing-id p) +empty-frame+) msg)))))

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

(defun routing-id-in-use-p (s id)
  "True if ID routes to a connected peer of S or was given to another connection
by :connect-routing-id."
  (or (find-routable-pipe s id)
      (find-if (lambda (p)
                 (and (not (pipe-terminated p)) (pipe-connect-routing-id p)
                      (octets= (pipe-connect-routing-id p) id)))
               (socket-pipes s))))

(defun take-connect-routing-id (s)
  "With S locked: the :connect-routing-id for the connection being made, or NIL.
The option applies to one connect only, so it is cleared."
  (let ((id (and (typep s 'router-socket) (opt s :connect-routing-id))))
    (when id
      (when (routing-id-in-use-p s id)
        (zerror 'invalid-argument "Routing id ~S is already in use" id))
      (remhash :connect-routing-id (socket-options s))
      id)))

(defmethod xhas-in ((s router-socket))
  (or (and (slot-value s 'pending-connects) t) (any-readable-p s)))
(defmethod xhas-out ((s router-socket)) t)

;;; STREAM
;;;
;;; Raw TCP/IPC connections to peers that do not speak ZMTP (see the raw engine
;;; in engine.lisp).  Messages are [routing-id, data]: received data arrives in
;;; whatever chunks the kernel delivers, a connection opening or closing arrives
;;; as [routing-id, ""] (with :stream-notify, the default), and sending
;;; [routing-id, ""] closes that connection.  Routing ids are generated as on a
;;; ROUTER, and a reconnecting connect-side peer gets a new one.

(defclass stream-socket (router-socket) ())

(defmethod xrecv ((s stream-socket))
  (multiple-value-bind (msg p) (fq-recv s)
    (when msg
      (if (rest msg)
          (list (second msg) +empty-frame+)          ; notification (empty-frame id)
          (list (or (pipe-routing-id p) +empty-frame+) (first msg))))))

(defmethod xsend ((s stream-socket) msg)
  (let ((id (first msg)) (body (rest msg)))
    (when (null body)
      (zerror 'invalid-argument "STREAM messages are [routing-id, data]"))
    (let ((p (find-routable-pipe s id)))
      (unless p
        (zerror 'host-unreachable "No STREAM connection with routing id ~S" id))
      (mqueue-push (pipe-out p) (list (apply #'concat-octets body))))))

;;; PUB / XPUB

(defclass pub-socket (socket)
  ((mtrie :initform (make-subs) :reader pub-mtrie)
   (send-mark :initform 0 :type fixnum)
   ;; Pipes whose inbound queue has gone from empty to non-empty since the last
   ;; PROCESS-SUBSCRIPTIONS, newest first (possibly repeated, or since detached).
   ;; Engines and inproc peers add to it through each queue's arrival hook, so a
   ;; send looks at this one slot rather than at every peer's queue.
   (arrivals :initform '())
   (arrivals-mutex :initform (make-mutex "zmtp pub arrivals"))))

;; :xpub-manual: subscriptions from peers are only passed up; the application
;; applies them with SUBSCRIBE/UNSUBSCRIBE on the XPUB, which act on the pipe the
;; subscription it last received came from.  MANUAL-SUBS records what each peer
;; asked for, so that its departure can be passed up as cancels.
(defclass xpub-socket (pub-socket)
  ((up-queue :initform '())             ; (msg . pipe) for XRECV, oldest first
   (up-tail :initform nil)              ; last cons of UP-QUEUE, for appending in O(1)
   (topics :initform (make-subs))
   (manual-subs :initform (make-hash-table :test #'eq))  ; pipe -> subs it asked for
   (manual-pipe :initform nil)))        ; pipe of the last subscription XRECV returned

(defun up-enqueue (s msg &optional (pipe :keep))
  "Queue MSG for XRECV.  PIPE is the peer a subscription came from (NIL for none);
:KEEP leaves the :xpub-manual target alone when MSG is read."
  (with-slots (up-queue up-tail) s
    (let ((cell (list (cons msg pipe))))
      (if up-queue
          (setf (cdr up-tail) cell)
          (setf up-queue cell))
      (setf up-tail cell))))

(defgeneric note-subscription (s pipe subscribe-p topic msg))

(defun pub-apply-subscription (s pipe subscribe-p topic)
  "Record a peer's subscribe or cancel.  As in libzmq, each pipe holds a set of
topics, not a count: a repeated subscribe changes nothing and one cancel removes
the topic.  (Peers send a cancel only when they drop their last reference.)
Returns T if the pipe's set changed."
  (let ((subs (pipe-subs pipe)))
    (if subscribe-p
        (when (zerop (sub-count subs topic))
          (sub-add subs topic)
          (mtrie-add (pub-mtrie s) topic pipe)
          t)
        (when (sub-remove subs topic)
          (mtrie-remove (pub-mtrie s) topic pipe)
          t))))

(defmethod note-subscription ((s pub-socket) pipe subscribe-p topic msg)
  (declare (ignore msg))
  (pub-apply-subscription s pipe subscribe-p topic))

(defmethod note-subscription ((s xpub-socket) pipe subscribe-p topic msg)
  (with-slots (topics manual-subs) s
    (if (opt s :xpub-manual)
        ;; Every subscribe and cancel goes up, duplicates included; nothing is applied.
        (let ((asked (or (gethash pipe manual-subs)
                         (setf (gethash pipe manual-subs) (make-subs)))))
          (if subscribe-p
              (when (zerop (sub-count asked topic)) (sub-add asked topic))
              (sub-remove asked topic))
          (up-enqueue s msg pipe)
          nil)
        ;; TOPICS counts the pipes subscribed to each topic; the first subscriber
        ;; and the last cancel go upstream (every subscribe with :xpub-verbose,
        ;; every subscribe and cancel with :xpub-verboser).
        (let ((changed (pub-apply-subscription s pipe subscribe-p topic))
              (verboser (opt s :xpub-verboser)))
          (if subscribe-p
              (when (or (and changed (sub-add topics topic)) (opt s :xpub-verbose) verboser)
                (up-enqueue s msg))
              (when (or (and changed (sub-remove topics topic)) verboser)
                (up-enqueue s msg)))
          changed))))

(defun first-frame-subscription-p (msg)
  "With :only-first-subscribe: whether MSG's first frame is a subscribe or cancel
(the rest, if any, being plain data)."
  (let ((f (first msg)))
    (and (plusp (length f)) (<= (aref f 0) 1))))

(defun pub-watch-pipe (s pipe)
  "Have PIPE's inbound queue report arrivals to S (see the ARRIVALS slot)."
  (mqueue-watch (pipe-in pipe)
                (lambda ()
                  (with-mutex ((slot-value s 'arrivals-mutex))
                    (push pipe (slot-value s 'arrivals))))))

(defun pub-unwatch-pipe (pipe)
  (mqueue-watch (pipe-in pipe) nil))

(defun pub-watched-p (pipe)
  "Whether PIPE is attached to its PUB socket, which reads its inbound queue.
(Set and cleared with the socket locked, as are the callers.)"
  (and (mqueue-arrival-hook (pipe-in pipe)) t))

(defun process-subscriptions (s)
  "Consume subscribe/cancel messages that peers have sent to a PUB/XPUB socket.
Only the pipes that reported an arrival are read, so this costs one check when
nothing has arrived, however many peers there are."
  ;; Reading ARRIVALS without its lock is safe: a pipe added just after the check
  ;; is read on the next call, as it would have been had its message arrived a
  ;; moment later.  A queue's hook runs before its reader is notified, so whoever
  ;; that wakes sees the pipe here.
  (when (slot-value s 'arrivals)
    (dolist (p (nreverse (with-mutex ((slot-value s 'arrivals-mutex))
                           (shiftf (slot-value s 'arrivals) '()))))
      ;; A pipe added more than once is just found empty the second time; one
      ;; detached since is left alone, as before when only attached pipes were read.
      (when (pub-watched-p p)
        (pub-read-pipe s p))))
  (reap-pipes s))

(defun pub-read-pipe (s p)
  "Read everything queued on P, applying subscriptions and passing messages up."
  (loop
    (multiple-value-bind (msg found) (mqueue-pop (pipe-in p))
      (unless found (return))
      (cond ((subscription-message-p msg)
             (let ((f (first msg)))
               (note-subscription s p (= (aref f 0) 1) (sub-octets f 1) msg)))
            ;; :only-first-subscribe: a multipart message's first frame may be a
            ;; subscribe or cancel; the frames after it go up as a plain message.
            ((and (opt s :only-first-subscribe) (first-frame-subscription-p msg))
             (let ((f (first msg)))
               (note-subscription s p (= (aref f 0) 1) (sub-octets f 1) (list f)))
             (when (typep s 'xpub-socket)
               (up-enqueue s (rest msg))))
            ((typep s 'xpub-socket)
             (up-enqueue s msg))))))

(defun drop-pipe-subscriptions (s pipe)
  (let ((subs (pipe-subscriptions pipe))
        (xpub (typep s 'xpub-socket)))
    (when subs
      (map-subs (lambda (topic count)
                  (declare (ignore count))
                  (mtrie-remove (pub-mtrie s) topic pipe)
                  ;; Cancels for the topics this pipe held go upstream as if it
                  ;; had sent them (under :xpub-manual, those it asked for do).
                  (when xpub
                    (when (and (or (sub-remove (slot-value s 'topics) topic)
                                   (opt s :xpub-verboser))
                               (not (opt s :xpub-manual)))
                      (up-enqueue s (subscription-message nil topic) nil))))
                subs))
    (when xpub
      (with-slots (manual-subs manual-pipe) s
        (let ((asked (gethash pipe manual-subs)))
          (when asked
            (remhash pipe manual-subs)
            (when (opt s :xpub-manual)
              (map-subs (lambda (topic count)
                          (declare (ignore count))
                          (up-enqueue s (subscription-message nil topic) nil))
                        asked))))
        (when (eq manual-pipe pipe)
          (setf manual-pipe nil)))))
  (setf (pipe-subscriptions pipe) nil))

(defun xpub-manual-subscribe (s subscribe-p topic)
  "SUBSCRIBE/UNSUBSCRIBE on an :xpub-manual XPUB: apply TOPIC to the peer whose
subscription was last received (nothing if there is none, as in libzmq)."
  (unless (opt s :xpub-manual)
    (zerror 'invalid-argument "XPUB sockets take SUBSCRIBE/UNSUBSCRIBE only with :xpub-manual"))
  (let ((p (slot-value s 'manual-pipe)))
    (when (and p (not (pipe-terminated p)) (member p (socket-pipes s) :test #'eq))
      (pub-apply-subscription s p subscribe-p topic))))

(defmethod xsetsockopt ((s xpub-socket) key value)
  ;; As in libzmq, :xpub-manual-last-value sets manual mode too (and clears it).
  (when (eq key :xpub-manual-last-value)
    (setf (gethash :xpub-manual (socket-options s)) value)))

(defun xpub-last-value-pipe (s)
  "Under :xpub-manual-last-value, the pipe the next message goes to (alone), or NIL."
  (and (typep s 'xpub-socket) (opt s :xpub-manual) (opt s :xpub-manual-last-value)
       (slot-value s 'manual-pipe)))

(defmethod xpipe-ready ((s xpub-socket) pipe)
  (and (call-next-method)
       (let ((welcome (opt s :xpub-welcome-msg)))
         (when (and welcome (plusp (length welcome)))
           (mqueue-push (pipe-out pipe) (list (to-octets welcome)) :force t))
         t)))

(defun discard-pending-subscriptions (s pipe)
  "Take what PIPE's peer sent and S has not read yet out of PIPE: subscribes and
cancels are dropped (that peer is gone, so they must not be applied later; a
connect-side pipe gets no XDETACH to undo them), and an XPUB's plain messages go
up as PROCESS-SUBSCRIPTIONS would send them."
  (let ((xpub (typep s 'xpub-socket)))
    (loop
      (multiple-value-bind (msg found) (mqueue-pop (pipe-in pipe))
        (unless found (return))
        (cond ((subscription-message-p msg))
              ((and (opt s :only-first-subscribe) (first-frame-subscription-p msg))
               (when xpub (up-enqueue s (rest msg))))
              (xpub (up-enqueue s msg)))))))

(defmethod xpipe-lost ((s pub-socket) pipe)
  (discard-pending-subscriptions s pipe)
  (drop-pipe-subscriptions s pipe))
(defmethod xattach ((s pub-socket) pipe)
  (pub-watch-pipe s pipe)
  t)
(defmethod xdetach ((s pub-socket) pipe)
  (pub-unwatch-pipe pipe)
  (drop-pipe-subscriptions s pipe))

(defun next-send-mark (s)
  (setf (slot-value s 'send-mark)
        (logand (1+ (slot-value s 'send-mark)) most-positive-fixnum)))

(defun map-pub-targets (fn s frame &optional only)
  "Call FN once on each live, connected pipe that a message whose first frame is
FRAME goes to: those subscribed to a prefix of it or, with :invert-matching, all
the others (including peers with no subscriptions, as in libzmq).  ONLY, if
given, is the one pipe that may count as matching (:xpub-manual-last-value)."
  (let ((mark (next-send-mark s)))
    (flet ((live-p (p) (and (pipe-connected p) (not (pipe-terminated p)))))
      (if (opt s :invert-matching)
          (progn
            (mtrie-map-matches (lambda (p)
                                 (when (or (null only) (eq p only))
                                   (setf (pipe-match-mark p) mark)))
                               (pub-mtrie s) frame)
            (dolist (p (socket-pipes s))
              (when (and (/= (pipe-match-mark p) mark) (live-p p))
                (funcall fn p))))
          (mtrie-map-matches (lambda (p)
                               (when (and (or (null only) (eq p only))
                                          (/= (pipe-match-mark p) mark) (live-p p))
                                 (setf (pipe-match-mark p) mark)
                                 (funcall fn p)))
                             (pub-mtrie s) frame)))))

(defmethod xsend ((s pub-socket) msg)
  (process-subscriptions s)
  ;; :xpub-manual-last-value: the first message after a subscription is read goes
  ;; only to the peer it came from (if that peer matches), as in libzmq.
  (let ((only (xpub-last-value-pipe s)))
    ;; :xpub-nodrop: rather than drop for a subscriber at its HWM, send nothing and
    ;; report back-pressure (NIL: the caller waits, or AGAIN with DONTWAIT).
    (when (opt s :xpub-nodrop)
      (let ((blocked nil))
        (map-pub-targets (lambda (p) (when (mqueue-full-p (pipe-out p)) (setf blocked t)))
                         s (first msg) only)
        (when blocked
          (return-from xsend nil))))
    (map-pub-targets (lambda (p) (mqueue-push (pipe-out p) msg)) s (first msg) only)
    (when only
      (setf (slot-value s 'manual-pipe) nil)))
  t)

(defmethod xrecv ((s pub-socket)) (not-supported s "recv"))
(defmethod xhas-in ((s pub-socket)) nil)
(defmethod xhas-out ((s pub-socket)) t)

(defmethod xrecv ((s xpub-socket))
  (process-subscriptions s)
  (with-slots (up-queue manual-pipe) s
    (let ((entry (pop up-queue)))
      (when entry
        (unless (eq (cdr entry) :keep)
          (setf manual-pipe (cdr entry)))
        (car entry)))))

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

(defun %subscribe-any (s subscribe-p topic op)
  (unless (typep s '(or sub-socket xpub-socket)) (not-supported s op))
  (with-socket-lock (s)
    (check-socket s)
    (if (typep s 'xpub-socket)
        (xpub-manual-subscribe s subscribe-p (to-octets topic))
        (%subscribe s subscribe-p (to-octets topic))))
  t)

(defun subscribe (s topic)
  "Subscribe a SUB/XSUB socket to messages whose first frame starts with TOPIC (\"\" = all).
On an XPUB with :xpub-manual, subscribe the peer whose subscription was last received."
  (%subscribe-any s t topic "subscribe"))

(defun unsubscribe (s topic)
  (%subscribe-any s nil topic "unsubscribe"))

(defun sub-wants-p (s frame)
  "Whether a SUB/XSUB delivers a message whose first frame is FRAME: it matches a
subscription or, with :invert-matching, it matches none."
  (let ((match (sub-match-p (slot-value s 'subscriptions) frame)))
    (if (opt s :invert-matching) (not match) match)))

(defmethod xrecv ((s sub-socket))
  (loop
    (let ((msg (fq-recv s)))
      (unless msg (return nil))
      (when (sub-wants-p s (first msg))
        (return msg)))))

(defmethod xhas-in ((s sub-socket))
  (dolist (p (socket-pipes s) nil)
    (loop
      (multiple-value-bind (msg found) (mqueue-peek (pipe-in p))
        (cond ((not found) (return))
              ((sub-wants-p s (first msg)) (return-from xhas-in t))
              (t (mqueue-pop (pipe-in p))))))))

(defmethod xsend ((s sub-socket) msg)
  (declare (ignore msg))
  (not-supported s "send"))

(defmethod xhas-out ((s sub-socket)) nil)

(defmethod xsend ((s xsub-socket) msg)
  ;; As in libzmq: every subscribe goes upstream (an XPUB in verbose mode wants
  ;; them all), a cancel only when it drops the last reference.  Publishers hold
  ;; a set of topics per peer, so forwarding every cancel would lose topics this
  ;; socket still holds.
  ;; With :only-first-subscribe the first frame of a multipart message may be a
  ;; subscribe or cancel too; the frames after it are forwarded as they are (the
  ;; whole message when the subscription goes upstream, else just those frames).
  (if (or (subscription-message-p msg)
          (and (opt s :only-first-subscribe) (first-frame-subscription-p msg)))
      (let* ((f (first msg)) (topic (sub-octets f 1)))
        (cond ((if (= (aref f 0) 1)
                   (progn (sub-add (slot-value s 'subscriptions) topic) t)
                   (sub-remove (slot-value s 'subscriptions) topic))
               (dist-send s msg :only-connected nil :force t))
              ((rest msg)
               (dist-send s (rest msg)))))
      (dist-send s msg))
  t)

(defun topics-count (s)
  "ZMQ_TOPICS_COUNT: distinct topics a SUB/XSUB is subscribed to, or a PUB/XPUB's
peers are subscribed to."
  (typecase s
    (sub-socket (subs-size (slot-value s 'subscriptions)))
    (pub-socket (process-subscriptions s)
                (subs-size (pub-mtrie s)))
    (t (zerror 'invalid-argument "~A sockets have no :topics-count" (socket-type s)))))

(defmethod xhas-out ((s xsub-socket)) t)

;;; Type -> class

(defmethod socket-class-for-type (type)
  (ecase type
    (:pair 'pair-socket) (:push 'push-socket) (:pull 'pull-socket) (:stream 'stream-socket)
    (:dealer 'dealer-socket) (:req 'req-socket) (:rep 'rep-socket)
    (:router 'router-socket) (:pub 'pub-socket) (:xpub 'xpub-socket)
    (:sub 'sub-socket) (:xsub 'xsub-socket)))
