;;;; queue.lisp -- bounded message queues and pipes
;;;;
;;;; A message is a list of frames (octet vectors); queues hold whole messages,
;;;; so multipart delivery is atomic.  Each queue knows which signaler to fire
;;;; when an item arrives (its reader) and when space frees up (its writer).

(in-package #:zmtp)

(defstruct (mqueue (:constructor make-mqueue (&key (hwm 1000) reader-signal writer-signal conflate)))
  (mutex (make-mutex "zmtp queue"))
  (head '() :type list)
  (tail '() :type list)
  (count 0 :type fixnum)
  (hwm 1000 :type fixnum)
  (conflate nil)           ; keep only the newest message (ZMQ_CONFLATE)
  (reader-signal nil)
  (writer-signal nil)
  ;; NIL, or a function called (outside the mutex, before the reader is notified)
  ;; each time the queue goes from empty to non-empty.  Read and set under MUTEX.
  (arrival-hook nil))

(defun mqueue-full-p (q)
  (let ((hwm (mqueue-hwm q)))
    (and (plusp hwm) (not (mqueue-conflate q)) (>= (mqueue-count q) hwm))))

(defun mqueue-empty-p (q)
  (zerop (mqueue-count q)))

(defun mqueue-push (q item &key force)
  "Append ITEM unless the queue is at its high-water mark (FORCE ignores it).
A conflating queue instead replaces whatever it holds.  Returns T if queued.

The reader is only notified when the queue goes from empty to non-empty: a
reader never sleeps while the queue has items, and every reader re-checks the
queue under its own signaler's mutex before it sleeps, so the wakeup for the
first item covers the ones that follow it.  The arrival hook, if any, is
called on that same transition."
  (let ((pushed nil) (wake nil) (hook nil))
    (with-mutex ((mqueue-mutex q))
      (cond ((mqueue-conflate q)
             (let ((cell (list item)))
               (setf wake (null (mqueue-head q))
                     (mqueue-head q) cell
                     (mqueue-tail q) cell
                     (mqueue-count q) 1
                     pushed t)))
            ((or force (not (mqueue-full-p q)))
             (let ((cell (list item)))
               (if (mqueue-head q)
                   (setf (cdr (mqueue-tail q)) cell)
                   (setf (mqueue-head q) cell
                         wake t))
               (setf (mqueue-tail q) cell)
               (incf (mqueue-count q))
               (setf pushed t))))
      (when wake
        (setf hook (mqueue-arrival-hook q))))
    (when wake
      (when hook (funcall hook))
      (notify (mqueue-reader-signal q)))
    pushed))

(defun mqueue-push-front (q item)
  "Put ITEM ahead of everything queued, ignoring the high-water mark (a conflating
queue just holds ITEM).  Returns T."
  (if (mqueue-conflate q)
      (mqueue-push q item)
      (let ((wake nil) (hook nil))
        (with-mutex ((mqueue-mutex q))
          (setf wake (null (mqueue-head q))
                hook (and wake (mqueue-arrival-hook q)))
          (push item (mqueue-head q))
          (unless (mqueue-tail q)
            (setf (mqueue-tail q) (mqueue-head q)))
          (incf (mqueue-count q)))
        (when wake
          (when hook (funcall hook))
          (notify (mqueue-reader-signal q)))
        t)))

(defun mqueue-pop (q)
  "Returns (values item t) or (values nil nil) if empty."
  (let (item found wake-writer)
    (with-mutex ((mqueue-mutex q))
      (when (mqueue-head q)
        (let ((was-full (mqueue-full-p q)))
          (setf item (pop (mqueue-head q))
                found t)
          (decf (mqueue-count q))
          (when (null (mqueue-head q))
            (setf (mqueue-tail q) nil))
          (setf wake-writer (or was-full (zerop (mqueue-count q)))))))
    (when wake-writer
      (notify (mqueue-writer-signal q)))
    (values item found)))

(defun mqueue-peek (q)
  (with-mutex ((mqueue-mutex q))
    (values (car (mqueue-head q)) (and (mqueue-head q) t))))

(defun mqueue-watch (q hook)
  "Make HOOK (or NIL for none) Q's arrival hook.  If HOOK is given and Q already
holds messages, call it once now (outside the mutex), so no arrival is missed."
  (let ((call nil))
    (with-mutex ((mqueue-mutex q))
      (setf (mqueue-arrival-hook q) hook
            call (and hook (mqueue-head q) t)))
    (when call (funcall hook))))

(defun mqueue-clear (q)
  (with-mutex ((mqueue-mutex q))
    (setf (mqueue-head q) nil (mqueue-tail q) nil (mqueue-count q) 0))
  (notify (mqueue-writer-signal q)))

;;; Pipes
;;;
;;; A pipe is the socket's view of one peer: IN carries messages from the
;;; peer, OUT carries messages to it.  For TCP/IPC the other end is an engine;
;;; for inproc it is the peer socket's own pipe with the two queues crossed.

(defstruct pipe
  (in nil)
  (out nil)
  (routing-id nil)
  (peer-metadata nil)
  (connected nil)          ; peer handshake complete (or inproc)
  (terminated nil)         ; no more traffic; removed once IN drains
  (owner nil)              ; session / engine / inproc peer pipe, for teardown
  (subscriptions nil)      ; PUB/XPUB: SUBS trie of topics requested by this peer, or NIL
  (in-flight 0 :type fixnum) ; messages popped by an engine writer but not yet flushed
  (immediate nil)          ; ZMQ_IMMEDIATE: only writable while connected
  (match-mark 0 :type fixnum) ; PUB: last send that queued to this pipe, to queue once per send
  (endpoint nil)
  (connect-routing-id nil)  ; ROUTER/STREAM: the id given by :connect-routing-id, kept across reconnects
  ;; A session's pipe terminated by a ROUTER handover: the session's next
  ;; connection gets it back, emptied, as libzmq gives it a fresh pipe.
  (revivable nil))

(defun pipe-writable-p (pipe)
  (and (not (pipe-terminated pipe))
       (or (pipe-connected pipe) (not (pipe-immediate pipe)))
       (not (mqueue-full-p (pipe-out pipe)))))

(defun pipe-readable-p (pipe)
  (not (mqueue-empty-p (pipe-in pipe))))

(defun pipe-dead-p (pipe)
  (and (pipe-terminated pipe) (mqueue-empty-p (pipe-in pipe))))
