;;;; util.lisp -- octet helpers, time, and the signaler used for all waiting

(in-package #:zmtp)

(defvar *debug* nil
  "When true, errors caught in background I/O threads are printed to *ERROR-OUTPUT*.")

(defun debug-log (fmt &rest args)
  (when *debug*
    (ignore-errors
     (format *error-output* "~&;; zmtp: ~?~%" fmt args)
     (force-output *error-output*))))

;;; Octets

(deftype octet () '(unsigned-byte 8))
(deftype octets () '(simple-array (unsigned-byte 8) (*)))

(declaim (inline make-octets))
(defun make-octets (n)
  (make-array n :element-type 'octet :initial-element 0))

(defun octets (&rest bytes)
  (let ((v (make-octets (length bytes))))
    (loop for b in bytes for i from 0 do (setf (aref v i) b))
    v))

(defun ascii-octets (string)
  (let ((v (make-octets (length string))))
    (loop for c across string for i from 0
          do (let ((code (char-code c)))
               (assert (< code 128) () "Non-ASCII character in ~S" string)
               (setf (aref v i) code)))
    v))

(defun octets-ascii (v &key (start 0) (end (length v)))
  (let ((s (make-string (- end start))))
    (loop for i from start below end for j from 0
          do (setf (char s j) (code-char (aref v i))))
    s))

(defun concat-octets (&rest parts)
  (let* ((n (loop for p in parts sum (length p)))
         (v (make-octets n))
         (pos 0))
    (dolist (p parts v)
      (replace v p :start1 pos)
      (incf pos (length p)))))

(defun to-octets (x)
  "Coerce X (string, octet vector, sequence of octets, or NIL) to a fresh-or-shared simple octet vector."
  (etypecase x
    (null (make-octets 0))
    (octets x)
    (string (sb-ext:string-to-octets x :external-format :utf-8))
    (sequence (let ((v (make-octets (length x))))
                (replace v x)
                v))))

(defun octets-to-string (v)
  (sb-ext:octets-to-string v :external-format :utf-8))

(defun octets= (a b)
  (and (= (length a) (length b))
       (every #'= a b)))

(defun sub-octets (v start &optional end)
  (let* ((end (or end (length v)))
         (r (make-octets (- end start))))
    (replace r v :start2 start :end2 end)
    r))

(defun starts-with-octets (v prefix)
  (and (>= (length v) (length prefix))
       (loop for i below (length prefix) always (= (aref v i) (aref prefix i)))))

(defun u32be (v offset)
  (logior (ash (aref v offset) 24) (ash (aref v (+ offset 1)) 16)
          (ash (aref v (+ offset 2)) 8) (aref v (+ offset 3))))

(defun u64be (v offset)
  (let ((n 0))
    (dotimes (i 8 n)
      (setf n (logior (ash n 8) (aref v (+ offset i)))))))

(defun put-u16be (v offset n)
  (setf (aref v offset) (ldb (byte 8 8) n)
        (aref v (+ offset 1)) (ldb (byte 8 0) n))
  v)

(defun put-u32be (v offset n)
  (dotimes (i 4 v)
    (setf (aref v (+ offset i)) (ldb (byte 8 (* 8 (- 3 i))) n))))

(defun put-u64be (v offset n)
  (dotimes (i 8 v)
    (setf (aref v (+ offset i)) (ldb (byte 8 (* 8 (- 7 i))) n))))

(defun u64be-octets (n)
  (put-u64be (make-octets 8) 0 n))

;;; Time

(defconstant +units-per-ms+ (/ internal-time-units-per-second 1000))

(defun now-ms ()
  (floor (get-internal-real-time) +units-per-ms+))

(defun deadline-after (ms)
  "Absolute deadline in ms for a timeout of MS milliseconds; NIL means forever (MS < 0 or NIL)."
  (if (and ms (>= ms 0)) (+ (now-ms) ms) nil))

;;; Signaler: a mutex, a condition variable and a generation counter.
;;;
;;; Every socket, engine and poller owns one.  State guarded by a signaler's
;;; mutex is only inspected while holding it; anyone changing that state fires
;;; the signaler afterwards.  To avoid lock-order deadlocks, code running under
;;; one signaler's mutex never fires another directly: it defers the
;;; notification (see WITH-DEFERRED-SIGNALS) until the mutex is released.

(defstruct (signaler (:constructor make-signaler (&optional name)))
  (name nil)
  (mutex (sb-thread:make-mutex :name "zmtp signaler"))
  (cv (sb-thread:make-waitqueue))
  (generation 0 :type fixnum)
  (watchers '() :type list)
  (wakeup nil))                         ; a WAKEUP poked on every fire, or NIL

(defvar *deferred-signals* :none
  "When a list, NOTIFY collects signalers here instead of firing them.")

(defun fire-signaler (s)
  (let (watchers)
    (sb-thread:with-mutex ((signaler-mutex s))
      (setf (signaler-generation s)
            (logand (1+ (signaler-generation s)) most-positive-fixnum))
      (sb-thread:condition-broadcast (signaler-cv s))
      (setf watchers (signaler-watchers s)))
    (dolist (w watchers)
      (fire-signaler w))
    (let ((wakeup (signaler-wakeup s)))
      (when wakeup (wakeup-poke wakeup)))))

(defun notify (s)
  (when s
    (if (listp *deferred-signals*)
        (pushnew s *deferred-signals* :test #'eq)
        (fire-signaler s))))

(defmacro with-deferred-signals (&body body)
  `(let ((*deferred-signals* '()))
     (unwind-protect (progn ,@body)
       (let ((pending *deferred-signals*))
         (setf *deferred-signals* :none)
         (mapc #'fire-signaler pending)))))

(defmacro with-signaler-locked ((s) &body body)
  "Hold S's mutex for BODY; notifications raised inside are fired after release."
  `(with-deferred-signals
     (sb-thread:with-mutex ((signaler-mutex ,s))
       ,@body)))

(defun add-watcher (s watcher)
  (sb-thread:with-mutex ((signaler-mutex s))
    (push watcher (signaler-watchers s))))

(defun remove-watcher (s watcher)
  (sb-thread:with-mutex ((signaler-mutex s))
    (setf (signaler-watchers s) (delete watcher (signaler-watchers s) :test #'eq))))

(defun %condition-wait (s seconds)
  (let ((mutex (signaler-mutex s)))
    (unless (sb-thread:condition-wait (signaler-cv s) mutex :timeout seconds)
      ;; On timeout SBCL may return without the mutex held.
      (unless (sb-thread:holding-mutex-p mutex)
        (sb-thread:grab-mutex mutex)))))

(defun signaler-wait (s predicate deadline)
  "Must be called with S's mutex held.  Repeatedly evaluates PREDICATE and
returns its first non-NIL value, waiting on S between evaluations.  Returns NIL
if DEADLINE (absolute ms, or NIL for none) passes first.  Deferred
notifications are flushed (with the mutex temporarily released) before sleeping."
  (loop
    (let ((v (funcall predicate)))
      (when v (return v)))
    (if (and (listp *deferred-signals*) *deferred-signals*)
        (let ((pending *deferred-signals*)
              (mutex (signaler-mutex s)))
          (setf *deferred-signals* '())
          (sb-thread:release-mutex mutex)
          (unwind-protect (mapc #'fire-signaler pending)
            (sb-thread:grab-mutex mutex)))
        (let ((remaining (and deadline (- deadline (now-ms)))))
          (when (and remaining (<= remaining 0))
            (return nil))
          (%condition-wait s (and remaining (/ remaining 1000.0)))))))

;;; Threads

(defmacro with-ignored-errors ((label) &body body)
  `(handler-case (progn ,@body)
     (error (e)
       (debug-log "~A: ~A" ,label e)
       nil)))

(defun spawn (name fn)
  (sb-thread:make-thread fn :name name))

;;; Wakeup pipes: a file descriptor that becomes readable when a signaler fires,
;;; so that code outside Lisp's condition variables (an event loop, poll(2)) can
;;; wait for it.  The pipe holds at most one byte -- PENDING says whether it is
;;; there -- so neither end ever blocks and no fcntl(O_NONBLOCK) is needed.

(defstruct (wakeup (:constructor %make-wakeup (read-fd write-fd)))
  read-fd write-fd
  (pending nil)
  (closed nil)
  (mutex (sb-thread:make-mutex :name "zmtp wakeup")))

(defun make-wakeup ()
  (multiple-value-bind (r w) (sb-unix:unix-pipe)
    (unless r
      (zerror 'invalid-argument "pipe() failed: ~A" (sb-int:strerror w)))
    (%make-wakeup r w)))

(defparameter +wakeup-byte+ (make-array 1 :element-type '(unsigned-byte 8) :initial-element 1))

(defun wakeup-poke (w)
  "Make W's read end readable (if it is not already)."
  (sb-thread:with-mutex ((wakeup-mutex w))
    (unless (or (wakeup-pending w) (wakeup-closed w))
      (setf (wakeup-pending w) t)
      (sb-unix:unix-write (wakeup-write-fd w) +wakeup-byte+ 0 1))))

(defun wakeup-drain (w)
  "Make W's read end unreadable again."
  (sb-thread:with-mutex ((wakeup-mutex w))
    (when (and (wakeup-pending w) (not (wakeup-closed w)))
      (let ((buf (make-array 1 :element-type '(unsigned-byte 8))))
        (sb-sys:with-pinned-objects (buf)
          (sb-unix:unix-read (wakeup-read-fd w) (sb-sys:vector-sap buf) 1)))
      (setf (wakeup-pending w) nil))))

(defun wakeup-close (w)
  (sb-thread:with-mutex ((wakeup-mutex w))
    (unless (wakeup-closed w)
      (setf (wakeup-closed w) t)
      (sb-unix:unix-close (wakeup-read-fd w))
      (sb-unix:unix-close (wakeup-write-fd w)))))

;;; poll(2) over raw file descriptors

(defconstant +pollin+ 1)
(defconstant +pollout+ 4)
(defconstant +pollerr+ 8)
(defconstant +pollhup+ 16)
(defconstant +pollnval+ 32)

(defun os-poll (fds timeout-ms)
  "FDS is a list of (fd . mask) using the +POLL...+ bits.  Waits up to TIMEOUT-MS
(-1 = forever) and returns the list of revents masks, in order (all 0 on timeout
or EINTR)."
  (let* ((n (length fds))
         (buf (make-array (* 8 (max n 1)) :element-type '(unsigned-byte 8) :initial-element 0)))
    (sb-sys:with-pinned-objects (buf)
      (let ((sap (sb-sys:vector-sap buf)))
        (loop for (fd . mask) in fds for off from 0 by 8
              do (setf (sb-sys:signed-sap-ref-32 sap off) fd
                       (sb-sys:sap-ref-16 sap (+ off 4)) mask))
        (sb-alien:alien-funcall
         (sb-alien:extern-alien "poll" (function sb-alien:int sb-sys:system-area-pointer
                                                 sb-alien:unsigned-int sb-alien:int))
         sap n timeout-ms)
        (loop for i below n collect (sb-sys:sap-ref-16 sap (+ (* 8 i) 6)))))))
