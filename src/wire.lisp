;;;; wire.lisp -- ZMTP 3.x greeting, frames, commands and metadata (RFC 23/37)
;;;;
;;;; Pure functions over octet vectors.  Reading is expressed against a
;;;; "reader": a function of (N &optional INTO START) that returns exactly N
;;;; fresh octets, or with INTO fills INTO[START, START+N) and returns INTO, or
;;;; signals END-OF-FILE.  The engine wraps a socket stream in one; tests wrap
;;;; in-memory vectors.

(in-package #:zmtp)

(defconstant +greeting-size+ 64)
(defconstant +flag-more+ 1)
(defconstant +flag-long+ 2)
(defconstant +flag-command+ 4)

;;; Readers

(defconstant +read-step+ (* 64 1024))

(defun stream-reader (stream &optional on-data)
  "A reader over STREAM.  If ON-DATA is given, a read of more than +READ-STEP+
octets is done in steps of that size, calling ON-DATA (no arguments) after each,
so a caller can tell a slowly arriving large frame from a dead peer."
  (lambda (n &optional into (start 0))
    (let* ((v (or into (make-octets n)))
           (end (+ start n)))
      (flet ((fill-to (stop)
               (when (< (read-sequence v stream :start start :end stop) stop)
                 (error 'end-of-file :stream stream))
               (setf start stop)))
        (if (and on-data (> n +read-step+))
            (loop while (< start end)
                  do (fill-to (min end (+ start +read-step+)))
                     (funcall on-data))
            (fill-to end)))
      v)))

(defun vector-reader (vector)
  "Reader over an in-memory vector (used by tests)."
  (let ((pos 0)
        (vector (to-octets vector)))
    (lambda (n &optional into (start 0))
      (when (> (+ pos n) (length vector))
        (error 'end-of-file :stream nil))
      (prog1 (if into
                 (replace into vector :start1 start :end1 (+ start n) :start2 pos)
                 (sub-octets vector pos (+ pos n)))
        (incf pos n)))))

;;; Greeting

(defun make-greeting (mechanism as-server &key (major 3) (minor 1))
  (let ((g (make-octets +greeting-size+)))
    (setf (aref g 0) #xFF
          (aref g 9) #x7F
          (aref g 10) major
          (aref g 11) minor)
    (let ((name (ascii-octets mechanism)))
      (assert (<= (length name) 20))
      (replace g name :start1 12))
    (setf (aref g 32) (if as-server 1 0))
    g))

(defun parse-greeting (g)
  "Returns (values major minor mechanism-name as-server).  Signals PROTOCOL-ERROR."
  (unless (and (= (length g) +greeting-size+)
               (= (aref g 0) #xFF)
               (= (logand (aref g 9) 1) 1))
    (error 'protocol-error :message "Invalid ZMTP greeting signature"))
  (let ((major (aref g 10))
        (minor (aref g 11)))
    (when (< major 3)
      (error 'protocol-error :message (format nil "Unsupported ZMTP version ~D.~D" major minor)))
    (let ((end (or (position 0 g :start 12 :end 32) 32)))
      (values major minor (octets-ascii g :start 12 :end end) (= (aref g 32) 1)))))

;;; Frames

(defun frame-header (size more command)
  (let ((flags (logior (if more +flag-more+ 0) (if command +flag-command+ 0))))
    (if (<= size 255)
        (octets flags size)
        (let ((h (make-octets 9)))
          (setf (aref h 0) (logior flags +flag-long+))
          (put-u64be h 1 size)
          h))))

(defun encode-frame (body &key more command)
  (concat-octets (frame-header (length body) more command) body))

(defun write-frame (stream body &key more command)
  (write-sequence (frame-header (length body) more command) stream)
  (write-sequence body stream))

(defun read-frame (reader &key (max-size nil) (trust-max-size t))
  "Read one frame.  Returns (values body more-p command-p).  Unless TRUST-MAX-SIZE
is false, a frame within MAX-SIZE is allocated whole before its body arrives."
  (let* ((flags (aref (funcall reader 1) 0))
         (size (if (logtest flags +flag-long+)
                   (u64be (funcall reader 8) 0)
                   (aref (funcall reader 1) 0))))
    (unless (zerop (logand flags #xF8))
      (error 'protocol-error :message (format nil "Reserved frame flag bits set: #x~2,'0X" flags)))
    (when (and (logtest flags +flag-command+) (logtest flags +flag-more+))
      (error 'protocol-error :message "Command frame with MORE flag"))
    (when (and max-size (> size max-size))
      (error 'protocol-error :message (format nil "Frame of ~D octets exceeds maximum ~D" size max-size)))
    (when (> size array-dimension-limit)
      (error 'protocol-error :message "Frame too large"))
    ;; Within an explicit MAX-SIZE (:maxmsgsize), the peer may make us allocate the
    ;; declared size, so read it in one piece without joining chunks.
    (values (if (and max-size trust-max-size (<= size max-size))
                (if (zerop size) (make-octets 0) (funcall reader size))
                (read-frame-body reader size))
            (logtest flags +flag-more+)
            (logtest flags +flag-command+))))

(defconstant +frame-initial-buffer+ (* 64 1024)
  "Octets allocated for a frame before any of its body has arrived.")
(defconstant +frame-growth+ 4)

(defun read-frame-body (reader size)
  "Read SIZE octets.  A large frame goes into a buffer of +FRAME-INITIAL-BUFFER+
octets that grows fourfold (up to SIZE) each time it fills, so memory grows with
the data that actually arrives, not with the size a peer declares: a header
claiming a terabyte costs 64 KiB until the bytes come, and never more than four
times what has arrived.  (Growing copies under a third of the frame; READ-FRAME
skips it for frames within :maxmsgsize.)"
  (cond ((zerop size) (make-octets 0))
        ((<= size +frame-initial-buffer+) (funcall reader size))
        (t (let ((body (make-octets +frame-initial-buffer+))
                 (pos 0))
             (loop
               (funcall reader (- (length body) pos) body pos)
               (setf pos (length body))
               (when (= pos size)
                 (return body))
               (let ((bigger (make-octets (min size (* +frame-growth+ pos)))))
                 (replace bigger body)
                 (setf body bigger)))))))

;;; Commands

(defun make-command (name &rest data-parts)
  (let ((n (ascii-octets name)))
    (assert (<= 1 (length n) 255))
    (apply #'concat-octets (octets (length n)) n data-parts)))

(defun parse-command (body)
  "Returns (values name data)."
  (when (zerop (length body))
    (error 'protocol-error :message "Empty command"))
  (let ((n (aref body 0)))
    (when (or (zerop n) (> (1+ n) (length body)))
      (error 'protocol-error :message "Malformed command name"))
    (values (octets-ascii body :start 1 :end (1+ n))
            (sub-octets body (1+ n)))))

(defun command-name-p (body name)
  (and (> (length body) (length name))
       (= (aref body 0) (length name))
       (string= name (octets-ascii body :start 1 :end (1+ (length name))))))

;;; Metadata (properties)

(defun encode-metadata (properties)
  "PROPERTIES is an alist of (name . value); values are strings or octets."
  (apply #'concat-octets
         (loop for (name . value) in properties
               for n = (ascii-octets name)
               for v = (to-octets value)
               collect (octets (length n))
               collect n
               collect (put-u32be (make-octets 4) 0 (length v))
               collect v)))

(defun decode-metadata (data &key (start 0))
  "Returns an alist of (name-string . value-octets).  Signals PROTOCOL-ERROR on malformed input."
  (let ((pos start) (props '()) (len (length data)))
    (loop while (< pos len)
          do (let ((nlen (aref data pos)))
               (when (or (zerop nlen) (> (+ pos 1 nlen 4) len))
                 (error 'protocol-error :message "Malformed metadata"))
               (let* ((name (octets-ascii data :start (1+ pos) :end (+ pos 1 nlen)))
                      (vpos (+ pos 1 nlen))
                      (vlen (u32be data vpos)))
                 (when (> (+ vpos 4 vlen) len)
                   (error 'protocol-error :message "Malformed metadata value"))
                 (push (cons name (sub-octets data (+ vpos 4) (+ vpos 4 vlen))) props)
                 (setf pos (+ vpos 4 vlen)))))
    (nreverse props)))

(defun metadata-get (props name)
  (cdr (assoc name props :test #'string-equal)))

;;; Socket types

(defparameter +socket-type-names+
  '((:pair . "PAIR") (:pub . "PUB") (:sub . "SUB") (:req . "REQ") (:rep . "REP")
    (:dealer . "DEALER") (:router . "ROUTER") (:pull . "PULL") (:push . "PUSH")
    (:xpub . "XPUB") (:xsub . "XSUB")))

(defparameter +compatible-peers+
  '((:pair :pair) (:pub :sub :xsub) (:xpub :sub :xsub) (:sub :pub :xpub) (:xsub :pub :xpub)
    (:req :rep :router) (:rep :req :dealer) (:dealer :rep :dealer :router)
    (:router :req :dealer :router) (:push :pull) (:pull :push)))

(defun socket-type-name (type)
  (or (cdr (assoc type +socket-type-names+))
      (error 'invalid-argument :message (format nil "Unknown socket type ~S" type))))

(defun socket-type-from-name (name)
  (car (rassoc name +socket-type-names+ :test #'string-equal)))

(defun compatible-socket-types-p (ours theirs)
  (member theirs (cdr (assoc ours +compatible-peers+))))
