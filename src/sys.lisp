;;;; sys.lisp -- the operating system and threads, portably
;;;;
;;;; Everything zmtp needs from the OS goes through here: BSD sockets, poll(2),
;;;; pipes, name lookup and errno, called through CFFI; buffered binary streams on
;;;; file descriptors (each Lisp's own); and threads, locks and condition variables
;;;; (bordeaux-threads).  The rest of the library uses only these functions, so
;;;; porting to another Lisp or OS means changing this file alone.
;;;;
;;;; Constants and struct layouts differ between operating systems; Linux, macOS
;;;; and FreeBSD are covered.

(in-package #:zmtp)

;;; Threads

(defun make-mutex (&optional (name "zmtp")) (bt2:make-lock :name name))

(defmacro with-mutex ((mutex) &body body)
  `(bt2:with-lock-held (,mutex) ,@body))

;;; On ECL, threads are ECL processes made directly: bordeaux-threads' wrapper
;;; hands each new thread over through a lock, and on ECL that handover now and
;;; then fails (the new thread finds the lock "already owned" by itself and dies).

(defun spawn (name fn)
  #+ecl (mp:process-run-function name fn)
  #-ecl (bt2:make-thread fn :name name))

(defun current-thread ()
  #+ecl mp:*current-process*
  #-ecl (bt2:current-thread))

(defun thread-name (thread)
  "THREAD's name; THREAD may come from SPAWN or from BT2:MAKE-THREAD."
  #+ecl (if (typep thread 'mp:process)
            (string (mp:process-name thread))
            (bt2:thread-name thread))
  #-ecl (bt2:thread-name thread))

(defun ensure-lock-held (lock)
  "Take LOCK if the calling thread does not hold it.  A timed condition wait is
meant to return holding its lock; this guards against one that does not (once
seen on ECL, under load), which would otherwise surface later as an error about
releasing a lock this thread does not own."
  #+ecl (unless (mp:holding-lock-p (bt2::lock-native-lock lock)) (bt2:acquire-lock lock))
  #+sbcl (unless (sb-thread:holding-mutex-p (bt2::lock-native-lock lock)) (bt2:acquire-lock lock))
  #-(or ecl sbcl) lock)

(defun thread-alive-p (thread)
  "Whether THREAD is still running; THREAD may come from SPAWN or BT2:MAKE-THREAD."
  #+ecl (if (typep thread 'mp:process)
            (mp:process-active-p thread)
            (bt2:thread-alive-p thread))
  #-ecl (bt2:thread-alive-p thread))

(defun join-thread-within (thread seconds)
  "Wait up to SECONDS for THREAD to finish.  Returns T if it did."
  (let ((deadline (+ (get-internal-real-time)
                     (round (* seconds internal-time-units-per-second)))))
    (loop
      ;; Not BT2:JOIN-THREAD: on CCL it can block on a thread that has already
      ;; ended, and nothing here needs a thread's result.
      (unless (thread-alive-p thread)
        (return t))
      (when (>= (get-internal-real-time) deadline)
        (return nil))
      (sleep 0.005))))

;;; A hash table several threads may use at once (CCL's are thread-safe by default).
(defun make-synchronized-hash-table (&rest args)
  #+(or sbcl ecl) (apply #'make-hash-table :synchronized t args)
  #-(or sbcl ecl) (apply #'make-hash-table args))

;;; errno

(defun errno ()
  "The calling thread's errno, as left by the last failed system call."
  #+sbcl (sb-alien:get-errno)
  #-sbcl (cffi:mem-ref (cffi:foreign-funcall #+(or darwin freebsd) "__error"
                                             #-(or darwin freebsd) "__errno_location"
                                             :pointer)
                       :int))

(defun strerror (errno)
  (or (ignore-errors (cffi:foreign-funcall "strerror" :int errno :string))
      (format nil "error ~D" errno)))

(define-condition os-error (error)
  ((call :initarg :call :reader os-error-call)
   (errno :initarg :errno :reader os-error-%errno))
  (:report (lambda (c s)
             (format s "~A: ~A" (os-error-call c) (strerror (os-error-%errno c))))))

(defun os-error-errno (c)
  "The errno of the condition C if it is an OS-ERROR, else NIL."
  (and (typep c (quote os-error)) (os-error-%errno c)))

(defun os-fail (call &optional (errno (errno)))
  (error 'os-error :call call :errno errno))

;;; Constants

(defconstant +af-unspec+ 0)
(defconstant +af-unix+ 1)
(defconstant +af-inet+ 2)
(defparameter +af-inet6+ #+linux 10 #+darwin 30 #+freebsd 28 #-(or linux darwin freebsd) nil)
(defconstant +sock-stream+ 1)
(defconstant +ipproto-ip+ 0)
(defconstant +ipproto-tcp+ 6)
(defconstant +ipproto-ipv6+ 41)
(defconstant +tcp-nodelay+ 1)
(defparameter +ipv6-v6only+ #+linux 26 #+(or darwin freebsd) 27 #-(or linux darwin freebsd) nil)
(defconstant +shut-rdwr+ 2)
(defconstant +f-getfd+ 1)
(defconstant +f-setfd+ 2)
(defconstant +fd-cloexec+ 1)
(defconstant +f-getfl+ 3)
(defconstant +f-setfl+ 4)
(defparameter +o-nonblock+ #+linux #o4000 #+(or darwin freebsd) 4 #-(or linux darwin freebsd) nil)

(defparameter +sol-socket+ #+linux 1 #+(or darwin freebsd) #xffff #-(or linux darwin freebsd) nil)
(defparameter +so-reuseaddr+ #+linux 2 #+(or darwin freebsd) 4 #-(or linux darwin freebsd) nil)
(defparameter +so-keepalive+ #+linux 9 #+(or darwin freebsd) 8 #-(or linux darwin freebsd) nil)
(defparameter +so-error+ #+linux 4 #+(or darwin freebsd) #x1007 #-(or linux darwin freebsd) nil)
(defparameter +so-type+ #+linux 3 #+(or darwin freebsd) #x1008 #-(or linux darwin freebsd) nil)
(defparameter +so-acceptconn+ #+linux 30 #+(or darwin freebsd) 2 #-(or linux darwin freebsd) nil)
(defparameter +so-nosigpipe+ #+darwin #x1022 #+freebsd #x0800 #-(or darwin freebsd) nil
  "Keeps writes to a closed socket from raising SIGPIPE (Linux has no such option).")

(defconstant +enoent+ 2)
(defconstant +eintr+ 4)
(defconstant +enomem+ 12)
(defconstant +enfile+ 23)
(defconstant +emfile+ 24)
(defparameter +enobufs+ #+linux 105 #+(or darwin freebsd) 55 #-(or linux darwin freebsd) nil)
(defconstant +einval+ 22)
(defparameter +eagain+ #+linux 11 #+(or darwin freebsd) 35 #-(or linux darwin freebsd) nil)
(defparameter +einprogress+ #+linux 115 #+(or darwin freebsd) 36 #-(or linux darwin freebsd) nil)
(defparameter +eaddrinuse+ #+linux 98 #+(or darwin freebsd) 48 #-(or linux darwin freebsd) nil)
(defparameter +econnrefused+ #+linux 111 #+(or darwin freebsd) 61 #-(or linux darwin freebsd) nil)

;;; Files

(defun sys-unlink (path)
  "unlink(2) the file named by the string PATH, taken as is (no pathname parsing;
relative to the process's working directory).  Returns NIL if it is gone (or was
never there), else the errno."
  (if (zerop (cffi:foreign-funcall "unlink" :string path :int))
      nil
      (let ((e (errno)))
        (if (= e +enoent+) nil e))))

;;; Plain file descriptors

(defun sys-close (fd)
  "close(2).  Returns NIL, or the errno if it failed."
  (if (zerop (cffi:foreign-funcall "close" :int fd :int))
      nil
      (errno)))

(defun close-on-failure (fds fn)
  "Call FN; if it fails, close the descriptors FDS before passing the error on."
  (let ((ok nil))
    (unwind-protect (multiple-value-prog1 (funcall fn) (setf ok t))
      (unless ok (dolist (fd fds) (sys-close fd))))))

(defun sys-pipe ()
  "pipe(2): (values read-fd write-fd), both close-on-exec."
  (cffi:with-foreign-object (fds :int 2)
    (unless (zerop (cffi:foreign-funcall "pipe" :pointer fds :int))
      (os-fail "pipe"))
    (let ((r (cffi:mem-aref fds :int 0)) (w (cffi:mem-aref fds :int 1)))
      (close-on-failure (list r w) (lambda () (set-fd-cloexec r) (set-fd-cloexec w)))
      (values r w))))

(defun sys-dup (fd)
  "dup(2); the new descriptor is close-on-exec."
  (let ((new (cffi:foreign-funcall "dup" :int fd :int)))
    (when (minusp new) (os-fail "dup"))
    (close-on-failure (list new) (lambda () (set-fd-cloexec new)))
    new))

;;; On CCL, CFFI:WITH-POINTER-TO-VECTOR-DATA pins the vector by turning the
;;; garbage collector off (CCL::WITHOUT-GCING) for every thread until it returns,
;;; so a read or write that blocks there would stop GC in the whole process.  CCL
;;; therefore reads and writes through foreign memory and copies, pinning only
;;; around the (non-blocking) copy.  SBCL pins without stopping the GC, and ECL's
;;; GC does not move vectors, so they use the vector in place.

(defun copy-octets-to-foreign (vector start end pointer)
  (cffi:with-pointer-to-vector-data (p vector)
    (cffi:foreign-funcall "memcpy" :pointer pointer :pointer (cffi:inc-pointer p start)
                          :size (- end start) :pointer)))

(defun copy-foreign-to-octets (pointer vector start count)
  (cffi:with-pointer-to-vector-data (p vector)
    (cffi:foreign-funcall "memcpy" :pointer (cffi:inc-pointer p start) :pointer pointer
                          :size count :pointer)))

(defmacro with-io-pointer ((pointer vector start end direction) &body body)
  "Run BODY, which may block, with POINTER at the octets of VECTOR between START
and END.  DIRECTION :in copies what BODY stored there back into VECTOR (BODY
returns the count stored, or NIL); :out fills the memory from VECTOR first."
  #-ccl (declare (ignore direction))
  #-ccl (let ((p (gensym)))
          `(cffi:with-pointer-to-vector-data (,p ,vector)
             (let ((,pointer (cffi:inc-pointer ,p ,start)))
               ,@body)))
  #+ccl (let ((v (gensym)) (s (gensym)) (e (gensym)) (r (gensym)))
          `(let* ((,v ,vector) (,s ,start) (,e ,end)
                  (,pointer (cffi:foreign-alloc :uint8 :count (max 1 (- ,e ,s)))))
             (unwind-protect
                  (progn
                    ,@(when (eq direction :out)
                        `((copy-octets-to-foreign ,v ,s ,e ,pointer)))
                    (let ((,r (progn ,@body)))
                      ,@(when (eq direction :in)
                          `((when (and ,r (plusp ,r))
                              (copy-foreign-to-octets ,pointer ,v ,s ,r))))
                      ,r))
               (cffi:foreign-free ,pointer)))))

(defun sys-read (fd buffer &key (start 0) (end (length buffer)))
  "read(2) into BUFFER (a simple octet vector) between START and END.  Returns the
count (0 at end of file), or NIL if FD is non-blocking and nothing is there.
Retries when interrupted."
  (with-io-pointer (p buffer start end :in)
    (loop
      (let ((n (cffi:foreign-funcall "read" :int fd :pointer p :size (- end start) :long)))
        (cond ((>= n 0) (return n))
              (t (let ((e (errno)))
                   (cond ((= e +eintr+))
                         ((eql e +eagain+) (return nil))
                         (t (os-fail "read" e))))))))))

(defun sys-write (fd buffer &key (start 0) (end (length buffer)))
  "write(2) from BUFFER between START and END.  Returns the count written, or NIL if
FD is non-blocking and cannot take more now.  Retries when interrupted."
  (with-io-pointer (p buffer start end :out)
    (loop
      (let ((n (cffi:foreign-funcall "write" :int fd :pointer p :size (- end start) :long)))
        (cond ((>= n 0) (return n))
              (t (let ((e (errno)))
                   (cond ((= e +eintr+))
                         ((eql e +eagain+) (return nil))
                         (t (os-fail "write" e))))))))))

#+ecl (ffi:clines "#include <fcntl.h>")

(defun fcntl-set (fd command value)
  "fcntl(FD, COMMAND, VALUE) for a COMMAND taking an int.  fcntl is variadic, and
on some ABIs (Apple arm64) a variadic argument is passed differently from a fixed
one; CCL and ECL's foreign calls get this wrong there, so each Lisp gets a call
that is known to work (CCL's #_ knows fcntl's prototype)."
  #+ccl (#_fcntl fd command :int value)
  #+ecl (ffi:c-inline (fd command value) (:int :int :int) :int "fcntl(#0, #1, #2)" :one-liner t)
  #-(or ccl ecl) (cffi:foreign-funcall-varargs "fcntl" (:int fd :int command) :int value :int))

(defun fcntl-setfl (fd flags)
  "fcntl(FD, F_SETFL, FLAGS)."
  #+ccl (ccl::fd-set-flags fd flags)
  #-ccl (fcntl-set fd +f-setfl+ flags))

(defun set-fd-cloexec (fd)
  "Mark FD close-on-exec, so programs this process runs do not inherit it."
  (let ((flags (cffi:foreign-funcall "fcntl" :int fd :int +f-getfd+ :int)))
    (when (minusp flags) (os-fail "fcntl"))
    (unless (logtest flags +fd-cloexec+)
      (when (minusp (fcntl-set fd +f-setfd+ (logior flags +fd-cloexec+)))
        (os-fail "fcntl")))))

(defun set-fd-nonblocking (fd on)
  (let ((flags (cffi:foreign-funcall "fcntl" :int fd :int +f-getfl+ :int)))
    (when (minusp flags) (os-fail "fcntl"))
    (when (minusp (fcntl-setfl fd (if on (logior flags +o-nonblock+) (logandc2 flags +o-nonblock+))))
      (os-fail "fcntl"))))

;;; Buffered binary streams on a file descriptor, each Lisp's own.  Closing the
;;; stream closes the descriptor.

(defun make-fd-input-stream (fd)
  #+sbcl (sb-sys:make-fd-stream fd :input t :element-type '(unsigned-byte 8)
                                   :buffering :full :name "zmtp in")
  #+ccl (ccl::make-fd-stream fd :direction :input :element-type '(unsigned-byte 8)
                                :sharing :lock)
  #+ecl (ext:make-stream-from-fd fd :input :element-type '(unsigned-byte 8) :buffering :full)
  #-(or sbcl ccl ecl) (error "No fd streams for this Lisp"))

(defun make-fd-output-stream (fd)
  #+sbcl (sb-sys:make-fd-stream fd :output t :element-type '(unsigned-byte 8)
                                   :buffering :full :name "zmtp out")
  #+ccl (ccl::make-fd-stream fd :direction :output :element-type '(unsigned-byte 8)
                                :sharing :lock)
  #+ecl (ext:make-stream-from-fd fd :output :element-type '(unsigned-byte 8) :buffering :full)
  #-(or sbcl ccl ecl) (error "No fd streams for this Lisp"))

;;; poll(2)

(defconstant +pollin+ 1)
(defconstant +pollout+ 4)
(defconstant +pollerr+ 8)
(defconstant +pollhup+ 16)
(defconstant +pollnval+ 32)

(defun os-poll (fds timeout-ms)
  "FDS is a list of (fd . mask) using the +POLL...+ bits.  Waits up to TIMEOUT-MS
(-1 = forever) and returns the list of revents masks, in order (all 0 on timeout).
A wait interrupted by a signal (EINTR; Lisps stop threads with signals for GC) is
resumed for the time that remains."
  (let ((n (length fds))
        (deadline (and (>= timeout-ms 0)
                       (+ (get-internal-real-time)
                          (ceiling (* timeout-ms internal-time-units-per-second) 1000)))))
    (cffi:with-foreign-object (buf :uint8 (* 8 (max n 1)))
      ;; struct pollfd { int fd; short events; short revents; }
      (loop
        (loop for (fd . mask) in fds for off from 0 by 8
              do (setf (cffi:mem-ref buf :int off) fd
                       (cffi:mem-ref buf :short (+ off 4)) mask
                       (cffi:mem-ref buf :short (+ off 6)) 0))
        (let* ((wait (if deadline
                         (max 0 (ceiling (* 1000 (- deadline (get-internal-real-time)))
                                         internal-time-units-per-second))
                         -1))
               (result (cffi:foreign-funcall "poll" :pointer buf
                                            ;; nfds_t
                                            #+linux :unsigned-long #-linux :unsigned-int n
                                            :int wait :int)))
          (cond ((>= result 0)
                 (return (loop for i below n
                               collect (cffi:mem-ref buf :unsigned-short (+ (* 8 i) 6)))))
                ((or (/= (errno) +eintr+) (eql wait 0))
                 (return (make-list n :initial-element 0)))))))))

(defun wait-fd (fd direction seconds)
  "Wait up to SECONDS for FD to be ready for DIRECTION (:input or :output).
Returns true if it is (or has an error or hung up)."
  (plusp (first (os-poll (list (cons fd (if (eq direction :input) +pollin+ +pollout+)))
                         (round (* 1000 seconds))))))

;;; Byte order and socket addresses

(defun put-host-order (v offset n size)
  "Store the SIZE-octet integer N at OFFSET in the machine's own byte order."
  (dotimes (i size v)
    (setf (aref v (+ offset #+big-endian (- size 1 i) #-big-endian i))
          (ldb (byte 8 (* 8 i)) n))))

(defun get-host-order (v offset size)
  "The SIZE-octet unsigned integer at OFFSET in V, in the machine's own byte order."
  (let ((n 0))
    (dotimes (i size n)
      (setf n (logior n (ash (aref v (+ offset #+big-endian (- size 1 i) #-big-endian i))
                             (* 8 i)))))))

(defun make-sockaddr (address port &optional (scope-id 0))
  "A struct sockaddr_in or sockaddr_in6, as octets, for ADDRESS (4 or 16 octets) and PORT."
  (let* ((v6 (= (length address) 16))
         (size (if v6 28 16))
         (family (if v6 +af-inet6+ +af-inet+))
         (sa (make-array size :element-type '(unsigned-byte 8) :initial-element 0)))
    ;; BSDs start with a length octet and a one-octet family; Linux has a two-octet family.
    #+(or darwin freebsd) (setf (aref sa 0) size (aref sa 1) family)
    #-(or darwin freebsd) (put-host-order sa 0 family 2)
    (setf (aref sa 2) (ldb (byte 8 8) port) (aref sa 3) (ldb (byte 8 0) port))
    (if v6
        (progn (replace sa address :start1 8)
               (put-host-order sa 24 scope-id 4))
        (replace sa address :start1 4))
    sa))

(defconstant +sun-path-size+ #+linux 108 #-linux 104)

(defun make-sockaddr-un (path)
  "A struct sockaddr_un, as octets, for the file PATH."
  (let* ((bytes (babel:string-to-octets path :encoding :utf-8))
         (sa (make-array (+ 2 +sun-path-size+) :element-type '(unsigned-byte 8) :initial-element 0)))
    (unless (< (length bytes) +sun-path-size+)
      (error 'os-error :call (format nil "ipc path ~S is too long" path) :errno +einval+))
    #+(or darwin freebsd) (setf (aref sa 0) (length sa) (aref sa 1) +af-unix+)
    #-(or darwin freebsd) (put-host-order sa 0 +af-unix+ 2)
    (replace sa bytes :start1 2)
    sa))

(defun sockaddr-family (sa)
  #+(or darwin freebsd) (aref sa 1)
  #-(or darwin freebsd) (get-host-order sa 0 2))

(defun parse-sockaddr (sa)
  "(values address-vector port scope-id) of a sockaddr_in/in6, or NIL for others."
  (let ((family (sockaddr-family sa))
        (port (logior (ash (aref sa 2) 8) (aref sa 3))))
    (cond ((eql family +af-inet+)
           (values (subseq sa 4 8) port 0))
          ((eql family +af-inet6+)
           (values (subseq sa 8 24) port (get-host-order sa 24 4))))))

(defun sockaddr-un-path (sa)
  "The path of a sockaddr_un, or NIL if it has none."
  (let ((end (or (position 0 sa :start 2) (length sa))))
    (and (> end 2) (babel:octets-to-string sa :start 2 :end end :encoding :utf-8))))

(defmacro with-sockaddr-call ((fn fd sockaddr) &body on-failure)
  "Call FN(fd, sockaddr, len); evaluate ON-FAILURE (with ERRNO bound) if it fails."
  (let ((sa (gensym)) (p (gensym)) (failed (gensym)))
    `(let* ((,sa ,sockaddr)
            ;; A connect may block (see WITH-IO-POINTER).  NIL, or the errno.
            (,failed (with-io-pointer (,p ,sa 0 (length ,sa) :out)
                       (if (zerop (cffi:foreign-funcall ,fn :int ,fd :pointer ,p
                                                        :unsigned-int (length ,sa) :int))
                           nil
                           (errno)))))
       (if (null ,failed)
           t
           (let ((errno ,failed))
             (declare (ignorable errno))
             ,@on-failure)))))

(defmacro sockname-octets (fn fd)
  "getsockname(2) or getpeername(2) (FN, a literal name) of FD as raw sockaddr
octets, or NIL."
  (let ((buf (gensym)) (len (gensym)) (p (gensym)))
    `(let ((,buf (make-array 128 :element-type '(unsigned-byte 8) :initial-element 0)))
       (cffi:with-foreign-object (,len :unsigned-int)
         (setf (cffi:mem-ref ,len :unsigned-int) 128)
         (and (zerop (cffi:with-pointer-to-vector-data (,p ,buf)
                       (cffi:foreign-funcall ,fn :int ,fd :pointer ,p :pointer ,len :int)))
              (subseq ,buf 0 (min 128 (cffi:mem-ref ,len :unsigned-int))))))))

(defun local-sockaddr (fd) (sockname-octets "getsockname" fd))
(defun peer-sockaddr (fd) (sockname-octets "getpeername" fd))

;;; IP address text

(defun parse-ipv6 (host)
  "HOST as a 16-element address vector if it is an IPv6 literal (no scope id), else NIL."
  (and (find #\: host)
       (every (lambda (c) (or (digit-char-p c 16) (find c ":."))) host)
       (let ((v (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0)))
         (and (= 1 (cffi:with-pointer-to-vector-data (p v)
                     (cffi:foreign-funcall "inet_pton" :int +af-inet6+ :string host
                                           :pointer p :int)))
              v))))

(defun unparse-ipv6 (address)
  "The text form of a 16-octet IPv6 address, e.g. \"::1\"."
  (let ((v (coerce address '(simple-array (unsigned-byte 8) (*)))))
    (cffi:with-foreign-pointer-as-string (out 64)
      (cffi:with-pointer-to-vector-data (p v)
        (cffi:foreign-funcall "inet_ntop" :int +af-inet6+ :pointer p :pointer out
                              :unsigned-int 64 :pointer)))))

;;; Name lookup: getaddrinfo(3)

(cffi:defcstruct addrinfo
  (flags :int) (family :int) (socktype :int) (protocol :int)
  (addrlen :unsigned-int)
  #+linux (addr :pointer) #+linux (canonname :pointer)
  #-linux (canonname :pointer) #-linux (addr :pointer)
  (next :pointer))

(defun lookup-host (host)
  "Resolve the name HOST.  Returns (values ipv4-addresses ipv6-addresses), either
possibly empty, each address a vector of 4 or 16 octets."
  (cffi:with-foreign-objects ((hints '(:struct addrinfo)) (result :pointer))
    (dotimes (i (cffi:foreign-type-size '(:struct addrinfo)))
      (setf (cffi:mem-aref hints :uint8 i) 0))
    (setf (cffi:foreign-slot-value hints '(:struct addrinfo) 'family) +af-unspec+
          (cffi:foreign-slot-value hints '(:struct addrinfo) 'socktype) +sock-stream+)
    (unless (zerop (cffi:foreign-funcall "getaddrinfo" :string host :pointer (cffi:null-pointer)
                                         :pointer hints :pointer result :int))
      (return-from lookup-host (values nil nil)))
    (let ((head (cffi:mem-ref result :pointer)) (v4 '()) (v6 '()))
      (unwind-protect
           (loop for ai = head then (cffi:foreign-slot-value ai '(:struct addrinfo) 'next)
                 until (cffi:null-pointer-p ai)
                 do (let* ((len (cffi:foreign-slot-value ai '(:struct addrinfo) 'addrlen))
                           (sap (cffi:foreign-slot-value ai '(:struct addrinfo) 'addr))
                           (sa (make-array len :element-type '(unsigned-byte 8))))
                      (dotimes (i len) (setf (aref sa i) (cffi:mem-aref sap :uint8 i)))
                      (let ((address (parse-sockaddr sa)))
                        (when address
                          (if (= (length address) 4)
                              (pushnew address v4 :test #'equalp)
                              (pushnew address v6 :test #'equalp))))))
        (cffi:foreign-funcall "freeaddrinfo" :pointer head :void))
      (values (nreverse v4) (nreverse v6)))))

(defun call-until-stopped (fn stopped-p &key (name "zmtp helper") (interval 0.1))
  "Call FN on a thread of its own, checking STOPPED-P every INTERVAL seconds while it
runs.  Returns (values list-of-FN's-values T) when FN returns, signalling here any
error FN signals; or (values NIL NIL) once STOPPED-P returns true.  In that case
FN's thread is left to finish by itself, and what it returns is dropped.  The
thread holds no descriptors of ours, so a call the OS cannot interrupt, such as
getaddrinfo(3), costs nothing more than the thread while it lasts."
  (let ((lock (make-mutex "zmtp helper"))
        (cv (bt2:make-condition-variable))
        (outcome nil))                  ; (:values . list) or (:error . condition)
    (spawn name (lambda ()
                  (let ((o (handler-case (cons :values (multiple-value-list (funcall fn)))
                             (serious-condition (c) (cons :error c)))))
                    (with-mutex (lock)
                      (setf outcome o)
                      (bt2:condition-notify cv)))))
    (let ((o (with-mutex (lock)
               (loop
                 (when outcome (return outcome))
                 (when (funcall stopped-p) (return nil))
                 (bt2:condition-wait cv lock :timeout interval)
                 (ensure-lock-held lock)))))
      (cond ((null o) (values nil nil))
            ((eq (car o) :error) (error (cdr o)))
            (t (values (cdr o) t))))))

(defun interface-index (name)
  "if_nametoindex(3): the index of the network interface NAME, or 0."
  (cffi:foreign-funcall "if_nametoindex" :string name :unsigned-int))

;;; Socket options

(defun setsockopt-octets (fd level name octets)
  "Set a socket option from the bytes of OCTETS.  Returns T on success."
  (zerop (cffi:with-pointer-to-vector-data (p octets)
           (cffi:foreign-funcall "setsockopt" :int fd :int level :int name
                                 :pointer p :unsigned-int (length octets) :int))))

(defun getsockopt-octets (fd level name size)
  "Read up to SIZE bytes of a socket option, or NIL if it cannot be read."
  (let ((buf (make-array size :element-type '(unsigned-byte 8) :initial-element 0)))
    (cffi:with-foreign-object (len :unsigned-int)
      (setf (cffi:mem-ref len :unsigned-int) size)
      (and (zerop (cffi:with-pointer-to-vector-data (p buf)
                    (cffi:foreign-funcall "getsockopt" :int fd :int level :int name
                                          :pointer p :pointer len :int)))
           (subseq buf 0 (min size (cffi:mem-ref len :unsigned-int)))))))

(defun setsockopt-int (fd level name value)
  "Set an int socket option.  Returns T on success."
  (cffi:with-foreign-object (v :int)
    (setf (cffi:mem-ref v :int) value)
    (zerop (cffi:foreign-funcall "setsockopt" :int fd :int level :int name
                                 :pointer v :unsigned-int (cffi:foreign-type-size :int) :int))))

(defun getsockopt-int (fd level name)
  "Read an int socket option, or NIL if it cannot be read."
  (cffi:with-foreign-objects ((v :int) (len :unsigned-int))
    (setf (cffi:mem-ref v :int) 0
          (cffi:mem-ref len :unsigned-int) (cffi:foreign-type-size :int))
    (and (zerop (cffi:foreign-funcall "getsockopt" :int fd :int level :int name
                                      :pointer v :pointer len :int))
         (cffi:mem-ref v :int))))

(defun peer-eid (fd)
  "getpeereid(3) (BSDs): (values uid gid) of a unix-domain peer, or NIL."
  (cffi:with-foreign-objects ((uid :unsigned-int) (gid :unsigned-int))
    (and (zerop (cffi:foreign-funcall "getpeereid" :int fd :pointer uid :pointer gid :int))
         (values (cffi:mem-ref uid :unsigned-int) (cffi:mem-ref gid :unsigned-int)))))

;;; Sockets
;;;
;;; A RAW-SOCKET is a socket file descriptor plus its family: :inet, :inet6 or
;;; :local.  Errors are signalled as OS-ERROR, with the errno.

(defstruct (raw-socket (:constructor %make-raw-socket (fd family)))
  (fd -1 :type fixnum)
  (family :inet)
  (closed nil))

(defun raw-fd (raw) (raw-socket-fd raw))

(defun inet-socket-p (raw)
  (and (raw-socket-p raw) (member (raw-socket-family raw) '(:inet :inet6)) t))

(defun inet6-socket-p (raw)
  (and (raw-socket-p raw) (eq (raw-socket-family raw) :inet6)))

(defun family-code (family)
  (ecase family (:inet +af-inet+) (:inet6 +af-inet6+) (:local +af-unix+)))

(defun prepare-socket-fd (fd)
  "Settings every socket zmtp makes or accepts gets: close-on-exec, and no SIGPIPE
where the OS has a socket option for that.  Signals OS-ERROR."
  (set-fd-cloexec fd)
  (when +so-nosigpipe+
    (setsockopt-int fd +sol-socket+ +so-nosigpipe+ 1)))

(defun make-raw-socket (family)
  "A new stream socket of FAMILY (:inet, :inet6 or :local)."
  (let ((fd (cffi:foreign-funcall "socket" :int (family-code family) :int +sock-stream+
                                  :int (if (eq family :local) 0 +ipproto-tcp+) :int)))
    (when (minusp fd) (os-fail "socket"))
    (close-on-failure (list fd) (lambda () (prepare-socket-fd fd)))
    ;; Dual stack, as in libzmq: an IPv6 socket bound to :: takes IPv4 peers too
    ;; (the OS default differs: FreeBSD's is IPv6 only).
    (when (and (eq family :inet6) +ipv6-v6only+)
      (setsockopt-int fd +ipproto-ipv6+ +ipv6-v6only+ 0))
    (%make-raw-socket fd family)))

(defun adopt-raw-socket (fd family)
  "A RAW-SOCKET for an existing descriptor FD."
  (%make-raw-socket fd family))

(defun raw-close (raw)
  "Close RAW's descriptor (once).  Returns NIL, or the errno if close failed."
  (unless (raw-socket-closed raw)
    (setf (raw-socket-closed raw) t)
    (sys-close (raw-socket-fd raw))))

(defun raw-shutdown (raw)
  "shutdown(2) both directions, waking threads blocked on RAW.  Errors are ignored."
  (cffi:foreign-funcall "shutdown" :int (raw-socket-fd raw) :int +shut-rdwr+ :int))

(defun raw-nonblocking (raw on)
  (set-fd-nonblocking (raw-socket-fd raw) on))

(defun raw-bind (raw sockaddr)
  "bind(2).  Signals OS-ERROR on failure."
  (with-sockaddr-call ("bind" (raw-socket-fd raw) sockaddr)
    (os-fail "bind" errno)))

(defun raw-listen (raw backlog)
  (unless (zerop (cffi:foreign-funcall "listen" :int (raw-socket-fd raw) :int backlog :int))
    (os-fail "listen")))

(defun raw-connect (raw sockaddr)
  "connect(2).  Returns (values done-p errno): DONE-P is T on success, else NIL with
the errno (EINPROGRESS for a non-blocking connect under way)."
  (let ((result (with-sockaddr-call ("connect" (raw-socket-fd raw) sockaddr)
                  (return-from raw-connect (values nil errno)))))
    (values result 0)))

(defun raw-connect-blocking (raw sockaddr)
  "connect(2) on the blocking RAW, waiting until it completes.  Returns (values
done-p errno) like RAW-CONNECT.  A connect interrupted by a signal (EINTR) goes
on in the background, so that case waits for it and reads its outcome."
  (multiple-value-bind (done errno) (raw-connect raw sockaddr)
    (cond (done (values t 0))
          ((/= errno +eintr+) (values nil errno))
          (t (loop until (wait-fd (raw-socket-fd raw) :output 1))
             (let ((err (getsockopt-int (raw-socket-fd raw) +sol-socket+ +so-error+)))
               (if (eql err 0) (values t 0) (values nil (or err +eintr+))))))))

(defun raw-accept (raw)
  "accept(2) on the listening RAW.  Returns the new RAW-SOCKET; or NIL and NIL if
there is no connection waiting (non-blocking); or NIL and the errno if accepting
failed (EMFILE when out of descriptors, for instance)."
  (let ((fd (loop
              (let ((fd (cffi:foreign-funcall "accept" :int (raw-socket-fd raw)
                                              :pointer (cffi:null-pointer)
                                              :pointer (cffi:null-pointer) :int)))
                (if (>= fd 0)
                    (return fd)
                    (let ((e (errno)))
                      (cond ((= e +eintr+))
                            ((eql e +eagain+) (return-from raw-accept (values nil nil)))
                            (t (return-from raw-accept (values nil e))))))))))
    (handler-case
        (close-on-failure (list fd)
                          (lambda ()
                            (prepare-socket-fd fd)
                            ;; Accepted sockets inherit O_NONBLOCK on BSDs but not on
                            ;; Linux; start blocking.
                            (set-fd-nonblocking fd nil)))
      (os-error (c) (return-from raw-accept (values nil (os-error-errno c)))))
    (%make-raw-socket fd (raw-socket-family raw))))

(defun resource-shortage-errno-p (errno)
  "Whether ERRNO says the process or system ran out of descriptors or memory, which
retrying at once will not cure."
  (and errno (or (member errno (list +emfile+ +enfile+ +enomem+)) (eql errno +enobufs+)) t))

(defun raw-local-address (raw)
  "(values address-vector port) RAW is bound to (TCP), or NIL."
  (let ((sa (local-sockaddr (raw-socket-fd raw))))
    (and sa (parse-sockaddr sa))))

(defun raw-peer-address (raw)
  "(values address-vector port) of RAW's peer (TCP), or NIL."
  (let ((sa (peer-sockaddr (raw-socket-fd raw))))
    (and sa (parse-sockaddr sa))))

(defun raw-set-reuse-address (raw)
  (setsockopt-int (raw-socket-fd raw) +sol-socket+ +so-reuseaddr+ 1))

(defun raw-set-nodelay (raw)
  (setsockopt-int (raw-socket-fd raw) +ipproto-tcp+ +tcp-nodelay+ 1))

(defun raw-set-keepalive (raw on)
  (setsockopt-int (raw-socket-fd raw) +sol-socket+ +so-keepalive+ (if on 1 0)))

(defun raw-receive (raw buffer &key dontwait)
  "Read what is available on RAW into BUFFER, blocking unless DONTWAIT.  Returns the
count (0 at end of file), or NIL if DONTWAIT and nothing is there."
  (let ((fd (raw-socket-fd raw)))
    (if dontwait
        (and (wait-fd fd :input 0) (sys-read fd buffer))
        (sys-read fd buffer))))

(defun raw-send (raw buffer)
  "Write as much of BUFFER as RAW takes now.  Returns the count, or NIL."
  (sys-write (raw-socket-fd raw) buffer))
