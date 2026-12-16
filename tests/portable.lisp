;;;; tests/portable.lisp -- plain sockets, processes and threads for the tests, on any Lisp
;;;;
;;;; Tests that play a non-ZMTP peer (a raw TCP client, a fake SOCKS proxy, a
;;;; listener that never answers) use these instead of an implementation's own
;;;; socket API.  They are thin wrappers over zmtp's internal OS layer
;;;; (src/sys.lisp), so they run wherever the library does.  Threads come from
;;;; bordeaux-threads (BT2:MAKE-THREAD, BT2:JOIN-THREAD, ...) and locks from
;;;; ZMTP::MAKE-MUTEX and ZMTP::WITH-MUTEX.

(in-package #:zmtp-tests)

;;; Process ids

(defun getpid () (cffi:foreign-funcall "getpid" :int))
(defun getuid () (cffi:foreign-funcall "getuid" :unsigned-int))
(defun getgid () (cffi:foreign-funcall "getgid" :unsigned-int))
(defun getegid () (cffi:foreign-funcall "getegid" :unsigned-int))

;;; Plain sockets

(defun tcp-socket (&optional (family :inet))
  "A new, unconnected TCP socket (a ZMTP::RAW-SOCKET); FAMILY is :inet or :inet6."
  (zmtp::make-raw-socket family))

(defun raw-close (raw)
  "Close RAW (or do nothing if it is NIL or already closed)."
  (when raw (zmtp::raw-close raw)))

(defun raw-port (raw)
  "The local port RAW is bound to."
  (nth-value 1 (zmtp::raw-local-address raw)))

(defun raw-bind-tcp (raw address port)
  "Bind RAW to ADDRESS (a vector of 4 or 16 octets) and PORT (0: any)."
  (zmtp::raw-bind raw (zmtp::make-sockaddr address port)))

(defun tcp-listen (&key (address #(127 0 0 1)) (port 0) (backlog 5) reuse-address)
  "A listening TCP socket.  Returns (values raw port)."
  (let ((raw (tcp-socket (if (= (length address) 16) :inet6 :inet))))
    (when reuse-address (zmtp::raw-set-reuse-address raw))
    (raw-bind-tcp raw address port)
    (zmtp::raw-listen raw backlog)
    (values raw (raw-port raw))))

(defun raw-accept-wait (raw &optional (seconds 5))
  "Accept one connection on the listening RAW, waiting up to SECONDS.  Returns
the connected socket, or NIL."
  (and (zmtp::wait-fd (zmtp::raw-fd raw) :input seconds)
       (zmtp::raw-accept raw)))

(defun tcp-connect (address port)
  "A TCP socket connected to ADDRESS (4 or 16 octets) and PORT.  Signals
ZMTP::OS-ERROR if the connection fails."
  (let ((raw (tcp-socket (if (= (length address) 16) :inet6 :inet))))
    (multiple-value-bind (done errno) (zmtp::raw-connect-blocking raw (zmtp::make-sockaddr address port))
      (unless done
        (raw-close raw)
        (zmtp::os-fail "connect" errno)))
    raw))

(defun local-connect (path)
  "A unix-domain socket connected to PATH."
  (let ((raw (zmtp::make-raw-socket :local)))
    (multiple-value-bind (done errno) (zmtp::raw-connect-blocking raw (zmtp::make-sockaddr-un path))
      (unless done
        (raw-close raw)
        (zmtp::os-fail "connect" errno)))
    raw))

(defun endpoint-port-number (endpoint)
  (parse-integer endpoint :start (1+ (position #\: endpoint :from-end t))))

(defvar *raw-streams* (make-hash-table :test #'eq)
  "Two-way stream -> (input output), so CLOSE-RAW-STREAM can close both.")
(defvar *raw-streams-lock* (zmtp::make-mutex "raw streams"))

(defun raw-stream (raw)
  "A bidirectional binary stream on the connected socket RAW.  Close it with
CLOSE-RAW-STREAM (which also closes RAW)."
  (let* ((in (zmtp::make-fd-input-stream (zmtp::raw-fd raw)))
         (out (zmtp::make-fd-output-stream (zmtp::sys-dup (zmtp::raw-fd raw))))
         (two-way (make-two-way-stream in out)))
    ;; The streams own the descriptors now.
    (setf (zmtp::raw-socket-closed raw) t)
    (zmtp::with-mutex (*raw-streams-lock*)
      (setf (gethash two-way *raw-streams*) (list in out raw)))
    two-way))

(defun close-raw-stream (stream)
  "Close a stream made by RAW-STREAM, and its socket."
  (destructuring-bind (&optional in out raw)
      (zmtp::with-mutex (*raw-streams-lock*)
        (prog1 (gethash stream *raw-streams*) (remhash stream *raw-streams*)))
    (when raw (ignore-errors (zmtp::raw-shutdown raw)))
    (when out (ignore-errors (cl:close out :abort t)))
    (when in (ignore-errors (cl:close in :abort t)))))

(defun raw-tcp-client (endpoint)
  "A plain TCP connection to ENDPOINT (tcp://127.0.0.1:port); returns (values stream raw).
Close it with CLOSE-RAW-STREAM."
  (let ((raw (tcp-connect #(127 0 0 1) (endpoint-port-number endpoint))))
    (values (raw-stream raw) raw)))

;;; Random states that can be seeded

(defun seeded-random-state (seed)
  "A RANDOM-STATE determined by the integer SEED."
  #+sbcl (sb-ext:seed-random-state seed)
  #+ecl (make-random-state seed)
  ;; CCL has no public seeding API; build its MRG31k3p state from SEED.
  #+ccl (let ((s (mod seed 2147462570)))
          (ccl::initialize-mrg31k3p-state (+ 1 s) (+ 2 (mod (* s 7) 2147462570))
                                          (+ 3 (mod (* s 13) 2147462570))
                                          (+ 4 (mod (* s 17) 2147462570))
                                          (+ 5 (mod (* s 19) 2147462570))
                                          (+ 6 (mod (* s 23) 2147462570))))
  #-(or sbcl ecl ccl) (progn seed (make-random-state t)))
