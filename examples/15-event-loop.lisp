;;;; examples/15-event-loop.lisp -- fitting ZeroMQ into an existing event loop
;;;;
;;;; Programs built around an event loop (a GUI, a web server, libuv, SBCL's
;;;; SERVE-EVENT) wait on file descriptors, not ZeroMQ sockets.  Two tools help:
;;;;
;;;; 1. POLL accepts raw file descriptors (integers) alongside sockets, so one call
;;;;    can wait on both.
;;;; 2. The :fd option gives a file descriptor that becomes readable when the
;;;;    socket MAY have something for you, so a socket can be added to any loop.
;;;;    It is edge-triggered, like libzmq's ZMQ_FD: when it fires, read :events
;;;;    (which re-arms it) and handle every message the socket has, then go back
;;;;    to waiting.  Never read from the fd yourself.
;;;;
;;;; Both are shown below.  The "existing" event loop is a small one written here
;;;; on poll(2), called through CFFI, the way real event loops wait for file
;;;; descriptors; it knows nothing about ZeroMQ.

(in-package #:zmtp-examples)

;;; A few OS calls, through CFFI: a pipe, to stand in for "something else", and
;;; poll(2) for the event loop.

(defun el-pipe ()
  "A new OS pipe, as two values: the fd to read from and the fd to write to."
  (cffi:with-foreign-object (fds :int 2)
    (unless (zerop (cffi:foreign-funcall "pipe" :pointer fds :int))
      (error "pipe() failed"))
    (values (cffi:mem-aref fds :int 0) (cffi:mem-aref fds :int 1))))

(defun el-write-byte (fd octet)
  (cffi:with-foreign-object (buffer :uint8)
    (setf (cffi:mem-ref buffer :uint8) octet)
    (cffi:foreign-funcall "write" :int fd :pointer buffer :size 1 :long)))

(defun el-close (fd)
  (cffi:foreign-funcall "close" :int fd :int))

(cffi:defcstruct el-pollfd
  (fd :int)
  (events :short)
  (revents :short))

(defconstant +el-pollin+ 1)             ; POLLIN, the same on Linux, macOS and BSD

(defun el-serve-event (handlers timeout-ms)
  "One turn of the event loop: wait up to TIMEOUT-MS for any fd in HANDLERS, an
alist of (fd . function), to become readable, and call the function of each
one that is, with the fd."
  (let ((n (length handlers)))
    (cffi:with-foreign-object (pollfds '(:struct el-pollfd) n)
      (loop for (fd) in handlers
            for i from 0
            for p = (cffi:mem-aptr pollfds '(:struct el-pollfd) i)
            do (setf (cffi:foreign-slot-value p '(:struct el-pollfd) 'fd) fd
                     (cffi:foreign-slot-value p '(:struct el-pollfd) 'events) +el-pollin+
                     (cffi:foreign-slot-value p '(:struct el-pollfd) 'revents) 0))
      (when (plusp (cffi:foreign-funcall "poll" :pointer pollfds :unsigned-int n
                                                :int timeout-ms :int))
        (loop for (fd . handler) in handlers
              for i from 0
              for p = (cffi:mem-aptr pollfds '(:struct el-pollfd) i)
              unless (zerop (cffi:foreign-slot-value p '(:struct el-pollfd) 'revents))
                do (funcall handler fd))))))

(defun event-loop ()
  (zmtp:with-context (ctx)
    (zmtp:with-socket (inbox ctx :pull)
      (zmtp:with-socket (sender ctx :push)
        (zmtp:bind inbox "inproc://inbox")
        (zmtp:connect sender "inproc://inbox")

        ;; 1. POLL on a socket and an ordinary file descriptor together.  An OS
        ;; pipe stands in for "something else" (a terminal, a TCP socket, ...).
        (multiple-value-bind (read-fd write-fd) (el-pipe)
          (el-write-byte write-fd 65)
          (zmtp:send sender "a message")
          (let ((ready (zmtp:poll `((,inbox :pollin) (,read-fd :pollin)) :timeout 1000)))
            (format t "~&poll: ~D ready: ~{~A~^, ~}~%" (length ready)
                    (mapcar (lambda (item) (if (integerp (car item)) "the pipe" "the socket"))
                            ready)))
          (zmtp:recv-string inbox)
          (el-close read-fd)
          (el-close write-fd))

        ;; 2. A socket inside the event loop, via :fd.
        (let ((fd (zmtp:socket-option inbox :fd))
              (received '()))
          (flet ((on-readable (fd)
                   (declare (ignore fd))
                   ;; :events re-arms the fd and says what the socket can do now.
                   ;; Handle everything, because the fd only fires on changes.
                   (loop while (member :pollin (zmtp:socket-option inbox :events))
                         do (push (zmtp:recv-string inbox) received))))
            (let ((handlers (list (cons fd #'on-readable))))
              (dolist (text '("first" "second" "third"))
                (zmtp:send sender text))
              ;; The event loop: wait for fds and run their handlers.
              (loop repeat 50 until (= (length received) 3)
                    do (el-serve-event handlers 100))
              (format t "~&event loop handled: ~{~A~^, ~}~%" (reverse received))))
          t)))))
