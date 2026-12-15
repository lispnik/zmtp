;;;; examples/15-event-loop.lisp -- fitting ZeroMQ into an existing event loop
;;;;
;;;; Programs built around an event loop (a GUI, a web server, SBCL's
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
;;;; Both are shown below, using SBCL's SERVE-EVENT as the "existing" event loop.

(in-package #:zmtp-examples)

(defun event-loop ()
  (zmtp:with-context (ctx)
    (zmtp:with-socket (inbox ctx :pull)
      (zmtp:with-socket (sender ctx :push)
        (zmtp:bind inbox "inproc://inbox")
        (zmtp:connect sender "inproc://inbox")

        ;; 1. POLL on a socket and an ordinary file descriptor together.  An OS
        ;; pipe stands in for "something else" (a terminal, a TCP socket, ...).
        (multiple-value-bind (read-fd write-fd) (sb-posix:pipe)
          (sb-unix:unix-write write-fd (make-array 1 :element-type '(unsigned-byte 8)
                                                     :initial-element 65) 0 1)
          (zmtp:send sender "a message")
          (let ((ready (zmtp:poll `((,inbox :pollin) (,read-fd :pollin)) :timeout 1000)))
            (format t "~&poll: ~D ready: ~{~A~^, ~}~%" (length ready)
                    (mapcar (lambda (item) (if (integerp (car item)) "the pipe" "the socket"))
                            ready)))
          (zmtp:recv-string inbox)
          (sb-posix:close read-fd)
          (sb-posix:close write-fd))

        ;; 2. A socket inside SERVE-EVENT, via :fd.
        (let ((fd (zmtp:socket-option inbox :fd))
              (received '()))
          (flet ((on-readable (fd)
                   (declare (ignore fd))
                   ;; :events re-arms the fd and says what the socket can do now.
                   ;; Handle everything, because the fd only fires on changes.
                   (loop while (member :pollin (zmtp:socket-option inbox :events))
                         do (push (zmtp:recv-string inbox) received))))
            (let ((handler (sb-sys:add-fd-handler fd :input #'on-readable)))
              (unwind-protect
                   (progn
                     (dolist (text '("first" "second" "third"))
                       (zmtp:send sender text))
                     ;; The event loop: SERVE-EVENT waits for fds and runs handlers.
                     (loop repeat 50 until (= (length received) 3)
                           do (sb-sys:serve-event 0.1))
                     (format t "~&event loop handled: ~{~A~^, ~}~%" (reverse received)))
                (sb-sys:remove-fd-handler handler))))
          t)))))
