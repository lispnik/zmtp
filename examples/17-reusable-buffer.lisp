;;;; examples/17-reusable-buffer.lisp -- RECV-INTO: receiving into a buffer you reuse
;;;;
;;;; RECV returns a fresh array for every frame.  RECV-INTO instead copies the frame
;;;; into an octet vector you supply, like libzmq's zmq_recv, so a loop can reuse
;;;; one buffer.  It returns (values size more-p), where SIZE is the frame's full
;;;; length.  If the frame is longer than the buffer, only what fits is stored and
;;;; the rest is dropped: compare SIZE with the space you gave to notice.
;;;;
;;;; Here a sensor sends fixed-layout binary readings (a 2-byte sensor id, then a
;;;; 4-byte value, both big-endian) and the receiver decodes every one of them from
;;;; the same 16-byte buffer.  One message is malformed (too long) to show how
;;;; truncation is detected.

(in-package #:zmtp-examples)

(defun encode-reading (sensor value)
  "6 octets: SENSOR as 16 bits, then VALUE as 32 bits, both big-endian."
  (let ((v (make-array 6 :element-type '(unsigned-byte 8))))
    (setf (aref v 0) (ldb (byte 8 8) sensor)
          (aref v 1) (ldb (byte 8 0) sensor))
    (dotimes (i 4 v)
      (setf (aref v (+ 2 i)) (ldb (byte 8 (* 8 (- 3 i))) value)))))

(defun decode-reading (buffer)
  "The sensor id and value in the first 6 octets of BUFFER."
  (values (+ (ash (aref buffer 0) 8) (aref buffer 1))
          (loop for i from 2 below 6
                for value = (aref buffer i) then (+ (ash value 8) (aref buffer i))
                finally (return value))))

(defun reusable-buffer ()
  (zmtp:with-context (ctx)
    (zmtp:with-socket (receiver ctx :pull)
      (zmtp:with-socket (sensor ctx :push)
        (zmtp:bind receiver "inproc://readings")
        (zmtp:connect sensor "inproc://readings")
        (zmtp:send sensor (encode-reading 7 2150))
        (zmtp:send sensor (encode-reading 9 31))
        (zmtp:send sensor (make-array 40 :element-type '(unsigned-byte 8)))   ; malformed
        (zmtp:send sensor (encode-reading 7 2163))
        ;; One buffer, allocated once, for every message.
        (let ((buffer (make-array 16 :element-type '(unsigned-byte 8))))
          (dotimes (i 4)
            (let ((size (zmtp:recv-into receiver buffer)))
              (cond ((> size (length buffer))
                     ;; Only the first 16 octets were kept.
                     (format t "~&skipped a ~D-octet message: too long for the buffer~%" size))
                    ((/= size 6)
                     (format t "~&skipped a ~D-octet message: not a reading~%" size))
                    (t
                     (multiple-value-bind (id value) (decode-reading buffer)
                       (format t "~&sensor ~D: ~D~%" id value))))))
          t)))))
