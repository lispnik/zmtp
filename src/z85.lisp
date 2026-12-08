;;;; z85.lisp -- ZeroMQ Base-85 (RFC 32/Z85)

(in-package #:zmtp)

(defparameter +z85-alphabet+
  "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#")

(defparameter +z85-decoder+
  (let ((table (make-array 128 :element-type 'fixnum :initial-element -1)))
    (loop for c across +z85-alphabet+ for i from 0
          do (setf (aref table (char-code c)) i))
    table))

(defun z85-encode (data)
  "Encode octets (length a multiple of 4) as a Z85 string."
  (let ((data (to-octets data)))
    (unless (zerop (mod (length data) 4))
      (zerror 'invalid-argument "Z85 input length ~D is not a multiple of 4" (length data)))
    (let ((out (make-string (* 5 (floor (length data) 4))))
          (pos 0))
      (loop for i from 0 below (length data) by 4
            do (let ((value (u32be data i)))
                 (loop for k from 4 downto 0
                       do (multiple-value-bind (q r) (floor value 85)
                            (setf (char out (+ pos k)) (char +z85-alphabet+ r)
                                  value q)))
                 (incf pos 5)))
      out)))

(defun z85-decode (string)
  "Decode a Z85 string (length a multiple of 5) to octets."
  (unless (zerop (mod (length string) 5))
    (zerror 'invalid-argument "Z85 string length ~D is not a multiple of 5" (length string)))
  (let ((out (make-octets (* 4 (floor (length string) 5))))
        (pos 0))
    (loop for i from 0 below (length string) by 5
          do (let ((value 0))
               (dotimes (k 5)
                 (let* ((code (char-code (char string (+ i k))))
                        (digit (if (< code 128) (aref +z85-decoder+ code) -1)))
                   (when (minusp digit)
                     (zerror 'invalid-argument "Invalid Z85 character ~S" (char string (+ i k))))
                   (setf value (+ (* value 85) digit))))
               (when (> value #xFFFFFFFF)
                 (zerror 'invalid-argument "Z85 group out of range"))
               (put-u32be out pos value)
               (incf pos 4)))
    out))
