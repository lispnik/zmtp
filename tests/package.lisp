;;;; tests/package.lisp

(defpackage #:zmtp-tests
  (:use #:common-lisp #:fiveam)
  (:shadowing-import-from #:zmtp #:close)
  (:import-from #:zmtp
                #:make-context #:context-term #:make-socket #:bind #:connect
                #:unbind #:disconnect #:send #:recv #:recv-string #:send-multipart
                #:recv-multipart #:subscribe #:unsubscribe #:socket-option #:poll #:proxy
                #:z85-encode #:z85-decode #:curve-keypair #:curve-public))

(in-package #:zmtp-tests)

(def-suite :zmtp :description "All zmtp tests")

(defun hex (string)
  (let ((v (make-array (/ (length string) 2) :element-type '(unsigned-byte 8))))
    (dotimes (i (length v) v)
      (setf (aref v i) (parse-integer string :start (* 2 i) :end (+ 2 (* 2 i)) :radix 16)))))

(defun octs (&rest bytes)
  (make-array (length bytes) :element-type '(unsigned-byte 8) :initial-contents bytes))

(defun str (s) (zmtp::to-octets s))

(defun deterministic-rng (&optional (start 0))
  "Returns a function N -> octets producing the stream (i*13+7) mod 256."
  (let ((i start))
    (lambda (n)
      (let ((v (make-array n :element-type '(unsigned-byte 8))))
        (dotimes (k n v)
          (setf (aref v k) (mod (+ (* i 13) 7) 256))
          (incf i))))))

;; zmq_curve(7) test keys
(defparameter *client-public* "Yne@$w-vo<fVvi]a<NY6T1ed:M$fCG*[IaLV{hID")
(defparameter *client-secret* "D:)Q[IlAW!ahhC2ac:9*A}h:p?([4%wOTJ%JR%cs")
(defparameter *server-public* "rq:rM>}U?@Lns47E1%kR.o@n%FcmmsL/@{H8]yf7")
(defparameter *server-secret* "JTKVSB%%)wK0E.X)V>+}o?pNmC{O&4W4b!Ni{Lh6")
