;;;; conditions.lisp

(in-package #:zmtp)

(define-condition zmtp-error (error)
  ((code :initarg :code :initform :error :reader zmtp-error-code)
   (message :initarg :message :initform nil :reader zmtp-error-message)
   (errno :initarg :errno :initform nil :reader zmtp-error-errno
          :documentation "The OS errno behind the error, when there is one."))
  (:report (lambda (c s)
             (format s "ZMTP error ~A~@[: ~A~]" (zmtp-error-code c) (zmtp-error-message c)))))

(defmacro define-zmtp-error (name code)
  `(define-condition ,name (zmtp-error) ()
     (:default-initargs :code ,code)))

(define-zmtp-error again :eagain)
(define-zmtp-error fsm-error :efsm)
(define-zmtp-error terminated :eterm)
(define-zmtp-error not-supported :enotsup)
(define-zmtp-error host-unreachable :ehostunreach)
(define-zmtp-error invalid-argument :einval)
(define-zmtp-error address-in-use :eaddrinuse)
(define-zmtp-error socket-closed :enotsock)
(define-zmtp-error protocol-error :eproto)
(define-zmtp-error too-many-sockets :emfile)

(define-condition handshake-error (protocol-error)
  ((reply :initarg :reply :initform nil :reader handshake-error-reply
          :documentation "Command body to send to the peer before closing (e.g. ERROR).")
   (auth :initarg :auth :initform nil :reader handshake-error-auth
         :documentation "True when the failure is an authentication rejection, by us or by the peer."))
  (:default-initargs :code :ehandshake))

(defun zerror (type &optional fmt &rest args)
  (error type :message (and fmt (apply #'format nil fmt args))))
