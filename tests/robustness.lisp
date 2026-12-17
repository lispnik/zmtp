;;;; tests/robustness.lisp -- the OS layer and transports under failure: GC while
;;;; blocked, fd exhaustion, failed connection setup, cancelled ipc connects,
;;;; close-on-exec, dual-stack IPv6, awkward ipc paths

(in-package #:zmtp-tests)

(def-suite :zmtp/robustness :in :zmtp)
(in-suite :zmtp/robustness)

(defun octet-buffer (n) (make-array n :element-type '(unsigned-byte 8) :initial-element 0))

;;; A thread blocked reading a socket must not keep the GC from running (on CCL,
;;; pinning a vector for a foreign call turns the GC off).

#+ccl
(test blocked-read-does-not-stop-gc
  (multiple-value-bind (listener port) (tcp-listen)
    (let* ((client (tcp-connect #(127 0 0 1) port))
           (server (raw-accept-wait listener))
           (reader (bt2:make-thread
                    (lambda () (ignore-errors (zmtp::raw-receive server (octet-buffer 100))))
                    :name "blocked reader")))
      (unwind-protect
           (progn
             (sleep 0.2)
             (let* ((before (ccl::%get-gc-count))
                    (gc (bt2:make-thread (lambda () (ccl:gc)) :name "gc")))
               (is (zmtp::join-thread-within gc 5) "GC ran while a thread was blocked reading")
               (is (> (ccl::%get-gc-count) before))))
        (zmtp::raw-shutdown server)
        (zmtp::join-thread-within reader 5)
        (raw-close server)
        (raw-close client)
        (raw-close listener)))))
