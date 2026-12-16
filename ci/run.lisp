;;;; ci/run.lisp -- run one ASDF system's tests under any Lisp, for CI
;;;;
;;;;   ZMTP_SYSTEM=zmtp sbcl --non-interactive --no-userinit --load ci/run.lisp
;;;;   ZMTP_SYSTEM=zmtp ccl --batch --no-init --load ci/run.lisp
;;;;   ZMTP_SYSTEM=zmtp ecl --norc --load ci/run.lisp
;;;;
;;;; Loads Quicklisp from ~/quicklisp, puts the current directory on ASDF's search
;;;; path, runs (asdf:test-system $ZMTP_SYSTEM) and exits 0 on success, 1 on any
;;;; error (the test systems signal one when a test fails).

(require "asdf")
(load (merge-pathnames "quicklisp/setup.lisp" (user-homedir-pathname)))
(push (uiop:getcwd) asdf:*central-registry*)
(format t "~&;; ~A ~A~%" (lisp-implementation-type) (lisp-implementation-version))
(let ((system (or (uiop:getenv "ZMTP_SYSTEM") "zmtp")))
  (handler-case
      (progn
        (uiop:symbol-call :ql :quickload system :silent t)
        (asdf:test-system system)
        (format t "~&;; ~A: passed~%" system)
        (finish-output)
        (uiop:quit 0))
    (error (e)
      (format t "~&;; ~A: FAILED: ~A~%" system e)
      (finish-output)
      (uiop:quit 1))))
