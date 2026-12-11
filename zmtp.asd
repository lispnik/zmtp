;;;; zmtp.asd -- pure Common Lisp implementation of ZeroMQ (ZMTP 3.1)

(asdf:defsystem "zmtp"
  :description "Pure Common Lisp ZeroMQ: ZMTP 3.1 wire protocol, socket patterns, NULL/PLAIN/CURVE security."
  :author "Matthew Kennedy <burnsidemk@gmail.com>"
  :license "MIT"
  :version "0.1.0"
  :depends-on ("sb-bsd-sockets" "ironclad")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "package")
                             (:file "util")
                             (:file "conditions")
                             (:file "z85")
                             (:file "x25519")
                             (:file "crypto")
                             (:file "wire")
                             (:file "mechanism")
                             (:file "queue")
                             (:file "socket")
                             (:file "monitor")
                             (:file "patterns")
                             (:file "engine")
                             (:file "transport")
                             (:file "api"))))
  :in-order-to ((test-op (test-op "zmtp/tests"))))

(asdf:defsystem "zmtp/tests"
  :description "Unit and integration tests for zmtp."
  :depends-on ("zmtp" "fiveam" "sb-posix" "sb-bsd-sockets" "ironclad")
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "package")
                             (:file "crypto")
                             (:file "wire")
                             (:file "mechanism")
                             (:file "sockets")
                             (:file "features"))))
  :perform (test-op (o c)
             (unless (uiop:symbol-call :fiveam :run! :zmtp)
               (error "zmtp tests failed"))))

(asdf:defsystem "zmtp/interop"
  :description "Interoperability tests against libzmq (via pyzmq subprocess peers)."
  :depends-on ("zmtp" "fiveam")
  :serial t
  :components ((:module "interop"
                :serial t
                :components ((:file "interop"))))
  :perform (test-op (o c)
             (unless (uiop:symbol-call :fiveam :run! :zmtp-interop)
               (error "zmtp interop tests failed"))))

(asdf:defsystem "zmtp/fuzz"
  :description "Randomized differential tests of X25519 against bignum references and Ironclad."
  :depends-on ("zmtp/tests")
  :components ((:module "tests" :components ((:file "fuzz"))))
  :perform (test-op (o c)
             (unless (zerop (uiop:symbol-call :zmtp-fuzz :run-fuzz))
               (error "zmtp fuzz tests failed"))))
