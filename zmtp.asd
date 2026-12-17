;;;; zmtp.asd -- pure Common Lisp implementation of ZeroMQ (ZMTP 3.1)

(asdf:defsystem "zmtp"
  :description "Pure Common Lisp ZeroMQ: ZMTP 3.1 wire protocol, socket patterns, NULL/PLAIN/CURVE security."
  :author "Matthew Kennedy <burnsidemk@gmail.com>"
  :license "MIT"
  :version "0.1.0"
  :depends-on ("cffi" "bordeaux-threads" "babel" "ironclad")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "package")
                             (:file "sys")
                             (:file "util")
                             (:file "conditions")
                             (:file "z85")
                             (:file "x25519")
                             (:file "x25519-16")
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
  :depends-on ("zmtp" "fiveam" "cffi" "bordeaux-threads" "ironclad")
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "package")
                             (:file "portable")
                             (:file "crypto")
                             (:file "wire")
                             (:file "mechanism")
                             (:file "sockets")
                             (:file "features")
                             (:file "options-metadata")
                             (:file "options-pubsub")
                             (:file "options-pubsub2")
                             (:file "options-routing")
                             (:file "options-notify")
                             (:file "options-socks")
                             (:file "options-transport")
                             (:file "options-transport2")
                             (:file "robustness")
                             (:file "os-robustness")
                             (:file "engine-robustness")
                             (:file "security"))))
  :perform (test-op (o c)
             (unless (uiop:symbol-call :fiveam :run! :zmtp)
               (error "zmtp tests failed"))))

(asdf:defsystem "zmtp/interop"
  :description "Interoperability tests against libzmq (via pyzmq subprocess peers)."
  :depends-on ("zmtp" "fiveam" "babel" "uiop")
  :serial t
  :components ((:module "interop"
                :serial t
                :components ((:file "interop"))))
  :perform (test-op (o c)
             (unless (uiop:symbol-call :fiveam :run! :zmtp-interop)
               (error "zmtp interop tests failed"))))

(asdf:defsystem "zmtp/examples"
  :description "Self-contained examples that teach the library one feature at a time.
Load it and call e.g. (zmtp-examples:hello-world), or (zmtp-examples:run-all)."
  :depends-on ("zmtp" "bordeaux-threads" "babel" "cffi" "uiop")
  :serial t
  :components ((:module "examples"
                :serial t
                :components ((:file "package")
                             (:file "01-hello-world")
                             (:file "02-pub-sub")
                             (:file "03-pipeline")
                             (:file "04-router-dealer")
                             (:file "05-broker")
                             (:file "06-polling")
                             (:file "07-pair-signaling")
                             (:file "08-curve-security")
                             (:file "09-plain-and-zap")
                             (:file "10-monitoring")
                             (:file "11-pubsub-proxy")
                             (:file "12-last-value-cache")
                             (:file "13-stream-http")
                             (:file "14-lazy-pirate")
                             (:file "15-event-loop")
                             (:file "16-metadata-and-notifications")
                             (:file "17-reusable-buffer")
                             (:file "18-paranoid-pirate")
                             (:file "19-clone")
                             (:file "20-back-pressure")
                             (:file "21-graceful-shutdown")
                             (:file "22-python-interop")
                             (:file "23-two-processes")
                             (:file "24-http-gateway")
                             (:file "25-chat"))))
  :perform (test-op (o c)
             (unless (uiop:symbol-call :zmtp-examples :run-all)
               (error "zmtp examples failed"))))

(asdf:defsystem "zmtp/fuzz"
  :description "Fuzzers: X25519 against bignum references and Ironclad, the wire format,
Z85, NaCl boxes and handshakes (fuzz-protocol), and the subscription trie, queues, live
sockets and hostile peers (fuzz-sockets, run on demand with ZMTP-FUZZ::RUN-SOCKET-FUZZ)."
  :depends-on ("zmtp/tests")
  :serial t
  :components ((:module "tests" :serial t
                :components ((:file "fuzz") (:file "fuzz-protocol") (:file "fuzz-sockets"))))
  :perform (test-op (o c)
             (unless (and (zerop (uiop:symbol-call :zmtp-fuzz :run-fuzz))
                          (zerop (uiop:symbol-call :zmtp-fuzz :run-protocol-fuzz)))
               (error "zmtp fuzz tests failed"))))
