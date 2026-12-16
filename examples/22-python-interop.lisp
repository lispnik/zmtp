;;;; examples/22-python-interop.lisp -- talking to libzmq: a pyzmq client over CURVE
;;;;
;;;; zmtp speaks the ZMTP 3.1 wire protocol, so its sockets talk to any other ZeroMQ
;;;; implementation: libzmq (C), and through it pyzmq, CZMQ, JeroMQ and the rest.
;;;; Nothing is shared but the TCP connection.
;;;;
;;;; Here a Lisp ROUTER is the server, with CURVE security, and a Python REQ is the
;;;; client.  Python runs as a child process: we write a small pyzmq script to a
;;;; temporary file and start it with UIOP:LAUNCH-PROGRAM, passing it the endpoint
;;;; and the server's public key on the command line.  The client makes its own key
;;;; pair with zmq.curve_keypair().  Keys are Z85 text on both sides, so they pass
;;;; between the languages as plain strings.
;;;;
;;;; The handshake metadata tells the server what is on the other end: the
;;;; "Socket-Type" property of a message from the Python REQ is "REQ".
;;;;
;;;; This needs a Python with pyzmq.  If (python -c "import zmq") fails, the example
;;;; says so and returns :SKIPPED.  Point it at another interpreter with
;;;; (python-interop :python "/path/to/venv/bin/python").

(in-package #:zmtp-examples)

(defparameter *py-client-script* "
import sys
import zmq

endpoint, server_key = sys.argv[1], sys.argv[2].encode()
public, secret = zmq.curve_keypair()
print('python: my public key is', public.decode(), flush=True)

ctx = zmq.Context()
s = ctx.socket(zmq.REQ)
s.curve_serverkey = server_key      # who we expect to talk to
s.curve_publickey = public          # who we are
s.curve_secretkey = secret
s.rcvtimeo = 5000
s.linger = 0
s.connect(endpoint)
for word in ['apple', 'banana', 'cherry']:
    s.send_string(word)
    print('python: sent %r, got %r' % (word, s.recv_string()), flush=True)
s.close()
ctx.term()
"
  "The pyzmq client: usage: client.py ENDPOINT SERVER-PUBLIC-KEY")

(defun py-has-zmq-p (python)
  "True if PYTHON runs and can import zmq."
  (handler-case
      (eql 0 (nth-value 2 (uiop:run-program (list python "-c" "import zmq")
                                            :output nil :error-output nil
                                            :ignore-error-status t)))
    (error () nil)))                    ; e.g. no such program

(defun py-finish (process)
  "Wait up to 5 s for PROCESS to exit (killing it after that), print its output,
and return its exit code."
  (loop repeat 100
        while (uiop:process-alive-p process)
        do (sleep 0.05))
  (when (uiop:process-alive-p process)
    (uiop:terminate-process process :urgent t))      ; SIGKILL
  (let ((code (uiop:wait-process process)))          ; so reading its output can't block
    (format t "~&--- Python's output ---~%")
    (loop for line = (read-line (uiop:process-info-output process) nil)
          while line
          do (format t "~&~A~%" line))
    (format t "~&--- Python exited with code ~A ---~%" code)
    code))

(defun python-interop (&key (python "python3"))
  (unless (py-has-zmq-p python)
    (format t "~&skipped: pyzmq not available in ~S (pass :python ...)~%" python)
    (return-from python-interop :skipped))
  (let ((script (merge-pathnames (format nil "zmtp-client-~36R.py"
                                         (random (expt 2 40) (make-random-state t)))
                                 (uiop:temporary-directory)))
        (process nil))
    (unwind-protect
         (multiple-value-bind (server-public server-secret) (zmtp:curve-keypair)
           (with-open-file (out script :direction :output :if-exists :supersede)
             (write-string *py-client-script* out))
           (zmtp:with-context
               ;; A ZAP handler, only to show that the key the Python client
               ;; generated is the one that arrives here.  It lets everyone in.
               (ctx :zap-handler
                    (lambda (request)
                      (format t "~&lisp: CURVE client key ~A~%"
                              (zmtp:z85-encode (first (getf request :credentials))))
                      "200"))
             (zmtp:with-socket (server ctx :router :curve-server t
                                                   :curve-secretkey server-secret
                                                   :rcvtimeo 10000)
               (let ((endpoint (zmtp:bind server "tcp://127.0.0.1:*")))
                 ;; Start the client.  Its stdout and stderr come back to us on one
                 ;; stream; it prints only a few lines, so the pipe can't fill up.
                 (setf process (uiop:launch-program
                                (list python (namestring script) endpoint server-public)
                                :output :stream :error-output :output))
                 ;; A REQ's message reaches a ROUTER as (routing-id "" body).
                 (dotimes (i 3)
                   (destructuring-bind (id empty body)
                       (handler-case (zmtp:recv-multipart server)
                         (zmtp:again ()
                           (py-finish process)
                           (error "no request from Python within 10 s")))
                     (let ((text (babel:octets-to-string body :encoding :utf-8)))
                       (format t "~&lisp: got ~S from a ~A peer~%"
                               text (zmtp:message-property server "Socket-Type"))
                       (zmtp:send-multipart server
                                            (list id empty (string-upcase text))))))
                 ;; The client exits after its last reply.
                 (eql 0 (py-finish process))))))
      ;; Whatever happened, don't leave the child or the script behind.
      (when process
        (when (uiop:process-alive-p process)
          (uiop:terminate-process process :urgent t))
        (uiop:wait-process process)
        (uiop:close-streams process))
      (when (probe-file script)
        (delete-file script)))))
