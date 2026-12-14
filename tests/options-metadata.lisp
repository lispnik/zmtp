;;;; tests/options-metadata.lisp -- the :metadata option (custom X- handshake
;;;; properties) and the read-only :mechanism and :thread-safe options

(in-package #:zmtp-tests)

(def-suite :zmtp/options-metadata :in :zmtp)
(in-suite :zmtp/options-metadata)

(defun md-exchange (server-options client-options transport)
  "Bind a PULL with SERVER-OPTIONS, connect a PUSH with CLIENT-OPTIONS over
TRANSPORT, send one message; returns the PULL socket after receiving it."
  (let* ((server (apply #'sock :pull server-options))
         (ep (bind-fresh server transport))
         (client (apply #'sock :push client-options)))
    (connect client ep)
    (send client "hi")
    (is (string= "hi" (recv-string server)))
    server))

(defun md-check-x-props (s)
  (is (string= "bar" (zmtp:message-property s "X-Foo")))
  (is (string= "bar" (zmtp:message-property s "x-foo")) "case-insensitive lookup")
  (is (string= "héllo wörld" (zmtp:message-property s "X-Greeting.v1+utf8")))
  (is (string= "" (zmtp:message-property s "X-Empty")))
  (is (string= "PUSH" (zmtp:message-property s "Socket-Type")) "standard properties still sent"))

(defparameter *md-props*
  '(("X-Foo" . "bar") ("X-Greeting.v1+utf8" . "héllo wörld") ("X-Empty" . "")))

(test metadata-over-null
  (dolist (transport '(:tcp :ipc :inproc))
    (with-ctx ()
      (md-check-x-props (md-exchange '() (list :metadata *md-props*) transport)))))

(test metadata-over-plain
  (with-ctx ()
    (md-check-x-props
     (md-exchange '(:plain-server t)
                  (list :plain-username "alice" :plain-password "pw" :metadata *md-props*)
                  :tcp))))

(test metadata-over-curve
  (with-ctx ()
    (md-check-x-props
     (md-exchange (list :curve-server t :curve-secretkey *server-secret*)
                  (list :curve-serverkey *server-public* :curve-publickey *client-public*
                        :curve-secretkey *client-secret* :metadata *md-props*)
                  :tcp))))

(test metadata-from-server-side
  ;; The server's own properties go in its READY (NULL, PLAIN) or READY (CURVE).
  (flet ((md-run (server-options client-options)
           (let* ((rep (apply #'sock :rep server-options))
                  (ep (bind-fresh rep :tcp))
                  (req (apply #'sock :req client-options)))
             (connect req ep)
             (send req "q")
             (recv rep)
             (send rep "a")
             (is (string= "a" (recv-string req)))
             (is (string= "server" (zmtp:message-property req "X-Role")))
             (is (string= "REP" (zmtp:message-property req "Socket-Type"))))))
    (with-ctx ()
      (md-run '(:metadata (("X-Role" . "server"))) '())
      (md-run '(:plain-server t :metadata (("X-Role" . "server")))
           '(:plain-username "u" :plain-password "p"))
      (md-run (list :curve-server t :curve-secretkey *server-secret*
                 :metadata '(("X-Role" . "server")))
           (list :curve-serverkey *server-public* :curve-publickey *client-public*
                 :curve-secretkey *client-secret*)))))

(test metadata-replaces-and-reads-back
  (with-ctx ()
    (let ((s (sock :dealer)))
      (is (null (socket-option s :metadata)))
      (setf (socket-option s :metadata) '(("X-A" . "1") ("X-B" . "2")))
      (is (equalp '(("X-A" . "1") ("X-B" . "2")) (socket-option s :metadata)))
      (setf (socket-option s :metadata) '(("X-C" . "3")))
      (is (equalp '(("X-C" . "3")) (socket-option s :metadata)) "setting replaces the set")
      (setf (socket-option s :metadata) nil)
      (is (null (socket-option s :metadata))))
    ;; Only the newest set is sent.
    (let* ((server (sock :pull)) (ep (bind-fresh server :tcp))
           (client (sock :push :metadata '(("X-Old" . "1")))))
      (setf (socket-option client :metadata) '(("X-New" . "2")))
      (connect client ep)
      (send client "x")
      (recv server)
      (is (string= "2" (zmtp:message-property server "X-New")))
      (is (null (zmtp:message-property server "X-Old"))))))

(test metadata-validation
  (with-ctx ()
    (let ((s (sock :push)))
      (dolist (bad (list '(("Foo" . "bar"))                  ; no X- prefix
                         '(("X-" . "bar"))                   ; nothing after the prefix
                         '(("Socket-Type" . "PUB"))          ; reserved, not X-
                         '(("X-Bad Name" . "v"))             ; space
                         '(("X-Bad:Name" . "v"))             ; colon
                         '(("X-Ünï" . "v"))                  ; non-ASCII
                         (list (cons (concatenate 'string "X-" (make-string 254 :initial-element #\a)) "v"))
                         '(("X-Foo" . 42))                   ; value not a string
                         '(("X-Foo"))                        ; value NIL
                         '("X-Foo:bar")                      ; libzmq's string form
                         "X-Foo:bar"
                         '((:x-foo . "bar"))))
        (signals zmtp:invalid-argument (setf (socket-option s :metadata) bad)))
      (is (null (socket-option s :metadata)) "rejected values leave the option unset")
      ;; Lower-case prefix, every allowed character, and 255 characters are fine.
      (dolist (good (list '(("x-lower" . "v"))
                          '(("X-a1_b.c+d-E" . "v"))
                          (list (cons (concatenate 'string "X-" (make-string 253 :initial-element #\a)) "v"))
                          (list (cons "X-Octets" (octs 1 2 3)))))
        (setf (socket-option s :metadata) good)
        (is (equalp good (socket-option s :metadata)))))))

(test metadata-long-value
  (with-ctx ()
    (let* ((big (make-string 100000 :initial-element #\z))
           (server (md-exchange '() (list :metadata (list (cons "X-Big" big))) :tcp)))
      (is (string= big (zmtp:message-property server "X-Big"))))))

(test mechanism-option
  (with-ctx ()
    (is (eq :null (socket-option (sock :push) :mechanism)))
    (is (eq :plain (socket-option (sock :pull :plain-server t) :mechanism)))
    (is (eq :plain (socket-option (sock :push :plain-username "u" :plain-password "p") :mechanism)))
    (is (eq :curve (socket-option (sock :pull :curve-server t :curve-secretkey *server-secret*)
                                  :mechanism)))
    (is (eq :curve (socket-option (sock :push :curve-serverkey *server-public*
                                              :curve-secretkey *client-secret*)
                                  :mechanism)))
    (let ((s (sock :push)))
      (setf (socket-option s :plain-server) t)
      (is (eq :plain (socket-option s :mechanism)))
      (setf (socket-option s :plain-server) nil)
      (is (eq :null (socket-option s :mechanism)))
      (signals zmtp:invalid-argument (setf (socket-option s :mechanism) :curve)))))

(test thread-safe-option
  (with-ctx ()
    (dolist (type '(:pair :pub :sub :xpub :xsub :req :rep :dealer :router :push :pull :stream))
      (let ((s (sock type)))
        (is (null (socket-option s :thread-safe)) "~S" type)
        (signals zmtp:invalid-argument (setf (socket-option s :thread-safe) t))))))
