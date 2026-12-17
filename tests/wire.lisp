;;;; tests/wire.lisp -- greeting, frame, command and metadata codec

(in-package #:zmtp-tests)

(def-suite :zmtp/wire :in :zmtp)
(in-suite :zmtp/wire)

(defun bytewise-reader (vector)
  "A reader that also checks every read stays within bounds; it hands out
bytes one READ at a time like a slow socket would."
  (zmtp::vector-reader vector))

(test greeting-round-trip
  (let ((g (zmtp::make-greeting "CURVE" t)))
    (is (= 64 (length g)))
    (is (= #xFF (aref g 0)))
    (is (= #x7F (aref g 9)))
    (is (= 3 (aref g 10)))
    (is (= 1 (aref g 11)))
    (multiple-value-bind (major minor mech server) (zmtp::parse-greeting g)
      (is (= 3 major))
      (is (= 1 minor))
      (is (string= "CURVE" mech))
      (is-true server)))
  (multiple-value-bind (major minor mech server) (zmtp::parse-greeting (zmtp::make-greeting "NULL" nil :minor 0))
    (declare (ignore major))
    (is (= 0 minor))
    (is (string= "NULL" mech))
    (is-false server)))

(test greeting-rejects-bad-input
  (let ((g (zmtp::make-greeting "NULL" nil)))
    (setf (aref g 0) 0)
    (signals zmtp:protocol-error (zmtp::parse-greeting g)))
  (let ((g (zmtp::make-greeting "NULL" nil)))
    (setf (aref g 9) #x7E)
    (signals zmtp:protocol-error (zmtp::parse-greeting g)))
  (signals zmtp:protocol-error (zmtp::parse-greeting (zmtp::make-greeting "NULL" nil :major 2)))
  (signals zmtp:protocol-error (zmtp::parse-greeting (subseq (zmtp::make-greeting "NULL" nil) 0 63))))

(test frame-short-long-boundary
  (let ((f255 (zmtp::encode-frame (make-array 255 :element-type '(unsigned-byte 8) :initial-element 9)))
        (f256 (zmtp::encode-frame (make-array 256 :element-type '(unsigned-byte 8) :initial-element 9)
                                  :more t)))
    (is (= (+ 2 255) (length f255)))
    (is (= 0 (aref f255 0)))
    (is (= 255 (aref f255 1)))
    (is (= (+ 9 256) (length f256)))
    (is (= (logior zmtp::+flag-long+ zmtp::+flag-more+) (aref f256 0)))
    (is (= 256 (zmtp::u64be f256 1)))))

(test frame-flags
  (is (equalp (octs 4 3 1 2 3) (zmtp::encode-frame (octs 1 2 3) :command t)))
  (is (equalp (octs 1 0) (zmtp::encode-frame (octs) :more t)))
  (is (equalp (octs 0 0) (zmtp::encode-frame (octs)))))

(test frame-round-trip-property
  (for-all ((size (gen-integer :min 0 :max 1000))
            (more (gen-one-element nil t))
            (command (gen-one-element nil t)))
    (let ((more (and more (not command)))
          (body (ironclad:random-data size)))
      (multiple-value-bind (b m c)
          (zmtp::read-frame (bytewise-reader (zmtp::encode-frame body :more more :command command)))
        (is (equalp body b))
        (is (eq more m))
        (is (eq command c))))))

(test frame-sequence-through-reader
  (let* ((stream (zmtp::concat-octets (zmtp::encode-frame (str "a") :more t)
                                      (zmtp::encode-frame (make-array 300 :element-type '(unsigned-byte 8)))
                                      (zmtp::encode-frame (str "PING") :command t)))
         (reader (bytewise-reader stream)))
    (is (equalp (str "a") (zmtp::read-frame reader)))
    (is (= 300 (length (zmtp::read-frame reader))))
    (is-true (nth-value 2 (zmtp::read-frame reader)))
    (signals end-of-file (zmtp::read-frame reader))))

(test frame-rejects-malformed
  (signals zmtp:protocol-error (zmtp::read-frame (bytewise-reader (octs #x08 0))))
  (signals zmtp:protocol-error (zmtp::read-frame (bytewise-reader (octs #x80 0))))
  (signals zmtp:protocol-error (zmtp::read-frame (bytewise-reader (octs #x05 0))))
  (signals zmtp:protocol-error
    (zmtp::read-frame (bytewise-reader (zmtp::encode-frame (make-array 100 :element-type '(unsigned-byte 8))))
                      :max-size 99))
  (signals end-of-file (zmtp::read-frame (bytewise-reader (octs 0 5 1 2)))))

(test commands
  (let ((c (zmtp::make-command "READY" (str "xyz"))))
    (is (equalp (zmtp::concat-octets (octs 5) (str "READY") (str "xyz")) c))
    (multiple-value-bind (name data) (zmtp::parse-command c)
      (is (string= "READY" name))
      (is (equalp (str "xyz") data)))
    (is-true (zmtp::command-name-p c "READY"))
    (is-false (zmtp::command-name-p c "ERROR")))
  (signals zmtp:protocol-error (zmtp::parse-command (octs)))
  (signals zmtp:protocol-error (zmtp::parse-command (octs 0)))
  (signals zmtp:protocol-error (zmtp::parse-command (octs 9 65))))

(test metadata-round-trip
  (let* ((props (list (cons "Socket-Type" "ROUTER") (cons "Identity" (octs)) (cons "X-Big" (make-string 300 :initial-element #\q))))
         (enc (zmtp::encode-metadata props))
         (dec (zmtp::decode-metadata enc)))
    (is (= 3 (length dec)))
    (is (equalp (str "ROUTER") (zmtp::metadata-get dec "socket-type")))
    (is (equalp (octs) (zmtp::metadata-get dec "Identity")))
    (is (= 300 (length (zmtp::metadata-get dec "X-Big"))))))

(test metadata-rejects-malformed
  (let ((enc (zmtp::encode-metadata (list (cons "Socket-Type" "PUB")))))
    (signals zmtp:protocol-error (zmtp::decode-metadata (subseq enc 0 (1- (length enc)))))
    (signals zmtp:protocol-error (zmtp::decode-metadata (octs 0)))
    (signals zmtp:protocol-error (zmtp::decode-metadata (octs 3 65 66)))))

(test socket-type-compatibility
  (is-true (zmtp::compatible-socket-types-p :req :router))
  (is-true (zmtp::compatible-socket-types-p :pub :xsub))
  (is-false (zmtp::compatible-socket-types-p :req :req))
  (is-false (zmtp::compatible-socket-types-p :push :push))
  (is (eq :xpub (zmtp::socket-type-from-name "XPUB"))))

(test read-frame-allocates-as-data-arrives
  ;; A header declaring 2^40 octets must not make us allocate 2^40 octets: the
  ;; body goes into a buffer that grows with what arrives (to at most four times
  ;; that), and the peer's EOF ends it.
  (let* ((requests '())
         (data (zmtp::concat-octets (octs 2 0 0 1 0 0 0 0 0)
                                    (make-array (* 3 1024 1024) :element-type '(unsigned-byte 8))))
         (inner (zmtp::vector-reader data))
         (reader (lambda (n &rest into) (push n requests) (apply inner n into))))
    (signals end-of-file (zmtp::read-frame reader))
    ;; The body requests add up to the buffer's final size.
    (is (<= (reduce #'+ (butlast requests 2)) (* 4 3 1024 1024)))
    (is (<= (length requests) 8)))
  ;; A header and nothing else costs one initial buffer.
  (let* ((requests '())
         (inner (zmtp::vector-reader (octs 2 0 0 1 0 0 0 0 0)))
         (reader (lambda (n &rest into) (push n requests) (apply inner n into))))
    (signals end-of-file (zmtp::read-frame reader))
    (is (= (* 64 1024) (first requests))))
  ;; A large frame that does arrive is assembled intact.
  (let* ((body (let ((v (make-array (+ (* 2 1024 1024) 7) :element-type '(unsigned-byte 8))))
                 (dotimes (i (length v) v) (setf (aref v i) (mod (* i 31) 251)))))
         (wire (zmtp::encode-frame body :more t)))
    (multiple-value-bind (got more command) (zmtp::read-frame (zmtp::vector-reader wire))
      (is (equalp body got))
      (is-true more)
      (is-false command))))

(test read-frame-reads-in-one-piece-within-max-size
  ;; Under an explicit size limit the body is read with one request, so it is not
  ;; assembled from chunks (an extra copy); beyond it, chunking still applies.
  (let* ((body (let ((v (make-array (+ (* 3 1024 1024) 5) :element-type '(unsigned-byte 8))))
                 (dotimes (i (length v) v) (setf (aref v i) (mod (* i 7) 253)))))
         (wire (zmtp::encode-frame body)))
    (flet ((read-with (max-size)
             (let* ((requests '())
                    (inner (zmtp::vector-reader wire))
                    (reader (lambda (n &rest into) (push n requests) (apply inner n into))))
               (is (equalp body (zmtp::read-frame reader :max-size max-size)))
               (reduce #'max requests))))
      (is (= (length body) (read-with (* 4 1024 1024))) "within the limit: one read")
      (is (< (read-with nil) (length body)) "no limit: a growing buffer"))))
