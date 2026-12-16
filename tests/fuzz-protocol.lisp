;;;; tests/fuzz-protocol.lisp -- fuzzing of the wire format, Z85, NaCl boxes and
;;;; the NULL / PLAIN / CURVE handshake state machines
;;;;
;;;; Every parser is fed valid inputs (which must round-trip), mutated valid
;;;; inputs and random bytes.  It must either return or signal a ZMTP-ERROR or
;;;; END-OF-FILE: any other ERROR (type or bounds errors), any non-ERROR
;;;; condition, a slow call or a large allocation counts as a failure.  Values
;;;; returned for successful parses are checked for canonical re-encoding.
;;;; Poly1305 and XSalsa20 are checked against independent bignum / plain-Lisp
;;;; references.  The handshakes run client against server with the commands
;;;; mutated, truncated, replayed or injected in transit: CURVE must reject any
;;;; change outside the unauthenticated HELLO padding, and after the handshake
;;;; every tampered, replayed or reordered MESSAGE.
;;;;
;;;;   (zmtp-fuzz:run-protocol-fuzz :seed 42 :iterations 20000)

(in-package #:zmtp-fuzz)

(defvar *failures* nil "Hash table: failure kind -> (count . first example).")

(defun note-failure (kind fmt &rest args)
  (zmtp::with-mutex (*lock*)
    (let ((entry (gethash kind *failures*)))
      (if entry
          (incf (car entry))
          (setf (gethash kind *failures*)
                (cons 1 (let ((*print-length* 40)) (apply #'format nil fmt args))))))))

(defmacro expect (test kind fmt &rest args)
  `(unless ,test (note-failure ,kind ,fmt ,@args)))

;;; Running a target

(defun bytes-consed ()
  "Octets allocated so far by the whole Lisp (all threads)."
  #+sbcl (sb-ext:get-bytes-consed)
  #+ccl (ccl::total-bytes-allocated)
  #+ecl (values (si:gc-stats t))
  #-(or sbcl ccl ecl) 0)

(defun run-target (kind thunk input)
  "Call THUNK.  Returns (values :ok value) or (values :rejected condition), and
records a failure for anything else."
  (let ((start (get-internal-real-time))
        (consed (bytes-consed)))
    (multiple-value-bind (status value)
        (handler-case (values :ok (funcall thunk))
          ((or zmtp:zmtp-error end-of-file) (c) (values :rejected c))
          (error (c) (values :unclean c))
          (serious-condition (c) (values :fatal c)))
      (let ((ms (/ (- (get-internal-real-time) start) (/ internal-time-units-per-second 1000)))
            (bytes (- (bytes-consed) consed)))
        (case status
          (:unclean (note-failure (list kind :unclean (type-of value))
                                  "~A signalled ~S (~A) on ~S" kind (type-of value) value input))
          (:fatal (note-failure (list kind :fatal (type-of value))
                                "~A signalled non-error ~S on ~S" kind (type-of value) input)))
        (when (> ms 500) (note-failure (list kind :slow) "~A took ~Dms on ~S" kind (round ms) input))
        (when (> bytes (* 64 1024 1024))
          (note-failure (list kind :alloc) "~A allocated ~D bytes on ~S" kind bytes input))
        (values status value)))))

;;; Generators and mutators

(defun proto-bytes (n rs) (let ((v (zmtp::make-octets n))) (dotimes (i n v) (setf (aref v i) (random 256 rs)))))
(defun rlen (rs) (case (random 6 rs) (0 0) (1 1) (2 (+ 254 (random 4 rs))) (t (random 64 rs))))
(defun interesting-byte (rs) (aref #(0 1 2 4 #x7F #x80 #xFE #xFF) (random 8 rs)))

(defun proto-mutate (v rs)
  "A copy of octet vector V with 1-3 random mutations."
  (let ((v (copy-seq v)))
    (dotimes (k (1+ (random 3 rs)) v)
      (let ((n (length v)))
        (setf v
              (case (if (zerop n) 5 (random 8 rs))
                (0 (let ((i (random n rs))) (setf (aref v i) (logxor (aref v i) (ash 1 (random 8 rs)))) v))
                (1 (let ((i (random n rs))) (setf (aref v i) (interesting-byte rs)) v))
                (2 (let ((i (random n rs))) (setf (aref v i) (random 256 rs)) v))
                (3 (subseq v 0 (random n rs)))                          ; truncate
                (4 (let ((i (random n rs)) (j (random (1+ n) rs)))      ; delete a range
                     (zmtp::concat-octets (subseq v 0 (min i j)) (subseq v (max i j)))))
                (5 (zmtp::concat-octets v (proto-bytes (1+ (random 8 rs)) rs))) ; extend
                (6 (let ((i (random (1+ n) rs)))                         ; insert
                     (zmtp::concat-octets (subseq v 0 i) (proto-bytes (1+ (random 4 rs)) rs) (subseq v i))))
                (t (let* ((i (random n rs)) (j (min n (+ i 1 (random 8 rs)))))  ; duplicate a chunk
                     (zmtp::concat-octets (subseq v 0 j) (subseq v i j) (subseq v j))))))))))

(defun fuzz-input (valid rs)
  "VALID, a mutation of it, or random bytes."
  (case (random 4 rs) (0 valid) (1 (proto-bytes (rlen rs) rs)) (t (proto-mutate valid rs))))

;;; Frames

(defun read-all-frames (bytes max-size)
  (let ((reader (zmtp::vector-reader bytes)) (frames '()))
    (handler-case (loop (push (multiple-value-list (zmtp::read-frame reader :max-size max-size)) frames))
      (end-of-file () (nreverse frames)))))

(defun fuzz-frames (rs)
  (let* ((specs (loop repeat (1+ (random 4 rs))
                      collect (let ((command (zerop (random 3 rs))))
                                (list (proto-bytes (rlen rs) rs) (and (not command) (zerop (random 2 rs))) command))))
         (wire (apply #'zmtp::concat-octets
                      (loop for (body more command) in specs
                            collect (zmtp::encode-frame body :more more :command command)))))
    ;; Round trip
    (let ((got (read-all-frames wire nil)))
      (expect (equalp got specs) :frame-roundtrip "frames ~S read back as ~S" specs got))
    ;; Mutated streams: every returned frame respects the flags and MAX-SIZE rules.
    (let* ((input (fuzz-input wire rs)) (max (and (zerop (random 2 rs)) (random 300 rs))))
      (multiple-value-bind (status frames) (run-target :read-frame (lambda () (read-all-frames input max)) input)
        (when (eq status :ok)
          (dolist (f frames)
            (destructuring-bind (body more command) f
              (expect (not (and more command)) :frame-command-more "command frame with MORE accepted from ~S" input)
              (expect (or (null max) (<= (length body) max)) :frame-max-size
                      "~D-octet frame accepted with max-size ~D" (length body) max))))))))

;;; Greeting

(defun fuzz-greeting (rs)
  (let* ((name (aref #("NULL" "PLAIN" "CURVE") (random 3 rs)))
         (server (zerop (random 2 rs)))
         (g (zmtp::make-greeting name server :minor (random 3 rs))))
    (multiple-value-bind (major minor mech as-server) (zmtp::parse-greeting g)
      (declare (ignore minor))
      (expect (and (= major 3) (string= mech name) (eq as-server server)) :greeting-roundtrip
              "greeting ~S parsed as ~S ~S ~S" g major mech as-server))
    (let ((input (fuzz-input g rs)))
      (multiple-value-bind (status vals)
          (run-target :parse-greeting (lambda () (multiple-value-list (zmtp::parse-greeting input))) input)
        (when (eq status :ok)
          (destructuring-bind (major minor mech as-server) vals
            (declare (ignore minor as-server))
            (expect (and (>= major 3) (<= (length mech) 20) (not (find (code-char 0) mech)))
                    :greeting-accepted-bad "accepted ~S as version ~D mechanism ~S" input major mech)))))))

;;; Commands and metadata

(defun random-name (rs &optional (max 20))
  (let ((chars "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.+"))
    (coerce (loop repeat (1+ (random max rs)) collect (char chars (random (length chars) rs))) 'string)))

(defun ascii-names-p (props) (every (lambda (p) (every (lambda (c) (< (char-code c) 128)) (car p))) props))

(defun fuzz-commands (rs)
  (let* ((name (random-name rs 30)) (data (proto-bytes (rlen rs) rs)) (cmd (zmtp::make-command name data)))
    (multiple-value-bind (n d) (zmtp::parse-command cmd)
      (expect (and (string= n name) (equalp d data)) :command-roundtrip "~S ~S parsed as ~S ~S" name data n d))
    (let ((input (fuzz-input cmd rs)))
      (multiple-value-bind (status vals)
          (run-target :parse-command (lambda () (multiple-value-list (zmtp::parse-command input))) input)
        (when (eq status :ok)
          (destructuring-bind (n d) vals
            (expect (equalp input (zmtp::concat-octets (zmtp::octets (length n)) (map '(vector (unsigned-byte 8)) #'char-code n) d))
                    :command-reencode "~S did not re-encode" input)))))))

(defun fuzz-metadata (rs)
  (let* ((props (loop repeat (random 5 rs) collect (cons (random-name rs 40) (proto-bytes (rlen rs) rs))))
         (wire (zmtp::encode-metadata props)))
    (expect (equalp (zmtp::decode-metadata wire) props) :metadata-roundtrip "~S" props)
    (let ((input (fuzz-input wire rs)))
      (multiple-value-bind (status got) (run-target :decode-metadata (lambda () (zmtp::decode-metadata input)) input)
        (when (and (eq status :ok) (ascii-names-p got))
          (expect (equalp (zmtp::encode-metadata got) input) :metadata-reencode
                  "~S decoded as ~S, which re-encodes differently" input got))))))

;;; Z85

(defun fuzz-z85 (rs)
  (let* ((data (proto-bytes (* 4 (random 12 rs)) rs)) (s (zmtp:z85-encode data)))
    (expect (equalp (zmtp:z85-decode s) data) :z85-roundtrip "~S" data)
    (let ((input (case (random 3 rs)
                   (0 s)
                   (1 (map 'string #'code-char (proto-mutate (map '(vector (unsigned-byte 8)) #'char-code s) rs)))
                   (t (map 'string (lambda (b) (code-char (if (zerop (random 4 rs)) (+ 128 (random 1000 rs)) b)))
                           (proto-bytes (* 5 (random 8 rs)) rs))))))
      (multiple-value-bind (status got) (run-target :z85-decode (lambda () (zmtp:z85-decode input)) input)
        (when (eq status :ok)
          (expect (string= (zmtp:z85-encode got) input) :z85-noncanonical "~S decodes but re-encodes differently" input))))))

;;; Poly1305 and XSalsa20 against independent references

(defun le-int (v &optional (start 0) (end (length v)))
  (loop for i from start below end sum (ash (aref v i) (* 8 (- i start)))))

(defun ref-poly1305 (key msg)
  (let ((r (logand (le-int key 0 16) #x0ffffffc0ffffffc0ffffffc0fffffff))
        (s (le-int key 16 32)) (p (- (expt 2 130) 5)) (acc 0))
    (loop for i from 0 below (length msg) by 16
          do (let* ((end (min (length msg) (+ i 16)))
                    (n (+ (le-int msg i end) (ash 1 (* 8 (- end i))))))
               (setf acc (mod (* (+ acc n) r) p))))
    (let ((tag (ldb (byte 128 0) (+ acc s))) (out (zmtp::make-octets 16)))
      (dotimes (i 16 out) (setf (aref out i) (ldb (byte 8 (* 8 i)) tag))))))

(defun salsa20-block (input rounds)
  "Salsa20 core over 16 words.  Returns the 16 words before the feed-forward and after it."
  (let ((x (copy-seq input)))
    (flet ((r (a n) (logand #xFFFFFFFF (logior (ash a n) (ash a (- n 32))))))
      (macrolet ((q (a b c d)
                   `(setf (aref x ,b) (logxor (aref x ,b) (r (logand #xFFFFFFFF (+ (aref x ,a) (aref x ,d))) 7))
                          (aref x ,c) (logxor (aref x ,c) (r (logand #xFFFFFFFF (+ (aref x ,b) (aref x ,a))) 9))
                          (aref x ,d) (logxor (aref x ,d) (r (logand #xFFFFFFFF (+ (aref x ,c) (aref x ,b))) 13))
                          (aref x ,a) (logxor (aref x ,a) (r (logand #xFFFFFFFF (+ (aref x ,d) (aref x ,c))) 18)))))
        (loop repeat (/ rounds 2)
              do (q 0 4 8 12) (q 5 9 13 1) (q 10 14 2 6) (q 15 3 7 11)
                 (q 0 1 2 3) (q 5 6 7 4) (q 10 11 8 9) (q 15 12 13 14))))
    (values x (map 'vector (lambda (a b) (logand #xFFFFFFFF (+ a b))) x input))))

(defun salsa-state (key n8-or-16 counter)
  (let ((w (make-array 16 :initial-element 0)))
    (setf (aref w 0) #x61707865 (aref w 5) #x3320646e (aref w 10) #x79622d32 (aref w 15) #x6b206574)
    (dotimes (i 4)
      (setf (aref w (+ 1 i)) (le-int key (* 4 i) (+ 4 (* 4 i)))
            (aref w (+ 11 i)) (le-int key (+ 16 (* 4 i)) (+ 20 (* 4 i)))))
    (if (= (length n8-or-16) 16)
        (dotimes (i 4) (setf (aref w (+ 6 i)) (le-int n8-or-16 (* 4 i) (+ 4 (* 4 i)))))
        (setf (aref w 6) (le-int n8-or-16 0 4) (aref w 7) (le-int n8-or-16 4 8)
              (aref w 8) (ldb (byte 32 0) counter) (aref w 9) (ldb (byte 32 32) counter)))
    w))

(defun ref-xsalsa20-xor (key nonce data)
  "Like ZMTP::XSALSA20-XOR: 32 keystream octets, then DATA XOR the keystream."
  (let* ((h (salsa20-block (salsa-state key (subseq nonce 0 16) 0) 20))
         (subkey (zmtp::make-octets 32)))
    (loop for word in '(0 5 10 15 6 7 8 9) for pos from 0 by 4
          do (dotimes (k 4) (setf (aref subkey (+ pos k)) (ldb (byte 8 (* 8 k)) (aref h word)))))
    (let* ((n (+ 32 (length data))) (out (zmtp::make-octets n)))
      (replace out data :start1 32)
      (loop for block from 0 for pos from 0 below n by 64
            do (let ((ks (nth-value 1 (salsa20-block (salsa-state subkey (subseq nonce 16 24) block) 20))))
                 (loop for i from pos below (min n (+ pos 64))
                       do (setf (aref out i) (logxor (aref out i)
                                                     (ldb (byte 8 (* 8 (mod (- i pos) 4))) (aref ks (floor (- i pos) 4))))))))
      out)))

(defun fuzz-boxes (rs)
  (let* ((key (proto-bytes 32 rs)) (nonce (proto-bytes 24 rs))
         (msg (proto-bytes (case (random 4 rs) (0 0) (1 (+ 15 (random 4 rs))) (2 (+ 62 (random 4 rs))) (t (random 300 rs))) rs)))
    (expect (equalp (zmtp::poly1305 key msg) (ref-poly1305 key msg)) :poly1305-ref "key ~S msg ~S" key msg)
    (expect (equalp (zmtp::xsalsa20-xor key nonce msg) (ref-xsalsa20-xor key nonce msg)) :xsalsa20-ref
            "key ~S nonce ~S msg ~S" key nonce msg)
    (let ((box (zmtp::secretbox msg nonce key)))
      (expect (equalp (zmtp::secretbox-open box nonce key) msg) :secretbox-roundtrip "~S" msg)
      ;; Any change to box, nonce or key must fail authentication.
      (let ((bad (proto-mutate box rs)))
        (unless (equalp bad box)
          (multiple-value-bind (status got) (run-target :secretbox-open (lambda () (zmtp::secretbox-open bad nonce key)) bad)
            (expect (or (not (eq status :ok)) (null got)) :secretbox-forgery "tampered box ~S opened" bad))))
      (let ((bad-nonce (copy-seq nonce)))
        (setf (aref bad-nonce (random 24 rs)) (logxor 1 (aref bad-nonce 0)))
        (unless (equalp bad-nonce nonce)
          (expect (null (zmtp::secretbox-open box bad-nonce key)) :secretbox-wrong-nonce "opened with nonce ~S" bad-nonce))))
    ;; box-open with arbitrary (possibly low-order) public keys
    (let ((pk (case (random 3 rs) (0 (zmtp::make-octets 32)) (1 (let ((v (zmtp::make-octets 32))) (setf (aref v 0) 1) v)) (t (proto-bytes 32 rs))))
          (junk (proto-bytes (rlen rs) rs)))
      (run-target :box-open (lambda () (zmtp::box-open junk nonce pk key)) (list pk junk)))))

;;; Handshakes

(defun curve-keys (rs)
  (let ((sk (proto-bytes 32 rs))) (values (zmtp::x25519-public sk) sk)))

(defun make-pair (kind rs)
  "Returns (values client server description)."
  (flet ((types ()
           (destructuring-bind (a b) (aref #((:req :rep) (:dealer :router) (:push :pull) (:pub :sub) (:pair :pair)) (random 5 rs))
             (if (zerop (random 2 rs)) (values a b) (values b a)))))
    (multiple-value-bind (ct st) (types)
      (ecase kind
        (:null (values (make-instance 'zmtp::null-mechanism :socket-type ct)
                       (make-instance 'zmtp::null-mechanism :socket-type st) kind))
        (:plain (values (make-instance 'zmtp::plain-client :socket-type ct :username (random-name rs) :password (random-name rs))
                        (make-instance 'zmtp::plain-server :socket-type st) kind))
        (:curve (multiple-value-bind (spk ssk) (curve-keys rs)
                  (multiple-value-bind (cpk csk) (curve-keys rs)
                    (values (make-instance 'zmtp::curve-client :socket-type ct :server-key spk :public-key cpk :secret-key csk
                                                               :routing-id (and (zerop (random 2 rs)) (proto-bytes (random 5 rs) rs)))
                            (make-instance 'zmtp::curve-server :socket-type st :public-key spk :secret-key ssk)
                            kind))))))))

(defun hello-padding-only-p (orig new)
  "True when NEW differs from the CURVE HELLO ORIG only inside the 72-octet padding."
  (and (= (length orig) (length new))
       (zmtp::command-name-p orig "HELLO")
       (loop for i below (length orig) always (or (= (aref orig i) (aref new i)) (<= 8 i 79)))))

(defun run-handshake (client server rs tamper)
  "Run the handshake.  Returns (values outcome tampered) where OUTCOME is :done or a
condition, and TAMPERED is true if a delivered command was changed in a way CURVE
must detect."
  (let ((to-server (copy-list (zmtp::mechanism-start client)))
        (to-client (copy-list (zmtp::mechanism-start server)))
        (seen '()) (tampered nil) (client-done nil) (server-done nil))
    (flet ((deliver (m body)
             (push body seen)
             (let ((sent body))
               (when (and tamper (zerop (random 4 rs)))
                 (setf sent (case (random 5 rs)
                              (0 (nth (random (length seen)) seen))   ; replay something seen
                              (1 (proto-bytes (rlen rs) rs))
                              (t (proto-mutate body rs))))
                 (unless (or (equalp sent body) (hello-padding-only-p body sent))
                   (setf tampered t)))
               (zmtp::mechanism-process m sent))))
      (handler-case
          (loop repeat 10
                do (when to-server
                     (multiple-value-bind (replies done) (deliver server (pop to-server))
                       (setf to-client (append to-client replies)) (when done (setf server-done t))))
                   (when to-client
                     (multiple-value-bind (replies done) (deliver client (pop to-client))
                       (setf to-server (append to-server replies)) (when done (setf client-done t))))
                   (when (and client-done server-done (null to-server) (null to-client))
                     (return (values :done tampered)))
                finally (return (values :stuck tampered)))
        (error (c) (values c tampered))))))

(defun fuzz-handshake (rs)
  (let ((kind (aref #(:null :plain :curve) (random 3 rs)))
        (tamper (zerop (random 2 rs))))
    (multiple-value-bind (client server) (make-pair kind rs)
      (let (outcome tampered)
        (multiple-value-setq (outcome tampered)
          (handler-case (run-handshake client server rs tamper)
            (serious-condition (c) (values c nil))))
        (typecase outcome
          ((eql :done)
           (expect (or tamper (and (zmtp::mechanism-peer-metadata client) (zmtp::mechanism-peer-metadata server)))
                   (list kind :no-metadata) "~A handshake completed without metadata" kind)
           (when (eq kind :curve)
             (expect (not tampered) :curve-accepted-tampering "CURVE handshake completed despite tampering")
             (unless tampered (fuzz-curve-messages client server rs))))
          ((eql :stuck) (expect tamper (list kind :stuck) "untampered ~A handshake did not finish" kind))
          (zmtp:zmtp-error (expect tamper (list kind :failed-clean) "untampered ~A handshake failed: ~A" kind outcome))
          (error (note-failure (list kind :handshake-unclean (type-of outcome))
                               "~A handshake signalled ~S: ~A" kind (type-of outcome) outcome))
          (t (note-failure (list kind :handshake-fatal (type-of outcome)) "~A handshake signalled non-error ~S" kind (type-of outcome))))))))

(defun fuzz-curve-messages (client server rs)
  "Exchange random frames both ways; tampered, replayed and reordered MESSAGEs must fail."
  (loop repeat (1+ (random 6 rs))
        do (multiple-value-bind (from to) (if (zerop (random 2 rs)) (values client server) (values server client))
             (let* ((body (proto-bytes (rlen rs) rs)) (more (zerop (random 2 rs))) (command (zerop (random 4 rs)))
                    (wire (zmtp::mechanism-encode from body more command)))
               (case (random 4 rs)
                 (0 (let ((bad (proto-mutate wire rs)))
                      (unless (equalp bad wire)
                        (multiple-value-bind (status) (run-target :curve-decode (lambda () (zmtp::mechanism-decode to bad nil t)) bad)
                          (expect (not (eq status :ok)) :curve-message-forgery "tampered MESSAGE ~S accepted" bad)))))
                 (1 (let ((later (zmtp::mechanism-encode from body more command)))
                      ;; Deliver the later one first, then the earlier one: reordering.
                      (zmtp::mechanism-decode to later nil t)
                      (multiple-value-bind (status) (run-target :curve-decode (lambda () (zmtp::mechanism-decode to wire nil t)) wire)
                        (expect (not (eq status :ok)) :curve-message-reorder "reordered MESSAGE accepted"))))
                 (t (multiple-value-bind (b m c) (zmtp::mechanism-decode to wire nil t)
                      (expect (and (equalp b body) (eq m more) (eq c command)) :curve-message-roundtrip
                              "~S ~S ~S came back as ~S ~S ~S" body more command b m c))
                    (multiple-value-bind (status) (run-target :curve-decode (lambda () (zmtp::mechanism-decode to wire nil t)) wire)
                      (expect (not (eq status :ok)) :curve-message-replay "replayed MESSAGE accepted"))))))))

;;; Driver

(defparameter *protocol-targets*
  '(fuzz-frames fuzz-greeting fuzz-commands fuzz-metadata fuzz-z85 fuzz-boxes fuzz-handshake))

(defun run-protocol-fuzz (&key (seed (get-universal-time)) (iterations #+sbcl 20000 #+ccl 1500 #-(or sbcl ccl) 800)
                            (threads 8))
  "Run ITERATIONS rounds of every protocol target on each of THREADS threads,
thread N seeded with SEED + N.  Prints a summary; returns the number of failure kinds.
The default (smaller on CCL and ECL, which are slower) takes about a minute."
  (let ((*failures* (zmtp::make-synchronized-hash-table :test 'equal))
        (start (get-internal-real-time)))
    (format t "~&;; zmtp protocol fuzz: seed ~D, ~D threads x ~D iterations~%" seed threads iterations)
    (let ((failures *failures*))
      (run-threads threads "protocol fuzz"
                   (lambda (tid)
                     (let ((*failures* failures)
                           (rs (seeded (+ seed tid))))
                       (dotimes (i iterations)
                         (dolist (target *protocol-targets*)
                           (handler-case (funcall target rs)
                             (serious-condition (c)
                               (note-failure (list target :harness (type-of c)) "~A escaped: ~A" target c)))))))))
    (maphash (lambda (kind entry)
               (format t "~&FAIL ~S x~D~%  ~A~%" kind (car entry) (subseq (cdr entry) 0 (min 600 (length (cdr entry))))))
             *failures*)
    (format t "~&;; done in ~,1Fs, ~D failure kinds~%"
            (/ (- (get-internal-real-time) start) internal-time-units-per-second)
            (hash-table-count *failures*))
    (hash-table-count *failures*)))
