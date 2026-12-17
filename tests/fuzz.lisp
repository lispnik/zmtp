;;;; tests/fuzz.lisp -- randomized differential testing of X25519
;;;;
;;;; The field operations are checked against bignum arithmetic mod p, with limbs
;;;; biased towards the edges of their documented bounds; X25519 itself against a
;;;; bignum transcription of RFC 7748 and against Ironclad, including calls that
;;;; reuse dirty scratch space.  Both implementations are checked on every
;;;; Lisp: the 51-bit-limb one (X25519-SCALARMULT-51, used on SBCL) and the
;;;; 16-bit-limb one (X25519-SCALARMULT-16, used on CCL and ECL).  Inputs favour
;;;; values near p, 2^255 and the 2^51 limb boundaries, sparse and dense bit patterns, and all-0x00/0x7F/0x80/0xFF.
;;;;
;;;;   (asdf:test-system "zmtp/fuzz")                      ; quick run, random seed
;;;;   (zmtp-fuzz:run-fuzz :field 4000000 :e2e 60000 :seed 42)  ; longer, reproducible

(defpackage #:zmtp-fuzz
  (:use #:common-lisp)
  (:import-from #:zmtp #:make-fe #:fe-mul #:fe-add #:fe-sub #:fe-pack #:fe-unpack
                #:fe-invert #:make-octets #:x25519-scalarmult #:%x25519)
  (:export #:run-fuzz))

(in-package #:zmtp-fuzz)

;; Call the field operations out of line, so that redefining or wrapping them
;; (e.g. to check that the fuzzer catches a planted bug) takes effect here.
(declaim (notinline fe-mul fe-add fe-sub fe-pack fe-unpack fe-invert))

(defun seeded (seed)
  "A RANDOM-STATE determined by the integer SEED (reproducible on a given Lisp)."
  (zmtp-tests::seeded-random-state seed))

(defun run-threads (n name fn)
  "Run (FN i) for i below N, each on its own thread, and wait for them all."
  (let ((threads (loop for i below n
                       collect (let ((i i))
                                 (bt2:make-thread (lambda ()
                                                    ;; BT2 threads start with it true.
                                                    (let ((*print-readably* nil)) (funcall fn i)))
                                                  :name name)))))
    ;; Not BT2:JOIN-THREAD, which can hang on CCL for a thread that has already ended.
    (dolist (th threads) (loop until (zmtp::join-thread-within th 60)))))

(defconstant +p+ (- (expt 2 255) 19))
(defvar *fail* 0)
(defvar *lock* (zmtp::make-mutex "fuzz"))
(defmacro check (test fmt &rest args)
  `(unless ,test
     (zmtp::with-mutex (*lock*)
       (when (< (incf *fail*) 20) (format t "~&FAIL: ~@?~%" ,fmt ,@args)))))

;;; Helpers
(defun fe-val (f) (loop for i below 5 sum (ash (aref f i) (* 51 i))))
(defun fe-of (limbs) (make-array 5 :element-type '(unsigned-byte 64) :initial-contents limbs))
(defun bytes->int (b) (loop for i below 32 sum (ash (aref b i) (* 8 i))))
(defun int->bytes (n) (let ((v (make-octets 32))) (dotimes (i 32 v) (setf (aref v i) (ldb (byte 8 (* 8 i)) n)))))

;;; Edge-biased limb below BOUND.
(defun limb (bound rs)
  (case (random 10 rs)
    (0 0) (1 (1- bound)) (2 (- bound 1 (random 64 rs))) (3 (1- (ash 1 51)))
    (4 (ash 1 51)) (5 (random 64 rs)) (6 (ash 1 (random (integer-length (1- bound)) rs)))
    (t (random bound rs))))
(defun rand-fe (bound rs &optional (bound1 bound))
  (fe-of (loop for i below 5 collect (min (1- (if (= i 1) bound1 bound)) (limb (if (= i 1) bound1 bound) rs)))))
(defun rand-mul-output (rs) (rand-fe (ash 1 51) rs (+ (ash 1 51) (ash 1 12))))

;;; Field-level fuzz
(defun fuzz-field (n rs)
  (dotimes (k n)
    ;; fe-mul with inputs < 2^53, including aliasing
    (let* ((a (rand-fe (ash 1 53) rs)) (b (rand-fe (ash 1 53) rs))
           (va (fe-val a)) (vb (fe-val b)) (want (mod (* va vb) +p+)))
      (flet ((ok (o what)
               (check (= (mod (fe-val o) +p+) want) "fe-mul ~A ~A ~A" what a b)
               (check (and (< (aref o 1) (+ (ash 1 51) (ash 1 12)))
                           (every (lambda (i) (< (aref o i) (ash 1 51))) '(0 2 3 4)))
                      "fe-mul bound ~A ~A ~A -> ~A" what a b o)))
        (ok (fe-mul (make-fe) a b) "fresh")
        (let ((a2 (copy-seq a))) (ok (fe-mul a2 a2 b) "o=a"))
        (let ((b2 (copy-seq b))) (ok (fe-mul b2 a b2) "o=b")))
      (let ((a2 (copy-seq a)))
        (fe-mul a2 a2 a2)
        (check (= (mod (fe-val a2) +p+) (mod (* va va) +p+)) "fe-sq ~A" a)))
    ;; fe-add / fe-sub on fe-mul outputs
    (let* ((a (rand-mul-output rs)) (b (rand-mul-output rs))
           (s (fe-add (make-fe) a b)) (d (fe-sub (make-fe) a b)))
      (check (= (fe-val s) (+ (fe-val a) (fe-val b))) "fe-add ~A ~A" a b)
      (check (every (lambda (x) (< x (ash 1 53))) s) "fe-add bound ~A ~A" a b)
      (check (= (mod (fe-val d) +p+) (mod (- (fe-val a) (fe-val b)) +p+)) "fe-sub ~A ~A" a b)
      (check (every (lambda (x) (< x (ash 1 53))) d) "fe-sub bound ~A ~A" a b)
      ;; and feeding those into fe-mul (the ladder does)
      (let ((o (fe-mul (make-fe) s d)))
        (check (= (mod (fe-val o) +p+) (mod (* (fe-val s) (fe-val d)) +p+)) "mul(add,sub) ~A ~A" a b)))
    ;; fe-pack of fe-mul outputs, including non-canonical values >= p
    (let* ((h (if (zerop (random 4 rs))
                  (let ((v (+ +p+ (- (random 40 rs) 20))))  ; around p, sometimes >= p
                    (setf v (max 0 v))
                    (fe-of (loop for i below 5 collect (ldb (byte 51 (* 51 i)) v))))
                  (rand-mul-output rs)))
           (out (fe-pack (make-octets 32) h (make-fe))))
      (check (= (bytes->int out) (mod (fe-val h) +p+)) "fe-pack ~A -> ~A" h out))
    ;; fe-unpack
    (let* ((u (rand-bytes rs)) (o (fe-unpack (make-fe) u)))
      (check (= (fe-val o) (ldb (byte 255 0) (bytes->int u))) "fe-unpack ~A" u)
      (check (every (lambda (x) (< x (ash 1 51))) o) "fe-unpack bound ~A" u))
    ;; fe-invert (fewer: 254 squarings each)
    (when (zerop (mod k 16))
      (let* ((i (rand-mul-output rs)) (vi (mod (fe-val i) +p+))
             (o (fe-invert (make-fe) i (make-fe))))
        (check (= (mod (* vi (fe-val o)) +p+) (if (zerop vi) 0 1)) "fe-invert ~A" i)))))

;;; Structured random 32-byte strings
(defun rand-bytes (rs)
  (let ((v (make-octets 32)))
    (case (random 8 rs)
      (0 (dotimes (i 32) (setf (aref v i) (random 256 rs))))
      (1 (dotimes (i 32) (setf (aref v i) (aref #(0 255 128 127 1 254) (random 6 rs)))))
      (2 (dotimes (j (random 6 rs)) (let ((b (random 256 rs))) (setf (ldb (byte 1 (mod b 8)) (aref v (ash b -3))) 1))))
      (3 (fill v 255) (dotimes (j (random 6 rs)) (let ((b (random 256 rs))) (setf (ldb (byte 1 (mod b 8)) (aref v (ash b -3))) 0))))
      (4 (replace v (int->bytes (ldb (byte 256 0) (+ (* (random 2 rs) +p+) (- (random 64 rs) 32) (if (zerop (random 2 rs)) 0 +p+))))))
      (5 (replace v (int->bytes (ldb (byte 256 0) (+ (ash 1 (* 51 (random 6 rs))) (- (random 16 rs) 8))))))
      (6 (replace v (int->bytes (ldb (byte 256 0) (+ (expt 2 255) (- (random 64 rs) 32))))))
      (t (dotimes (i 32) (setf (aref v i) (random 256 rs)))))
    v))

;;; RFC 7748 reference (bignums)
(defun ref-x25519 (k u)
  (let* ((k (bytes->int k)) (u (mod (ldb (byte 255 0) (bytes->int u)) +p+))
         (k (logior (logand k (lognot 7) (1- (expt 2 255))) (expt 2 254)))
         (x1 u) (x2 1) (z2 0) (x3 u) (z3 1) (swap 0))
    (loop for tt from 254 downto 0
          do (let ((kt (ldb (byte 1 tt) k)))
               (setf swap (logxor swap kt))
               (when (= swap 1) (rotatef x2 x3) (rotatef z2 z3))
               (setf swap kt)
               (let* ((a (mod (+ x2 z2) +p+)) (aa (mod (* a a) +p+))
                      (b (mod (- x2 z2) +p+)) (bb (mod (* b b) +p+)) (e (mod (- aa bb) +p+))
                      (c (mod (+ x3 z3) +p+)) (d (mod (- x3 z3) +p+))
                      (da (mod (* d a) +p+)) (cb (mod (* c b) +p+)))
                 (setf x3 (mod (expt (+ da cb) 2) +p+)
                       z3 (mod (* x1 (expt (- da cb) 2)) +p+)
                       x2 (mod (* aa bb) +p+)
                       z2 (mod (* e (+ aa (* 121665 e))) +p+)))))
    (when (= swap 1) (rotatef x2 x3) (rotatef z2 z3))
    (int->bytes (mod (* x2 (mod-expt z2 (- +p+ 2) +p+)) +p+))))
(defun mod-expt (b e m) (let ((r 1)) (loop while (plusp e) do (when (oddp e) (setf r (mod (* r b) m))) (setf b (mod (* b b) m) e (ash e -1))) r))

(defun fuzz-e2e (n rs)
  ;; Reused, never-cleared scratch: exercises the entry zeroing and the exit wipe.
  (let ((z (make-octets 32)) (fes (loop repeat 9 collect (make-fe)))
        (z16 (make-octets 32)) (gfs (append (loop repeat 10 collect (zmtp::make-gf))
                                            (list (zmtp::make-gf 31)))))
    (dolist (f fes) (fill f (1- (ash 1 52)))) (fill z 255)
    (dolist (g gfs) (fill g most-positive-fixnum)) (fill z16 255)
    (dotimes (k n)
      (let* ((sk (rand-bytes rs)) (u (rand-bytes rs))
             (want (ref-x25519 sk u))
             (got (x25519-scalarmult sk u))
             (out (make-octets 32)))
        (check (equalp got want) "x25519 sk=~A u=~A got ~A want ~A" sk u got want)
        ;; Both implementations, whichever one X25519-SCALARMULT uses on this Lisp.
        (let ((got51 (zmtp::x25519-scalarmult-51 sk u)))
          (check (equalp got51 want) "x25519-51 sk=~A u=~A got ~A want ~A" sk u got51 want))
        (let ((got16 (zmtp::x25519-scalarmult-16 sk u)))
          (check (equalp got16 want) "x25519-16 sk=~A u=~A got ~A want ~A" sk u got16 want))
        (apply #'%x25519 sk u out z fes)
        (check (equalp out want) "%x25519 reused scratch sk=~A u=~A" sk u)
        (check (and (every #'zerop z) (every (lambda (f) (every #'zerop f)) fes)) "not wiped")
        (apply #'zmtp::%x25519-16 sk u out z16 gfs)
        (check (equalp out want) "%x25519-16 reused scratch sk=~A u=~A" sk u)
        (check (and (every #'zerop z16) (every (lambda (g) (every #'zerop g)) gfs)) "16 not wiped")
        (when (zerop (mod k 8))
          (check (equalp got (zmtp-tests::ironclad-x25519 sk u)) "ironclad sk=~A u=~A" sk u))
        ;; refill scratch with junk sometimes
        (when (zerop (random 3 rs))
          (dolist (f fes) (dotimes (i 5) (setf (aref f i) (random (ash 1 64) rs))))
          (dotimes (i 32) (setf (aref z i) (random 256 rs)))
          (dolist (g gfs) (dotimes (i (length g)) (setf (aref g i) (- (random (ash 1 60) rs) (ash 1 59)))))
          (dotimes (i 32) (setf (aref z16 i) (random 256 rs))))))))

(defun run-fuzz (&key (threads 8)
                   (field #+sbcl 200000 #+ccl 20000 #-(or sbcl ccl) 5000)
                   (e2e #+sbcl 4000 #+ccl 150 #-(or sbcl ccl) 50)
                   (seed (get-universal-time)))
  "Run FIELD field-level and E2E end-to-end iterations on each of THREADS threads,
thread N seeded with SEED + N.  Returns the number of failures.  The defaults take
about 30-60 s: elsewhere than SBCL the 51-bit field code runs on bignums and the
threads barely run in parallel, so they are 10-80x smaller there."
  (setf *fail* 0)
  (format t "~&seed ~D, ~D threads, ~D field iterations and ~D e2e per thread~%" seed threads field e2e)
  (let ((start (get-internal-real-time)))
    (run-threads threads "x25519 fuzz"
                 (lambda (tid)
                   (let ((rs (seeded (+ seed tid))))
                     (handler-case (progn (fuzz-field field rs)
                                          (fuzz-e2e e2e rs))
                       (serious-condition (c)
                         (check nil "thread ~D escaped with ~S: ~A" tid (type-of c) c))))))
    (format t "~&done in ~,1Fs, ~D failures~%" (/ (- (get-internal-real-time) start) internal-time-units-per-second) *fail*))
  *fail*)
