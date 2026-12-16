;;;; x25519-16.lisp -- X25519 in fixnum arithmetic, for Lisps without a 64x64 multiply
;;;;
;;;; x25519.lisp uses 51-bit limbs, whose products need 128 bits.  SBCL computes
;;;; those with machine instructions; other Lisps can only do it with bignums,
;;;; which are slow and take time that depends on the operands.  This version
;;;; follows TweetNaCl instead: a field element is 16 signed limbs of 16 bits,
;;;; so a limb product is at most 34 bits and a column of 16 of them, times 38,
;;;; stays under 2^44 -- comfortably a fixnum on any 64-bit Lisp.  Nothing here
;;;; reaches bignum arithmetic, and as in x25519.lisp the ladder always runs 255
;;;; steps, swaps with a mask, and indexes memory only by loop counters, so its
;;;; branches and memory accesses do not depend on the secret scalar.
;;;;
;;;; X25519-SCALARMULT uses this on every Lisp but SBCL.  The tests run both
;;;; versions everywhere and check that they agree.

(in-package #:zmtp)

(deftype gf () '(simple-array fixnum (16)))

(declaim (inline make-gf))
(defun make-gf () (make-array 16 :element-type 'fixnum :initial-element 0))

(defmacro f+ (&rest args) `(the fixnum (+ ,@(mapcar (lambda (a) `(the fixnum ,a)) args))))
(defmacro f- (&rest args) `(the fixnum (- ,@(mapcar (lambda (a) `(the fixnum ,a)) args))))
(defmacro f* (a b) `(the fixnum (* (the fixnum ,a) (the fixnum ,b))))

(defmacro gf-loop ((var) &body body)
  `(loop for ,var of-type fixnum from 0 below 16 do (progn ,@body)))

(defun gf-carry (o)
  "Propagate carries so each limb is back near 16 bits (TweetNaCl car25519)."
  (declare (type gf o) (optimize (speed 3) (safety 0) (debug 0)))
  (gf-loop (i)
    (setf (aref o i) (f+ (aref o i) 65536))
    (let ((c (ash (aref o i) -16)))
      (declare (type fixnum c))
      (if (< i 15)                      ; on the loop counter only
          (setf (aref o (1+ i)) (f+ (aref o (1+ i)) (f- c 1)))
          (setf (aref o 0) (f+ (aref o 0) (f* 38 (f- c 1)))))
      (setf (aref o i) (f- (aref o i) (the fixnum (ash c 16))))))
  o)

(defun gf-cswap (p q bit)
  "Swap P and Q if BIT is 1, without branching on BIT."
  (declare (type gf p q) (type (integer 0 1) bit) (optimize (speed 3) (safety 0) (debug 0)))
  (let ((mask (lognot (- bit 1))))
    (declare (type fixnum mask))
    (gf-loop (i)
      (let ((x (logand mask (logxor (aref p i) (aref q i)))))
        (declare (type fixnum x))
        (setf (aref p i) (logxor (aref p i) x)
              (aref q i) (logxor (aref q i) x))))))

(defun gf-add (o a b)
  (declare (type gf o a b) (optimize (speed 3) (safety 0) (debug 0)))
  (gf-loop (i) (setf (aref o i) (f+ (aref a i) (aref b i))))
  o)

(defun gf-sub (o a b)
  (declare (type gf o a b) (optimize (speed 3) (safety 0) (debug 0)))
  (gf-loop (i) (setf (aref o i) (f- (aref a i) (aref b i))))
  o)

(defun gf-mul (o a b tmp)
  "O = A * B mod p.  TMP is scratch: a fixnum vector of 31 elements.  O may be A or B."
  (declare (type gf o a b) (type (simple-array fixnum (31)) tmp)
           (optimize (speed 3) (safety 0) (debug 0)))
  (fill tmp 0)
  (gf-loop (i)
    (let ((ai (aref a i)))
      (declare (type fixnum ai))
      (gf-loop (j)
        (setf (aref tmp (+ i j)) (f+ (aref tmp (+ i j)) (f* ai (aref b j)))))))
  ;; 2^256 = 38 mod p
  (loop for i of-type fixnum from 0 below 15
        do (setf (aref tmp i) (f+ (aref tmp i) (f* 38 (aref tmp (+ i 16))))))
  (gf-loop (i) (setf (aref o i) (aref tmp i)))
  (gf-carry o)
  (gf-carry o))

(defun gf-invert (o i tmp c)
  "O = I^(p-2) = 1/I.  TMP and C are scratch."
  (declare (type gf o i c) (optimize (speed 3) (safety 0) (debug 0)))
  (replace c i)
  (loop for a of-type fixnum from 253 downto 0
        do (gf-mul c c c tmp)
           (unless (or (= a 2) (= a 4))  ; on the loop counter only
             (gf-mul c c i tmp)))
  (replace o c))

(defun gf-unpack (o bytes)
  (declare (type gf o) (type octets32 bytes) (optimize (speed 3) (safety 0) (debug 0)))
  (gf-loop (i)
    (setf (aref o i) (+ (aref bytes (* 2 i)) (ash (aref bytes (1+ (* 2 i))) 8))))
  (setf (aref o 15) (logand (aref o 15) #x7fff))
  o)

(defun gf-pack (out n m tt)
  "Write the canonical 32-octet encoding of N to OUT.  M and TT are scratch."
  (declare (type octets32 out) (type gf n m tt) (optimize (speed 3) (safety 0) (debug 0)))
  (replace tt n)
  (gf-carry tt) (gf-carry tt) (gf-carry tt)
  (dotimes (j 2)
    (setf (aref m 0) (- (aref tt 0) #xffed))
    (loop for i of-type fixnum from 1 below 15
          do (setf (aref m i) (- (aref tt i) #xffff (logand (ash (aref m (1- i)) -16) 1))
                   (aref m (1- i)) (logand (aref m (1- i)) #xffff)))
    (setf (aref m 15) (- (aref tt 15) #x7fff (logand (ash (aref m 14) -16) 1)))
    (let ((b (logand (ash (aref m 15) -16) 1)))
      (setf (aref m 14) (logand (aref m 14) #xffff))
      (gf-cswap tt m (- 1 b))))
  (gf-loop (i)
    (setf (aref out (* 2 i)) (logand (aref tt i) #xff)
          (aref out (1+ (* 2 i))) (logand (ash (aref tt i) -8) #xff)))
  out)

(defun %x25519-16 (scalar u out)
  "The ladder, as in %X25519, in 16-bit limbs."
  (declare (type octets32 scalar u out) (optimize (speed 3) (safety 0) (debug 0)))
  (let ((z (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0))
        (x (make-gf)) (a (make-gf)) (b (make-gf)) (c (make-gf)) (d (make-gf))
        (e (make-gf)) (f (make-gf)) (a24 (make-gf)) (s1 (make-gf)) (s2 (make-gf))
        (tmp (make-array 31 :element-type 'fixnum :initial-element 0)))
    (declare (type gf x a b c d e f a24 s1 s2))
    (replace z scalar)
    ;; Clamp the scalar (RFC 7748 decodeScalar25519).
    (setf (aref z 0) (logand (aref z 0) 248)
          (aref z 31) (logior (logand (aref z 31) 127) 64))
    (gf-unpack x u)
    (replace b x)
    (setf (aref a 0) 1 (aref d 0) 1
          (aref a24 0) #xdb41 (aref a24 1) 1) ; 121665
    (loop for i of-type fixnum from 254 downto 0
          do (let ((bit (ldb (byte 1 (logand i 7)) (aref z (ash i -3)))))
               (gf-cswap a b bit)
               (gf-cswap c d bit)
               (gf-add e a c)
               (gf-sub a a c)
               (gf-add c b d)
               (gf-sub b b d)
               (gf-mul d e e tmp)
               (gf-mul f a a tmp)
               (gf-mul a c a tmp)
               (gf-mul c b e tmp)
               (gf-add e a c)
               (gf-sub a a c)
               (gf-mul b a a tmp)
               (gf-sub c d f)
               (gf-mul a c a24 tmp)
               (gf-add a a d)
               (gf-mul c c a tmp)
               (gf-mul a d f tmp)
               (gf-mul d b x tmp)
               (gf-mul b e e tmp)
               (gf-cswap a b bit)
               (gf-cswap c d bit)))
    (gf-invert c c tmp s1)
    (gf-mul a a c tmp)
    (gf-pack out a s1 s2)
    ;; Wipe the clamped scalar and every secret-dependent intermediate.
    (fill z 0) (fill tmp 0)
    (dolist (g (list x a b c d e f a24 s1 s2))
      (fill (the gf g) 0))
    out))

(defun x25519-scalarmult-16 (scalar u)
  "X25519-SCALARMULT computed in 16-bit limbs."
  (let ((scalar (to-octets scalar))
        (u (to-octets u)))
    (unless (and (= (length scalar) 32) (= (length u) 32))
      (error 'invalid-argument :message "X25519 needs 32-octet scalar and point"))
    (%x25519-16 scalar u (make-octets 32))))

(defun x25519-scalarmult (scalar u)
  "RFC 7748 X25519: multiply the u-coordinate U (32 octets) by SCALAR (32 octets).
Returns a fresh 32-octet vector.  Constant-time on SBCL with 51-bit limbs
(x25519.lisp), elsewhere with 16-bit limbs (this file)."
  #+sbcl (x25519-scalarmult-51 scalar u)
  #-sbcl (x25519-scalarmult-16 scalar u))
