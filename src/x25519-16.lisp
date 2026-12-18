;;;; x25519-16.lisp -- X25519 in fixnum arithmetic, for Lisps without a 64x64 multiply
;;;;
;;;; x25519.lisp uses 51-bit limbs, whose products need 128 bits.  SBCL computes
;;;; those with machine instructions; other Lisps can only do it with bignums,
;;;; which are slow and take time that depends on the operands.  This version
;;;; follows TweetNaCl instead: a field element is 16 signed limbs of 16 bits,
;;;; so a limb product is about 34 bits and a column of 16 of them, times 38,
;;;; stays under 2^44 -- comfortably a fixnum on any 64-bit Lisp.  Nothing here
;;;; reaches bignum arithmetic, and as in x25519.lisp the ladder always runs 255
;;;; steps, swaps with a mask, and indexes memory only by loop counters, so its
;;;; branches and memory accesses do not depend on the secret scalar.
;;;;
;;;; The helpers are all inline, so %X25519-16 compiles to one function that
;;;; calls nothing and, since its caller supplies all scratch space, allocates
;;;; nothing; the tests check its compiled code on SBCL, CCL and ECL.  Every
;;;; intermediate value has a declared type small enough that CCL and ECL, not
;;;; only SBCL, compile its arithmetic inline instead of calling generic (bignum-
;;;; capable) functions: the multiplications declare operand ranges that make
;;;; their products fixnums, and index sums are declared small.
;;;;
;;;; Limb bounds: GF-MUL's outputs are limbs of about 16 bits, so its inputs (sums
;;;; and differences of two outputs) are within about 2^17 in magnitude, a column
;;;; of 16 limb products within 2^38, and 38 times one within 2^44.  The ranges
;;;; declared in F* and F*38 (2^24 and 2^48) leave a wide margin.
;;;;
;;;; X25519-SCALARMULT uses this on every Lisp but SBCL.  The tests run both
;;;; versions everywhere and check that they agree.

(in-package #:zmtp)

;;; A field element is a simple vector of fixnums except on SBCL.  CCL and ECL
;;; store a (SIMPLE-ARRAY FIXNUM) as untagged 64-bit words and tag each element
;;; they read with a range check: a branch on the value, and a bignum if it fails.
;;; A simple vector holds the fixnums themselves, so reading one is a plain load.
(deftype gf () #+sbcl '(simple-array fixnum (16)) #-sbcl '(simple-vector 16))
(deftype gf-product () #+sbcl '(simple-array fixnum (31)) #-sbcl '(simple-vector 31))

(defun make-gf (&optional (size 16))
  #+sbcl (make-array size :element-type 'fixnum :initial-element 0)
  #-sbcl (make-array size :initial-element 0))

(defmacro gref (v i)
  "Limb I of V, a GF or GF-PRODUCT.  SETF-able."
  #+sbcl `(the fixnum (aref ,v ,i))
  #-sbcl `(the fixnum (svref ,v ,i)))
(defmacro f+ (a b) `(the fixnum (+ (the fixnum ,a) (the fixnum ,b))))
(defmacro f- (a &rest bs)
  "A minus each of BS in turn, every intermediate result a fixnum."
  (if bs `(f- (the fixnum (- (the fixnum ,a) (the fixnum ,(first bs)))) ,@(rest bs)) a))
(defmacro f* (a b)
  "The product of two limbs, each within 2^24 in magnitude."
  `(the fixnum (* (the (signed-byte 25) ,a) (the (signed-byte 25) ,b))))
(defmacro f*38 (a)
  "38 times A, a sum of limb products, within 2^48 in magnitude."
  `(the fixnum (* 38 (the (signed-byte 49) ,a))))

(defmacro ix (form)
  "FORM, a sum of small non-negative integers such as an index."
  `(the (integer 0 510) ,form))

(defmacro gf-loop ((var &optional (count 16)) &body body)
  `(loop for ,var of-type (integer 0 ,count) from 0 below ,count do (progn ,@body)))

(declaim (inline gf-copy gf-zero gf-carry gf-cswap gf-add gf-sub gf-mul gf-invert
                 gf-unpack gf-pack))

(defun gf-copy (o a)
  (declare (type gf o a) (optimize (speed 3) (safety 0) (debug 0)))
  (gf-loop (i) (setf (gref o i) (gref a i)))
  o)

(defun gf-zero (o)
  (declare (type gf o) (optimize (speed 3) (safety 0) (debug 0)))
  (gf-loop (i) (setf (gref o i) 0))
  o)

(defun gf-carry (o)
  "Propagate carries so each limb is back near 16 bits (TweetNaCl car25519)."
  (declare (type gf o) (optimize (speed 3) (safety 0) (debug 0)))
  (gf-loop (i)
    (setf (gref o i) (f+ (gref o i) 65536))
    (let ((c (ash (gref o i) -16)))
      (declare (type (signed-byte 34) c))
      (if (< i 15)                      ; on the loop counter only
          (setf (gref o (ix (1+ i))) (f+ (gref o (ix (1+ i))) (f- c 1)))
          (setf (gref o 0) (f+ (gref o 0) (f*38 (f- c 1)))))
      (setf (gref o i) (f- (gref o i) (the fixnum (ash c 16))))))
  o)

(defun gf-cswap (p q bit)
  "Swap P and Q if BIT is 1, without branching on BIT."
  (declare (type gf p q) (type (integer 0 1) bit) (optimize (speed 3) (safety 0) (debug 0)))
  ;; MASK and the LOGXOR are declared FIXNUM (not (INTEGER -1 0) and nothing):
  ;; ECL 24 compiles LOGAND to a call of its generic ECL_BOOLE otherwise.
  (let ((mask (- bit)))
    (declare (type fixnum mask))
    (gf-loop (i)
      (let ((x (logand mask (the fixnum (logxor (gref p i) (gref q i))))))
        (declare (type fixnum x))
        (setf (gref p i) (logxor (gref p i) x)
              (gref q i) (logxor (gref q i) x))))))

(defun gf-add (o a b)
  (declare (type gf o a b) (optimize (speed 3) (safety 0) (debug 0)))
  (gf-loop (i) (setf (gref o i) (f+ (gref a i) (gref b i))))
  o)

(defun gf-sub (o a b)
  (declare (type gf o a b) (optimize (speed 3) (safety 0) (debug 0)))
  (gf-loop (i) (setf (gref o i) (f- (gref a i) (gref b i))))
  o)

(defun gf-mul (o a b tmp)
  "O = A * B mod p.  TMP is scratch: a GF-PRODUCT.  O may be A or B."
  (declare (type gf o a b) (type gf-product tmp)
           (optimize (speed 3) (safety 0) (debug 0)))
  (gf-loop (i 31) (setf (gref tmp i) 0))
  (gf-loop (i)
    (let ((ai (gref a i)))
      (declare (type fixnum ai))
      (gf-loop (j)
        (setf (gref tmp (ix (+ i j))) (f+ (gref tmp (ix (+ i j))) (f* ai (gref b j)))))))
  ;; 2^256 = 38 mod p
  (gf-loop (i 15)
    (setf (gref tmp i) (f+ (gref tmp i) (f*38 (gref tmp (ix (+ i 16)))))))
  (gf-loop (i) (setf (gref o i) (gref tmp i)))
  (gf-carry o)
  (gf-carry o))

(defun gf-invert (o i tmp c)
  "O = I^(p-2) = 1/I.  TMP and C are scratch."
  (declare (type gf o i c) (type gf-product tmp) (optimize (speed 3) (safety 0) (debug 0)))
  (gf-copy c i)
  (loop for a of-type (integer -1 253) from 253 downto 0
        do (gf-mul c c c tmp)
           (case a                       ; on the loop counter only
             ((2 4))
             (t (gf-mul c c i tmp))))
  (gf-copy o c))

(defun gf-unpack (o bytes)
  (declare (type gf o) (type octets32 bytes) (optimize (speed 3) (safety 0) (debug 0)))
  (gf-loop (i)
    (let ((k (ix (+ i i))))
      (declare (type (integer 0 30) k))
      (setf (gref o i) (logior (aref bytes k)
                               (the (unsigned-byte 16) (ash (aref bytes (ix (1+ k))) 8))))))
  (setf (gref o 15) (logand (gref o 15) #x7fff))
  o)

(defun gf-pack (out n m tt)
  "Write the canonical 32-octet encoding of N to OUT.  M and TT are scratch."
  (declare (type octets32 out) (type gf n m tt) (optimize (speed 3) (safety 0) (debug 0)))
  (gf-copy tt n)
  (gf-carry tt) (gf-carry tt) (gf-carry tt)
  (loop for j of-type (integer 0 2) from 0 below 2
        do (setf (gref m 0) (f- (gref tt 0) #xffed))
           (loop for i of-type (integer 1 15) from 1 below 15
                 do (setf (gref m i) (f- (gref tt i) #xffff (logand (the fixnum (ash (gref m (ix (1- i))) -16)) 1))
                          (gref m (ix (1- i))) (logand (gref m (ix (1- i))) #xffff)))
           (setf (gref m 15) (f- (gref tt 15) #x7fff (logand (the fixnum (ash (gref m 14) -16)) 1)))
           (let ((b (logand (the fixnum (ash (gref m 15) -16)) 1)))
             (declare (type (integer 0 1) b))
             (setf (gref m 14) (logand (gref m 14) #xffff))
             (gf-cswap tt m (the (integer 0 1) (- 1 b)))))
  (gf-loop (i)
    (let ((k (ix (+ i i))))
      (declare (type (integer 0 30) k))
      (setf (aref out k) (logand (gref tt i) #xff)
            (aref out (ix (1+ k))) (logand (the fixnum (ash (gref tt i) -8)) #xff))))
  out)

(defun %x25519-16 (scalar u out z x a b c d e f a24 s1 s2 tmp)
  "The ladder, as in %X25519, in 16-bit limbs.  Z (32 octets), X .. S2 (GFs) and
TMP (a GF-PRODUCT) are scratch space supplied by the caller, so that nothing here
allocates.  Their contents on entry do not matter; on exit they are all zero."
  (declare (type octets32 scalar u out z) (type gf x a b c d e f a24 s1 s2)
           (type gf-product tmp) (optimize (speed 3) (safety 0) (debug 0)))
  (loop for i of-type (integer 0 32) from 0 below 32
        do (setf (aref z i) (aref scalar i)))
  ;; Clamp the scalar (RFC 7748 decodeScalar25519).
  (setf (aref z 0) (logand (aref z 0) 248)
        (aref z 31) (logior (logand (aref z 31) 127) 64))
  (gf-unpack x u)
  (gf-copy b x)
  (gf-zero a) (gf-zero c) (gf-zero d) (gf-zero a24)
  (setf (gref a 0) 1 (gref d 0) 1
        (gref a24 0) #xdb41 (gref a24 1) 1) ; 121665
  ;; Ladder bit I is bit 7 of CUR, which holds byte I/8 of the scalar shifted left
  ;; by 7 - I mod 8.  Every shift is by a constant, since some Lisps call a
  ;; function for a shift by a variable amount.  Bit 255 is not used.
  (let ((cur (aref z 31)))
    (declare (type (unsigned-byte 8) cur))
    (setf cur (logand (ix (+ cur cur)) #xff))
    (loop for i of-type (integer -1 254) from 254 downto 0
          do (when (= (logand i 7) 7)         ; on the loop counter only
               (setf cur (aref z (ash i -3))))
             (let ((bit (ash cur -7)))
               (declare (type (integer 0 1) bit))
               (setf cur (logand (ix (+ cur cur)) #xff))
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
               (gf-cswap c d bit))))
  (gf-invert c c tmp s1)
  (gf-mul a a c tmp)
  (gf-pack out a s1 s2)
  ;; Wipe the clamped scalar and every secret-dependent intermediate.
  (loop for i of-type (integer 0 32) from 0 below 32 do (setf (aref z i) 0))
  (gf-loop (i 31) (setf (gref tmp i) 0))
  (gf-zero x) (gf-zero a) (gf-zero b) (gf-zero c) (gf-zero d)
  (gf-zero e) (gf-zero f) (gf-zero a24) (gf-zero s1) (gf-zero s2)
  out)

(defun x25519-scalarmult-16 (scalar u)
  "X25519-SCALARMULT computed in 16-bit limbs."
  (let ((scalar (to-octets scalar))
        (u (to-octets u)))
    (unless (and (= (length scalar) 32) (= (length u) 32))
      (error 'invalid-argument :message "X25519 needs 32-octet scalar and point"))
    (%x25519-16 scalar u (make-octets 32) (make-octets 32)
                (make-gf) (make-gf) (make-gf) (make-gf) (make-gf) (make-gf)
                (make-gf) (make-gf) (make-gf) (make-gf) (make-gf 31))))

(defun x25519-scalarmult (scalar u)
  "RFC 7748 X25519: multiply the u-coordinate U (32 octets) by SCALAR (32 octets).
Returns a fresh 32-octet vector.  Constant-time on SBCL with 51-bit limbs
(x25519.lisp), elsewhere with 16-bit limbs (this file)."
  #+sbcl (x25519-scalarmult-51 scalar u)
  #-sbcl (x25519-scalarmult-16 scalar u))
