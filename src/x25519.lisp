;;;; x25519.lisp -- constant-time X25519 (RFC 7748)
;;;;
;;;; A field element mod p = 2^255-19 is 5 unsigned limbs of 51 bits (the
;;;; "donna-64" representation).  Limb products need 128 bits; they are formed
;;;; from the low word (a modular multiply) and SB-KERNEL:%MULTIPLY-HIGH, which
;;;; SBCL compiles inline to a single instruction (UMULH on arm64, MUL on
;;;; x86-64).  Every other operation is (unsigned-byte 64) modular arithmetic,
;;;; written so that SBCL emits plain machine-word instructions: nothing ever
;;;; reaches generic (bignum-capable) arithmetic, whose time depends on the size
;;;; of its operands.  Carries out of 64-bit additions are computed with bit
;;;; operations, not comparisons.
;;;;
;;;; The ladder always runs 255 steps, swaps with a mask instead of a branch,
;;;; and indexes memory only by constants, so neither its branches nor its
;;;; memory accesses depend on the secret scalar.  The tests check the results
;;;; against RFC 7748 and Ironclad, and check the compiled code.
;;;;
;;;; Limb bounds (the code relies on them; see FE-MUL):
;;;;   FE-MUL output:  limb 1 < 2^51 + 2^12, the others < 2^51
;;;;   FE-ADD of two FE-MUL outputs:  < 2^53
;;;;   FE-SUB a - b:  computes a + 2p - b, so b must be an FE-MUL output; < 2^53
;;;;   FE-MUL inputs:  < 2^53

(in-package #:zmtp)

(deftype fe () '(simple-array (unsigned-byte 64) (5)))
(deftype octets32 () '(simple-array (unsigned-byte 8) (32)))

(defconstant +mask51+ (1- (ash 1 51)))

(defmacro u64 (form)
  "FORM modulo 2^64: tells SBCL to use machine-word (modular) arithmetic."
  `(logand #xFFFFFFFFFFFFFFFF ,form))

(defmacro unroll ((var count) &body body)
  "BODY repeated COUNT times with VAR bound to the constants 0 .. COUNT-1."
  `(progn ,@(loop for i below count
                  collect `(symbol-macrolet ((,var ,i)) ,@body))))

(defun make-fe ()
  (make-array 5 :element-type '(unsigned-byte 64) :initial-element 0))

(defmacro with-limbs ((prefix fe) &body body)
  "Bind PREFIX0 .. PREFIX4 (interned in PREFIX's package) to the limbs of FE."
  (let ((names (loop for i below 5
                     ;; SYMBOL-NAME, not ~A, so that *PRINT-CASE* cannot change the names.
                     collect (intern (concatenate 'string (symbol-name prefix)
                                                  (write-to-string i :base 10 :radix nil))
                                     (symbol-package prefix)))))
    `(let ,(loop for name in names for i from 0 collect `(,name (aref ,fe ,i)))
       (declare (type (unsigned-byte 64) ,@names))
       ,@body)))

(declaim (inline fe-zero fe-copy fe-cswap fe-add fe-sub fe-mul fe-carry))

(defun fe-zero (o)
  (declare (type fe o) (optimize (speed 3) (safety 0) (debug 0)))
  (unroll (i 5) (setf (aref o i) 0))
  o)

(defun fe-copy (o a)
  (declare (type fe o a) (optimize (speed 3) (safety 0) (debug 0)))
  (unroll (i 5) (setf (aref o i) (aref a i)))
  o)

(defun fe-cswap (p q bit)
  "Swap P and Q when BIT is 1, using a mask, never a branch."
  (declare (type fe p q) (type (integer 0 1) bit) (optimize (speed 3) (safety 0) (debug 0)))
  (let ((mask (u64 (- bit))))
    (unroll (i 5)
      (let ((x (logand mask (logxor (aref p i) (aref q i)))))
        (setf (aref p i) (logxor (aref p i) x)
              (aref q i) (logxor (aref q i) x))))))

(defun fe-add (o a b)
  (declare (type fe o a b) (optimize (speed 3) (safety 0) (debug 0)))
  (unroll (i 5) (setf (aref o i) (u64 (+ (aref a i) (aref b i)))))
  o)

(defun fe-sub (o a b)
  "O = A - B, computed as A + 2p - B so that no limb goes negative."
  (declare (type fe o a b) (optimize (speed 3) (safety 0) (debug 0)))
  ;; 2p in limbs: 2^52 - 38, then 2^52 - 2 four times.
  (setf (aref o 0) (u64 (- (+ (aref a 0) #xFFFFFFFFFFFDA) (aref b 0))))
  (unroll (i 4)
    (setf (aref o (1+ i)) (u64 (- (+ (aref a (1+ i)) #xFFFFFFFFFFFFE) (aref b (1+ i))))))
  o)

(defmacro sum-of-products (&rest pairs)
  "The 128-bit sum of the products of PAIRS ((x y) ...), as (values high low).
Each carry out of the low word is computed with bit operations, not a comparison."
  (let ((hi (gensym "HI")) (lo (gensym "LO")))
    `(let ((,hi 0) (,lo 0))
       (declare (type (unsigned-byte 64) ,hi ,lo))
       ,@(loop for (x y) in pairs
               collect (let ((plo (gensym "PLO")) (phi (gensym "PHI"))
                             (sum (gensym "SUM")) (carry (gensym "CARRY")))
                         `(let* ((,plo (u64 (* ,x ,y)))
                                 (,phi #+sbcl (sb-kernel:%multiply-high ,x ,y) #-sbcl (u64 (ash (* ,x ,y) -64)))
                                 (,sum (u64 (+ ,lo ,plo)))
                                 (,carry (ash (logior (logand ,lo ,plo)
                                                      (logandc2 (logior ,lo ,plo) ,sum))
                                              -63)))
                            (declare (type (unsigned-byte 64) ,plo ,phi ,sum ,carry))
                            (setf ,lo ,sum
                                  ,hi (u64 (+ ,hi ,phi ,carry))))))
       (values ,hi ,lo))))

(defmacro split51 ((limb carry) (hi lo carry-in) &body body)
  "Add CARRY-IN to the 128-bit value HI:LO and split it into its low 51 bits (LIMB)
and the rest (CARRY), without forming the 128-bit sum."
  (let ((low (gensym "LOW")) (h (gensym "H")) (l (gensym "L")) (c (gensym "C")))
    ;; The types are restated: they do not survive MULTIPLE-VALUE-BIND, and without
    ;; them SBCL compiles the shifts with a fixnum fast path and a branch on the value.
    `(let* ((,h ,hi) (,l ,lo) (,c ,carry-in))
       (declare (type (unsigned-byte 64) ,h ,l) (type (unsigned-byte 62) ,c))
       (let* ((,low (+ (logand ,l +mask51+) ,c))
              (,limb (logand ,low +mask51+))
              (,carry (u64 (+ (u64 (ash ,h 13)) (ash ,l -51) (ash ,low -51)))))
         (declare (type (unsigned-byte 64) ,low ,limb ,carry))
         ,@body))))

(defun fe-mul (o a b)
  "O = A * B.  O may be the same array as A or B.  Inputs < 2^53 per limb.

Each sum below has at most five products, the largest a < 2^53 limb times a 19x
limb < 2^57.3, so it is < 2^112.6: its high word is < 2^49 and the carry out of
each limb is < 2^62.  The carry out of the top limb comes from a sum without 19x
terms, < 2^108.4, so 19 times it is < 2^62 and folds back into limb 0."
  (declare (type fe o a b) (optimize (speed 3) (safety 0) (debug 0)))
  (with-limbs (a a)
    (with-limbs (b b)
      (let ((b1*19 (u64 (* 19 b1))) (b2*19 (u64 (* 19 b2)))
            (b3*19 (u64 (* 19 b3))) (b4*19 (u64 (* 19 b4))))
        (declare (type (unsigned-byte 64) b1*19 b2*19 b3*19 b4*19))
        (multiple-value-bind (h0 l0) (sum-of-products (a0 b0) (a1 b4*19) (a2 b3*19) (a3 b2*19) (a4 b1*19))
          (multiple-value-bind (h1 l1) (sum-of-products (a0 b1) (a1 b0) (a2 b4*19) (a3 b3*19) (a4 b2*19))
            (multiple-value-bind (h2 l2) (sum-of-products (a0 b2) (a1 b1) (a2 b0) (a3 b4*19) (a4 b3*19))
              (multiple-value-bind (h3 l3) (sum-of-products (a0 b3) (a1 b2) (a2 b1) (a3 b0) (a4 b4*19))
                (multiple-value-bind (h4 l4) (sum-of-products (a0 b4) (a1 b3) (a2 b2) (a3 b1) (a4 b0))
                  (split51 (r0 c0) (h0 l0 0)
                    (split51 (r1 c1) (h1 l1 (the (unsigned-byte 62) c0))
                      (split51 (r2 c2) (h2 l2 (the (unsigned-byte 62) c1))
                        (split51 (r3 c3) (h3 l3 (the (unsigned-byte 62) c2))
                          (split51 (r4 c4) (h4 l4 (the (unsigned-byte 62) c3))
                            (let* ((r0 (u64 (+ r0 (u64 (* 19 c4)))))
                                   (r1 (u64 (+ r1 (ash r0 -51))))
                                   (r0 (logand r0 +mask51+)))
                              (declare (type (unsigned-byte 64) r0 r1))
                              (setf (aref o 0) r0 (aref o 1) r1 (aref o 2) r2
                                    (aref o 3) r3 (aref o 4) r4)))))))))))))))
  o)

(defun fe-carry (o)
  "One pass of carries, so every limb is < 2^51 except limb 0, which may hold a
small multiple of 19 more.  The top carry wraps around times 19 (2^255 = 19 mod p)."
  (declare (type fe o) (optimize (speed 3) (safety 0) (debug 0)))
  (unroll (i 4)
    (let ((c (ash (aref o i) -51)))
      (setf (aref o i) (logand (aref o i) +mask51+)
            (aref o (1+ i)) (u64 (+ (aref o (1+ i)) c)))))
  (let ((c (ash (aref o 4) -51)))
    (setf (aref o 4) (logand (aref o 4) +mask51+)
          (aref o 0) (u64 (+ (aref o 0) (u64 (* 19 c))))))
  o)

(defun fe-invert (o i c)
  "O = I^(p-2) = 1/I, by a fixed chain of squarings and multiplications.  C is scratch."
  (declare (type fe o i c) (optimize (speed 3) (safety 0) (debug 0)))
  (fe-copy c i)
  (loop for a of-type fixnum from 253 downto 0
        do (fe-mul c c c)
           (unless (or (= a 2) (= a 4))  ; depends on the loop counter only
             (fe-mul c c i)))
  (fe-copy o c))

(defun fe-unpack (o bytes)
  "Decode a little-endian u-coordinate, ignoring the top bit as RFC 7748 requires."
  (declare (type fe o) (type octets32 bytes) (optimize (speed 3) (safety 0) (debug 0)))
  (macrolet ((word (k)
               `(logior ,@(loop for j below 8
                                collect `(u64 (ash (aref bytes ,(+ (* 8 k) j)) ,(* 8 j)))))))
    (let ((w0 (word 0)) (w1 (word 1)) (w2 (word 2))
          (w3 (logand (word 3) #x7FFFFFFFFFFFFFFF)))
      (declare (type (unsigned-byte 64) w0 w1 w2 w3))
      (setf (aref o 0) (logand w0 +mask51+)
            (aref o 1) (logand (logior (ash w0 -51) (u64 (ash w1 13))) +mask51+)
            (aref o 2) (logand (logior (ash w1 -38) (u64 (ash w2 26))) +mask51+)
            (aref o 3) (logand (logior (ash w2 -25) (u64 (ash w3 39))) +mask51+)
            (aref o 4) (ash w3 -12))))
  o)

(defun fe-pack (out n h)
  "Encode N fully reduced mod p into the 32 octets OUT.  H is scratch."
  (declare (type octets32 out) (type fe n h) (optimize (speed 3) (safety 0) (debug 0)))
  (fe-copy h n)
  (fe-carry h)
  (fe-carry h)
  ;; Now H < 2^255 + a little.  Q is 1 exactly when H >= p: H + 19 then reaches 2^255.
  (let ((q (ash (u64 (+ (aref h 0) 19)) -51)))
    (declare (type (unsigned-byte 64) q))
    (unroll (i 4)
      (setf q (ash (u64 (+ (aref h (1+ i)) q)) -51)))
    ;; Subtract p = add 19 and drop bit 255.
    (setf (aref h 0) (u64 (+ (aref h 0) (u64 (* 19 q)))))
    (unroll (i 4)
      (setf (aref h (1+ i)) (u64 (+ (aref h (1+ i)) (ash (aref h i) -51)))
            (aref h i) (logand (aref h i) +mask51+)))
    (setf (aref h 4) (logand (aref h 4) +mask51+)))
  (with-limbs (h h)
    (let ((w0 (logior h0 (u64 (ash h1 51))))
          (w1 (logior (ash h1 -13) (u64 (ash h2 38))))
          (w2 (logior (ash h2 -26) (u64 (ash h3 25))))
          (w3 (logior (ash h3 -39) (u64 (ash h4 12)))))
      (declare (type (unsigned-byte 64) w0 w1 w2 w3))
      (macrolet ((store (k word)
                   `(progn ,@(loop for j below 8
                                   collect `(setf (aref out ,(+ (* 8 k) j))
                                                  (ldb (byte 8 ,(* 8 j)) ,word))))))
        (store 0 w0) (store 1 w1) (store 2 w2) (store 3 w3))))
  out)

(defun %x25519 (scalar u out z x a b c d e f a24 scratch)
  "The ladder.  Z (32 octets) and X .. SCRATCH (field elements) are scratch space
supplied by the caller, so that nothing here allocates.  Their contents on entry
do not matter; on exit they are all zero, so no secret is left behind in them."
  (declare (type octets32 scalar u out z) (type fe x a b c d e f a24 scratch)
           (optimize (speed 3) (safety 0) (debug 0)))
  (progn
    (replace z scalar)
    ;; Clamp the scalar (RFC 7748 decodeScalar25519).
    (setf (aref z 0) (logand (aref z 0) 248)
          (aref z 31) (logior (logand (aref z 31) 127) 64))
    (progn
      (fe-unpack x u)
      (fe-copy b x)
      (fe-zero a) (fe-zero c) (fe-zero d) (fe-zero a24)
      (setf (aref a 0) 1
            (aref d 0) 1
            (aref a24 0) 121665)
      ;; Montgomery ladder: (a:c) is the running point, (b:d) that point plus U.
      (loop for i of-type fixnum from 254 downto 0
            do (let ((bit (ldb (byte 1 (logand i 7)) (aref z (ash i -3)))))
                 (fe-cswap a b bit)
                 (fe-cswap c d bit)
                 (fe-add e a c)
                 (fe-sub a a c)
                 (fe-add c b d)
                 (fe-sub b b d)
                 (fe-mul d e e)
                 (fe-mul f a a)
                 (fe-mul a c a)
                 (fe-mul c b e)
                 (fe-add e a c)
                 (fe-sub a a c)
                 (fe-mul b a a)
                 (fe-sub c d f)
                 (fe-mul a c a24)
                 (fe-add a a d)
                 (fe-mul c c a)
                 (fe-mul a d f)
                 (fe-mul d b x)
                 (fe-mul b e e)
                 (fe-cswap a b bit)
                 (fe-cswap c d bit)))
      (fe-invert c c scratch)
      (fe-mul a a c)
      (fe-pack out a scratch)
      ;; Wipe the clamped scalar and every secret-dependent intermediate.
      (unroll (i 32) (setf (aref z i) 0))
      (fe-zero x) (fe-zero a) (fe-zero b) (fe-zero c) (fe-zero d)
      (fe-zero e) (fe-zero f) (fe-zero a24) (fe-zero scratch)))
  out)

(defun x25519-scalarmult-51 (scalar u)
  "X25519-SCALARMULT computed in 51-bit limbs: constant-time and fast on SBCL only
(see x25519-16.lisp)."
  (let ((scalar (to-octets scalar))
        (u (to-octets u)))
    (unless (and (= (length scalar) 32) (= (length u) 32))
      (error 'invalid-argument :message "X25519 needs 32-octet scalar and point"))
    (%x25519 scalar u (make-octets 32) (make-octets 32)
             (make-fe) (make-fe) (make-fe) (make-fe) (make-fe)
             (make-fe) (make-fe) (make-fe) (make-fe))))
