;;;; x25519.lisp -- constant-time X25519 (RFC 7748)
;;;;
;;;; A port of TweetNaCl's crypto_scalarmult (public domain).  A field element
;;;; mod 2^255-19 is 16 signed limbs of 16 bits.  The ladder always runs 255
;;;; steps, swaps with a mask instead of a branch, and indexes memory only by
;;;; loop counters, so neither its branches nor its memory accesses depend on
;;;; the secret scalar.
;;;;
;;;; To keep SBCL from falling back to generic (bignum-capable) arithmetic,
;;;; whose running time depends on the size of its operands, every limb is
;;;; declared with a bound the compiler can turn into machine-word operations:
;;;; limbs stay below 2^18 in magnitude going into a multiplication and below
;;;; 2^48 in the multiplication's accumulator.  These functions are compiled
;;;; with (safety 0), so the bounds are trusted rather than checked; the tests
;;;; check the results against RFC 7748 and against Ironclad, and check that the
;;;; compiled code contains no calls to generic arithmetic.

(in-package #:zmtp)

(deftype fe () '(simple-array (signed-byte 64) (16)))
(deftype octets32 () '(simple-array (unsigned-byte 8) (32)))

(defmacro s60 (form) `(the (signed-byte 60) ,form))
(defmacro s30 (form) `(the (signed-byte 30) ,form))

(deftype accumulator () '(simple-array (signed-byte 64) (31)))

(defmacro with-fe ((&rest vars) &body body)
  "Bind VARS to fresh zeroed field elements.  All scratch space is allocated up front
by the caller, so nothing is allocated (and no GC can start) inside the ladder."
  `(let ,(mapcar (lambda (v)
                   `(,v (make-array 16 :element-type '(signed-byte 64) :initial-element 0)))
                 vars)
     (declare (type fe ,@vars))
     ,@body))

(defun make-accumulator ()
  (make-array 31 :element-type '(signed-byte 64) :initial-element 0))

(declaim (inline fe-copy fe-carry fe-cswap fe-add fe-sub fe-mul))

(defun fe-copy (o a)
  (declare (type fe o a) (optimize (speed 3) (safety 0) (debug 0)))
  (dotimes (i 16 o)
    (setf (aref o i) (aref a i))))

(defun fe-carry (o)
  "Propagate carries so every limb is back near 16 bits; the top carry wraps
around multiplied by 38, since 2^256 = 38 (mod 2^255-19)."
  (declare (type fe o) (optimize (speed 3) (safety 0) (debug 0)))
  (dotimes (i 16 o)
    (let* ((v (s60 (+ (s60 (aref o i)) 65536)))
           (c (ash v -16)))
      (if (< i 15)                      ; depends on the loop counter only
          (setf (aref o (1+ i)) (s60 (+ (s60 (aref o (1+ i))) (- c 1))))
          (setf (aref o 0) (s60 (+ (s60 (aref o 0)) (* 38 (- c 1))))))
      (setf (aref o i) (- v (ash c 16))))))

(defun fe-cswap (p q bit)
  "Swap P and Q when BIT is 1, using a mask, never a branch."
  (declare (type fe p q) (type (integer 0 1) bit) (optimize (speed 3) (safety 0) (debug 0)))
  (let ((mask (- bit)))
    (dotimes (i 16)
      (let ((x (logand mask (logxor (s60 (aref p i)) (s60 (aref q i))))))
        (setf (aref p i) (logxor (s60 (aref p i)) x)
              (aref q i) (logxor (s60 (aref q i)) x))))))

(defun fe-add (o a b)
  (declare (type fe o a b) (optimize (speed 3) (safety 0) (debug 0)))
  (dotimes (i 16 o)
    (setf (aref o i) (+ (s60 (aref a i)) (s60 (aref b i))))))

(defun fe-sub (o a b)
  (declare (type fe o a b) (optimize (speed 3) (safety 0) (debug 0)))
  (dotimes (i 16 o)
    (setf (aref o i) (- (s60 (aref a i)) (s60 (aref b i))))))

(defun fe-mul (o a b acc)
  "O = A * B, using the scratch ACC.  O may be the same array as A or B."
  (declare (type fe o a b) (type accumulator acc) (optimize (speed 3) (safety 0) (debug 0)))
  (fill acc 0)
  (progn
    (dotimes (i 16)
      (let ((ai (s30 (aref a i))))
        (dotimes (j 16)
          (setf (aref acc (+ i j))
                (s60 (+ (s60 (aref acc (+ i j))) (* ai (s30 (aref b j)))))))))
    (dotimes (i 15)
      (setf (aref acc i)
            (s60 (+ (s60 (aref acc i)) (* 38 (the (signed-byte 50) (aref acc (+ i 16))))))))
    (dotimes (i 16)
      (setf (aref o i) (aref acc i)))
    (fe-carry o)
    (fe-carry o)))

(defun fe-invert (o i c acc)
  "O = I^(p-2) = 1/I, by a fixed chain of squarings and multiplications.  C is scratch."
  (declare (type fe o i c) (type accumulator acc) (optimize (speed 3) (safety 0) (debug 0)))
  (fe-copy c i)
  (loop for a of-type fixnum from 253 downto 0
        do (fe-mul c c c acc)
           (unless (or (= a 2) (= a 4))  ; depends on the loop counter only
             (fe-mul c c i acc)))
  (fe-copy o c))

(defun fe-unpack (o bytes)
  "Decode a little-endian u-coordinate, ignoring the top bit as RFC 7748 requires."
  (declare (type fe o) (type octets32 bytes) (optimize (speed 3) (safety 0) (debug 0)))
  (dotimes (i 16)
    (setf (aref o i) (logior (aref bytes (* 2 i)) (ash (aref bytes (1+ (* 2 i))) 8))))
  (setf (aref o 15) (logand (aref o 15) #x7fff))
  o)

(defun fe-pack (out n m v)
  "Encode N fully reduced mod 2^255-19 into the 32 octets OUT.  M and V are scratch."
  (declare (type octets32 out) (type fe n m v) (optimize (speed 3) (safety 0) (debug 0)))
  (progn
    (fe-copy v n)
    (fe-carry v) (fe-carry v) (fe-carry v)
    ;; Subtract p twice, keeping the difference only when it does not go negative.
    (dotimes (j 2)
      (setf (aref m 0) (- (s60 (aref v 0)) #xffed))
      (loop for i of-type fixnum from 1 below 15
            do (setf (aref m i) (- (s60 (aref v i)) #xffff
                                   (logand (ash (s60 (aref m (1- i))) -16) 1)))
               (setf (aref m (1- i)) (logand (s60 (aref m (1- i))) #xffff)))
      (setf (aref m 15) (- (s60 (aref v 15)) #x7fff (logand (ash (s60 (aref m 14)) -16) 1)))
      (let ((borrow (logand (ash (s60 (aref m 15)) -16) 1)))
        (setf (aref m 14) (logand (s60 (aref m 14)) #xffff))
        (fe-cswap v m (- 1 borrow))))
    (dotimes (i 16 out)
      (let ((limb (s60 (aref v i))))
        (setf (aref out (* 2 i)) (logand limb #xff)
              (aref out (1+ (* 2 i))) (logand (ash limb -8) #xff))))))

(defun %x25519 (scalar u out)
  (declare (type octets32 scalar u out) (optimize (speed 3) (safety 0) (debug 0)))
  (let ((z (make-array 32 :element-type '(unsigned-byte 8))))
    (replace z scalar)
    ;; Clamp the scalar (RFC 7748 decodeScalar25519).
    (setf (aref z 0) (logand (aref z 0) 248)
          (aref z 31) (logior (logand (aref z 31) 127) 64))
    (with-fe (x a b c d e f a24 t1 t2)
     (let ((acc (make-accumulator)))
      (declare (type accumulator acc))
      (fe-unpack x u)
      (fe-copy b x)
      (setf (aref a 0) 1
            (aref d 0) 1
            (aref a24 0) #xDB41         ; 121665 = #x1DB41
            (aref a24 1) 1)
      ;; Montgomery ladder: (a:c) is the running point, (b:d) that point plus U.
      (loop for i of-type fixnum from 254 downto 0
            do (let ((bit (ldb (byte 1 (logand i 7)) (aref z (ash i -3)))))
                 (fe-cswap a b bit)
                 (fe-cswap c d bit)
                 (fe-add e a c)
                 (fe-sub a a c)
                 (fe-add c b d)
                 (fe-sub b b d)
                 (fe-mul d e e acc)
                 (fe-mul f a a acc)
                 (fe-mul a c a acc)
                 (fe-mul c b e acc)
                 (fe-add e a c)
                 (fe-sub a a c)
                 (fe-mul b a a acc)
                 (fe-sub c d f)
                 (fe-mul a c a24 acc)
                 (fe-add a a d)
                 (fe-mul c c a acc)
                 (fe-mul a d f acc)
                 (fe-mul d b x acc)
                 (fe-mul b e e acc)
                 (fe-cswap a b bit)
                 (fe-cswap c d bit)))
      (fe-invert c c t1 acc)
      (fe-mul a a c acc)
      (fe-pack out a t1 t2))))
  out)

(defun x25519-scalarmult (scalar u)
  "RFC 7748 X25519: multiply the u-coordinate U (32 octets) by SCALAR (32 octets).
Returns a fresh 32-octet vector."
  (let ((scalar (to-octets scalar))
        (u (to-octets u)))
    (unless (and (= (length scalar) 32) (= (length u) 32))
      (error 'invalid-argument :message "X25519 needs 32-octet scalar and point"))
    (%x25519 scalar u (make-octets 32))))
