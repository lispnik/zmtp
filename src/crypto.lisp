;;;; crypto.lisp -- NaCl crypto_box / crypto_secretbox
;;;;
;;;; X25519 is our own constant-time implementation (x25519.lisp); XSalsa20 and
;;;; Poly1305 come from Ironclad.
;;;;
;;;; crypto_box(m, n, pk, sk)  = secretbox(m, n, HSalsa20(X25519(sk, pk), 0^16))
;;;; secretbox(m, n, k)        = tag || c  where
;;;;   ks = XSalsa20(k, n); c = m XOR ks[32..]; tag = Poly1305(ks[0..31], c)
;;;; This is the libsodium "easy" layout, identical to what libzmq puts on
;;;; the wire after stripping crypto_box_BOXZEROBYTES.

(in-package #:zmtp)

(defvar *random-octets-function* nil
  "If non-NIL, a function of one argument N returning N random octets.
Used by tests to make handshakes deterministic.  NIL means Ironclad's OS PRNG.")

(defun random-octets (n)
  (if *random-octets-function*
      (funcall *random-octets-function* n)
      (ironclad:random-data n)))

;;; HSalsa20 (Ironclad has it only internally, as part of XSalsa20 setup)

(declaim (inline rotl32))
(defun rotl32 (x n)
  (declare (type (unsigned-byte 32) x) (type (integer 0 31) n))
  (logand #xFFFFFFFF (logior (ash x n) (ash x (- n 32)))))

(defun le32 (v offset)
  (logior (aref v offset) (ash (aref v (+ offset 1)) 8)
          (ash (aref v (+ offset 2)) 16) (ash (aref v (+ offset 3)) 24)))

(defun hsalsa20 (key nonce16)
  "HSalsa20 core: 32-octet KEY, 16-octet NONCE16 -> 32 octets."
  (let ((x (make-array 16 :element-type '(unsigned-byte 32))))
    (setf (aref x 0) #x61707865 (aref x 5) #x3320646e
          (aref x 10) #x79622d32 (aref x 15) #x6b206574)
    (dotimes (i 4)
      (setf (aref x (+ 1 i)) (le32 key (* 4 i))
            (aref x (+ 11 i)) (le32 key (+ 16 (* 4 i)))
            (aref x (+ 6 i)) (le32 nonce16 (* 4 i))))
    (macrolet ((qr (a b c d)
                 `(progn
                    (setf (aref x ,b) (logxor (aref x ,b) (rotl32 (logand #xFFFFFFFF (+ (aref x ,a) (aref x ,d))) 7)))
                    (setf (aref x ,c) (logxor (aref x ,c) (rotl32 (logand #xFFFFFFFF (+ (aref x ,b) (aref x ,a))) 9)))
                    (setf (aref x ,d) (logxor (aref x ,d) (rotl32 (logand #xFFFFFFFF (+ (aref x ,c) (aref x ,b))) 13)))
                    (setf (aref x ,a) (logxor (aref x ,a) (rotl32 (logand #xFFFFFFFF (+ (aref x ,d) (aref x ,c))) 18))))))
      (dotimes (round 10)
        ;; column round
        (qr 0 4 8 12) (qr 5 9 13 1) (qr 10 14 2 6) (qr 15 3 7 11)
        ;; row round
        (qr 0 1 2 3) (qr 5 6 7 4) (qr 10 11 8 9) (qr 15 12 13 14)))
    (let ((out (make-octets 32)))
      (loop for word in '(0 5 10 15 6 7 8 9)
            for pos from 0 by 4
            do (let ((w (aref x word)))
                 (dotimes (k 4)
                   (setf (aref out (+ pos k)) (ldb (byte 8 (* 8 k)) w)))))
      out)))

;;; X25519

(defparameter +x25519-base-point+
  (let ((v (make-octets 32))) (setf (aref v 0) 9) v))

(defun x25519-public (secret)
  "Public key for a 32-octet Curve25519 SECRET key."
  (x25519-scalarmult secret +x25519-base-point+))

(defun x25519 (secret public)
  (let ((shared (x25519-scalarmult secret public)))
    ;; OR every octet rather than stopping at the first non-zero one.
    (when (zerop (reduce #'logior shared))
      (error 'protocol-error :message "X25519 produced the all-zero shared secret"))
    shared))

(defun curve-keypair ()
  "Generate a Curve25519 key pair; returns (values public-z85 secret-z85)."
  (let* ((secret (random-octets 32))
         (public (x25519-public secret)))
    (values (z85-encode public) (z85-encode secret))))

(defun curve-public (secret)
  "Derive the Z85 public key from a Z85 (or 32-octet) secret key."
  (z85-encode (x25519-public (if (stringp secret) (z85-decode secret) secret))))

;;; secretbox / box

(defconstant +box-overhead+ 16)

(defun xsalsa20-xor (key nonce data)
  "Return a fresh vector: 32 keystream octets followed by DATA XOR keystream[32..]."
  (let ((buf (make-octets (+ 32 (length data))))
        (cipher (ironclad:make-cipher :xsalsa20 :key key :mode :stream
                                                :initialization-vector nonce)))
    (replace buf data :start1 32)
    (ironclad:encrypt-in-place cipher buf)
    buf))

(defun poly1305 (key data &key (start 0))
  (let ((mac (ironclad:make-mac :poly1305 key)))
    (ironclad:update-mac mac data :start start)
    (ironclad:produce-mac mac)))

(defun secretbox (message nonce key)
  "NaCl crypto_secretbox: returns tag(16) || ciphertext."
  (let* ((buf (xsalsa20-xor key nonce message))
         (tag (poly1305 (subseq buf 0 32) buf :start 32))
         (out (make-octets (+ 16 (length message)))))
    (replace out tag)
    (replace out buf :start1 16 :start2 32)
    out))

(defun secretbox-open (box nonce key)
  "Inverse of SECRETBOX; returns the plaintext or NIL if authentication fails."
  (when (< (length box) 16)
    (return-from secretbox-open nil))
  (let* ((buf (xsalsa20-xor key nonce (sub-octets box 16)))
         (tag (poly1305 (subseq buf 0 32) box :start 16)))
    (when (ironclad:constant-time-equal tag (subseq box 0 16))
      (subseq buf 32))))

(defun box-beforenm (public secret)
  (hsalsa20 (x25519 secret public) (make-octets 16)))

(defun box (message nonce public secret)
  (secretbox message nonce (box-beforenm public secret)))

(defun box-open (box nonce public secret)
  (secretbox-open box nonce (box-beforenm public secret)))
