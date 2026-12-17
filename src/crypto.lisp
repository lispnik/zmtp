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
      (fill x 0)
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

;;; The keystream's first 32 octets are the Poly1305 key; the rest encrypts the
;;; message.  Ironclad's stream mode keeps its place in the keystream between
;;; calls, so the message can be processed in place or into a separate array.

(defun xsalsa20-cipher (key nonce)
  (ironclad:make-cipher :xsalsa20 :key key :mode :stream :initialization-vector nonce))

(defun xsalsa20-xor (key nonce data)
  "Return a fresh vector: 32 keystream octets followed by DATA XOR keystream[32..]."
  (let ((buf (make-octets (+ 32 (length data)))))
    (replace buf data :start1 32)
    (ironclad:encrypt-in-place (xsalsa20-cipher key nonce) buf)
    buf))

(defun poly1305-key (cipher)
  "The next 32 keystream octets of CIPHER (a fresh vector, to be wiped by the caller)."
  (let ((k (make-octets 32)))
    (ironclad:encrypt-in-place cipher k)
    k))

(defun poly1305 (key data &key (start 0) (end (length data)))
  (let ((mac (ironclad:make-mac :poly1305 key)))
    (ironclad:update-mac mac data :start start :end end)
    (ironclad:produce-mac mac)))

(defun secretbox-into (buf start end nonce key)
  "crypto_secretbox in place: encrypt BUF[START,END) and write the 16-octet tag
to BUF[START-16,START).  Returns BUF."
  (let* ((cipher (xsalsa20-cipher key nonce))
         (mac-key (poly1305-key cipher)))
    (ironclad:encrypt-in-place cipher buf :start start :end end)
    (replace buf (poly1305 mac-key buf :start start :end end) :start1 (- start 16))
    (fill mac-key 0)
    buf))

(defun secretbox (message nonce key)
  "NaCl crypto_secretbox: returns tag(16) || ciphertext."
  (let ((out (make-octets (+ 16 (length message)))))
    (replace out message :start1 16)
    (secretbox-into out 16 (length out) nonce key)))

(defun secretbox-open (box nonce key &key (start 0) (end (length box)) (skip 0))
  "Inverse of SECRETBOX for the box in BOX[START,END).  Returns the plaintext, or
NIL if authentication fails.  The tag is checked before anything is decrypted, and
the plaintext is decrypted straight into one fresh vector.  With SKIP, the first
SKIP plaintext octets are left out of that vector and returned as a second value."
  (when (< (- end start) (+ 16 skip))
    (return-from secretbox-open nil))
  (let* ((cipher (xsalsa20-cipher key nonce))
         (mac-key (poly1305-key cipher))
         (ct (+ start 16))
         (tag (poly1305 mac-key box :start ct :end end))
         (diff 0))
    (declare (type (unsigned-byte 8) diff))
    (fill mac-key 0)
    ;; Constant time: OR every difference rather than stopping at the first.
    (dotimes (i 16)
      (setf diff (logior diff (logxor (aref tag i) (aref box (+ start i))))))
    (when (zerop diff)
      (let ((skipped (make-octets skip))
            (out (make-octets (- end ct skip))))
        (when (plusp skip)
          (ironclad:encrypt cipher box skipped :plaintext-start ct :plaintext-end (+ ct skip)))
        (ironclad:encrypt cipher box out :plaintext-start (+ ct skip) :plaintext-end end)
        (values out skipped)))))

(defun box-beforenm (public secret)
  "The crypto_box shared key HSalsa20(X25519(SECRET, PUBLIC), 0)."
  (let ((shared (x25519 secret public)))
    (unwind-protect (hsalsa20 shared (make-octets 16))
      (fill shared 0))))

(defun box (message nonce public secret)
  (let ((k (box-beforenm public secret)))
    (unwind-protect (secretbox message nonce k)
      (fill k 0))))

(defun box-open (box nonce public secret)
  (let ((k (box-beforenm public secret)))
    (unwind-protect (secretbox-open box nonce k)
      (fill k 0))))
