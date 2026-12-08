;;;; tests/crypto.lisp -- known-answer tests (vectors from RFC 7748, RFC 32, zmq_curve(7),
;;;; and libsodium via PyNaCl)

(in-package #:zmtp-tests)

(def-suite :zmtp/crypto :in :zmtp)
(in-suite :zmtp/crypto)

(defparameter *alice-sk* (hex "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
(defparameter *alice-pk* (hex "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
(defparameter *bob-sk* (hex "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"))
(defparameter *bob-pk* (hex "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))
(defparameter *shared* (hex "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"))
(defparameter *nonce* (hex "000102030405060708090a0b0c0d0e0f1011121314151617"))
(defparameter *message*
  (let ((v (make-array 131 :element-type '(unsigned-byte 8))))
    (dotimes (i 131 v) (setf (aref v i) (mod (+ (* i 7) 3) 256)))))

(test x25519-rfc7748
  (is (equalp *alice-pk* (zmtp::x25519-public *alice-sk*)))
  (is (equalp *bob-pk* (zmtp::x25519-public *bob-sk*)))
  (is (equalp *shared* (zmtp::x25519 *alice-sk* *bob-pk*)))
  (is (equalp *shared* (zmtp::x25519 *bob-sk* *alice-pk*))))

(test x25519-rejects-low-order-point
  (signals zmtp:protocol-error (zmtp::x25519 *alice-sk* (make-array 32 :element-type '(unsigned-byte 8)))))

(test box-beforenm-matches-libsodium
  ;; Exercises HSalsa20.
  (is (equalp (hex "1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389")
              (zmtp::box-beforenm *bob-pk* *alice-sk*))))

(test box-matches-libsodium
  (let ((expected (hex "9338fc3d4c09639c57f53bfa6e2a2aab064441bd045078497bc5d12ef4d4ddb292b85868fa713129d1619efa81e43bc0e9e8468376977f24f3ae4ff42cd516cda34b3e314e10416229f747df6fd291f7788a4286cf7804f265033edf038e74c02778a0b5b1670af3dc337fdef8db4d1fe2a4470b2cefefad92e636b8257b331713182dea9023cb99c55f9a59cab2fd7bd603df")))
    (is (equalp expected (zmtp::box *message* *nonce* *bob-pk* *alice-sk*)))
    (is (equalp *message* (zmtp::box-open expected *nonce* *alice-pk* *bob-sk*)))))

(test secretbox-matches-libsodium
  (let ((key (hex "6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283")))
    (is (equalp (hex "e22ee7ed395225b9d3b161564662fdddb1341004ea1a1b9eff0f0ec552bb2477b10eb9566b94e80cd5b4744e3a38fc529b94c989ac2bd6bb1f5324e7024f3d2261f3255364fcca00b5b698a2b5732854e2c555cdb485b42c705bd61e4b068a8c835bcaaec122b6b3b1c4a4b78e0d466e67fa4634dd4f5d665c0f4aa1cfb3cef6bd20258f134af4a2ea8297167b808e274e0eee")
                (zmtp::secretbox *message* *nonce* key)))
    (is (equalp (hex "16f4a1727d20ca46fba485388a16c17f")
                (zmtp::secretbox (octs) *nonce* key)))
    (is (equalp (octs) (zmtp::secretbox-open (hex "16f4a1727d20ca46fba485388a16c17f") *nonce* key)))))

(test secretbox-rejects-tampering
  (let* ((key (hex "6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283"))
         (box (zmtp::secretbox *message* *nonce* key)))
    (dolist (pos (list 0 15 16 (1- (length box))))
      (let ((bad (copy-seq box)))
        (setf (aref bad pos) (logxor (aref bad pos) 1))
        (is (null (zmtp::secretbox-open bad *nonce* key)))))
    (is (null (zmtp::secretbox-open (subseq box 0 10) *nonce* key)))
    (let ((other-nonce (copy-seq *nonce*)))
      (setf (aref other-nonce 23) 0)
      (is (null (zmtp::secretbox-open box other-nonce key))))))

(test box-round-trip-random
  (dotimes (i 20)
    (multiple-value-bind (apub asec) (curve-keypair)
      (multiple-value-bind (bpub bsec) (curve-keypair)
        (let* ((msg (ironclad:random-data (random 300)))
               (nonce (ironclad:random-data 24))
               (box (zmtp::box msg nonce (z85-decode bpub) (z85-decode asec))))
          (is (= (length box) (+ 16 (length msg))))
          (is (equalp msg (zmtp::box-open box nonce (z85-decode apub) (z85-decode bsec)))))))))

(test z85-rfc32
  (is (string= "HelloWorld" (z85-encode (hex "864FD26FB559F75B"))))
  (is (equalp (hex "864FD26FB559F75B") (z85-decode "HelloWorld")))
  (signals zmtp:invalid-argument (z85-encode (octs 1 2 3)))
  (signals zmtp:invalid-argument (z85-decode "Hell"))
  (signals zmtp:invalid-argument (z85-decode "Hell~World"))
  (signals zmtp:invalid-argument (z85-decode "#####")))

(test z85-round-trip
  (dotimes (i 50)
    (let ((v (ironclad:random-data (* 4 (random 20)))))
      (is (equalp v (z85-decode (z85-encode v)))))))

(test zmq-curve-test-keys
  (is (string= *client-public* (curve-public *client-secret*)))
  (is (string= *server-public* (curve-public *server-secret*)))
  (multiple-value-bind (pub sec) (curve-keypair)
    (is (= 40 (length pub) (length sec)))
    (is (string= pub (curve-public sec)))))
