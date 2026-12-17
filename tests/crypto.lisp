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
  (let ((v (make-array 131 :element-type '(unsigned-byte 8) :initial-element 0)))
    (dotimes (i 131 v) (setf (aref v i) (mod (+ (* i 7) 3) 256)))))

(test x25519-rfc7748
  (is (equalp *alice-pk* (zmtp::x25519-public *alice-sk*)))
  (is (equalp *bob-pk* (zmtp::x25519-public *bob-sk*)))
  (is (equalp *shared* (zmtp::x25519 *alice-sk* *bob-pk*)))
  (is (equalp *shared* (zmtp::x25519 *bob-sk* *alice-pk*))))

(test x25519-rfc7748-section-5-2
  (is (equalp (hex "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
              (zmtp::x25519-scalarmult
               (hex "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
               (hex "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")))))

(test x25519-rfc7748-iterated
  ;; k = u = 9; repeatedly k, u := X25519(k, u), k.
  (let ((k (copy-seq zmtp::+x25519-base-point+))
        (u (copy-seq zmtp::+x25519-base-point+)))
    (dotimes (i 1000)
      (let ((r (zmtp::x25519-scalarmult k u)))
        (setf u k k r))
      (when (= i 0)
        (is (equalp (hex "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079") k))))
    (is (equalp (hex "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51") k))))

(defun ironclad-x25519 (k u)
  (ironclad:diffie-hellman (ironclad:make-private-key :curve25519 :x k :y (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0))
                           (ironclad:make-public-key :curve25519 :y u)))

(defun octets-of (byte &optional (low byte) (high byte))
  (let ((v (make-array 32 :element-type '(unsigned-byte 8) :initial-element byte)))
    (setf (aref v 0) low (aref v 31) high)
    v))

(test x25519-matches-ironclad
  ;; Random scalars against random points and against non-canonical and edge-case
  ;; u-coordinates: 0, 1, p-1, p, p+1, 2^255-1 and values with the top bit set.
  (let ((edge (list (octets-of 0) (octets-of 0 1 0) (octets-of #xff #xec #x7f)
                    (octets-of #xff #xed #x7f) (octets-of #xff #xee #x7f) (octets-of #xff #xff #x7f)
                    (octets-of #xff) (octets-of #x80) (octets-of 0 9 #x80))))
    (dotimes (i 150)
      (let ((k (ironclad:random-data 32))
            (u (if (< i 100) (ironclad:random-data 32) (nth (mod i (length edge)) edge))))
        (is (equalp (ironclad-x25519 k u) (zmtp::x25519-scalarmult k u))
            "scalar ~A, u ~A" k u)))))

(test x25519-limb-sizes-agree
  ;; X25519-SCALARMULT uses 51-bit limbs on SBCL and 16-bit limbs elsewhere; both
  ;; are compiled on every Lisp, so check each against the other here, on the RFC
  ;; vector and on random and edge-case inputs.
  (let ((k (hex "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"))
        (u (hex "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))
        (want (hex "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")))
    (is (equalp want (zmtp::x25519-scalarmult-16 k u)))
    (is (equalp want (zmtp::x25519-scalarmult-51 k u))))
  (let ((edge (list (octets-of 0) (octets-of 0 1 0) (octets-of #xff #xec #x7f)
                    (octets-of #xff #xed #x7f) (octets-of #xff #xee #x7f) (octets-of #xff #xff #x7f)
                    (octets-of #xff) (octets-of #x80))))
    (dotimes (i 40)
      (let ((k (ironclad:random-data 32))
            (u (if (< i (length edge)) (nth i edge) (ironclad:random-data 32))))
        (is (equalp (zmtp::x25519-scalarmult-51 k u) (zmtp::x25519-scalarmult-16 k u))
            "scalar ~A, u ~A" k u)))))

(defun disassembly (fn)
  ;; Standard printer settings, so that mnemonics and names come out upper case
  ;; whatever the user's *PRINT-CASE*.
  (with-standard-io-syntax
    (let ((*print-readably* nil))
      (with-output-to-string (s)
        #+ccl (let ((*standard-output* s)) (disassemble fn))
        #-ccl (disassemble fn :stream s)))))

;;; The constant-time checks below read compiled code.  The 51-bit version is
;;; constant-time only on SBCL (elsewhere the 64x64-bit high multiply is a bignum
;;; product, see src/x25519.lisp), so its checks run on SBCL only.  The 16-bit
;;; version, %X25519-16, is checked on SBCL, CCL and ECL: each helper it uses is
;;; inline, so it must call nothing at all.

(defparameter *x25519-functions*
  ;; Each function with the functions it may call.
  '((zmtp::%x25519 "FE-INVERT" "FE-PACK" "FE-UNPACK")
    (zmtp::fe-invert) (zmtp::fe-pack) (zmtp::fe-unpack)
    (zmtp::%x25519-16)))

#+sbcl
(test x25519-uses-only-machine-arithmetic
  ;; Generic arithmetic switches to bignums for large values, so its running time
  ;; depends on the data.  It may not appear in the compiled field code, neither as
  ;; a call nor inline: since the callers supply all scratch space, these functions
  ;; allocate nothing at all, so any allocation would be a bignum.
  (loop for (fn . callees) in *x25519-functions*
        do (let ((text (string-upcase (disassembly fn))))
             (is (not (search "GENERIC" text)) "~A calls generic arithmetic" fn)
             (is (not (search "BIGNUM" text)) "~A uses bignums" fn)
             (is (not (search "TLAB" text)) "~A allocates" fn)
             (is (not (search "ALLOC" text)) "~A allocates" fn)
             ;; The 64x64-bit high multiply must be inline: its name may not appear at
             ;; all, however the disassembler would print a call to it.
             (is (not (search "MULTIPLY-HIGH" text)) "~A calls %MULTIPLY-HIGH" fn)
             ;; The only calls are to the listed functions, whether made through an
             ;; fdefn or directly to the function object.
             (dolist (marker '("FDEFN " "#<FUNCTION "))
               (loop for start = (search marker text) then (search marker text :start2 (1+ start))
                     while start
                     do (let* ((name-start (+ start (length marker)))
                               (name (string-trim " " (subseq text name-start
                                                              (position-if (lambda (c) (member c '(#\> #\Space #\Newline)))
                                                                           text :start name-start)))))
                          (is (or (member name callees :test #'string=)
                                  (and (> (length name) 6) (string= "ZMTP::" name :end2 6)
                                       (member (subseq name 6) callees :test #'string=)))
                              "~A calls ~A" fn name)))))))

#+(and sbcl arm64)
(defun arm64-instructions (fn)
  "The instructions of FN's disassembly as (mnemonic operands) lists, labels dropped."
  (with-input-from-string (in (disassembly fn))
    (loop for line = (read-line in nil)
          while line
          for code = (let ((colon (search ":" line)))
                       (and colon (> (length line) (+ colon 20))
                            (char= (char line 0) #\;)
                            (string-trim " " (subseq line (+ colon 18)))))
          for end = (and code (or (search ";" code) (length code)))
          for text = (and code (string-trim " " (subseq code 0 end)))
          when (and text (plusp (length text)))
            collect (let ((space (position #\Space text)))
                      (list (subseq text 0 (or space (length text)))
                            (if space (string-trim " " (subseq text space)) ""))))))

#+(and sbcl arm64)
(test x25519-branches-only-on-loop-counters
  ;; Every conditional branch must come straight after a compare of a register
  ;; with a loop bound.  Fixnums are tagged (shifted left one bit), so the bounds
  ;; 32, 31, 16, 15, 7, 4 and 2 show as #64, #62, #32, #30, #14, #8 and #4, and
  ;; CMN #2 tests for -1 (a DOWNTO 0 loop ending); CMP #0 tests for NIL in the
  ;; function epilogue.  Branches on flags from arithmetic (as an overflow check
  ;; would produce) or on any other compare fail.
  (loop for (fn) in *x25519-functions*
        do (let ((instructions (arm64-instructions fn))
                 (branches 0))
             ;; Guard against the parser silently finding nothing (e.g. if SBCL changes
             ;; its disassembly layout), which would make the checks below vacuous.
             (is (> (length instructions) 50) "~A: parsed only ~D instructions" fn (length instructions))
             (loop for (previous current) on (cons '("" "") instructions)
                   while current
                   do (destructuring-bind (op operands) current
                        (when (or (and (> (length op) 2) (string= "B." op :end2 2))
                                  (member op '("BEQ" "BNE" "BHS" "BLO" "BMI" "BPL" "BVS" "BVC" "BHI"
                                               "BLS" "BGE" "BLT" "BGT" "BLE" "CBZ" "CBNZ" "TBZ" "TBNZ")
                                          :test #'string=))
                          (incf branches)
                          (destructuring-bind (prev-op prev-operands) previous
                            (let ((imm (search "#" prev-operands)))
                              (is (and (member prev-op '("CMP" "CMN") :test #'string=)
                                       imm
                                       (member (subseq prev-operands imm)
                                               '("#64" "#62" "#32" "#30" "#14" "#8" "#4" "#2" "#0")
                                               :test #'string=))
                                  "~A: ~A ~A follows ~A ~A" fn op operands prev-op prev-operands))))))
             ;; The ladders and the inversion are loops, so the parser must have seen
             ;; their conditional branches.
             (when (member fn '(zmtp::%x25519 zmtp::fe-invert zmtp::%x25519-16))
               (is (plusp branches) "~A: found no conditional branches" fn)))))

;;; CCL prints each instruction as a list, e.g. "(mul imm0 imm1 imm2)" on arm64
;;; and "(imulq (% imm1) (% imm0))" on x86-64.

#+ccl
(defun ccl-instructions (fn)
  "The instructions of FN's disassembly as (mnemonic . text) pairs, comments and
labels dropped."
  (with-input-from-string (in (disassembly fn))
    (loop for line = (read-line in nil)
          while line
          for text = (string-trim " " (subseq line 0 (or (position #\; line) (length line))))
          when (and (> (length text) 1) (char= (char text 0) #\())
            collect (cons (string-downcase
                           (subseq text 1 (position-if (lambda (c) (member c '(#\Space #\))))
                                                       text :start 1)))
                          (string-downcase text)))))

#+ccl
(test x25519-16-uses-only-machine-arithmetic
  ;; On CCL, generic arithmetic is a call to a subprimitive (named .SPxxx in x86-64
  ;; disassembly; reached through BLR on arm64), and an inline fixnum operation that
  ;; might overflow carries an inline allocation of the bignum (UUO-ALLOC-TRAP on
  ;; arm64, UUO-ALLOC on x86-64).  %X25519-16 may contain neither: no call of any
  ;; kind and no allocation.
  (let ((instructions (ccl-instructions 'zmtp::%x25519-16)))
    (is (> (length instructions) 500) "parsed only ~D instructions" (length instructions))
    ;; The limb products are machine multiplies.
    (is (find-if (lambda (op) (search "mul" op)) instructions :key #'car)
        "found no multiply instruction")
    (let ((calls '()) (allocations '()))
      (loop for (op . text) in instructions
            do (when (or (search "call" op)
                         (member op '("bl" "blr" "br" "blx") :test #'string=)
                         ;; An indirect jump: a tail call, or a jump into a subprimitive.
                         (and (string= "jmp" op :end2 (min 3 (length op)))
                              (or (search "(@" text) (search "(%" text)))
                         (search ".sp" text))
                 (push text calls))
               (when (search "alloc" text)
                 (push text allocations)))
      (is (null calls) "%X25519-16 calls: ~{~A~^, ~}" (reverse calls))
      (is (null allocations) "%X25519-16 allocates: ~{~A~^, ~}" (reverse allocations)))))

#+(and ccl arm64)
(test x25519-16-branches-only-on-loop-counters
  ;; As on SBCL: every conditional branch must come straight after a compare of a
  ;; register with a loop bound.  CCL's fixnums are shifted left three bits, so the
  ;; bounds 32, 31, 16, 15, 7, 4, 2 and 0 show as #x100, #xf8, #x80, #x78, 56, 32,
  ;; 16 and 0.  The function's entry also checks the stack pointer against its
  ;; limit (CMP SP ...).
  (let ((branches 0))
    (loop for (previous current) on (cons '("" . "") (ccl-instructions 'zmtp::%x25519-16))
          while current
          do (destructuring-bind (op . text) current
               (when (or (string= "b." op :end2 (min 2 (length op)))
                         (member op '("cbz" "cbnz" "tbz" "tbnz") :test #'string=))
                 (incf branches)
                 (let ((prev (cdr previous)))
                   (is (or (string= "(cmp sp " prev :end2 (min 8 (length prev)))
                           (and (string= "(cmp " prev :end2 (min 5 (length prev)))
                                (some (lambda (imm) (search imm prev))
                                      '("(:$ #x100))" "(:$ #xf8))" "(:$ #x80))" "(:$ #x78))"
                                        "(:$ 56))" "(:$ 32))" "(:$ 16))" "(:$ 0))"))))
                       "~A follows ~A" text prev)))))
    (is (> branches 10) "found only ~D conditional branches" branches)))

;;; ECL compiles Lisp to C, so its check reads the C it generates for %X25519-16.
;;; Generic arithmetic, bignums and calls to other Lisp functions are all calls to
;;; functions of ECL's runtime there (ecl_plus, ecl_ash, ecl_make_integer, ...).

#+ecl
(defun ecl-c-function (file name)
  "The C that ECL generates for the function NAME in FILE."
  (uiop:with-temporary-file (:pathname c-file :type "c")
    (uiop:with-temporary-file (:pathname fasl :type "fas")
      (let ((*compile-verbose* nil) (*compile-print* nil))
        (handler-bind ((warning #'muffle-warning))
          (compile-file file :output-file fasl :c-file c-file)))
      (let* ((text (uiop:read-file-string c-file))
             (start (search (format nil "function definition for ~A " name) text))
             ;; The function ends at the first closing brace in column 0.
             (end (and start (search (format nil "~%}") text :start2 start))))
        (and end (subseq text start end))))))

#+ecl
(test x25519-16-uses-only-machine-arithmetic
  (let ((c (ecl-c-function (asdf:system-relative-pathname "zmtp" "src/x25519-16.lisp")
                           "%X25519-16"))
        (allowed '("ecl_fixnum" "ecl_make_fixnum" "ecl_process_env" "ecl_cs_check"
                   ;; On a 64-bit ECL, these are ecl_make_fixnum too.
                   "ecl_make_int8_t" "ecl_make_uint8_t" "ecl_make_int16_t" "ecl_make_uint16_t"
                   "ecl_make_int32_t" "ecl_make_uint32_t")))
    (is (and c (> (length c) 10000)) "found no C for %X25519-16")
    (when c
      ;; The limb products are C multiplications.
      (is (search ")*(" c) "found no multiplication")
      ;; Every call, in the body, of an ECL function or of a compiled Lisp function
      ;; (Lnnn...).
      (let ((calls '()))
        (loop for open = (position #\( c :start (position #\{ c))
                then (position #\( c :start (1+ open))
              while open
              do (let* ((start (or (position-if-not (lambda (ch) (or (alphanumericp ch) (char= ch #\_)))
                                                    c :end open :from-end t)
                                   -1))
                        (name (subseq c (1+ start) open)))
                   (when (and (plusp (length name))
                              (or (search "ecl_" name) (search "cl_" name) (search "si_" name)
                                  (string= "FE" name :end2 (min 2 (length name)))
                                  (and (> (length name) 1) (char= (char name 0) #\L)
                                       (digit-char-p (char name 1))))
                              (not (member name allowed :test #'string=)))
                     (pushnew name calls :test #'string=))))
        (is (null calls) "%X25519-16 calls ~{~A~^, ~}" calls)))))

;;; Whatever the compiled code looks like, a bignum is allocated, so a run of the
;;; ladders that allocates nothing made none.

(defvar *allocation-sink* nil)

(defun bytes-allocated ()
  #+sbcl (sb-ext:get-bytes-consed)
  #+ccl (ccl::total-bytes-allocated)
  #+ecl (values (si::gc-stats t))
  #-(or sbcl ccl ecl) nil)

(defun fewest-bytes-allocated (thunk)
  "The fewest bytes allocated over five calls of THUNK: other threads may allocate
during any one of them."
  (loop repeat 5
        minimize (let ((before (bytes-allocated)))
                   (funcall thunk)
                   (- (bytes-allocated) before))))

(test x25519-allocates-nothing
  (if (null (bytes-allocated))
      (skip "no allocation counter on this Lisp")
      (let ((k (hex "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"))
            (u (hex "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))
            (want (hex "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"))
            (out (zmtp::make-octets 32)) (z (zmtp::make-octets 32))
            (x (zmtp::make-gf)) (a (zmtp::make-gf)) (b (zmtp::make-gf)) (c (zmtp::make-gf))
            (d (zmtp::make-gf)) (e (zmtp::make-gf)) (f (zmtp::make-gf)) (a24 (zmtp::make-gf))
            (s1 (zmtp::make-gf)) (s2 (zmtp::make-gf)) (tmp (zmtp::make-gf 31)))
        ;; The counter must see an allocation, or the check below would be vacuous.
        (is (plusp (fewest-bytes-allocated
                    (lambda () (setf *allocation-sink* (make-array 100000 :initial-element nil)))))
            "the allocation counter does not count")
        (setf *allocation-sink* nil)
        (flet ((ladder-16 ()
                 (dotimes (i 3)
                   (zmtp::%x25519-16 k u out z x a b c d e f a24 s1 s2 tmp))))
          (ladder-16)
          (is (equalp want out))
          (is (zerop (fewest-bytes-allocated #'ladder-16)) "%X25519-16 allocates"))
        #+sbcl
        (let ((fes (loop repeat 9 collect (zmtp::make-fe))))
          (flet ((ladder-51 ()
                   (dotimes (i 3)
                     (destructuring-bind (x a b c d e f a24 scratch) fes
                       (zmtp::%x25519 k u out z x a b c d e f a24 scratch)))))
            (ladder-51)
            (is (equalp want out))
            (is (zerop (fewest-bytes-allocated #'ladder-51)) "%X25519 allocates"))))))

(test x25519-rejects-low-order-point
  (signals zmtp:protocol-error (zmtp::x25519 *alice-sk* (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0))))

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
