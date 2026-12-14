(in-package #:zmtp-fuzz)

;;;; tests/fuzz-sockets.lisp -- model-based and traffic fuzzing of zmtp sockets
;;;;
;;;;   (asdf:load-system "zmtp/fuzz")
;;;;   (load "tests/fuzz-sockets.lisp")
;;;;   (zmtp-fuzz:run-socket-fuzz)                    ; ~1-2 minutes, random seed
;;;;   (zmtp-fuzz:run-socket-fuzz :seed 42 :iterations 50)
;;;;
;;;; Sections (each seeded from SEED, so a failing section replays on its own):
;;;;   1. subscription trie / PUB mtrie / PUB+XPUB subscription handling vs a model
;;;;   2. mqueue vs a list model (HWM, FORCE, CONFLATE, wakeup contract), plus
;;;;      multi-threaded producer/consumer runs
;;;;   3. live traffic over inproc, tcp (127.0.0.1, ::1), ipc: PUSH/PULL, PAIR,
;;;;      DEALER/ROUTER, REQ/REP (+ REQ/ROUTER, DEALER/REP), PUB/SUB, XPUB/XSUB,
;;;;      CONFLATE and MAXMSGSIZE.  A failing case replays with (LIVE-CASE seed).
;;;;   4. hostile raw TCP/IPC peers against bound sockets, each attack followed by
;;;;      a well-behaved peer, with thread/fd leak and unhandled-condition checks
;;;;   5. attacks that can kill the process (huge declared frame sizes, deep and
;;;;      huge subscription topics), run against a child SBCL with a small heap
;;;;
;;;; Every failure is printed as "FAIL [context]: detail" and counted.

(export 'run-socket-fuzz)

;;; ------------------------------------------------------------------
;;; Failure reporting

(defvar *sf-failures* 0)
(defvar *sf-ctx* "")                    ; global (not bound) so threads see it
(defvar *sf-lock* (sb-thread:make-mutex :name "sfuzz"))
(defvar *sf-unhandled* '())
(defvar *sf-max-print* 60)

(defun sfail (fmt &rest args)
  (sb-thread:with-mutex (*sf-lock*)
    (incf *sf-failures*)
    (when (<= *sf-failures* *sf-max-print*)
      (format t "~&FAIL [~A]: ~?~%" *sf-ctx* fmt args)
      (finish-output))))

(defmacro scheck (test fmt &rest args)
  `(unless ,test (sfail ,fmt ,@args)))

(defun note (fmt &rest args)
  (format t "~&;; ~?~%" fmt args)
  (finish-output))

(defun brief (v)
  "Short printable description of an octet vector."
  (if (typep v '(array (unsigned-byte 8) (*)))
      (format nil "#<~D octets~@[ ~{~2,'0X~}~]~:[~;...~] crc ~8,'0X>"
              (length v) (coerce (subseq v 0 (min 12 (length v))) 'list)
              (> (length v) 12) (crc v))
      (format nil "~S" v)))

(defun crc (v)
  (let ((h 2166136261))
    (loop for b across v do (setf h (logand (* (logxor h b) 16777619) #xFFFFFFFF)))
    h))

(defun brief-msg (m)
  (if (listp m) (format nil "(~{~A~^ ~})" (mapcar #'brief m)) (format nil "~S" m)))

(defun now-ms () (zmtp::now-ms))

(defun budget-over-p (deadline) (and deadline (>= (now-ms) deadline)))

(defmacro with-budget ((deadline-var seconds iterations count-var) &body body)
  "Loop BODY while the time budget lasts, or exactly ITERATIONS times if given."
  `(let ((,deadline-var (and (null ,iterations) (+ (now-ms) (round (* 1000 ,seconds))))))
     (loop for ,count-var from 0
           while (if ,iterations (< ,count-var ,iterations) (not (budget-over-p ,deadline-var)))
           do (progn ,@body)
           finally (return ,count-var))))

;;; Unhandled conditions in any thread end up here instead of the debugger.
(defun unhandled-hook (c hook)
  (declare (ignore hook))
  (let ((thread sb-thread:*current-thread*))
    (sb-thread:with-recursive-lock (*sf-lock*)
      (push (list (sb-thread:thread-name thread) (type-of c)
                  (ignore-errors (princ-to-string c)))
            *sf-unhandled*))
    (unless (eq thread (sb-thread:main-thread))
      (sb-thread:abort-thread))))

;;; ------------------------------------------------------------------
;;; Random data

(defun pick (rs seq) (elt seq (random (length seq) rs)))

(defun octs (&rest bytes)
  (let ((v (zmtp::make-octets (length bytes))))
    (loop for b in bytes for i from 0 do (setf (aref v i) b))
    v))

(defun cat (&rest parts) (apply #'zmtp::concat-octets parts))

(defun rbytes (n rs)
  (let ((v (zmtp::make-octets n)))
    (if (<= n 4096)
        (dotimes (i n) (setf (aref v i) (random 256 rs)))
        (let ((x (random #xFFFFFFFF rs)))
          (declare (type (unsigned-byte 32) x))
          (dotimes (i n)
            (setf x (logand (+ (* x 69069) 1) #xFFFFFFFF)
                  (aref v i) (ldb (byte 8 16) x)))))
    v))

(defun rand-topic (rs &key (max 12))
  "Topics over small alphabets so they share prefixes; sometimes wide fan-out
(more than +TRIE-ALIST-MAX+ children) or arbitrary bytes."
  (let* ((len (case (random 10 rs) (0 0) ((1 2 3) (random 3 rs)) ((4 5 6) (random 5 rs))
                (7 (random (1+ max) rs)) (t (1+ (random 2 rs)))))
         (kind (random 4 rs))
         (v (zmtp::make-octets len)))
    (dotimes (i len v)
      (setf (aref v i) (ecase kind
                         (0 (pick rs #(0 1 2 255)))
                         (1 (pick rs #(97 98)))
                         (2 (random 256 rs))
                         (3 (+ 100 (random 16 rs))))))))

(defun prefix-p (prefix v)
  (and (<= (length prefix) (length v)) (zmtp::starts-with-octets v prefix)))

;;; ------------------------------------------------------------------
;;; Section 1: subscription trie

(defun trie-nodes (node)
  (let ((ch (zmtp::subs-children node)))
    (1+ (if (listp ch)
            (loop for (nil . c) in ch sum (trie-nodes c))
            (loop for c across ch when c sum (trie-nodes c))))))

(defun trie-dead-nodes (node &optional (root t))
  "Non-root nodes with no count, no pipes and no children (should have been pruned),
or with one child (should have been merged), empty labels, children filed under the
wrong byte, and alists with duplicate keys."
  (let* ((ch (zmtp::subs-children node))
         (kids (if (listp ch) (mapcar #'cdr ch) (remove nil (coerce ch 'list))))
         (bad 0))
    (when (and (listp ch) (/= (length ch) (length (remove-duplicates (mapcar #'car ch)))))
      (incf bad))
    (when (and (not root) (zerop (zmtp::subs-count node)) (null (zmtp::subs-pipes node)) (null kids))
      (incf bad))
    ;; Path compression: a non-root node with nothing of its own and one child
    ;; should have been merged into it; every non-root label is non-empty; and
    ;; each child is filed under the first byte of its label.
    (when (and (not root) (zerop (zmtp::subs-count node)) (null (zmtp::subs-pipes node))
               (= 1 (length kids)))
      (incf bad))
    (when (and (not root) (zerop (length (zmtp::subs-label node))))
      (incf bad))
    (if (listp ch)
        (loop for (b . c) in ch unless (= b (aref (zmtp::subs-label c) 0)) do (incf bad))
        (loop for c across ch for b from 0 when (and c (/= b (aref (zmtp::subs-label c) 0))) do (incf bad)))
    (+ bad (loop for k in kids sum (trie-dead-nodes k nil)))))

(defun model-topics (model)
  (loop for k being the hash-keys of model using (hash-value c) when (plusp c) collect k))

(defun model-match-p (model frame)
  (loop for k being the hash-keys of model using (hash-value c)
          thereis (and (plusp c) (prefix-p k frame))))

(defun rand-frame-near (rs topics)
  (if (and topics (< (random 10 rs) 7))
      (let ((base (pick rs topics)))
        (case (random 3 rs)
          (0 base)
          (1 (cat base (rand-topic rs :max 3)))
          (2 (subseq base 0 (random (1+ (length base)) rs)))))
      (rand-topic rs)))

(defun check-subs-against-model (subs model ops)
  (let ((got (make-hash-table :test 'equalp)))
    (zmtp::map-subs (lambda (topic count)
                      (when (gethash topic got) (sfail "map-subs repeated topic ~A" (brief topic)))
                      (setf (gethash topic got) count))
                    subs)
    (let ((want (make-hash-table :test 'equalp)))
      (loop for k being the hash-keys of model using (hash-value c) when (plusp c) do (setf (gethash k want) c))
      (unless (and (= (hash-table-count got) (hash-table-count want))
                   (loop for k being the hash-keys of want using (hash-value c)
                         always (eql (gethash k got) c)))
        (sfail "map-subs ~S /= model ~S after ops ~S"
               (loop for k being the hash-keys of got using (hash-value c) collect (list (coerce k 'list) c))
               (loop for k being the hash-keys of want using (hash-value c) collect (list (coerce k 'list) c))
               (reverse ops))))
    (scheck (= (zmtp::subs-size subs) (length (model-topics model)))
            "subs-size ~D /= ~D distinct topics; ops ~S" (zmtp::subs-size subs) (length (model-topics model)) (reverse ops))
    (scheck (eq (zmtp::sub-empty-p subs) (null (model-topics model)))
            "sub-empty-p wrong; ops ~S" (reverse ops))
    ;; A radix tree needs at most two nodes per topic (its own and a branch point).
    (let ((bound (+ 1 (* 2 (length (model-topics model)))))
          (n (trie-nodes subs)))
      (scheck (<= n bound) "trie has ~D nodes, at most ~D expected (pruning leak); ops ~S" n bound (reverse ops)))
    (scheck (zerop (trie-dead-nodes subs)) "trie has ~D dead nodes; ops ~S" (trie-dead-nodes subs) (reverse ops))))

(defun fuzz-trie-run (rs nops)
  (let ((subs (zmtp::make-subs))
        (model (make-hash-table :test 'equalp))
        (ops '()))
    (dotimes (i nops)
      (let* ((topics (loop for k being the hash-keys of model collect k))
             (topic (if (and topics (zerop (random 2 rs))) (pick rs topics) (rand-topic rs))))
        (ecase (random 5 rs)
          ((0 1)
           (push (list :add (coerce topic 'list)) ops)
           (let ((was (gethash topic model 0))
                 (r (zmtp::sub-add subs topic)))
             (setf (gethash topic model) (1+ was))
             (scheck (eq (and r t) (zerop was)) "sub-add ~A returned ~S with prior count ~D; ops ~S"
                     (brief topic) r was (reverse ops))))
          ((2 3)
           (push (list :remove (coerce topic 'list)) ops)
           (let ((was (gethash topic model 0))
                 (r (zmtp::sub-remove subs topic)))
             (when (plusp was) (setf (gethash topic model) (1- was)))
             (scheck (eq (and r t) (= was 1)) "sub-remove ~A returned ~S with prior count ~D; ops ~S"
                     (brief topic) r was (reverse ops))))
          (4 nil))
        ;; queries
        (scheck (= (zmtp::sub-count subs topic) (gethash topic model 0))
                "sub-count ~A = ~D, model ~D; ops ~S" (brief topic) (zmtp::sub-count subs topic)
                (gethash topic model 0) (reverse ops))
        (dotimes (k 3)
          (let ((frame (rand-frame-near rs (model-topics model))))
            (scheck (eq (and (zmtp::sub-match-p subs frame) t) (model-match-p model frame))
                    "sub-match-p ~A = ~S, model ~S; ops ~S" (brief frame) (zmtp::sub-match-p subs frame)
                    (model-match-p model frame) (reverse ops))))
        (when (or (zerop (mod i 16)) (= i (1- nops)))
          (check-subs-against-model subs model ops))))
    ;; Remove everything: the trie must collapse back to an empty root.
    (loop for k being the hash-keys of model using (hash-value c)
          do (dotimes (j c) (zmtp::sub-remove subs k)))
    (scheck (and (zerop (zmtp::subs-size subs)) (= 1 (trie-nodes subs)))
            "trie not empty after removing everything: size ~D nodes ~D; ops ~S"
            (zmtp::subs-size subs) (trie-nodes subs) (reverse ops))))

(defun fuzz-mtrie-run (rs nops)
  "PUB's shared trie: pipes per exact prefix."
  (let ((mtrie (zmtp::make-subs))
        (pairs '())                     ; (pipe . topic) model
        (ops '()))
    (dotimes (i nops)
      (let* ((pipe (random 5 rs))
             (topics (remove-duplicates (mapcar #'cdr pairs) :test #'equalp))
             (topic (if (and topics (zerop (random 2 rs))) (pick rs topics) (rand-topic rs))))
        (ecase (random 3 rs)
          (0 (unless (find-if (lambda (p) (and (eql (car p) pipe) (equalp (cdr p) topic))) pairs)
               (push (list :add pipe (coerce topic 'list)) ops)
               (zmtp::mtrie-add mtrie topic pipe)
               (push (cons pipe topic) pairs)))
          (1 (push (list :remove pipe (coerce topic 'list)) ops)
             (zmtp::mtrie-remove mtrie topic pipe)
             (setf pairs (remove-if (lambda (p) (and (eql (car p) pipe) (equalp (cdr p) topic))) pairs)))
          (2 nil))
        (dotimes (k 3)
          (let* ((frame (rand-frame-near rs (mapcar #'cdr pairs)))
                 (got '())
                 (want (sort (loop for (p . tp) in pairs when (prefix-p tp frame) collect p) #'<)))
            (zmtp::mtrie-map-matches (lambda (p) (push p got)) mtrie frame)
            (setf got (sort got #'<))
            (scheck (equal got want) "mtrie-map-matches ~A -> ~S, model ~S; ops ~S"
                    (brief frame) got want (reverse ops))))
        (when (zerop (mod i 16))
          (scheck (zerop (trie-dead-nodes mtrie)) "mtrie has dead nodes; ops ~S" (reverse ops))
          (let ((bound (+ 1 (loop for tp in (remove-duplicates (mapcar #'cdr pairs) :test #'equalp)
                                  sum (length tp)))))
            (scheck (<= (trie-nodes mtrie) bound) "mtrie has ~D nodes > ~D; ops ~S"
                    (trie-nodes mtrie) bound (reverse ops))))))
    (loop for (p . tp) in pairs do (zmtp::mtrie-remove mtrie tp p))
    (scheck (= 1 (trie-nodes mtrie)) "mtrie not empty after removing all pairs; ops ~S" (reverse ops))))

;;; PUB / XPUB subscription handling, driven through real pipes without a network.

(defun fresh-test-pipe ()
  (zmtp::make-pipe :in (zmtp::make-mqueue :hwm 0) :out (zmtp::make-mqueue :hwm 0) :connected t))

(defun drain-queue (q)
  (loop for (m found) = (multiple-value-list (zmtp::mqueue-pop q)) while found collect m))

(defun fuzz-pub-run (rs nops)
  (let* ((xpub (zerop (random 2 rs)))
         (verbose (and xpub (zerop (random 2 rs))))
         (ctx (zmtp:make-context))
         (ops '()))
    (unwind-protect
         (let* ((s (zmtp:make-socket ctx (if xpub :xpub :pub) :xpub-verbose verbose :linger 0))
                (npipes (1+ (random 4 rs)))
                (pipes (loop repeat npipes collect (fresh-test-pipe)))
                (pmodel (loop repeat npipes collect (make-hash-table :test 'equalp)))
                (global (make-hash-table :test 'equalp))
                (expected '()))         ; XPUB up-queue model, newest first
           (zmtp::with-socket-lock (s) (setf (zmtp::socket-pipes s) (copy-list pipes)))
           (labels ((all-topics ()
                      (remove-duplicates (loop for m in pmodel append (model-topics m)) :test #'equalp))
                    (process ()
                      (zmtp::with-socket-lock (s) (zmtp::process-subscriptions s)))
                    (check-up (unordered)
                      (when xpub
                        (let ((got (zmtp::with-socket-lock (s)
                                     (loop for m = (zmtp::xrecv s) while m collect m)))
                              (want (reverse expected)))
                          (setf expected '())
                          (unless (if unordered
                                      (and (= (length got) (length want))
                                           (null (set-exclusive-or got want :test #'equalp)))
                                      (equalp got want))
                            (sfail "XPUB~:[~; verbose~] upstream ~S, model ~S; ops ~S" verbose
                                   (mapcar #'brief-msg got) (mapcar #'brief-msg want) (reverse ops)))))))
             (dotimes (i nops)
               (let* ((k (random npipes rs))
                      (p (nth k pipes))
                      (pm (nth k pmodel))
                      (topics (all-topics))
                      (topic (if (and topics (zerop (random 2 rs))) (pick rs topics) (rand-topic rs))))
                 (ecase (random 9 rs)
                   ((0 1 2)
                    (push (list :sub k (coerce topic 'list)) ops)
                    (let ((msg (list (cat (octs 1) topic))))
                      (zmtp::mqueue-push (zmtp::pipe-in p) msg)
                      (process)
                      ;; Each pipe holds a set of topics (as in libzmq): only a
                      ;; first subscribe counts towards the topic's subscribers.
                      (let ((new (zerop (gethash topic pm 0))))
                        (setf (gethash topic pm) 1)
                        (when (or (and new (= 1 (incf (gethash topic global 0)))) verbose)
                          (push msg expected)))))
                   ((3 4)
                    (push (list :unsub k (coerce topic 'list)) ops)
                    (zmtp::mqueue-push (zmtp::pipe-in p) (list (cat (octs 0) topic)))
                    (process)
                    (when (plusp (gethash topic pm 0))
                      (setf (gethash topic pm) 0)
                      (when (zerop (decf (gethash topic global)))
                        (push (list (cat (octs 0) topic)) expected))))
                   (5
                    ;; Not a subscription: XPUB passes it up, PUB ignores it.
                    (let ((msg (if (zerop (random 2 rs))
                                   (list (cat (octs (+ 2 (random 254 rs))) topic))
                                   (list (cat (octs 1) topic) (rand-topic rs)))))
                      (push (list :data k (mapcar (lambda (f) (coerce f 'list)) msg)) ops)
                      (zmtp::mqueue-push (zmtp::pipe-in p) msg)
                      (process)
                      (when xpub (push msg expected))))
                   ((6 7)
                    (let* ((frame (rand-frame-near rs topics))
                           (msg (if (zerop (random 3 rs)) (list frame (octs 7)) (list frame))))
                      (push (list :send (coerce frame 'list)) ops)
                      (zmtp::with-socket-lock (s) (zmtp::xsend s msg))
                      (loop for q in pipes for m in pmodel for j from 0
                            do (let ((got (drain-queue (zmtp::pipe-out q)))
                                     (want (if (model-match-p m frame) (list msg) '())))
                                 (unless (equalp got want)
                                   (sfail "~:[PUB~;XPUB~] send ~A: pipe ~D got ~D copies, want ~D; ops ~S"
                                          xpub (brief frame) j (length got) (length want) (reverse ops)))))))
                   (8
                    ;; The peer goes away: its subscriptions are dropped.
                    (push (list :drop k) ops)
                    (zmtp::socket-terminate-pipe s p)
                    (loop for tp being the hash-keys of pm using (hash-value c)
                          do (when (plusp c)
                               (when (zerop (decf (gethash tp global) c))
                                 (push (list (cat (octs 0) tp)) expected))))
                    (check-up t)
                    (let ((np (fresh-test-pipe)))
                      (setf (nth k pipes) np
                            (nth k pmodel) (make-hash-table :test 'equalp))
                      (zmtp::with-socket-lock (s)
                        (setf (zmtp::socket-pipes s) (append (zmtp::socket-pipes s) (list np))))))))
               (check-up nil)
               (when (zerop (mod i 10))
                 (let ((mt (zmtp::pub-mtrie s)))
                   (scheck (zerop (trie-dead-nodes mt)) "PUB mtrie has dead nodes; ops ~S" (reverse ops))
                   (loop for q in pipes for m in pmodel for j from 0
                         do (let ((ps (zmtp::pipe-subscriptions q))
                                  (n (length (model-topics m))))
                              (scheck (= n (if ps (zmtp::subs-size ps) 0))
                                      "pipe ~D has ~D topics, model ~D; ops ~S" j
                                      (if ps (zmtp::subs-size ps) 0) n (reverse ops))))))))
           ;; Everything dropped: the shared trie must be empty again.
           (dolist (p pipes) (zmtp::socket-terminate-pipe s p))
           (scheck (= 1 (trie-nodes (zmtp::pub-mtrie s)))
                   "PUB mtrie not empty after all pipes dropped (~D nodes); ops ~S"
                   (trie-nodes (zmtp::pub-mtrie s)) (reverse ops))
           (when xpub
             (scheck (zmtp::sub-empty-p (slot-value s 'zmtp::topics))
                     "XPUB topic set not empty after all pipes dropped; ops ~S" (reverse ops))))
      (zmtp:context-term ctx :timeout 1000))))

(defun section-trie (seed seconds iterations)
  (let ((rs (sb-ext:seed-random-state (+ seed 1)))
        (runs 0) (ops 0))
    (setf *sf-ctx* (format nil "trie seed=~D" seed))
    (with-budget (dl seconds iterations i)
      (let ((n (+ 20 (random 300 rs)))
            (r (sb-ext:seed-random-state (random (ash 1 40) rs))))
        (setf *sf-ctx* (format nil "trie seed=~D run=~D" seed i))
        (ecase (mod i 3)
          (0 (fuzz-trie-run r n))
          (1 (fuzz-mtrie-run r n))
          (2 (fuzz-pub-run r (min n 120))))
        (incf runs) (incf ops n)))
    (note "trie: ~D runs, ~D operations" runs ops)))

;;; ------------------------------------------------------------------
;;; Section 2: message queues

(defun fuzz-queue-run (rs nops)
  (let* ((hwm (pick rs #(0 1 2 3 5)))
         (conflate (zerop (random 4 rs)))
         (rsig (zmtp::make-signaler "r"))
         (wsig (zmtp::make-signaler "w"))
         (q (zmtp::make-mqueue :hwm hwm :conflate conflate :reader-signal rsig :writer-signal wsig))
         (model '())
         (ops '())
         (next 0))
    (flet ((gen (s) (zmtp::signaler-generation s))
           (full () (and (plusp hwm) (not conflate) (>= (length model) hwm))))
      (dotimes (i nops)
        (let ((r0 (gen rsig)) (w0 (gen wsig)))
          (ecase (random 7 rs)
            ((0 1 2)
             (let* ((force (zerop (random 5 rs)))
                    (item (incf next))
                    (was-empty (null model))
                    (ok (zmtp::mqueue-push q item :force force)))
               (push (list :push item force) ops)
               (let ((want (cond (conflate (setf model (list item)) t)
                                 ((or force (not (full))) (setf model (append model (list item))) t)
                                 (t nil))))
                 (scheck (eq (and ok t) want) "push returned ~S, want ~S; hwm ~D conflate ~S ops ~S"
                         ok want hwm conflate (reverse ops))
                 (scheck (= (- (gen rsig) r0) (if (and want was-empty) 1 0))
                         "push woke reader ~D times; hwm ~D conflate ~S ops ~S"
                         (- (gen rsig) r0) hwm conflate (reverse ops)))))
            ((3 4)
             (let ((was-full (full)))
               (multiple-value-bind (item found) (zmtp::mqueue-pop q)
                 (push :pop ops)
                 (scheck (and (eq found (and model t)) (eql item (first model)))
                         "pop -> ~S ~S, want ~S; hwm ~D conflate ~S ops ~S" item found (first model)
                         hwm conflate (reverse ops))
                 (when model
                   (pop model)
                   (scheck (= (- (gen wsig) w0) (if (or was-full (null model)) 1 0))
                           "pop woke writer ~D times; hwm ~D conflate ~S ops ~S" (- (gen wsig) w0)
                           hwm conflate (reverse ops))))))
            (5
             (multiple-value-bind (item found) (zmtp::mqueue-peek q)
               (scheck (and (eq found (and model t)) (eql item (first model)))
                       "peek -> ~S, want ~S; ops ~S" item (first model) (reverse ops))))
            (6
             (when (zerop (random 4 rs))
               (push :clear ops)
               (zmtp::mqueue-clear q)
               (setf model '())
               (scheck (= 1 (- (gen wsig) w0)) "clear did not wake writer; ops ~S" (reverse ops)))))
          (scheck (= (zmtp::mqueue-count q) (length model)) "count ~D, model ~D; ops ~S"
                  (zmtp::mqueue-count q) (length model) (reverse ops))
          (scheck (equal (zmtp::mqueue-head q) model) "contents ~S, model ~S; ops ~S"
                  (zmtp::mqueue-head q) model (reverse ops))
          (scheck (eq (zmtp::mqueue-tail q) (last (zmtp::mqueue-head q))) "tail not last cons; ops ~S" (reverse ops))
          (scheck (eq (and (zmtp::mqueue-full-p q) t) (full)) "full-p wrong; ops ~S" (reverse ops))
          (scheck (eq (zmtp::mqueue-empty-p q) (null model)) "empty-p wrong; ops ~S" (reverse ops)))))))

(defun fuzz-queue-threads (rs)
  "P producers and C consumers on one queue using the signaler protocol the
engines use.  Checks: nothing lost or duplicated (unless conflating), per-producer
FIFO per consumer, and no lost wakeups (every wait has a 5 s deadline)."
  (let* ((np (1+ (random 4 rs)))
         (nc (1+ (random 3 rs)))
         (n (+ 50 (random 2000 rs)))
         (hwm (pick rs #(0 1 2 7 100)))
         (conflate (zerop (random 5 rs)))
         (rsig (zmtp::make-signaler "r"))
         (wsig (zmtp::make-signaler "w"))
         (q (zmtp::make-mqueue :hwm hwm :conflate conflate :reader-signal rsig :writer-signal wsig))
         (done nil)
         (got (make-array nc :initial-element nil))
         (desc (format nil "producers ~D consumers ~D n ~D hwm ~D conflate ~S" np nc n hwm conflate)))
    (let ((producers
            (loop for p below np
                  collect (let ((p p))
                            (sb-thread:make-thread
                             (lambda ()
                               (dotimes (i n)
                                 (let ((item (cons p i)))
                                   (unless (zmtp::mqueue-push q item)
                                     (unless (zmtp::with-signaler-locked (wsig)
                                               (zmtp::signaler-wait wsig (lambda () (zmtp::mqueue-push q item))
                                                                    (+ (now-ms) 5000)))
                                       (sfail "producer ~D stuck at item ~D (lost wakeup?); ~A" p i desc)
                                       (return))))))
                             :name "sfuzz producer"))))
          (consumers
            (loop for c below nc
                  collect (let ((c c))
                            (sb-thread:make-thread
                             (lambda ()
                               (loop
                                 (let ((item (zmtp::with-signaler-locked (rsig)
                                               (zmtp::signaler-wait
                                                rsig
                                                (lambda ()
                                                  (multiple-value-bind (it found) (zmtp::mqueue-pop q)
                                                    (cond (found it)
                                                          (done :done))))
                                                (+ (now-ms) 5000)))))
                                   (cond ((eq item :done) (return))
                                         ((null item)
                                          (sfail "consumer ~D timed out (lost wakeup?) count ~D; ~A"
                                                 c (zmtp::mqueue-count q) desc)
                                          (return))
                                         (t (push item (aref got c)))))))
                             :name "sfuzz consumer")))))
      (dolist (p producers)
        (when (eq :timeout (sb-thread:join-thread p :default :timeout :timeout 20))
          (sfail "producer hang; ~A" desc)))
      (zmtp::with-signaler-locked (rsig)
        (setf done t)
        (zmtp::notify rsig))
      (dolist (c consumers)
        (when (eq :timeout (sb-thread:join-thread c :default :timeout :timeout 20))
          (sfail "consumer hang; ~A" desc)))
      ;; Per consumer, each producer's items arrive in increasing order.
      (dotimes (c nc)
        (let ((last (make-array np :initial-element -1)))
          (dolist (item (reverse (aref got c)))
            (unless (> (cdr item) (aref last (car item)))
              (sfail "consumer ~D got ~S after ~S: out of order or duplicated; ~A"
                     c item (aref last (car item)) desc)
              (return))
            (setf (aref last (car item)) (cdr item)))))
      (let ((all (loop for c below nc append (aref got c))))
        (if conflate
            (scheck (= (length all) (length (remove-duplicates all :test #'equal)))
                    "conflating queue delivered duplicates; ~A" desc)
            (scheck (= (length all) (* np n) (length (remove-duplicates all :test #'equal)))
                    "delivered ~D items (~D distinct), want ~D; ~A" (length all)
                    (length (remove-duplicates all :test #'equal)) (* np n) desc)))
      (* np n))))

(defun section-queue (seed seconds iterations)
  (let ((rs (sb-ext:seed-random-state (+ seed 2)))
        (ops 0) (items 0) (mt 0))
    (setf *sf-ctx* (format nil "queue seed=~D" seed))
    (with-budget (dl (* seconds 0.3) iterations i)
      (setf *sf-ctx* (format nil "queue seed=~D run=~D" seed i))
      (let ((n (+ 10 (random 200 rs))))
        (fuzz-queue-run (sb-ext:seed-random-state (random (ash 1 40) rs)) n)
        (incf ops n)))
    (with-budget (dl (* seconds 0.7) (and iterations (max 1 (floor iterations 5))) i)
      (setf *sf-ctx* (format nil "queue-mt seed=~D run=~D" seed i))
      (incf items (fuzz-queue-threads (sb-ext:seed-random-state (random (ash 1 40) rs))))
      (incf mt))
    (note "queue: ~D single-threaded operations, ~D threaded runs moving ~D items" ops mt items)))

;;; ------------------------------------------------------------------
;;; Section 3: live traffic

(defvar *ep-counter* 0)
(defvar *have-ipv6* :unknown)

(defun ipv6-available-p ()
  (when (eq *have-ipv6* :unknown)
    (setf *have-ipv6*
          (let ((ctx (zmtp:make-context)))
            (unwind-protect
                 (ignore-errors
                  (let ((s (zmtp:make-socket ctx :pull :linger 0)))
                    (zmtp:bind s "tcp://[::1]:*")
                    t))
              (zmtp:context-term ctx :timeout 1000)))))
  *have-ipv6*)

(defun endpoint-for (transport)
  (ecase transport
    (:inproc (format nil "inproc://sfuzz-~D" (incf *ep-counter*)))
    (:tcp4 "tcp://127.0.0.1:*")
    (:tcp6 "tcp://[::1]:*")
    (:ipc (format nil "ipc:///tmp/zmtp-sfuzz-~D-~D.sock" (sb-posix:getpid) (incf *ep-counter*)))))

(defun transports ()
  (append '(:inproc :tcp4 :ipc) (and (ipv6-available-p) '(:tcp6))))

(defparameter +base-opts+ '(:linger 0 :rcvtimeo 4000 :sndtimeo 4000))

(defun rand-opts (rs &key (role :any) (hwm t))
  (append
   (when (and hwm (zerop (random 3 rs))) (list :sndhwm (pick rs '(0 1 2 5 50 1000))))
   (when (and hwm (zerop (random 3 rs))) (list :rcvhwm (pick rs '(0 1 2 5 50 1000))))
   (when (zerop (random 6 rs)) (list :heartbeat-ivl (+ 100 (random 200 rs)) :heartbeat-timeout 3000))
   (when (zerop (random 6 rs)) (list :tcp-keepalive 1 :tcp-keepalive-idle 30 :tcp-keepalive-intvl 5))
   (when (zerop (random 8 rs)) (list :maxmsgsize (* 4 1024 1024)))
   (when (and (eq role :connect) (zerop (random 6 rs))) (list :immediate t))))

(defun mk (ctx type &rest opts)
  (apply #'zmtp:make-socket ctx type (append opts +base-opts+)))

(defun rand-frame-size (rs big)
  (case (random 24 rs)
    ((0 1 2) 0) ((3 4) 1) (5 254) (6 255) (7 256) (8 257) (9 (random 64 rs))
    ((10 11 12 13) (random 300 rs)) (14 (random 4000 rs)) (15 65535) (16 65536)
    (17 (if big (+ 100000 (random 200000 rs)) 10))
    (18 (if (and big (zerop (random 3 rs))) (- (ash 1 20) (random 2 rs)) 3))
    (t (random 1000 rs))))

(defun rand-message (rs &key (big t) first)
  (let ((nframes (case (random 8 rs) ((0 1 2) 1) ((3 4) 2) (5 3) (6 4) (t (+ 1 (random 6 rs))))))
    (append (and first (list first))
            (loop repeat (if first (1- nframes) nframes)
                  collect (rbytes (rand-frame-size rs big) rs)))))

(defun rand-messages (rs n &key (budget (* 3 1024 1024)) first-fn (tag nil))
  "N messages; once BUDGET octets are used up only small frames are generated.
With TAG, a final frame #(tag seq-hi seq-lo) identifies the sender and sequence."
  (let ((used 0))
    (loop for i below n
          collect (let* ((m (rand-message rs :big (< used budget) :first (and first-fn (funcall first-fn)))))
                    (incf used (reduce #'+ m :key #'length))
                    (if tag (append m (list (octs tag (ldb (byte 8 8) i) (ldb (byte 8 0) i)))) m)))))

(defun spawn-sender (sock msgs)
  (sb-thread:make-thread
   (lambda ()
     (handler-case (progn (dolist (m msgs) (zmtp:send-multipart sock m)) :done)
       ((or zmtp:terminated zmtp:socket-closed) () :stopped)
       (error (e) (sfail "sender ~A: ~A" (zmtp:socket-type sock) e) :error)))
   :name "sfuzz sender"))

(defun join (thread &optional (timeout 15))
  (let ((r (sb-thread:join-thread thread :default :timeout :timeout timeout)))
    (when (eq r :timeout) (sfail "thread ~A did not finish within ~Ds" (sb-thread:thread-name thread) timeout))
    r))

(defun recv-msg (s &optional timeout-ms)
  "A message, or :TIMEOUT."
  (handler-case
      (if timeout-ms
          (if (zmtp:poll (list (list s :pollin)) :timeout timeout-ms)
              (zmtp:recv-multipart s :dontwait t)
              :timeout)
          (zmtp:recv-multipart s))
    (zmtp:again () :timeout)))

(defun msg-tag (m) (let ((f (car (last m)))) (and (= (length f) 3) (aref f 0))))

(defun compare-streams (what got want &key lossy)
  "GOT must equal WANT (or be a subsequence of it when LOSSY)."
  (if lossy
      (let ((rest want))
        (dolist (m got)
          (let ((pos (position m rest :test #'equalp)))
            (unless pos
              (sfail "~A: received message not in the sent sequence (or reordered/duplicated): ~A"
                     what (brief-msg m))
              (return))
            (setf rest (nthcdr (1+ pos) rest)))))
      (unless (equalp got want)
        (let ((k (or (mismatch got want :test #'equalp) 0)))
          (sfail "~A: got ~D messages, want ~D; first difference at ~D: got ~A want ~A"
                 what (length got) (length want) k
                 (if (< k (length got)) (brief-msg (nth k got)) "-")
                 (if (< k (length want)) (brief-msg (nth k want)) "-"))))))

(defun bind-and-connect (rs tr binder connecters)
  (let ((ep (endpoint-for tr)))
    (if (and (eq tr :inproc) (zerop (random 3 rs)))
        (progn (dolist (c connecters) (zmtp:connect c ep)) (zmtp:bind binder ep))
        (let ((resolved (zmtp:bind binder ep)))
          (dolist (c connecters) (zmtp:connect c resolved))
          resolved))))

;;; Patterns

(defun live-push-pull (rs ctx tr)
  (let* ((nsend (1+ (random 3 rs)))
         (pull-binds (or (> nsend 1) (zerop (random 2 rs))))
         (pull (apply #'mk ctx :pull (rand-opts rs :role (if pull-binds :bind :connect))))
         (pushes (loop repeat nsend collect (apply #'mk ctx :push (rand-opts rs :role (if pull-binds :connect :bind)))))
         (msgs (loop for k below nsend collect (rand-messages rs (random 25 rs) :tag k))))
    (if pull-binds
        (bind-and-connect rs tr pull pushes)
        (bind-and-connect rs tr (first pushes) (list pull)))
    (let ((threads (loop for p in pushes for m in msgs collect (spawn-sender p m)))
          (got (make-array nsend :initial-element nil))
          (total (reduce #'+ msgs :key #'length)))
      (loop repeat total
            do (let ((m (recv-msg pull)))
                 (when (eq m :timeout) (sfail "PULL timed out after ~D of ~D" (reduce #'+ got :key #'length) total) (return))
                 (let ((tag (msg-tag m)))
                   (if (and tag (< tag nsend)) (push m (aref got tag)) (sfail "PULL got untagged ~A" (brief-msg m))))))
      (mapc #'join threads)
      (dotimes (k nsend)
        (compare-streams (format nil "PUSH ~D -> PULL" k) (reverse (aref got k)) (nth k msgs))))))

(defun live-pair (rs ctx tr)
  (let* ((a (apply #'mk ctx :pair (rand-opts rs :role :bind)))
         (b (apply #'mk ctx :pair (rand-opts rs :role :connect))))
    (bind-and-connect rs tr a (list b))
    (dolist (dir '(:ab :ba))
      (let* ((from (if (eq dir :ab) a b)) (to (if (eq dir :ab) b a))
             (msgs (rand-messages rs (random 20 rs)))
             (th (spawn-sender from msgs))
             (got (loop repeat (length msgs)
                        for m = (recv-msg to)
                        until (eq m :timeout) collect m)))
        (join th)
        (compare-streams (format nil "PAIR ~A" dir) got msgs)))))

(defun live-dealer-router (rs ctx tr)
  (let* ((nd (1+ (random 3 rs)))
         (router (apply #'mk ctx :router (rand-opts rs :role :bind :hwm nil)))
         (ids (loop for k below nd
                    collect (and (zerop (random 2 rs))
                                 (cat (octs (1+ (random 255 rs)) k) (rbytes (random 8 rs) rs)))))
         (dealers (loop for id in ids
                        collect (apply #'mk ctx :dealer (append (and id (list :routing-id id))
                                                                (rand-opts rs :role :connect)))))
         (msgs (loop for k below nd collect (rand-messages rs (random 20 rs) :tag k)))
         (seen-ids (make-array nd :initial-element nil))
         (got (make-array nd :initial-element nil)))
    (bind-and-connect rs tr router dealers)
    (let ((threads (loop for d in dealers for m in msgs collect (spawn-sender d m)))
          (total (reduce #'+ msgs :key #'length)))
      (loop repeat total
            do (let ((m (recv-msg router)))
                 (when (eq m :timeout) (sfail "ROUTER timed out") (return))
                 (let* ((id (first m)) (body (rest m)) (tag (msg-tag body)))
                   (cond ((not (and tag (< tag nd))) (sfail "ROUTER got untagged ~A" (brief-msg m)))
                         (t (if (aref seen-ids tag)
                                (scheck (equalp (aref seen-ids tag) id) "dealer ~D routing id changed ~A -> ~A"
                                        tag (brief (aref seen-ids tag)) (brief id))
                                (setf (aref seen-ids tag) id))
                            (when (nth tag ids)
                              (scheck (equalp id (nth tag ids)) "dealer ~D routing id ~A, set ~A"
                                      tag (brief id) (brief (nth tag ids))))
                            (push body (aref got tag))
                            ;; echo it back
                            (zmtp:send-multipart router (cons id body)))))))
      (mapc #'join threads)
      (let ((distinct (remove-duplicates (remove nil (coerce seen-ids 'list)) :test #'equalp)))
        (scheck (= (length distinct) (count-if #'identity seen-ids)) "two dealers share a routing id"))
      (dotimes (k nd)
        (compare-streams (format nil "DEALER ~D -> ROUTER" k) (reverse (aref got k)) (nth k msgs))
        (let ((echo (loop repeat (length (nth k msgs))
                          for m = (recv-msg (nth k dealers))
                          until (eq m :timeout) collect m)))
          (compare-streams (format nil "ROUTER -> DEALER ~D echo" k) echo (nth k msgs)))))))

(defun live-req-rep (rs ctx tr)
  (let* ((variant (pick rs '(:req-rep :req-router :dealer-rep)))
         (client-type (if (eq variant :dealer-rep) :dealer :req))
         (server-type (if (eq variant :req-router) :router :rep))
         (server (apply #'mk ctx server-type (rand-opts rs)))
         (client (apply #'mk ctx client-type (rand-opts rs)))
         (n (random 15 rs))
         (empty (zmtp::make-octets 0)))
    (if (zerop (random 2 rs))
        (bind-and-connect rs tr server (list client))
        (bind-and-connect rs tr client (list server)))
    (dotimes (i n)
      (let ((req (rand-message rs :big (< i 3)))
            (rep (rand-message rs :big (< i 3))))
        (zmtp:send-multipart client (if (eq variant :dealer-rep) (cons empty req) req))
        (let ((m (recv-msg server)))
          (when (eq m :timeout) (sfail "~A: server timed out on request ~D" variant i) (return))
          (let ((body (if (eq variant :req-router) (cddr m) m)))
            (when (eq variant :req-router)
              (scheck (and (cdr m) (zerop (length (second m)))) "~A: no empty delimiter in ~A" variant (brief-msg m)))
            (compare-streams (format nil "~A request ~D" variant i) (list body) (list req)))
          (zmtp:send-multipart server (if (eq variant :req-router) (list* (first m) empty rep) rep)))
        (let ((m (recv-msg client)))
          (when (eq m :timeout) (sfail "~A: client timed out on reply ~D" variant i) (return))
          (compare-streams (format nil "~A reply ~D" variant i)
                           (list (if (eq variant :dealer-rep)
                                     (progn (scheck (zerop (length (first m))) "~A: reply lacks delimiter" variant)
                                            (rest m))
                                     m))
                           (list rep)))))))

(defun live-pubsub (rs ctx tr)
  (let* ((xpub (zerop (random 2 rs)))
         (verbose (and xpub (zerop (random 2 rs))))
         (pool (loop repeat (1+ (random 4 rs)) collect (rand-topic rs :max 6)))
         (nsubs (1+ (random 3 rs)))
         (nmsg (random 40 rs))
         (lossy (zerop (random 6 rs)))
         (hwm (if lossy (pick rs '(1 2 3)) (pick rs '(0 1000))))
         (pub (apply #'mk ctx (if xpub :xpub :pub) :sndhwm hwm :rcvhwm hwm
                     (append (and verbose '(:xpub-verbose t)) (rand-opts rs :hwm nil))))
         (sub-types (loop repeat nsubs collect (pick rs '(:sub :xsub))))
         (subs (loop for ty in sub-types collect (apply #'mk ctx ty :rcvhwm hwm (rand-opts rs :hwm nil))))
         (models (loop repeat nsubs collect (make-hash-table :test 'equalp)))
         (tag (random 65536 rs))
         (syncs (loop for i below nsubs collect (octs 254 253 i (ldb (byte 8 8) tag) (ldb (byte 8 0) tag))))
         (ops '()))
    (labels ((sub-op (k subscribe topic)
               (let ((s (nth k subs)) (m (nth k models)))
                 (push (list k (if subscribe :sub :unsub) (coerce topic 'list)) ops)
                 (if (eq (nth k sub-types) :sub)
                     (if subscribe (zmtp:subscribe s topic) (zmtp:unsubscribe s topic))
                     (zmtp:send s (cat (octs (if subscribe 1 0)) topic)))
                 (if subscribe
                     (incf (gethash topic m 0))
                     (when (plusp (gethash topic m 0)) (decf (gethash topic m))))))
             (random-ops (k n)
               (dotimes (j n)
                 (let* ((m (nth k models))
                        (existing (model-topics m))
                        (topic (cond ((and existing (zerop (random 3 rs))) (pick rs existing))
                                     ((zerop (random 3 rs)) (let ((p (pick rs pool))) (subseq p 0 (random (1+ (length p)) rs))))
                                     ((zerop (random 4 rs)) (zmtp::make-octets 0))
                                     (t (rand-topic rs)))))
                   (sub-op k (< (random 10 rs) 7) topic))))
             (sync-prefix-p (f) (and (>= (length f) 2) (= (aref f 0) 254) (= (aref f 1) 253)))
             (data-frame ()
               (let ((f (if (zerop (random 4 rs))
                            (rand-topic rs)
                            (cat (pick rs pool) (rand-topic rs :max 3)))))
                 (when (sync-prefix-p f) (setf (aref f 0) 0))
                 f)))
      ;; subscriptions before and after connecting
      (dotimes (k nsubs) (random-ops k (random 4 rs)))
      (if (or (> nsubs 1) (zerop (random 2 rs)))
          (bind-and-connect rs tr pub subs)
          (bind-and-connect rs tr (first subs) (list pub)))
      (dotimes (k nsubs) (random-ops k (random 8 rs)))
      ;; Sync: subscription messages travel in order on each pipe, so once the
      ;; publisher has applied a subscriber's (unique) sync topic it has applied
      ;; everything that subscriber sent before.  Checked on the publisher's
      ;; shared trie, because a "" subscription would let sync *messages*
      ;; through before the other subscriptions arrive.
      (dotimes (k nsubs)
        (sub-op k t (nth k syncs))
        (let ((deadline (+ (now-ms) 5000)) (ok nil))
          (loop until (or ok (> (now-ms) deadline))
                do (zmtp::with-socket-lock (pub)
                     (zmtp::process-subscriptions pub)
                     (let ((node (zmtp::subs-node (zmtp::pub-mtrie pub) (nth k syncs))))
                       ;; A (re)connect replays the whole set in trie order,
                       ;; so the sync topic need not arrive last: also wait
                       ;; for every topic this subscriber holds.
                       (setf ok (and node (zmtp::subs-pipes node)
                                     (every (lambda (tp)
                                              (let ((n (zmtp::subs-node (zmtp::pub-mtrie pub) tp)))
                                                (and n (zmtp::subs-pipes n))))
                                            (model-topics (nth k models)))
                                     t))))
                   (unless ok (sleep 0.005)))
          (scheck ok "SUB ~D's sync subscription never reached the publisher (5s); ops ~S" k (reverse ops))))
      ;; XPUB: replaying the subscription events it saw gives the union of all topics.
      (when xpub
        (let ((seen (make-hash-table :test 'equalp))
              (want (make-hash-table :test 'equalp)))
          (loop for m = (recv-msg pub 0) until (eq m :timeout)
                do (let ((f (first m)))
                     (if (and (null (rest m)) (plusp (length f)) (<= (aref f 0) 1))
                         (if (= (aref f 0) 1)
                             (setf (gethash (subseq f 1) seen) t)
                             (remhash (subseq f 1) seen))
                         (sfail "XPUB received non-subscription ~A" (brief-msg m)))))
          (dolist (m models) (dolist (tp (model-topics m)) (setf (gethash tp want) t)))
          (let ((g (sort (loop for k being the hash-keys of seen collect (coerce k 'list)) #'string< :key #'prin1-to-string))
                (w (sort (loop for k being the hash-keys of want collect (coerce k 'list)) #'string< :key #'prin1-to-string)))
            (scheck (equal g w) "XPUB~:[~; verbose~] subscription events give ~S, subscribers hold ~S; ops ~S"
                    verbose g w (reverse ops)))))
      ;; Data
      (let ((msgs (rand-messages rs nmsg :first-fn #'data-frame)))
        (dolist (m msgs) (zmtp:send-multipart pub m))
        (dolist (s syncs) (zmtp:send pub (cat s (octs 1))))
        (loop for k below nsubs
              for s in subs
              do (let ((got '()) (ended nil))
                   (loop for m = (recv-msg s (if lossy 1000 4000))
                         until (eq m :timeout)
                         do (cond ((equalp (first m) (cat (nth k syncs) (octs 1))) (setf ended t) (return))
                                  ((sync-prefix-p (first m)))
                                  (t (push m got))))
                   (unless (or ended lossy)
                     (sfail "SUB ~D: end marker never arrived" k))
                   (compare-streams (format nil "~:[PUB~;XPUB~] -> ~A ~D (topics ~S)" xpub (nth k sub-types) k
                                            (mapcar (lambda (x) (coerce x 'list)) (model-topics (nth k models))))
                                    (reverse got)
                                    (remove-if-not (lambda (m) (model-match-p (nth k models) (first m))) msgs)
                                    :lossy lossy)))))))

(defun live-conflate (rs ctx tr)
  (let* ((pull (mk ctx :pull :conflate t))
         (push (mk ctx :push :conflate t))
         (n (1+ (random 50 rs)))
         (msgs (loop for i below n collect (list (cat (rbytes (random 300 rs) rs) (octs (ldb (byte 8 8) i) (ldb (byte 8 0) i)))))))
    (bind-and-connect rs tr pull (list push))
    (let ((th (spawn-sender push msgs))
          (got '()))
      (loop for m = (recv-msg pull 3000)
            until (eq m :timeout)
            do (push m got)
            until (equalp m (car (last msgs))))
      (join th)
      (setf got (nreverse got))
      (scheck (equalp (car (last got)) (car (last msgs)))
              "CONFLATE: last message never delivered (got ~D of ~D)" (length got) n)
      (compare-streams "CONFLATE PUSH -> PULL" got msgs :lossy t))))

(defun live-maxmsgsize (rs ctx tr)
  (let* ((limit (+ 100 (random 5000 rs)))
         (pull (mk ctx :pull :maxmsgsize limit))
         (push (mk ctx :push))
         (n (+ 2 (random 20 rs)))
         (msgs (loop for i below n
                     collect (list (rbytes (if (zerop (random 3 rs)) (+ limit (random 100 rs)) (random (1+ limit) rs)) rs)
                                   (octs 0 (ldb (byte 8 8) i) (ldb (byte 8 0) i))))))
    (setf (car (last msgs)) (list (rbytes 10 rs) (octs 0 255 255)))
    (bind-and-connect rs tr pull (list push))
    (let ((th (spawn-sender push msgs))
          (got '()))
      (loop for m = (recv-msg pull 1500)
            until (eq m :timeout)
            do (push m got)
            until (equalp m (car (last msgs))))
      (join th)
      (setf got (nreverse got))
      (flet ((size (m) (reduce #'+ m :key #'length)))
        (dolist (m got)
          (scheck (<= (size m) limit) "MAXMSGSIZE ~D: delivered a ~D octet message" limit (size m)))
        (compare-streams (format nil "MAXMSGSIZE ~D" limit) got msgs :lossy t)
        (let ((before (loop for m in msgs until (> (size m) limit) collect m)))
          (scheck (<= (length before) (length got))
                  "MAXMSGSIZE ~D: only ~D of the ~D messages before the first oversized one arrived"
                  limit (length got) (length before)))))))

(defparameter +live-patterns+
  '(live-push-pull live-push-pull live-pair live-dealer-router live-req-rep live-req-rep
    live-pubsub live-pubsub live-pubsub live-conflate live-maxmsgsize))

(defun live-case (seed &key (term-timeout 3000))
  "Run the live-traffic case for SEED (as printed in a failure)."
  (let* ((rs (sb-ext:seed-random-state seed))
         (pattern (pick rs +live-patterns+))
         (tr (pick rs (if (eq pattern 'live-maxmsgsize) (remove :inproc (transports)) (transports))))
         (ctx (zmtp:make-context)))
    (setf *sf-ctx* (format nil "live case seed=~D ~A ~A -- replay with (zmtp-fuzz::live-case ~D)"
                           seed pattern tr seed))
    (unwind-protect
         (handler-case (funcall pattern rs ctx tr)
           (error (e) (sfail "unexpected error ~A: ~A" (type-of e) e)))
      (let ((start (now-ms)))
        (zmtp:context-term ctx :timeout term-timeout)
        (when (> (- (now-ms) start) 2500)
          (sfail "context-term took ~D ms" (- (now-ms) start)))))
    pattern))

(defun section-live (seed seconds iterations)
  (let ((rs (sb-ext:seed-random-state (+ seed 3)))
        (counts (make-hash-table))
        (threads-before (length (sb-thread:list-all-threads))))
    (setf *sf-ctx* (format nil "live seed=~D" seed))
    ;; Empty messages are rejected.
    (let ((ctx (zmtp:make-context)))
      (unwind-protect
           (let ((s (mk ctx :push)))
             (scheck (handler-case (progn (zmtp:send-multipart s '()) nil)
                       (zmtp:invalid-argument () t))
                     "send-multipart of zero frames did not signal INVALID-ARGUMENT"))
        (zmtp:context-term ctx :timeout 1000)))
    (with-budget (dl seconds iterations i)
      (incf (gethash (live-case (random (ash 1 40) rs)) counts 0)))
    (sleep 0.3)
    (let ((after (length (sb-thread:list-all-threads))))
      (setf *sf-ctx* (format nil "live seed=~D" seed))
      (scheck (<= after threads-before) "thread leak: ~D threads before live section, ~D after"
              threads-before after))
    (note "live: ~{~(~A~) ~D~^, ~} over ~{~(~A~)~^ ~}"
          (loop for k being the hash-keys of counts using (hash-value v) append (list k v))
          (transports))))

;;; ------------------------------------------------------------------
;;; Section 4: hostile peers

(defun open-fd-count () (loop for fd below 4096 count (sb-unix:unix-fstat fd)))

(defun endpoint-port (ep) (parse-integer ep :start (1+ (position #\: ep :from-end t))))

(defun raw-connect (ep)
  "A raw stream to the zmtp endpoint EP (tcp or ipc).  Returns (values stream socket)."
  (let ((sock (if (search "ipc://" ep)
                  (let ((s (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
                    (sb-bsd-sockets:socket-connect s (subseq ep 6))
                    s)
                  (let ((s (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
                    (sb-bsd-sockets:socket-connect s #(127 0 0 1) (endpoint-port ep))
                    s))))
    (values (sb-bsd-sockets:socket-make-stream sock :input t :output t :element-type '(unsigned-byte 8)
                                                    :buffering :full :timeout 3)
            sock)))

(defun greeting () (zmtp::make-greeting "NULL" nil))
(defun ready (type) (zmtp::encode-frame (zmtp::make-command "READY" (zmtp::encode-metadata (list (cons "Socket-Type" type)))) :command t))

(defun hdr (flags size)
  "A frame header; long form if SIZE > 255 or FLAGS has the LONG bit."
  (if (or (> size 255) (logtest flags 2))
      (let ((h (zmtp::make-octets 9)))
        (setf (aref h 0) (logior flags 2))
        (zmtp::put-u64be h 1 (ldb (byte 64 0) size))
        h)
      (octs flags size)))

(defparameter +peer-type+ '((:pull . "PUSH") (:router . "DEALER") (:pub . "SUB") (:rep . "REQ")
                            (:xpub . "XSUB") (:pair . "PAIR") (:sub . "PUB")))

(defun safe-size (rs)
  "Declared frame sizes that cannot exhaust this image's heap."
  (case (random 10 rs)
    (0 (1+ array-dimension-limit))
    (1 (ash 1 62)) (2 (ash 1 63)) (3 (1- (ash 1 64))) (4 (+ array-dimension-limit (random 1000 rs)))
    (5 (random 300 rs)) (6 256) (7 (+ 256 (random 70000 rs)))
    (t (random (* 4 1024 1024) rs))))

(defun hostile-frames (rs peer)
  "Some frames after a valid handshake: valid, mutated, truncated, commands."
  (let ((out '()))
    (dotimes (i (random 6 rs) (nreverse out))
      (push
       (ecase (random 12 rs)
         ((0 1) (let ((b (rbytes (random 300 rs) rs))) (cat (hdr (random 2 rs) (length b)) b)))
         (2 (let ((b (rbytes (random 600 rs) rs))) (cat (hdr (logior 2 (random 2 rs)) (length b)) b))) ; long form, maybe short size
         (3 (let ((b (rbytes (random 50 rs) rs)))          ; reserved flag bits
              (cat (octs (logior (ash (1+ (random 31 rs)) 3) (random 8 rs)) (length b)) b)))
         (4 (cat (hdr (random 3 rs) (safe-size rs)) (rbytes (random 64 rs) rs)))   ; declared size, short body
         (5 (zmtp::encode-frame (zmtp::make-command "PING" (rbytes (random 4 rs) rs)) :command t))
         (6 (zmtp::encode-frame (zmtp::make-command (pick rs '("SUBSCRIBE" "CANCEL" "PONG" "READY" "HELLO" "X"))
                                                    (rbytes (random 20 rs) rs))
                                :command t))
         (7 (zmtp::encode-frame (zmtp::make-command "ERROR" (octs 3) (zmtp::ascii-octets "bad")) :command t))
         (8 (let ((b (rbytes (random 20 rs) rs)))           ; command frame, garbage body (incl. empty)
              (cat (octs 4 (length b)) b)))
         (9 (cat (octs 5 3) (rbytes 3 rs)))                 ; command + MORE
         (10 (if (string= peer "SUB")
                 (zmtp::encode-frame (zmtp::make-command "SUBSCRIBE" (rand-topic rs)) :command t)
                 (ready peer)))
         (11 (let ((b (rbytes (+ 1 (random 40 rs)) rs)))   ; truncated
               (subseq (cat (hdr 0 (length b)) b) 0 (random (+ 2 (length b)) rs)))))
       out))))

(defun mutate (v rs)
  (let ((v (copy-seq v)))
    (when (plusp (length v))
      (dotimes (i (1+ (random 3 rs)) v)
        (setf (aref v (random (length v) rs)) (random 256 rs))))
    v))

(defun hostile-attack-bytes (rs peer)
  "Returns (values kind byte-vector)."
  (let ((kind (pick rs '(:garbage :partial-greeting :mutated-greeting :frames :frames :frames
                         :bad-ready :huge-safe :pipeline :commands))))
    (values
     kind
     (ecase kind
       (:garbage (rbytes (random 512 rs) rs))
       (:partial-greeting (subseq (greeting) 0 (random 64 rs)))
       (:mutated-greeting (apply #'cat (mutate (greeting) rs) (ready peer) (hostile-frames rs peer)))
       (:frames (apply #'cat (greeting) (ready peer) (hostile-frames rs peer)))
       (:bad-ready (cat (greeting)
                        (pick rs (list (zmtp::encode-frame (zmtp::make-command "READY") :command t)
                                       (ready "PULLX")
                                       (ready "PUB")
                                       (zmtp::encode-frame (cat (zmtp::make-command "READY") (rbytes (random 40 rs) rs)) :command t)
                                       (zmtp::encode-frame (rbytes 30 rs) :command t)
                                       (zmtp::encode-frame (rbytes 30 rs))
                                       (cat (hdr 4 (* 2 1024 1024)) (rbytes 10 rs))))))
       (:huge-safe (cat (greeting) (ready peer) (hdr (random 2 rs) (pick rs (list (1+ array-dimension-limit) (ash 1 62) (1- (ash 1 64)))))))
       (:pipeline (apply #'cat (greeting) (ready peer)
                         (loop repeat (random 200 rs)
                               collect (let ((b (rbytes (random 40 rs) rs))) (cat (hdr (random 2 rs) (length b)) b)))))
       (:commands (apply #'cat (greeting) (ready peer)
                         (loop repeat (random 20 rs)
                               collect (zmtp::encode-frame
                                        (zmtp::make-command (pick rs '("PING" "PONG" "SUBSCRIBE" "CANCEL" "UNKNOWN"))
                                                            (rbytes (random 10 rs) rs))
                                        :command t))))))))

(defun raw-send (bytes ep rs &key (mode (pick rs '(:all :all :chunks :loris))) (end (pick rs '(:close :linger :half))))
  "Deliver BYTES to EP the hostile way; never signals."
  (handler-case
      (multiple-value-bind (st sock) (raw-connect ep)
        (unwind-protect
             (handler-case
                 (progn
                   (ecase mode
                     (:all (write-sequence bytes st) (finish-output st))
                     (:chunks (let ((pos 0))
                                (loop while (< pos (length bytes))
                                      do (let ((n (min (- (length bytes) pos) (1+ (random 100 rs)))))
                                           (write-sequence bytes st :start pos :end (+ pos n))
                                           (finish-output st)
                                           (incf pos n)
                                           (when (zerop (random 4 rs)) (sleep 0.001))))))
                     (:loris (loop for i below (min (length bytes) 150)
                                   do (write-byte (aref bytes i) st) (finish-output st) (sleep 0.002))
                      (when (> (length bytes) 150)
                        (write-sequence bytes st :start 150) (finish-output st))))
                   (ecase end
                     (:close nil)
                     (:linger (sleep 0.05))
                     (:half (ignore-errors (sb-bsd-sockets:socket-shutdown sock :direction :output))
                      (ignore-errors (loop repeat 100000 while (read-byte st nil nil))))))
               (error () nil))
          (ignore-errors (sb-bsd-sockets:socket-close sock :abort t))))
    (error () nil)))

(defvar *marker* 0)

(defun good-peer-check (target ttype ep)
  "A well-behaved peer must still get through to TARGET.  Returns T on success."
  (let* ((gctx (zmtp:make-context))
         (marker (cat (octs 254 252) (zmtp::to-octets (format nil "~D" (incf *marker*)))))
         (deadline (+ (now-ms) 5000)))
    (unwind-protect
         (handler-case
             (flet ((recv-until-marker (s pos &optional resend)
                      (loop while (< (now-ms) deadline)
                            do (let ((m (recv-msg s 200)))
                                 (when (and (eq m :timeout) resend) (funcall resend))
                                 (unless (eq m :timeout)
                                   (when (equalp (nth pos m) marker) (return m))
                                   (when (eq ttype :rep) (zmtp:send target "x")))))))
               (ecase ttype
                 ((:pull :pair :router :rep)
                  (let ((g (mk gctx (ecase ttype (:pull :push) (:pair :pair) (:router :dealer) (:rep :req)))))
                    (zmtp:connect g ep)
                    (zmtp:send g marker)
                    ;; PAIR: a message sent over a connection that the target refuses
                    ;; (its previous peer is not yet reaped) is lost, so resend.
                    (let ((m (recv-until-marker target (if (eq ttype :router) 1 0)
                                                (and (eq ttype :pair) (lambda () (ignore-errors (zmtp:send g marker :dontwait t)))))))
                      (cond ((null m) nil)
                            ((eq ttype :router)
                             (zmtp:send-multipart target (list (first m) "pong"))
                             (let ((r (recv-msg g 3000))) (and (listp r) (equalp r (list (zmtp::to-octets "pong"))))))
                            ((eq ttype :rep)
                             (zmtp:send target "pong")
                             (let ((r (recv-msg g 3000))) (and (listp r) (equalp r (list (zmtp::to-octets "pong"))))))
                            (t t)))))
                 ((:pub :xpub)
                  (let ((g (mk gctx :sub)))
                    (zmtp:subscribe g marker)
                    (zmtp:connect g ep)
                    (loop while (< (now-ms) deadline)
                          do (zmtp:send target marker)
                             (when (eq ttype :xpub) (loop until (eq :timeout (recv-msg target 0))))
                             (let ((m (recv-msg g 30)))
                               (when (and (listp m) (equalp (first m) marker)) (return t))))))))
           (error (e) (sfail "good peer check raised ~A: ~A" (type-of e) e) nil))
      (zmtp:context-term gctx :timeout 2000))))

(defun alive-context-threads (ctx)
  (count-if #'sb-thread:thread-alive-p (sb-thread:with-mutex ((zmtp::context-mutex ctx)) (zmtp::context-threads ctx))))

(defun thread-backtrace (thread &optional (frames 12))
  "A short backtrace of another THREAD, as a string (NIL if it cannot be had)."
  (let ((result nil) (lock (sb-thread:make-mutex)) (cv (sb-thread:make-waitqueue)))
    (ignore-errors
     (sb-thread:interrupt-thread
      thread
      (lambda ()
        (let ((s (with-output-to-string (o)
                   (ignore-errors (sb-debug:print-backtrace :count frames :stream o)))))
          (sb-thread:with-mutex (lock)
            (setf result s)
            (sb-thread:condition-broadcast cv)))))
     (sb-thread:with-mutex (lock)
       (loop with deadline = (+ (now-ms) 1000)
             until (or result (> (now-ms) deadline))
             do (sb-thread:condition-wait cv lock :timeout 0.2))))
    result))

(defun describe-context-threads (ctx)
  (with-output-to-string (o)
    (dolist (th (sb-thread:with-mutex ((zmtp::context-mutex ctx)) (zmtp::context-threads ctx)))
      (when (and (sb-thread:thread-alive-p th) (not (equal (sb-thread:thread-name th) "zmtp listener")))
        (format o "~%  --- ~A:~%~A" (sb-thread:thread-name th) (thread-backtrace th))))))

(defun wait-threads (ctx limit &optional (ms 4000))
  (let ((deadline (+ (now-ms) ms)))
    (loop (let ((n (alive-context-threads ctx)))
            (when (or (<= n limit) (> (now-ms) deadline)) (return n)))
          (sleep 0.02))))

(defun section-hostile (seed seconds iterations)
  (let* ((rs (sb-ext:seed-random-state (+ seed 4)))
         (threads0 (length (sb-thread:list-all-threads)))
         (fds0 (open-fd-count))
         (attacks 0) (kinds (make-hash-table)))
    (setf *sf-ctx* (format nil "hostile seed=~D" seed))
    (with-budget (dl seconds (and iterations (max 1 (floor iterations 10))) round)
      ;; One target socket per round, attacked repeatedly.
      (let* ((ttype (pick rs '(:pull :pull :router :rep :pub :xpub :pair)))
             (tr (pick rs '(:tcp4 :tcp4 :tcp4 :ipc)))
             (ctx (zmtp:make-context))
             (peer (cdr (assoc ttype +peer-type+))))
        (unwind-protect
             ;; Heartbeats and a short handshake timeout bound how long a dead
             ;; peer can hold a connection: on macOS loopback an aborted raw
             ;; peer occasionally leaves the accepted socket ESTABLISHED with no
             ;; FIN/RST ever arriving, which without heartbeats (the default)
             ;; pins two threads and two fds until context termination.
             (let* ((target (mk ctx ttype :heartbeat-ivl 300 :heartbeat-timeout 1500 :handshake-ivl 2500))
                    (ep (zmtp:bind target (endpoint-for tr)))
                    (base (alive-context-threads ctx)))
               (dotimes (k (if iterations 10 (+ 5 (random 15 rs))))
                 (let ((attack-seed (random (ash 1 40) rs)))
                   (let ((ars (sb-ext:seed-random-state attack-seed)))
                     (multiple-value-bind (kind bytes) (hostile-attack-bytes ars peer)
                       (let ((mode (pick ars '(:all :all :chunks :loris)))
                             (end (pick ars '(:close :linger :half))))
                         (setf *sf-ctx* (format nil "hostile seed=~D round=~D target=~A ~A attack ~A (~A, ~D octets, ~A/~A; attack-seed ~D)"
                                                seed round ttype tr k kind (length bytes) mode end attack-seed))
                         (incf attacks) (incf (gethash kind kinds 0))
                         (if (eq mode :loris)
                             ;; The good peer must get through while the slow one dribbles.
                             (let ((th (sb-thread:make-thread (lambda () (raw-send bytes ep ars :mode mode :end end)))))
                               (scheck (good-peer-check target ttype ep) "well-behaved peer failed during slow-loris attack")
                               (join th 20))
                             (progn
                               (raw-send bytes ep ars :mode mode :end end)
                               (scheck (good-peer-check target ttype ep) "well-behaved peer failed after attack")))))))
                 (when (zerop (mod k 5))
                   (let ((n (wait-threads ctx base)))
                     (scheck (<= n base) "~D connection threads still alive (baseline ~D) after attacks:~A" n base
                             (if (> n base) (describe-context-threads ctx) "")))))
               ;; Many idle connections at once: the socket keeps working and the
               ;; threads go away with the connections.
               (when (zerop (random 3 rs))
                 (setf *sf-ctx* (format nil "hostile seed=~D round=~D target=~A ~A idle-connection flood" seed round ttype tr))
                 (let* ((n 60)
                        (conns (loop repeat n collect (multiple-value-list (ignore-errors (raw-connect ep))))))
                   (sleep 0.2)
                   (let ((during (alive-context-threads ctx)))
                     (scheck (good-peer-check target ttype ep) "well-behaved peer failed with ~D idle connections open" n)
                     (setf *sf-ctx* (format nil "~A (~D threads for ~D idle connections)" *sf-ctx* during n)))
                   (dolist (c conns) (when (second c) (ignore-errors (sb-bsd-sockets:socket-close (second c) :abort t))))
                   (let ((left (wait-threads ctx base)))
                     (scheck (<= left base) "~D threads left after closing ~D idle connections (baseline ~D):~A" left n base
                             (if (> left base) (describe-context-threads ctx) ""))))))
          (zmtp:context-term ctx :timeout 3000))))
    (setf *sf-ctx* (format nil "hostile seed=~D" seed))
    (sleep 0.3)
    (let ((threads1 (length (sb-thread:list-all-threads)))
          (fds1 (open-fd-count)))
      (scheck (<= threads1 threads0) "thread leak: ~D threads before hostile section, ~D after" threads0 threads1)
      (scheck (<= fds1 (+ fds0 2)) "fd leak: ~D fds before hostile section, ~D after" fds0 fds1))
    (note "hostile: ~D attacks (~{~(~A~) ~D~^, ~})" attacks
          (loop for k being the hash-keys of kinds using (hash-value v) append (list k v)))))

;;; ------------------------------------------------------------------
;;; Section 5: attacks that can take the whole process down, in a child SBCL

(defun repo-dir () (asdf:system-source-directory "zmtp"))

(defun child-script (type)
  (format nil "(asdf:load-system \"zmtp\")
(defvar *ctx* (zmtp:make-context))
(defvar *s* (zmtp:make-socket *ctx* ~S :linger 0 :rcvtimeo 200))
(format t \"ENDPOINT ~~A~~%\" (zmtp:bind *s* \"tcp://127.0.0.1:*\"))
(finish-output)
(let ((end (+ (get-universal-time) 40)))
  (loop while (< (get-universal-time) end)
        do ~A))
(format t \"CHILD-TIMEOUT~~%\")
(finish-output)
"
          type
          (if (eq type :pull)
              "(handler-case (let ((m (zmtp:recv-multipart *s*)))
                     (format t \"GOT ~A~%\" (map 'string #'code-char (subseq (first m) 0 (min 40 (length (first m))))))
                     (finish-output))
                   (zmtp:again () nil))"
              "(progn (zmtp:send *s* \"tick\") (sleep 0.01))")))

(defstruct child process lines lock reader file)

(defun start-child (type heap)
  (let* ((file (format nil "/tmp/zmtp-sfuzz-child-~D-~D.lisp" (sb-posix:getpid) (incf *ep-counter*))))
    (with-open-file (o file :direction :output :if-exists :supersede)
      (write-string (child-script type) o))
    (let* ((p (sb-ext:run-program "sbcl" (list "--dynamic-space-size" heap "--noinform" "--non-interactive"
                                               "--load" file)
                                  :search t :wait nil :output :stream :error :output :input nil
                                  :directory (namestring (repo-dir))))
           (c (make-child :process p :lines '() :lock (sb-thread:make-mutex) :file file)))
      (setf (child-reader c)
            (sb-thread:make-thread
             (lambda ()
               (ignore-errors
                (loop for line = (read-line (sb-ext:process-output p) nil nil)
                      while line
                      do (sb-thread:with-mutex ((child-lock c)) (push line (child-lines c))))))
             :name "sfuzz child reader"))
      c)))

(defun child-wait-line (c prefix ms)
  (let ((deadline (+ (now-ms) ms)))
    (loop
      (let ((line (sb-thread:with-mutex ((child-lock c))
                    (find-if (lambda (l) (and (>= (length l) (length prefix)) (string= prefix l :end2 (length prefix))))
                             (child-lines c)))))
        (when line (return line))
        (when (or (> (now-ms) deadline)) (return nil))
        (sleep 0.02)))))

(defun child-tail (c &optional (n 6))
  (sb-thread:with-mutex ((child-lock c))
    (reverse (subseq (child-lines c) 0 (min n (length (child-lines c)))))))

(defun stop-child (c)
  (let ((p (child-process c)))
    (when (sb-ext:process-alive-p p)
      (ignore-errors (sb-ext:process-kill p 9)))
    (ignore-errors (sb-ext:process-wait p))
    (sb-thread:join-thread (child-reader c) :default nil :timeout 3)
    (ignore-errors (sb-ext:process-close p))
    (ignore-errors (delete-file (child-file c)))))

(defun raw-handshake (ep peer-type)
  (multiple-value-bind (st sock) (raw-connect ep)
    (write-sequence (greeting) st)
    (write-sequence (ready peer-type) st)
    (finish-output st)
    (let ((g (zmtp::make-octets 64)))
      (read-sequence g st))
    (values st sock)))

(defun child-case (name type heap attack)
  "Start a child serving TYPE, run ATTACK (a function of the endpoint), then
check the child is alive and still serves a well-behaved peer."
  (setf *sf-ctx* (format nil "child ~A (heap ~A)" name heap))
  (let ((c (start-child type heap))
        (t0 (now-ms)))
    (unwind-protect
         (let* ((line (child-wait-line c "ENDPOINT " 60000))
                (ep (and line (subseq line 9))))
           (if (null ep)
               (sfail "child did not start: ~S" (child-tail c))
               (progn
                 (handler-case (funcall attack ep)
                   (error (e) (note "~A: attack ended with ~A" name e)))
                 (sleep 1)
                 (let* ((gctx (zmtp:make-context))
                        (ok (unwind-protect
                                 (when (sb-ext:process-alive-p (child-process c))
                                 (handler-case
                                     (ecase type
                                       (:pull (let ((g (mk gctx :push)))
                                                (zmtp:connect g ep)
                                                (zmtp:send g "alive-after-attack")
                                                (child-wait-line c "GOT alive-after-attack" 5000)))
                                       (:pub (let ((g (mk gctx :sub :subscribe "tick")))
                                               (zmtp:connect g ep)
                                               (listp (recv-msg g 5000)))))
                                   (error () nil)))
                              (zmtp:context-term gctx :timeout 2000))))
                   (cond ((not (sb-ext:process-alive-p (child-process c)))
                          (sb-thread:join-thread (child-reader c) :default nil :timeout 3)
                          (sfail "child process DIED (exit ~A); last output: ~{~%    ~A~}"
                                 (sb-ext:process-exit-code (child-process c))
                                 (let ((key (remove-if-not
                                             (lambda (l)
                                               (some (lambda (k) (search k l))
                                                     '("exhausted" "fatal error" "GC invariant" "Unhandled"
                                                       "unhandled" "STACK" "game over" "MAP-SUBS")))
                                             (reverse (sb-thread:with-mutex ((child-lock c)) (child-lines c))))))
                                   (subseq key 0 (min 8 (length key))))))
                         ((not ok)
                          (sfail "child alive but no longer serves a well-behaved peer; last output: ~S" (child-tail c)))
                         (t (note "~A: child survived and still serves peers" name)))))))
      (stop-child c)
      (note "~A: ~,1Fs" name (/ (- (now-ms) t0) 1000.0)))))

(defun send-long-header (ep size &key (count 1))
  (let ((conns (loop repeat count
                     collect (multiple-value-bind (st sock) (raw-handshake ep "PUSH")
                               (write-sequence (hdr 0 size) st)
                               (write-sequence (octs 1 2 3) st)
                               (finish-output st)
                               (sleep 0.2)
                               (cons st sock)))))
    (sleep 1)
    (dolist (c conns) (ignore-errors (sb-bsd-sockets:socket-close (cdr c) :abort t)))))

(defun subscribe-and-leave (ep topic-size)
  (multiple-value-bind (st sock) (raw-handshake ep "SUB")
    (zmtp::write-frame st (zmtp::make-command "SUBSCRIBE" (zmtp::make-octets topic-size)) :command t)
    (finish-output st)
    (sleep 0.5)                         ; the PUB applies subscriptions when it next sends
    (sb-bsd-sockets:socket-close sock :abort t)))

(defun section-child (seed)
  (declare (ignore seed))
  (let ((t0 (now-ms)))
    ;; Controls: these must pass, or the harness is broken.
    (child-case "control: long frame declaring 2^62 octets" :pull "512MB"
                (lambda (ep) (send-long-header ep (ash 1 62))))
    (child-case "control: 100-octet subscription, then disconnect" :pub "512MB"
                (lambda (ep) (subscribe-and-leave ep 100)))
    ;; Suspected remote DoS.
    (child-case "long frame declaring 2^40 octets after NULL handshake" :pull "512MB"
                (lambda (ep) (send-long-header ep (ash 1 40))))
    (child-case "three connections each declaring 200 MB frames" :pull "512MB"
                (lambda (ep) (send-long-header ep (* 200 1000 1000) :count 3)))
    (child-case "20000-octet subscription, then disconnect (recursive MAP-SUBS)" :pub "512MB"
                (lambda (ep) (subscribe-and-leave ep 20000)))
    (child-case "3 MB subscription topic (trie amplification)" :pub "512MB"
                (lambda (ep) (subscribe-and-leave ep (* 3 1000 1000))))
    (note "child: 6 cases in ~,1Fs" (/ (- (now-ms) t0) 1000.0))))

;;; ------------------------------------------------------------------
;;; Entry point

(defun run-socket-fuzz (&key (seed (random (ash 1 31) (make-random-state t))) iterations
                          (seconds 70) (child t))
  "Run every section.  SECONDS is the time budget of the looping sections 1-4
(ignored when ITERATIONS is given); the child-process section adds ~30-50 s.
CHILD NIL skips it.  Returns the failure count."
  (let ((*sf-failures* 0)
        (old-hook sb-ext:*invoke-debugger-hook*)
        (t0 (now-ms)))
    (setf *sf-unhandled* '())
    (format t "~&;; zmtp socket fuzz, seed ~D~@[, iterations ~D~]~%" seed iterations)
    (finish-output)
    (setf sb-ext:*invoke-debugger-hook* #'unhandled-hook)
    (unwind-protect
         (flet ((run (name fn)
                  (handler-case (funcall fn)
                    (error (e) (sfail "section ~A crashed: ~A: ~A" name (type-of e) e)))))
           (run "trie" (lambda () (section-trie seed (* seconds 0.12) iterations)))
           (run "queue" (lambda () (section-queue seed (* seconds 0.08) iterations)))
           (run "live" (lambda () (section-live seed (* seconds 0.40) iterations)))
           (run "hostile" (lambda () (section-hostile seed (* seconds 0.20) iterations)))
           (when child (run "child" (lambda () (section-child seed)))))
      (setf sb-ext:*invoke-debugger-hook* old-hook))
    (setf *sf-ctx* "unhandled conditions")
    (dolist (u (reverse *sf-unhandled*))
      (sfail "thread ~S died with unhandled ~A: ~A" (first u) (second u) (third u)))
    (format t "~&;; zmtp socket fuzz done in ~,1Fs, seed ~D: ~D failure~:P~%"
            (/ (- (now-ms) t0) 1000.0) seed *sf-failures*)
    *sf-failures*))
