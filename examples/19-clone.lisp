;;;; examples/19-clone.lisp -- the Clone pattern: a key-value map shared by many clients
;;;;
;;;; A server owns a key-value map.  Every change is published on a PUB socket as
;;;; [key, sequence-number, value], the sequence number counting up by one per
;;;; update.  A client that starts late needs two things: the map as it is now
;;;; (a snapshot, asked for over DEALER/ROUTER), and every update after it.
;;;;
;;;; The trap is the moment between the two.  If the client took the snapshot
;;;; FIRST and subscribed afterwards, any update published while its
;;;; subscription was still travelling to the server would be lost forever: too
;;;; new for the snapshot, too early for the subscription.  So the client does it
;;;; the other way round:
;;;;
;;;;   1. subscribe to updates, and wait until one arrives (proof that the server
;;;;      now sends us everything; a subscription takes a moment to get there);
;;;;   2. ask for the snapshot, which ends with "snapshot done at sequence N".
;;;;      Updates keep arriving meanwhile, and simply wait in the SUB socket;
;;;;   3. load the snapshot, then apply the waiting and later updates, skipping
;;;;      any with sequence <= N (they are already in the snapshot).
;;;;
;;;; Every update is then either in the snapshot or applied afterwards, exactly
;;;; once.  The sequence numbers also let the client check it: those it applies
;;;; must run N+1, N+2, ... with no gap.  (This relies on the SUB never dropping
;;;; an update, so the high-water marks are sized for the backlog; see the
;;;; back-pressure example.)
;;;;
;;;; Two clients join at different times while updates flow, and both end with
;;;; exactly the server's map.  A third does it the wrong way round, to show the
;;;; updates it misses.

(in-package #:zmtp-examples)

(defun clone-recv-update (updates)
  "The next update as (key sequence value)."
  (destructuring-bind (key seq value) (zmtp:recv-multipart updates)
    (list (sb-ext:octets-to-string key :external-format :utf-8)
          (parse-integer (sb-ext:octets-to-string seq :external-format :latin-1))
          (sb-ext:octets-to-string value :external-format :utf-8))))

(defun clone-get-snapshot (ctx snapshot-endpoint map)
  "Ask the server for its map, load it into MAP, and return the sequence number
the snapshot is at."
  (zmtp:with-socket (snapshot ctx :dealer :rcvtimeo 5000)
    (zmtp:connect snapshot snapshot-endpoint)
    (zmtp:send snapshot "SNAPSHOT?")
    (loop
      (destructuring-bind (key value)
          (mapcar (lambda (f) (sb-ext:octets-to-string f :external-format :utf-8))
                  (zmtp:recv-multipart snapshot))
        (if (string= key "SNAPSHOT-DONE")
            (return (parse-integer value))
            (setf (gethash key map) value))))))

(defun clone-client (ctx name pub-endpoint snapshot-endpoint joined)
  "Join late, keep the map up to date until the server says END, and return
(map snapshot-seq skipped applied-count gap-free-p).  Signals JOINED once it
has the snapshot."
  (zmtp:with-socket (updates ctx :sub :rcvtimeo 5000 :rcvhwm 100000)
    ;; 1. Subscribe first, and wait until an update arrives.
    (zmtp:subscribe updates "")
    (zmtp:connect updates pub-endpoint)
    (let* ((first (clone-recv-update updates))
           (map (make-hash-table :test 'equal))
           ;; 2. Now the snapshot; updates published meanwhile queue up in UPDATES.
           (n (clone-get-snapshot ctx snapshot-endpoint map))
           (skipped 0) (applied 0) (expected (1+ n)) (gap-free t))
      (format t "~&~A: subscribed (first update #~D), snapshot of ~D keys at #~D~%"
              name (second first) (hash-table-count map) n)
      (sb-thread:signal-semaphore joined)
      ;; 3. Apply the updates newer than the snapshot.  (FIRST came before we
      ;; asked for the snapshot, so it is in there.)
      (loop for (key seq value) = (clone-recv-update updates)
            until (string= key "END")
            do (cond ((<= seq n) (incf skipped))       ; already in the snapshot
                     (t (unless (= seq expected) (setf gap-free nil))
                        (setf expected (1+ seq))
                        (setf (gethash key map) value)
                        (incf applied))))
      (list map n skipped applied gap-free))))

(defun clone-wrong-order (ctx pub-endpoint snapshot-endpoint)
  "Snapshot first, subscribe second: returns how many updates fell in between."
  (let ((n (clone-get-snapshot ctx snapshot-endpoint (make-hash-table :test 'equal))))
    (zmtp:with-socket (updates ctx :sub :rcvtimeo 5000)
      (zmtp:subscribe updates "")
      (zmtp:connect updates pub-endpoint)
      (let ((first-seq (second (clone-recv-update updates))))
        (format t "~&wrong-order client: snapshot at #~D, first update #~D: ~
                   ~D update~:P lost~:[~; (lucky this time)~]~%"
                n first-seq (- first-seq n 1) (= first-seq (1+ n)))))))

(defun clone-state ()
  (zmtp:with-context (ctx)
    (let* ((publisher (zmtp:make-socket ctx :pub :sndhwm 100000))
           (snapshots (zmtp:make-socket ctx :router))
           (pub-endpoint (zmtp:bind publisher "tcp://127.0.0.1:*"))
           (snapshot-endpoint (zmtp:bind snapshots "tcp://127.0.0.1:*"))
           (map (make-hash-table :test 'equal))
           (seq 0)
           (stop nil)
           (server
             (sb-thread:make-thread
              (lambda ()
                ;; The server alone touches MAP and SEQ, and it serves snapshots
                ;; between updates, so a snapshot is exactly the state at SEQ.
                (let ((random (sb-ext:seed-random-state 19)))
                  (handler-case
                      (loop until stop
                            do (if (zmtp:poll `((,snapshots :pollin)) :timeout 1)
                                   (let ((client (first (zmtp:recv-multipart snapshots))))
                                     (maphash (lambda (key value)
                                                (zmtp:send-multipart snapshots
                                                                     (list client key value)))
                                              map)
                                     (zmtp:send-multipart
                                      snapshots
                                      (list client "SNAPSHOT-DONE" (princ-to-string seq))))
                                   ;; No request waiting: change one key and publish it.
                                   (let ((key (format nil "key-~D" (random 8 random)))
                                         (value (princ-to-string (random 1000 random))))
                                     (setf (gethash key map) value)
                                     (zmtp:send-multipart
                                      publisher (list key (princ-to-string (incf seq)) value))))
                            finally (zmtp:send-multipart
                                     publisher (list "END" (princ-to-string seq) "")))
                    ((or zmtp:terminated zmtp:socket-closed) () nil))))
              :name "clone server"))
           (joined (sb-thread:make-semaphore))
           (clients '()))
      (flet ((start-client (name)
               (push (sb-thread:make-thread
                      (lambda ()
                        (handler-case
                            (clone-client ctx name pub-endpoint snapshot-endpoint joined)
                          ((or zmtp:again zmtp:terminated zmtp:socket-closed) (e)
                            (format t "~&~A failed: ~A~%" name e)
                            (sb-thread:signal-semaphore joined)
                            nil)))
                      :name name)
                     clients)
               ;; Wait until it is up to date before letting time pass.
               (sb-thread:wait-on-semaphore joined :timeout 5))
             (let-updates-flow (count)
               ;; Let the server publish COUNT more updates.
               (loop with target = (+ seq count)
                     repeat 500 while (< seq target) do (sleep 0.002))))
        (unwind-protect
             (progn
               (let-updates-flow 100)
               (start-client "client A")
               (let-updates-flow 100)
               (start-client "client B")
               (let-updates-flow 50)
               (handler-case (clone-wrong-order ctx pub-endpoint snapshot-endpoint)
                 (zmtp:again () (format t "~&wrong-order client: timed out~%")))
               (let-updates-flow 50))
          (setf stop t)
          (sb-thread:join-thread server :default nil)))
      (format t "~&server: ~D updates, final map ~S~%" seq (clone-sorted map))
      (let ((ok t))
        (loop for thread in (reverse clients)
              for name in '("client A" "client B")
              for result = (sb-thread:join-thread thread :default nil)
              do (if (null result)
                     (setf ok nil)
                     (destructuring-bind (client-map n skipped applied gap-free) result
                       (let ((same (equal (clone-sorted client-map) (clone-sorted map))))
                         (format t "~&~A: snapshot at #~D, skipped ~D buffered update~:P already ~
                                    in it, applied ~D (#~D..#~D~:[ WITH GAPS~;, no gaps~]); ~
                                    map ~:[DIFFERS from~;matches~] the server's~%"
                                 name n skipped applied (1+ n) seq gap-free same)
                         (unless (and same gap-free (= applied (- seq n)))
                           (setf ok nil))))))
        (zmtp:close publisher)
        (zmtp:close snapshots)
        ok))))

(defun clone-sorted (map)
  "MAP as an alist sorted by key, for printing and comparing."
  (sort (loop for k being the hash-keys of map using (hash-value v) collect (cons k v))
        #'string< :key #'car))
