;;;; examples/12-last-value-cache.lisp -- XPUB: giving late joiners the current value
;;;;
;;;; A subscriber that joins after a value was published has missed it, and may
;;;; wait a long time for the next update.  A last-value cache fixes that: the
;;;; publisher remembers the latest value per topic and sends it to each NEW
;;;; subscriber the moment it subscribes, without repeating it to everyone else.
;;;;
;;;; An XPUB socket makes that possible.  Each subscription arrives as a message:
;;;; byte 1 followed by the topic (byte 0 for an unsubscribe).  With
;;;; :xpub-manual-last-value, the XPUB does not apply subscriptions itself; the
;;;; application applies one with ZMTP:SUBSCRIBE, and the NEXT message it sends
;;;; goes only to the peer that just subscribed.

(in-package #:zmtp-examples)

(defun last-value-cache ()
  (zmtp:with-context (ctx)
    (zmtp:with-socket (publisher ctx :xpub :xpub-manual-last-value t)
      (zmtp:bind publisher "inproc://prices")
      (let ((cache (make-hash-table :test 'equal)))
        (labels ((publish (topic value)
                   (setf (gethash topic cache) value)
                   (zmtp:send-multipart publisher (list topic value)))
                 (handle-subscriptions ()
                   ;; Answer every subscription that has arrived so far.
                   (loop for msg = (handler-case (zmtp:recv publisher :dontwait t)
                                     (zmtp:again () nil))
                         while msg
                         do (let ((topic (sb-ext:octets-to-string (subseq msg 1)
                                                                  :external-format :utf-8)))
                              (when (= (aref msg 0) 1)       ; 1 = subscribe
                                (format t "~&publisher: new subscriber for ~S~%" topic)
                                ;; Apply it, then send the cached value to that
                                ;; subscriber only.
                                (zmtp:subscribe publisher topic)
                                (let ((value (gethash topic cache)))
                                  (when value
                                    (zmtp:send-multipart publisher (list topic value))))))))
                 (receive (name sub)
                   (destructuring-bind (topic value)
                       (mapcar (lambda (f) (sb-ext:octets-to-string f :external-format :utf-8))
                               (zmtp:recv-multipart sub))
                     (format t "~&~A got ~A = ~A~%" name topic value))))
          (publish "EURUSD" "1.0841")             ; nobody listening yet
          (zmtp:with-socket (early ctx :sub)
            (zmtp:subscribe early "EURUSD")
            (zmtp:connect early "inproc://prices")
            (zmtp:poll `((,publisher :pollin)) :timeout 1000)
            (handle-subscriptions)
            (receive "early subscriber" early)    ; the cached value, at once
            (publish "EURUSD" "1.0843")           ; a live update, to everyone
            (receive "early subscriber" early)
            (zmtp:with-socket (late ctx :sub)
              (zmtp:subscribe late "EURUSD")
              (zmtp:connect late "inproc://prices")
              (zmtp:poll `((,publisher :pollin)) :timeout 1000)
              (handle-subscriptions)
              ;; The late subscriber gets the current value straight away.  The
              ;; early one does not get it twice.
              (receive "late subscriber" late)
              (publish "EURUSD" "1.0850")
              (receive "early subscriber" early)
              (receive "late subscriber" late)
              t)))))))
