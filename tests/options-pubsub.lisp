;;;; tests/options-pubsub.lisp -- PUB/SUB family options: :xpub-manual,
;;;; :xpub-welcome-msg, :invert-matching and :xpub-verboser

(in-package #:zmtp-tests)

(def-suite :zmtp/options-pubsub :in :zmtp)
(in-suite :zmtp/options-pubsub)

(defun sub-event (subscribe-p topic)
  "The message an XPUB receives for a subscribe (or cancel) of TOPIC."
  (zmtp::concat-octets (octs (if subscribe-p 1 0)) (str topic)))

(defun recv-within (s ms)
  "The next frame on S as a string, or NIL if none arrives within MS."
  (let ((deadline (+ (zmtp::now-ms) ms)))
    (loop
      (let ((f (ignore-errors (recv s :dontwait t))))
        (when f (return (zmtp::octets-to-string f))))
      (when (> (zmtp::now-ms) deadline) (return nil))
      (sleep 0.01))))

(defun nothing-arrives-p (s)
  (null (recv-within s 300)))

;;; :xpub-manual

(test xpub-manual-applies-only-what-the-application-subscribes
  (dolist (tr '(:inproc :tcp))
    (with-ctx ()
      (let* ((xpub (sock :xpub :xpub-manual t)) (ep (bind-fresh xpub tr))
             (sub (sock :sub)))
        (subscribe sub "")
        (connect sub ep)
        (is (equalp (sub-event t "") (recv xpub)) "~A: the subscription is passed up" tr)
        ;; Not applied: nothing reaches the subscriber.
        (send xpub "A-before")
        (is (nothing-arrives-p sub) "~A: unapplied subscription delivers nothing" tr)
        ;; The application applies its own choice to that peer.
        (subscribe xpub "B")
        (send xpub "A-1")
        (send xpub "B-1")
        (is (string= "B-1" (recv-string sub)) "~A" tr)
        (is (nothing-arrives-p sub))
        (unsubscribe xpub "B")
        (send xpub "B-2")
        (is (nothing-arrives-p sub) "~A: unsubscribed by the application" tr)))))

(test xpub-manual-passes-up-duplicates-and-departures
  (with-ctx ()
    (let* ((xpub (sock :xpub :xpub-manual t)) (ep (bind-fresh xpub :inproc))
           (a (sock :sub)) (b (sock :sub)))
      (subscribe a "T")
      (subscribe b "T")
      (connect a ep)
      (is (equalp (sub-event t "T") (recv xpub)))
      (connect b ep)
      (is (equalp (sub-event t "T") (recv xpub)) "a second subscriber's duplicate goes up")
      ;; Applying to the last one (b) only.
      (subscribe xpub "T")
      (send xpub "T-1")
      (is (string= "T-1" (recv-string b)))
      (is (nothing-arrives-p a) "only the peer whose subscription was last read")
      ;; Explicit cancels go up too.
      (unsubscribe b "T")
      (is (equalp (sub-event nil "T") (recv xpub)))
      ;; A departing peer's topics come up as cancels.
      (close a)
      (is (equalp (sub-event nil "T") (recv xpub)))
      ;; No last pipe any more: SUBSCRIBE does nothing (as in libzmq), no error.
      (is (eq t (subscribe xpub "x"))))))

(test xpub-subscribe-requires-manual
  (with-ctx ()
    (let ((xpub (sock :xpub)))
      (signals zmtp:zmtp-error (subscribe xpub "A"))
      (signals zmtp:zmtp-error (unsubscribe xpub "A"))
      (signals zmtp:zmtp-error (subscribe (sock :pub) "A")))))

;;; :xpub-welcome-msg

(test xpub-welcome-message
  (dolist (tr '(:inproc :tcp))
    (with-ctx ()
      (let* ((xpub (sock :xpub :xpub-welcome-msg "WELCOME")) (ep (bind-fresh xpub tr))
             (sub (sock :sub :subscribe "WELCOME"))
             (other (sock :sub :subscribe "data")))
        (connect sub ep)
        (connect other ep)
        (is (string= "WELCOME" (recv-string sub)) "~A: a subscriber to it sees it" tr)
        (is (wait-until (lambda () (send xpub "data-probe")
                          (ignore-errors (recv other :dontwait t)))))
        (drain other)
        (is (nothing-arrives-p sub) "~A: sent once" tr)
        (send xpub "data-1")
        (is (string= "data-1" (recv-string other)) "~A: a SUB not subscribed to it never sees it" tr)))))

(test xpub-welcome-message-octets-and-xsub
  (with-ctx ()
    (let* ((xpub (sock :xpub :xpub-welcome-msg (octs 7 8 9))) (ep (bind-fresh xpub :tcp))
           (xsub (sock :xsub)))
      (send xsub (octs 1 7))            ; subscribe to the welcome's first byte
      (connect xsub ep)
      (is (equalp (octs 7 8 9) (recv xsub))))))

;;; :invert-matching

(test invert-matching-pub-and-sub
  (dolist (tr '(:inproc :tcp))
    (with-ctx ()
      (let* ((pub (sock :pub :invert-matching t)) (ep (bind-fresh pub tr))
             (sub (sock :sub :invert-matching t :subscribe "A"))
             (all (sock :sub :invert-matching t)))
        (connect sub ep)
        (connect all ep)
        (is (wait-until (lambda () (send pub "B-probe") (ignore-errors (recv sub :dontwait t)))))
        (drain sub)
        (drain all)
        (send pub "A-1")
        (send pub "B-1")
        (send pub "AB")
        (send pub "C-1")
        (is (string= "B-1" (recv-string sub)) "~A" tr)
        (is (string= "C-1" (recv-string sub)) "~A: matching messages are skipped" tr)
        (is (nothing-arrives-p sub))
        ;; No subscriptions: nothing matches, so everything is delivered.
        (is (equal '("A-1" "B-1" "AB" "C-1")
                   (loop repeat 4 collect (recv-string all))) "~A" tr)))))

(test invert-matching-xpub-and-xsub
  (with-ctx ()
    (let* ((xpub (sock :xpub :invert-matching t)) (ep (bind-fresh xpub :tcp))
           (xsub (sock :xsub :invert-matching t)))
      (connect xsub ep)
      (send xsub (octs 1 (char-code #\A)))
      (is (equalp (sub-event t "A") (recv xpub)) "the subscription has arrived")
      (send xpub "A-1")
      (send xpub "B-1")
      (is (string= "B-1" (recv-string xsub)))
      (is (nothing-arrives-p xsub)))))

(test invert-matching-on-one-side-only
  (with-ctx ()
    ;; Only the SUB inverts: the PUB sends it what matches, which it then drops.
    (let* ((pub (sock :xpub)) (ep (bind-fresh pub :inproc))
           (sub (sock :sub :invert-matching t :subscribe "A")))
      (connect sub ep)
      (recv pub)
      (send pub "A-1")
      (send pub "B-1")
      (is (nothing-arrives-p sub)))
    ;; Only the PUB inverts: it sends what does not match, which a plain SUB drops.
    (let* ((pub (sock :xpub :invert-matching t)) (ep (bind-fresh pub :inproc))
           (sub (sock :sub :subscribe "A")))
      (connect sub ep)
      (recv pub)
      (send pub "A-1")
      (send pub "B-1")
      (is (nothing-arrives-p sub)))))

;;; :xpub-verboser

(test xpub-verboser-passes-up-every-cancel
  (flet ((events (option)
           (with-ctx ()
             (let* ((xpub (apply #'sock :xpub option)) (ep (bind-fresh xpub :tcp))
                    (a (sock :sub :subscribe "T")) (b (sock :sub :subscribe "T")))
               (connect a ep)
               (connect b ep)
               (let ((got '()))
                 (flet ((collect () (loop for f = (recv-within xpub 400) while f do (push f got))))
                   (collect)
                   (unsubscribe a "T")
                   (collect)
                   (close b)
                   (collect))
                 (mapcar (lambda (f) (if (char= (char f 0) (code-char 1)) :sub :cancel))
                         (nreverse got)))))))
    (is (equal '(:sub :sub :cancel :cancel) (events '(:xpub-verboser t))))
    (is (equal '(:sub :sub :cancel) (events '(:xpub-verbose t))) "verbose: only the last cancel")
    (is (equal '(:sub :cancel) (events '())))))
