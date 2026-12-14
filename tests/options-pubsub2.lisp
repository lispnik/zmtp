;;;; tests/options-pubsub2.lisp -- PUB/SUB family options: :xpub-manual-last-value,
;;;; :only-first-subscribe and :topics-count

(in-package #:zmtp-tests)

(def-suite :zmtp/options-pubsub2 :in :zmtp)
(in-suite :zmtp/options-pubsub2)

(defun ps2-sub-event (subscribe-p topic)
  "The frame an XPUB receives for a subscribe (or cancel) of TOPIC."
  (zmtp::concat-octets (octs (if subscribe-p 1 0)) (str topic)))

(defun ps2-recv-within (s ms)
  "The next frame on S as a string, or NIL if none arrives within MS."
  (let ((deadline (+ (zmtp::now-ms) ms)))
    (loop
      (let ((f (ignore-errors (recv s :dontwait t))))
        (when f (return (zmtp::octets-to-string f))))
      (when (> (zmtp::now-ms) deadline) (return nil))
      (sleep 0.01))))

(defun ps2-nothing-arrives-p (s)
  (null (ps2-recv-within s 300)))

(defun ps2-sync (xsub xpub)
  "Wait until XSUB's pipe to XPUB is up (plain messages are dropped until then)."
  (send xsub (octs 1 (char-code #\Q)))
  (is (equalp (ps2-sub-event t "Q") (recv xpub))))

(defun ps2-topics (s)
  (socket-option s :topics-count))

;;; :xpub-manual-last-value

(test xpub-manual-last-value-sends-first-message-to-the-new-subscriber-only
  (dolist (tr '(:inproc :tcp))
    (with-ctx ()
      (let* ((xpub (sock :xpub :xpub-manual-last-value t)) (ep (bind-fresh xpub tr))
             (a (sock :sub :subscribe "T")) (b (sock :sub :subscribe "T")))
        (is (eq t (socket-option xpub :xpub-manual)) "~A: it implies :xpub-manual" tr)
        (connect a ep)
        (is (equalp (ps2-sub-event t "T") (recv xpub)) "~A" tr)
        (subscribe xpub "T")
        (send xpub "T-1")
        (is (string= "T-1" (recv-string a)) "~A" tr)
        (connect b ep)
        (is (equalp (ps2-sub-event t "T") (recv xpub)) "~A" tr)
        (subscribe xpub "T")
        (send xpub "T-2")                ; the last value, for b alone
        (send xpub "T-3")                ; then everyone
        (is (string= "T-2" (recv-string b)) "~A" tr)
        (is (string= "T-3" (recv-string b)) "~A" tr)
        (is (string= "T-3" (recv-string a)) "~A: a never saw b's last value" tr)
        (is (ps2-nothing-arrives-p a))))))

(test xpub-manual-last-value-targets-the-last-pipe-even-if-it-does-not-match
  ;; As in libzmq: after a subscription is read, the next send can only go to the
  ;; peer it came from, so if that peer does not match, nobody gets it.
  (with-ctx ()
    (let* ((xpub (sock :xpub :xpub-manual-last-value t)) (ep (bind-fresh xpub :inproc))
           (a (sock :sub :subscribe "T")) (b (sock :sub :subscribe "U")))
      (connect a ep)
      (is (equalp (ps2-sub-event t "T") (recv xpub)))
      (subscribe xpub "T")
      (send xpub "T-1")
      (is (string= "T-1" (recv-string a)))
      (connect b ep)
      (is (equalp (ps2-sub-event t "U") (recv xpub)))
      ;; Not applied; b does not match, so this goes nowhere.
      (send xpub "T-2")
      (send xpub "T-3")
      (is (string= "T-3" (recv-string a)))
      (is (ps2-nothing-arrives-p a))
      (is (ps2-nothing-arrives-p b)))))

(test xpub-manual-last-value-off-clears-manual
  (with-ctx ()
    (let ((xpub (sock :xpub :xpub-manual-last-value t)))
      (setf (socket-option xpub :xpub-manual-last-value) nil)
      (is (null (socket-option xpub :xpub-manual)))
      ;; Plain :xpub-manual does not target the last pipe.
      (setf (socket-option xpub :xpub-manual) t)
      (let ((ep (bind-fresh xpub :inproc))
            (a (sock :sub :subscribe "T")) (b (sock :sub :subscribe "T")))
        (connect a ep)
        (is (equalp (ps2-sub-event t "T") (recv xpub)))
        (subscribe xpub "T")
        (connect b ep)
        (is (equalp (ps2-sub-event t "T") (recv xpub)))
        (subscribe xpub "T")
        (send xpub "T-1")
        (is (string= "T-1" (recv-string a)))
        (is (string= "T-1" (recv-string b)))))))

(test xpub-manual-last-value-peer-gone
  (with-ctx ()
    (let* ((xpub (sock :xpub :xpub-manual-last-value t)) (ep (bind-fresh xpub :inproc))
           (a (sock :sub :subscribe "T")) (b (sock :sub :subscribe "T")))
      (connect a ep)
      (is (equalp (ps2-sub-event t "T") (recv xpub)))
      (subscribe xpub "T")
      (send xpub "T-0")
      (is (string= "T-0" (recv-string a)))
      (connect b ep)
      (is (equalp (ps2-sub-event t "T") (recv xpub)))
      (close b)
      ;; b's departure clears the target: the send goes to the remaining subscribers.
      (is (wait-until (lambda () (zmtp::with-socket-lock (xpub)
                                   (zmtp::process-subscriptions xpub)
                                   (null (slot-value xpub 'zmtp::manual-pipe))))))
      (send xpub "T-1")
      (is (string= "T-1" (recv-string a))))))

;;; :only-first-subscribe

(test xpub-only-first-subscribe-applies-the-first-frame-and-passes-the-rest-up
  (dolist (tr '(:inproc :tcp))
    (with-ctx ()
      (let* ((xpub (sock :xpub :only-first-subscribe t)) (ep (bind-fresh xpub tr))
             (xsub (sock :xsub)))
        (connect xsub ep)
        (ps2-sync xsub xpub)
        ;; A plain XSUB forwards a multipart message as data.
        (send xsub (octs 1 (char-code #\A)) :more t)
        (send xsub (octs 1 2 3))
        (is (equalp (ps2-sub-event t "A") (recv xpub)) "~A: the first frame is a subscription" tr)
        (is (equalp (list (octs 1 2 3)) (recv-multipart xpub))
            "~A: later frames come up as data, even if they look like subscriptions" tr)
        (is (= 2 (ps2-topics xpub)) "~A: the subscription was applied (Q and A)" tr)
        ;; A data first frame: the whole message is data.
        (send xsub "data" :more t)
        (send xsub (octs 1 (char-code #\B)))
        (is (equalp (list (str "data") (octs 1 (char-code #\B))) (recv-multipart xpub)) "~A" tr)
        (is (= 2 (ps2-topics xpub)) "~A: B was not subscribed" tr)))))

(test xpub-only-first-subscribe-cancel-and-manual
  (with-ctx ()
    (let* ((xpub (sock :xpub :only-first-subscribe t :xpub-manual t)) (ep (bind-fresh xpub :inproc))
           (xsub (sock :xsub)))
      (connect xsub ep)
      (ps2-sync xsub xpub)
      (send xsub (octs 1 (char-code #\A)) :more t)
      (send xsub "x")
      (is (equalp (ps2-sub-event t "A") (recv xpub)))
      (is (equalp (str "x") (recv xpub)))
      ;; Reading the data frame keeps the subscription's peer as the target.
      (subscribe xpub "A")
      (is (= 1 (ps2-topics xpub)) "applied to the peer")
      (send xsub (octs 0 (char-code #\A)) :more t)
      (send xsub "y")
      (is (equalp (ps2-sub-event nil "A") (recv xpub)))
      (is (equalp (str "y") (recv xpub))))))

(test xsub-only-first-subscribe
  (dolist (tr '(:inproc :tcp))
    (with-ctx ()
      (let* ((xpub (sock :xpub)) (ep (bind-fresh xpub tr))
             (xsub (sock :xsub :only-first-subscribe t)))
        (connect xsub ep)
        (send xsub (octs 1 (char-code #\A)) :more t)
        (send xsub (octs 1 (char-code #\B)))
        (is (= 1 (ps2-topics xsub)) "~A: only the first frame subscribes" tr)
        ;; The whole message goes upstream (a plain XPUB takes it as data).
        (is (equalp (list (ps2-sub-event t "A") (ps2-sub-event t "B")) (recv-multipart xpub)) "~A" tr)
        ;; A cancel of a topic not held: only the data frames go upstream.
        (send xsub (octs 0 (char-code #\Z)) :more t)
        (send xsub "data")
        (is (equalp (list (str "data")) (recv-multipart xpub)) "~A" tr)
        (send xsub (octs 0 (char-code #\A)) :more t)
        (send xsub "more")
        (is (= 0 (ps2-topics xsub)) "~A" tr)
        (is (equalp (list (ps2-sub-event nil "A") (str "more")) (recv-multipart xpub)) "~A" tr)
        ;; Single-frame subscriptions work as before.
        (send xsub (octs 1 (char-code #\C)))
        (is (equalp (ps2-sub-event t "C") (recv xpub)) "~A" tr)
        (is (= 1 (ps2-topics xsub)) "~A" tr)))))

(test xsub-without-only-first-subscribe-multipart-is-data
  (with-ctx ()
    (let* ((xpub (sock :xpub)) (ep (bind-fresh xpub :inproc))
           (xsub (sock :xsub)))
      (connect xsub ep)
      (ps2-sync xsub xpub)
      (send xsub (octs 1 (char-code #\A)) :more t)
      (send xsub "x")
      (is (equalp (list (ps2-sub-event t "A") (str "x")) (recv-multipart xpub)))
      (is (= 1 (ps2-topics xsub)) "only Q"))))

;;; :topics-count

(test topics-count-sub-and-xsub
  (with-ctx ()
    (let ((sub (sock :sub)) (xsub (sock :xsub)))
      (is (= 0 (ps2-topics sub)))
      (subscribe sub "a")
      (subscribe sub "a")
      (subscribe sub "ab")
      (subscribe sub "")
      (is (= 3 (ps2-topics sub)))
      (unsubscribe sub "a")
      (is (= 3 (ps2-topics sub)) "a is still held once")
      (unsubscribe sub "a")
      (unsubscribe sub "nope")
      (is (= 2 (ps2-topics sub)))
      (send xsub (octs 1 1))
      (send xsub (octs 1 2))
      (is (= 2 (ps2-topics xsub)))
      (send xsub (octs 0 1))
      (is (= 1 (ps2-topics xsub))))))

(test topics-count-xpub-and-pub
  (dolist (type '(:xpub :pub))
    (with-ctx ()
      (let* ((pub (sock type)) (ep (bind-fresh pub :inproc))
             (a (sock :sub)) (b (sock :sub)))
        (is (= 0 (ps2-topics pub)))
        (subscribe a "x")
        (subscribe a "y")
        (subscribe b "x")
        (subscribe b "")
        (connect a ep)
        (connect b ep)
        (is (wait-until (lambda () (= 3 (ps2-topics pub)))) "~A: x, y and \"\"" type)
        (close b)
        (is (wait-until (lambda () (= 2 (ps2-topics pub)))) "~A: b's topics are gone" type)
        (unsubscribe a "y")
        (is (wait-until (lambda () (= 1 (ps2-topics pub)))) "~A" type)))))

(test topics-count-xpub-manual-counts-applied
  (with-ctx ()
    (let* ((xpub (sock :xpub :xpub-manual t)) (ep (bind-fresh xpub :inproc))
           (a (sock :sub :subscribe "T")))
      (connect a ep)
      (is (equalp (ps2-sub-event t "T") (recv xpub)))
      (is (= 0 (ps2-topics xpub)) "not applied yet")
      (subscribe xpub "T")
      (subscribe xpub "U")
      (is (= 2 (ps2-topics xpub))))))

(test topics-count-is-read-only-and-typed
  (with-ctx ()
    (signals zmtp:zmtp-error (ps2-topics (sock :push)))
    (signals zmtp:zmtp-error (setf (socket-option (sock :sub) :topics-count) 1))))
