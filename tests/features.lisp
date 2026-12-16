;;;; tests/features.lisp -- subscription trie, IPv6, monitor events, :immediate,
;;;; :conflate and TCP keepalive options

(in-package #:zmtp-tests)

(def-suite :zmtp/features :in :zmtp)
(in-suite :zmtp/features)

;;; Subscription trie

(defun topics-of (subs)
  (let ((all '()))
    (zmtp::map-subs (lambda (topic count) (push (cons (zmtp::octets-to-string topic) count) all)) subs)
    (sort all #'string< :key #'car)))

(test subscription-trie-basics
  (let ((subs (zmtp::make-subs)))
    (is (zmtp::sub-empty-p subs))
    (is (not (zmtp::sub-match-p subs (str "anything"))))
    (is (eq t (zmtp::sub-add subs (str "weather."))))
    (is (null (zmtp::sub-add subs (str "weather."))) "second reference is not an edge")
    (is (eq t (zmtp::sub-add subs (str "wea"))))
    (is (eq t (zmtp::sub-add subs (str "sports"))))
    (is (= 2 (zmtp::sub-count subs (str "weather."))))
    (is (= 0 (zmtp::sub-count subs (str "weather"))))
    (is (zmtp::sub-match-p subs (str "weather.austin")))
    (is (zmtp::sub-match-p subs (str "wea")))
    (is (zmtp::sub-match-p subs (str "sports")))
    (is (not (zmtp::sub-match-p subs (str "sport"))))
    (is (not (zmtp::sub-match-p subs (str "we"))))
    (is (not (zmtp::sub-match-p subs (str ""))))
    (is (equal '(("sports" . 1) ("wea" . 1) ("weather." . 2)) (topics-of subs)))
    (is (null (zmtp::sub-remove subs (str "weather."))) "one reference left")
    (is (eq t (zmtp::sub-remove subs (str "weather."))))
    (is (null (zmtp::sub-remove subs (str "weather."))) "already gone")
    (is (null (zmtp::sub-remove subs (str "never-added"))))
    (is (zmtp::sub-match-p subs (str "weather.austin")) "still matched by the shorter prefix")
    (is (eq t (zmtp::sub-remove subs (str "wea"))))
    (is (not (zmtp::sub-match-p subs (str "weather.austin"))))
    (is (eq t (zmtp::sub-remove subs (str "sports"))))
    (is (zmtp::sub-empty-p subs))
    (is (null (zmtp::subs-children subs)) "emptied branches are pruned")))

(test subscription-trie-empty-topic-matches-everything
  (let ((subs (zmtp::make-subs)))
    (zmtp::sub-add subs (str ""))
    (is (zmtp::sub-match-p subs (str "")))
    (is (zmtp::sub-match-p subs (str "whatever")))
    (is (eq t (zmtp::sub-remove subs (str ""))))
    (is (not (zmtp::sub-match-p subs (str "whatever"))))))

(test subscription-trie-many-topics
  ;; Wide fan-out (every byte value) forces the alist -> vector switch.
  (let ((subs (zmtp::make-subs))
        (topics (append (loop for b below 256 collect (octs 1 b 2))
                        (loop for i below 5000 collect (str (format nil "sensor.~D.temp" i))))))
    (dolist (topic topics) (zmtp::sub-add subs topic))
    (is (= (length topics) (zmtp::subs-size subs)))
    (is (every (lambda (topic) (zmtp::sub-match-p subs topic)) topics))
    (is (zmtp::sub-match-p subs (str "sensor.4999.temp.celsius")))
    (is (not (zmtp::sub-match-p subs (str "sensor.5000.temp"))))
    (is (not (zmtp::sub-match-p subs (octs 1 7 3))))
    (is (= (length topics)
           (let ((n 0)) (zmtp::map-subs (lambda (topic count) (declare (ignore topic count)) (incf n)) subs) n)))
    (is (every (lambda (topic) (zmtp::sub-remove subs topic)) topics))
    (is (zmtp::sub-empty-p subs))
    (is (zmtp::subs-childless-p subs))))

(test subscription-trie-long-topics
  ;; Path compression: a long topic costs a node, not a node per byte, and every
  ;; walk is a loop, so a topic far deeper than the stack is handled.
  (let* ((subs (zmtp::make-subs))
         (long (make-array 200000 :element-type '(unsigned-byte 8) :initial-element 65))
         (longer (zmtp::concat-octets long (octs 1 2 3)))
         (forked (let ((v (copy-seq long))) (setf (aref v 100000) 66) v)))
    (zmtp::sub-add subs long)
    (zmtp::sub-add subs forked)
    (is (zmtp::sub-match-p subs longer))
    (is (not (zmtp::sub-match-p subs (subseq long 0 199999))))
    (is (= 2 (let ((n 0)) (zmtp::map-subs (lambda (topic count) (declare (ignore count))
                                             (when (member topic (list long forked) :test #'equalp) (incf n)))
                                           subs)
                  n)))
    (labels ((nodes (node) (let ((n 1)) (zmtp::map-subs-children (lambda (c) (incf n (nodes c))) node) n)))
      (is (= 4 (nodes subs)) "root, the shared 100,000-byte prefix and the two tails")
      (is (eq t (zmtp::sub-remove subs forked)))
      (is (= 2 (nodes subs)) "the branch point merges back into the remaining tail"))
    (is (eq t (zmtp::sub-remove subs long)))
    (is (zmtp::sub-empty-p subs))
    (is (zmtp::subs-childless-p subs))))

(test pub-sub-with-thousands-of-topics
  (with-ctx ()
    (let* ((pub (sock :pub)) (sub (sock :sub)))
      (dotimes (i 3000)
        (subscribe sub (format nil "topic-~D/" i)))
      (connect sub (bind-fresh pub :tcp))
      (is (wait-until (lambda ()
                        (send pub "topic-2999/probe")
                        (ignore-errors (recv sub :dontwait t)))))
      (drain sub)
      (send pub "topic-3000/no")
      (send pub "topic-17/yes")
      (send pub "other")
      (send pub "topic-0/yes")
      (is (string= "topic-17/yes" (recv-string sub)))
      (is (string= "topic-0/yes" (recv-string sub)))
      (unsubscribe sub "topic-17/")
      (settle)
      (send pub "topic-17/gone")
      (send pub "topic-18/still")
      (is (string= "topic-18/still" (recv-string sub))))))

(test pub-delivers-once-to-overlapping-subscriptions
  (with-ctx ()
    (let* ((pub (sock :pub)) (ep (bind-fresh pub :inproc))
           (a (sock :sub)) (b (sock :sub)))
      (dolist (topic '("a" "ab" "abc")) (subscribe a topic))
      (subscribe b "abd")
      (connect a ep)
      (connect b ep)
      (is (wait-until (lambda ()
                        (send pub "abd-probe")
                        (ignore-errors (recv b :dontwait t)))))
      (drain a)
      (drain b)
      (send pub "abcdef")
      (send pub "abdx")
      (send pub "zzz")
      (is (string= "abcdef" (recv-string a)))
      (is (string= "abdx" (recv-string a)) "matched by \"a\" and \"ab\": delivered once")
      (signals zmtp:again (recv a :dontwait t))
      (is (string= "abdx" (recv-string b)))
      (signals zmtp:again (recv b :dontwait t))
      ;; When the subscribers go, the shared trie is emptied.
      (close a)
      (close b)
      (is (wait-until (lambda ()
                        (send pub "abd-flush")   ; sending also processes peer departures
                        (let ((root (zmtp::pub-mtrie pub)))
                          (and (null (zmtp::subs-pipes root)) (zmtp::subs-childless-p root)))))))))

;;; IPv6

(defun ipv6-loopback-p ()
  (ignore-errors
   (let ((raw (make-instance 'sb-bsd-sockets:inet6-socket :type :stream :protocol :tcp)))
     (unwind-protect (progn (sb-bsd-sockets:socket-bind raw (sb-bsd-sockets:make-inet6-address "::1") 0) t)
       (sb-bsd-sockets:socket-close raw)))))

(test ipv6-endpoint-parsing
  (is (equal '(:tcp "::1" 5555) (zmtp::parse-endpoint "tcp://[::1]:5555")))
  (is (equal '(:tcp "2001:db8::1" 0) (zmtp::parse-endpoint "tcp://[2001:db8::1]:*")))
  (signals zmtp:invalid-argument (zmtp::parse-endpoint "tcp://[::1:5555"))
  (signals zmtp:invalid-argument (zmtp::parse-endpoint "tcp://[not-an-address]:5555"))
  (signals zmtp:invalid-argument (zmtp::parse-endpoint "tcp://[]:5555"))
  (is (= 16 (length (zmtp::resolve-host "::1"))))
  (is (= 4 (length (zmtp::resolve-host "127.0.0.1"))))
  (is (= 4 (length (zmtp::resolve-host "*"))))
  (is (= 16 (length (zmtp::resolve-host "*" t))))
  (is (string= "[::1]:80" (zmtp::format-tcp-address (zmtp::resolve-host "::1") 80))))

(test host-name-address-order
  (let ((v4 (list #(10 0 0 1) #(10 0 0 2)))
        (v6 (list (zmtp::parse-ipv6 "2001:db8::1"))))
    (is (equalp (append v4 v6) (zmtp::order-addresses v4 v6 nil)) "IPv4 first by default")
    (is (equalp (append v6 v4) (zmtp::order-addresses v4 v6 t)) "IPv6 first with :ipv6")
    (is (equalp v6 (zmtp::order-addresses '() v6 nil)) "IPv6-only name still resolves")
    (is (equalp v4 (zmtp::order-addresses v4 '() t)) "IPv4-only name still resolves"))
  (signals zmtp:invalid-argument (zmtp::resolve-host "no-such-host.invalid")))

(test scoped-ipv6-parsing
  (is (equal '(:tcp "fe80::1%lo0" 5555) (zmtp::parse-endpoint "tcp://[fe80::1%lo0]:5555")))
  (is (equal '(:tcp "fe80::1%3" 0) (zmtp::parse-endpoint "tcp://[fe80::1%3]:*")))
  (signals zmtp:invalid-argument (zmtp::parse-endpoint "tcp://[nonsense%lo0]:5555"))
  (is (equal '(3) (mapcar #'cdr (zmtp::resolve-addresses "fe80::1%3"))))
  (signals zmtp:invalid-argument (zmtp::resolve-addresses "fe80::1%no-such-interface0"))
  (signals zmtp:invalid-argument (zmtp::resolve-addresses "127.0.0.1%3"))
  (is (string= "[fe80::1%lo0]:80"
               (zmtp::format-tcp-address (zmtp::parse-ipv6 "fe80::1") 80 "lo0"))))

(test make-sockaddr-layout
  (let ((v4 (zmtp::make-sockaddr #(127 0 0 1) #x1234))
        (v6 (zmtp::make-sockaddr (zmtp::parse-ipv6 "fe80::1") #x1234 7)))
    (is (= 16 (length v4)))
    (is (= 28 (length v6)))
    (is (equalp #(#x12 #x34 127 0 0 1) (subseq v4 2 8)) "port and address in network order")
    (is (equalp #(#x12 #x34) (subseq v6 2 4)))
    (is (equalp (zmtp::parse-ipv6 "fe80::1") (subseq v6 8 24)))
    #-big-endian (is (equalp #(7 0 0 0) (subseq v6 24 28)) "scope id in host order")))
(defun localhost-has-ipv6-p ()
  (and (ipv6-loopback-p)
       (ignore-errors (nth-value 1 (zmtp::lookup-host "localhost")))))

(test ipv6-host-name-connect
  (if (not (localhost-has-ipv6-p))
      (skip "localhost has no IPv6 address on this machine")
      (with-ctx ()
        (is (= 16 (length (zmtp::resolve-host "localhost" t))))
        (is (= 4 (length (zmtp::resolve-host "localhost"))))
        ;; The listener is on ::1 only, so this works only if the name resolved to IPv6.
        (let* ((pull (sock :pull)) (push (sock :push :ipv6 t))
               (ep (bind pull "tcp://[::1]:*"))
               (port (subseq ep (1+ (position #\: ep :from-end t)))))
          (connect push (format nil "tcp://localhost:~A" port))
          (send push "by name over v6")
          (is (string= "by name over v6" (recv-string pull)))))))

(defun link-local-loopback ()
  "An endpoint on a link-local loopback address, if this machine has one (macOS: fe80::1%lo0)."
  (ignore-errors
   (let ((index (zmtp::scope-index "lo0"))
         (raw (make-instance 'sb-bsd-sockets:inet6-socket :type :stream :protocol :tcp)))
     (unwind-protect
          (and (zmtp::%sys-bind (sb-bsd-sockets:socket-file-descriptor raw)
                                (zmtp::make-sockaddr (zmtp::parse-ipv6 "fe80::1") 0 index))
               "tcp://[fe80::1%lo0]:*")
       (sb-bsd-sockets:socket-close raw)))))

(test scoped-ipv6-req-rep
  (let ((endpoint (link-local-loopback)))
    (if (not endpoint)
        (skip "No link-local loopback address on this machine")
        (with-ctx ()
          (let* ((rep (sock :rep)) (req (sock :req))
                 (ep (bind rep endpoint)))
            (is (eql 0 (search "tcp://[fe80::1%lo0]:" ep)))
            (connect req ep)
            (send req "link-local")
            (is (string= "link-local" (recv-string rep)))
            (send rep "ok")
            (is (string= "ok" (recv-string req))))))))

(test connect-tries-every-address
  ;; With :ipv6 off, "localhost" yields 127.0.0.1 first; the listener is on ::1
  ;; only, so the connection succeeds only if the next address is tried.
  (if (not (localhost-has-ipv6-p))
      (skip "localhost has no IPv6 address on this machine")
      (with-ctx ()
        (let* ((pull (sock :pull)) (push (sock :push))
               (ep (bind pull "tcp://[::1]:*"))
               (port (subseq ep (1+ (position #\: ep :from-end t)))))
          (is (= 4 (length (zmtp::resolve-host "localhost"))))
          (connect push (format nil "tcp://localhost:~A" port))
          (send push "second address")
          (is (string= "second address" (recv-string pull)))))))

(test pending-connect-does-not-block-close
  ;; 10.255.255.1 is normally unroutable, so the connect hangs until the OS gives
  ;; up; where it fails at once instead, this still passes.
  (with-ctx ()
    (let ((push (sock :push)) (start (get-internal-real-time)))
      (connect push "tcp://10.255.255.1:5555")
      (sleep 0.3)
      (close push)
      (context-term *ctx* :timeout 3000)
      (is (< (- (get-internal-real-time) start) (* 2 internal-time-units-per-second))
          "close and context-term returned promptly"))))

(test connect-timeout-retries
  (with-ctx ()
    (let* ((push (sock :push :connect-timeout 150 :reconnect-ivl 50))
           (mon (monitored push)))
      (connect push "tcp://10.255.255.1:5555")
      ;; A timed-out (or refused) attempt is followed by a retry well within a second.
      (let ((start (get-internal-real-time)))
        (is (eq :connect-retried (first (car (last (events-until mon :connect-retried))))))
        (is (< (- (get-internal-real-time) start) internal-time-units-per-second))))))

(test ipv6-loopback-req-rep
  (if (not (ipv6-loopback-p))
      (skip "No IPv6 loopback on this machine")
      (with-ctx ()
        (let* ((rep (sock :rep)) (req (sock :req))
               (ep (bind rep "tcp://[::1]:*")))
          (is (eql 0 (search "tcp://[::1]:" ep)))
          (is (string= ep (socket-option rep :last-endpoint)))
          (connect req ep)
          (send req "over v6")
          (is (string= "over v6" (recv-string rep)))
          (send rep "ack")
          (is (string= "ack" (recv-string req)))
          (unbind rep ep)))))

(test ipv6-wildcard-bind
  (if (not (ipv6-loopback-p))
      (skip "No IPv6 loopback on this machine")
      (with-ctx ()
        (let* ((pull (sock :pull :ipv6 t)) (push (sock :push))
               (ep (bind pull "tcp://*:*"))
               (port (subseq ep (1+ (position #\: ep :from-end t)))))
          (is (eql 0 (search "tcp://[::]:" ep)))
          (connect push (format nil "tcp://[::1]:~A" port))
          (send push "to the v6 wildcard")
          (is (string= "to the v6 wildcard" (recv-string pull)))))))

;;; Monitor events

(defun monitored (s)
  "Start monitoring S; returns the PAIR socket its events arrive on."
  (let ((ep (fresh-endpoint :inproc))
        (mon (sock :pair)))
    (zmtp:socket-monitor s ep)
    (connect mon ep)
    mon))

(defun events-until (mon event &key (limit 20))
  "Read events up to and including EVENT.  Returns a list of (event value endpoint)."
  (let ((seen '()))
    (dotimes (i limit (nreverse seen))
      (let ((e (handler-case (multiple-value-list (zmtp:recv-event mon))
                 (zmtp:again () (return (nreverse seen))))))
        (push e seen)
        (when (eq (first e) event) (return (nreverse seen)))))))

(test monitor-event-codec
  (let ((frame (zmtp::encode-monitor-event :handshake-succeeded #x01020304)))
    ;; ZMQ_EVENT_HANDSHAKE_SUCCEEDED = 0x1000, little-endian, then the u32 value.
    (is (equalp (octs #x00 #x10 #x04 #x03 #x02 #x01) frame))
    (is (equal '(:handshake-succeeded #x01020304)
               (multiple-value-list (zmtp::decode-monitor-event frame)))))
  (signals zmtp:invalid-argument (zmtp::encode-monitor-event :no-such-event 0))
  (signals zmtp:protocol-error (zmtp::decode-monitor-event (octs 1 2 3))))

(test monitor-server-and-client-lifecycle
  (with-ctx ()
    (let* ((server (sock :rep)) (client (sock :req))
           (smon (monitored server)) (cmon (monitored client))
           (ep (bind-fresh server :tcp)))
      (is (equal (list :listening ep)
                 (let ((e (multiple-value-list (zmtp:recv-event smon)))) (list (first e) (third e)))))
      (connect client ep)
      (send client "ping")
      (is (string= "ping" (recv-string server)))
      (is (equal '(:accepted :handshake-succeeded)
                 (mapcar #'first (events-until smon :handshake-succeeded))))
      (let ((events (events-until cmon :handshake-succeeded)))
        (is (equal '(:connected :handshake-succeeded)
                   (remove :connect-delayed (mapcar #'first events))))
        (is (every (lambda (e) (string= ep (third e))) events)))
      (close client)
      ;; The client's own teardown races its monitor shutdown, so only the last event is certain.
      (is (eq :monitor-stopped (first (car (last (events-until cmon :monitor-stopped))))))
      (is (equal '(:disconnected) (mapcar #'first (events-until smon :disconnected))))
      (close server)
      (is (equal '(:closed :monitor-stopped) (mapcar #'first (events-until smon :monitor-stopped)))))))

(test monitor-connect-retried
  (with-ctx ()
    (let* ((listener (sock :pull)) (ep (bind-fresh listener :tcp))
           (client (sock :push :reconnect-ivl 50))
           (mon (monitored client)))
      (unbind listener ep)                ; a port that now refuses connections
      (settle)
      (connect client ep)
      (let ((e (car (last (events-until mon :connect-retried)))))
        (is (equal (list :connect-retried 50 ep) e))))))

(test monitor-event-filter-and-stop
  (with-ctx ()
    (let* ((server (sock :pull)) (client (sock :push))
           (ep-mon (fresh-endpoint :inproc)) (mon (sock :pair)))
      (zmtp:socket-monitor server ep-mon :events '(:accepted :monitor-stopped))
      (connect mon ep-mon)
      (connect client (bind-fresh server :tcp))
      (send client "x")
      (is (string= "x" (recv-string server)))
      (zmtp:socket-monitor server nil)
      (is (equal '(:accepted :monitor-stopped) (mapcar #'first (events-until mon :monitor-stopped))))
      (signals zmtp:invalid-argument (zmtp:socket-monitor server (fresh-endpoint :inproc) :events '(:bogus)))
      (signals zmtp:not-supported (zmtp:socket-monitor server "tcp://127.0.0.1:*")))))

(test monitor-reports-authentication-failure
  (let ((*ctx* (make-context :zap-handler (lambda (req) (declare (ignore req)) "400"))))
    (unwind-protect
         (let* ((server (sock :pull :plain-server t))
                (client (sock :push :plain-username "u" :plain-password "p" :reconnect-ivl -1))
                (smon (monitored server)) (cmon (monitored client)))
           (connect client (bind-fresh server :tcp))
           (is (member :handshake-failed-auth (mapcar #'first (events-until smon :handshake-failed-auth))))
           (is (member :handshake-failed-auth (mapcar #'first (events-until cmon :handshake-failed-auth)))))
      (context-term *ctx* :timeout 3000))))

;;; :immediate

(test immediate-only-queues-to-connected-peers
  (with-ctx ()
    (let* ((listener (sock :pull)) (ep (bind-fresh listener :tcp)))
      (unbind listener ep)
      (settle)
      (let ((lazy (sock :push)) (strict (sock :push :immediate t)))
        (connect lazy ep)
        (connect strict ep)
        (is (eq t (send lazy "queued for later" :dontwait t)))
        (signals zmtp:again (send strict "nowhere to go" :dontwait t))
        (is (null (poll (list (list strict :pollout)) :timeout 50)))
        (let ((pull (sock :pull)))
          (bind pull ep)
          (is (string= "queued for later" (recv-string pull)))
          (is (wait-until (lambda () (ignore-errors (send strict "now connected" :dontwait t)))))
          (is (string= "now connected" (recv-string pull))))))))

;;; :conflate

(test conflate-keeps-only-the-latest-message
  (dolist (tr '(:inproc :tcp))
    (with-ctx ()
      (let* ((pull (sock :pull :conflate t)) (push (sock :push)))
        (connect push (bind-fresh pull tr))
        (dotimes (i 200) (send push (format nil "~D" i)))
        (settle)
        (is (string= "199" (recv-string pull)) "~A: newest message wins" tr)
        (signals zmtp:again (recv pull :dontwait t))
        (send push "next")
        (is (string= "next" (recv-string pull)))))))

(test conflate-is-ignored-on-unsupported-socket-types
  (with-ctx ()
    (let* ((rep (sock :rep :conflate t)) (req (sock :req)))
      (is (not (zmtp::socket-conflate-p rep)))
      (connect req (bind-fresh rep :inproc))
      (send-multipart req (list "a" "b"))
      (is (equalp (list (str "a") (str "b")) (recv-multipart rep))))))

;;; TCP keepalive

(test tcp-keepalive-options
  (with-ctx ()
    (let* ((rep (sock :rep :tcp-keepalive 1 :tcp-keepalive-idle 30
                      :tcp-keepalive-cnt 4 :tcp-keepalive-intvl 5))
           (req (sock :req :tcp-keepalive 1 :tcp-keepalive-idle 30)))
      (is (= 1 (socket-option rep :tcp-keepalive)))
      (is (= 6 (socket-option req :tcp-keepalive-cnt)) "keepalive is on by default")
      (connect req (bind-fresh rep :tcp))
      (send req "hello")
      (is (string= "hello" (recv-string rep)))
      (send rep "world")
      (is (string= "world" (recv-string req)))))
  ;; The options really reach the kernel.
  (let ((raw (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect
         (with-ctx ()
           (let ((s (sock :push :tcp-keepalive 1 :tcp-keepalive-idle 33 :tcp-keepalive-cnt 4
                          :tcp-keepalive-intvl 7)))
             (zmtp::apply-tcp-options s raw)
             (is (sb-bsd-sockets:sockopt-keep-alive raw))
             (when zmtp::+tcp-keepalive-options+
               (is (eql 33 (zmtp::tcp-keepalive-option raw :idle)))
               (is (eql 4 (zmtp::tcp-keepalive-option raw :cnt)))
               (is (eql 7 (zmtp::tcp-keepalive-option raw :intvl))))))
      (sb-bsd-sockets:socket-close raw)))
  ;; By default keepalive is on, so a peer that vanishes is noticed in ~2 minutes.
  (let ((raw (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect
         (with-ctx ()
           (zmtp::apply-tcp-options (sock :push) raw)
           (is (sb-bsd-sockets:sockopt-keep-alive raw))
           (when zmtp::+tcp-keepalive-options+
             (is (eql 60 (zmtp::tcp-keepalive-option raw :idle)))
             (is (eql 6 (zmtp::tcp-keepalive-option raw :cnt)))
             (is (eql 10 (zmtp::tcp-keepalive-option raw :intvl)))))
      (sb-bsd-sockets:socket-close raw)))
  ;; -1 leaves the OS setting (off) alone.
  (let ((raw (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect
         (with-ctx ()
           (zmtp::apply-tcp-options (sock :push :tcp-keepalive -1) raw)
           (is (not (sb-bsd-sockets:sockopt-keep-alive raw))))
      (sb-bsd-sockets:socket-close raw))))

;;; Connection limit

(test max-connections-limits-accepted-peers
  ;; Each accepted connection costs two threads, so a socket takes at most
  ;; :max-connections of them; others are closed at once and retry.
  (with-ctx ()
    (let* ((pull (sock :pull :max-connections 2)) (ep (bind-fresh pull :tcp))
           (pushers (loop repeat 3 collect (sock :push :reconnect-ivl 20))))
      (is (= 1024 (socket-option (sock :pull) :max-connections)))
      (loop for p in pushers for i from 0
            do (connect p ep)
               (send p (format nil "~D" i))
               (settle))
      (let ((got (list (recv-string pull) (recv-string pull))))
        (is (equal '("0" "1") (sort got #'string<))))
      (signals zmtp:again (progn (settle) (recv pull :dontwait t)))
      (is (= 2 (zmtp::socket-accepted-count pull)))
      ;; A slot frees up when a connection ends; the third peer then gets in.
      (close (first pushers))
      (is (string= "2" (recv-string pull)))
      (is (wait-until (lambda () (= 2 (zmtp::socket-accepted-count pull))))))))

;;; STREAM sockets

(defun raw-tcp-client (endpoint)
  "A plain TCP connection to ENDPOINT (tcp://127.0.0.1:port); returns (values stream raw)."
  (let* ((port (parse-integer endpoint :start (1+ (position #\: endpoint :from-end t))))
         (raw (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (sb-bsd-sockets:socket-connect raw #(127 0 0 1) port)
    (values (sb-bsd-sockets:socket-make-stream raw :input t :output t
                                                   :element-type '(unsigned-byte 8))
            raw)))

(defun read-all-octets (stream)
  (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)))
    (loop for b = (read-byte stream nil) while b do (vector-push-extend b out))
    (coerce out '(simple-array (unsigned-byte 8) (*)))))

(defun recv-stream-data (s id want)
  "Receive [ID, chunk] messages on STREAM socket S until WANT octets have arrived."
  (let ((got (make-octets 0)))
    (loop while (< (length got) want)
          do (destructuring-bind (rid data) (recv-multipart s)
               (is (equalp id rid))
               (setf got (zmtp::concat-octets got data))))
    got))

(defun make-octets (n) (zmtp::make-octets n))

(test stream-socket-serves-raw-tcp
  ;; A minimal HTTP exchange with a client that knows nothing of ZMTP.
  (with-ctx ()
    (let* ((server (sock :stream)) (ep (bind-fresh server :tcp))
           (request (str (format nil "GET / HTTP/1.0~C~C~C~C" #\Return #\Newline #\Return #\Newline)))
           (reply (str "HTTP/1.0 200 OK

hello")))
      (multiple-value-bind (client raw) (raw-tcp-client ep)
        (unwind-protect
             (destructuring-bind (id empty) (recv-multipart server)
               (is (= 5 (length id)) "connection announced with a generated routing id")
               (is (zerop (length empty)))
               (is (string= "127.0.0.1" (subseq (zmtp:message-property server "Peer-Address") 0 9)))
               (write-sequence request client)
               (finish-output client)
               (is (equalp request (recv-stream-data server id (length request))))
               (send-multipart server (list id reply))
               (send-multipart server (list id ""))   ; close the connection
               (is (equalp reply (read-all-octets client)) "client reads the reply, then EOF")
               (is (equalp (list id (make-octets 0)) (recv-multipart server))
                   "disconnection announced"))
          (sb-bsd-sockets:socket-close raw))))))

(test stream-socket-connects-to-raw-server
  (let ((listener (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (setf (sb-bsd-sockets:sockopt-reuse-address listener) t)
    (sb-bsd-sockets:socket-bind listener #(127 0 0 1) 0)
    (sb-bsd-sockets:socket-listen listener 5)
    (unwind-protect
         (with-ctx ()
           (let* ((port (nth-value 1 (sb-bsd-sockets:socket-name listener)))
                  (s (sock :stream)))
             (connect s (format nil "tcp://127.0.0.1:~D" port))
             (let* ((peer (sb-bsd-sockets:socket-accept listener))
                    (st (sb-bsd-sockets:socket-make-stream peer :input t :output t
                                                                :element-type '(unsigned-byte 8))))
               (unwind-protect
                    (destructuring-bind (id empty) (recv-multipart s)
                      (is (zerop (length empty)))
                      (send-multipart s (list id "ping"))
                      (let ((buf (make-octets 4)))
                        (read-sequence buf st)
                        (is (equalp (str "ping") buf)))
                      (write-sequence (str "pong") st)
                      (finish-output st)
                      (is (equalp (str "pong") (recv-stream-data s id 4)))
                      (sb-bsd-sockets:socket-close peer)
                      (is (equalp (list id (make-octets 0)) (recv-multipart s))))
                 (ignore-errors (sb-bsd-sockets:socket-close peer))))))
      (sb-bsd-sockets:socket-close listener))))

(test stream-socket-errors
  (with-ctx ()
    (let ((s (sock :stream)))
      (signals zmtp:not-supported (bind s "inproc://stream"))
      (signals zmtp:host-unreachable (send-multipart s (list (octs 0 0 0 0 1) "x")))
      ;; (A failed send keeps its earlier frames for a retry, so use a fresh socket.)
      (signals zmtp:invalid-argument (send (sock :stream) (octs 0 0 0 0 1))))))

;;; Message metadata

(test message-metadata-reports-peer-and-zap-properties
  (let ((*ctx* (make-context
                :zap-handler (lambda (req)
                               (destructuring-bind (user pass) (getf req :credentials)
                                 (declare (ignore pass))
                                 (values "200" (zmtp::octets-to-string user)
                                         '(("Department" . "ops"))))))))
    (unwind-protect
         (let* ((server (sock :pull :plain-server t)) (ep (bind-fresh server :tcp))
                (client (sock :push :plain-username "alice" :plain-password "pw")))
           (connect client ep)
           (send client "hi")
           (is (string= "hi" (recv-string server)))
           (is (string= "alice" (zmtp:message-property server "User-Id")))
           (is (string= "ops" (zmtp:message-property server "department")) "case-insensitive")
           (is (string= "PUSH" (zmtp:message-property server "Socket-Type")))
           (is (search "127.0.0.1:" (zmtp:message-property server "Peer-Address")))
           (is (null (zmtp:message-property server "No-Such-Property"))))
      (context-term *ctx*)))
  ;; Over inproc there is no peer address or ZAP, but the socket type is known.
  (with-ctx ()
    (let* ((a (sock :pull)) (ep (bind-fresh a :inproc)) (b (sock :push)))
      (connect b ep)
      (send b "x")
      (recv a)
      (is (string= "PUSH" (zmtp:message-property a "Socket-Type")))
      (is (null (zmtp:message-property a "User-Id"))))))

;;; Event-loop integration

(defun fd-readable-p (fd &optional (ms 0))
  (logtest 1 (first (zmtp::os-poll (list (cons fd 1)) ms))))

(test socket-fd-signals-readiness
  ;; :fd becomes readable when the socket's state may have changed; reading
  ;; :events re-arms it, as with libzmq's ZMQ_FD.
  (with-ctx ()
    (let* ((pull (sock :pull)) (ep (bind-fresh pull :tcp)) (push (sock :push))
           (fd (socket-option pull :fd)))
      (is (integerp fd))
      (socket-option pull :events)
      (is (not (fd-readable-p fd)) "nothing has happened yet")
      (connect push ep)
      (send push "one")
      (is (fd-readable-p fd 3000) "a message arrived")
      (is (wait-until (lambda () (member :pollin (socket-option pull :events)))))
      (is (string= "one" (recv-string pull)))
      (socket-option pull :events)
      (is (not (fd-readable-p fd)) "re-armed by reading :events")
      (send push "two")
      (is (fd-readable-p fd 3000))
      (is (string= "two" (recv-string pull))))))

(test poll-mixes-sockets-and-file-descriptors
  (with-ctx ()
    (multiple-value-bind (r w) (sb-unix:unix-pipe)
      (unwind-protect
           (let* ((pull (sock :pull)) (ep (bind-fresh pull :inproc)) (push (sock :push)))
             (connect push ep)
             (let ((items (list (cons pull '(:pollin)) (cons r '(:pollin)))))
               (is (null (poll items :timeout 50)) "nothing ready: times out")
               (sb-unix:unix-write w (octs 1) 0 1)
               (is (equal (list (cons r '(:pollin))) (poll items :timeout 1000)))
               (let ((buf (make-octets 1)))
                 (sb-sys:with-pinned-objects (buf)
                   (sb-unix:unix-read r (sb-sys:vector-sap buf) 1)))
               ;; A socket becoming ready wakes a poll that is blocked in poll(2).
               (let ((sender (sb-thread:make-thread (lambda () (sleep 0.2) (send push "x")))))
                 (is (equal (list (cons pull '(:pollin))) (poll items :timeout 3000)))
                 (sb-thread:join-thread sender))
               (is (string= "x" (recv-string pull)))
               (is (equal (list (cons w '(:pollout))) (poll (list (cons w '(:pollout))) :timeout 0)))))
        (sb-unix:unix-close r)
        (sb-unix:unix-close w)))))

;;; ROUTER_HANDOVER, REQ_CORRELATE / REQ_RELAXED, XPUB_NODROP

(test router-handover
  (with-ctx ()
    (let* ((router (sock :router :router-handover t)) (ep (bind-fresh router :tcp))
           ;; A does not reconnect, so once handed over it stays gone.
           (a (sock :dealer :routing-id "peer" :reconnect-ivl -1))
           (b (sock :dealer :routing-id "peer")))
      (connect a ep)
      (send a "from-a")
      (destructuring-bind (id data) (recv-multipart router)
        (is (equalp (str "peer") id))
        (is (equalp (str "from-a") data)))
      (connect b ep)
      (send b "from-b")
      (destructuring-bind (id data) (recv-multipart router)
        (is (equalp (str "peer") id) "the newcomer takes the routing id")
        (is (equalp (str "from-b") data)))
      (send-multipart router (list "peer" "to-peer"))
      (is (string= "to-peer" (recv-string b)))
      (signals zmtp:again (progn (settle) (recv a :dontwait t)))))
  ;; Without it, the second peer with a taken id is refused.
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :tcp))
           (a (sock :dealer :routing-id "peer")) (b (sock :dealer :routing-id "peer")))
      (connect a ep)
      (send a "from-a")
      (recv-multipart router)
      (connect b ep)
      (send b "from-b")
      (signals zmtp:again (progn (settle) (recv router :dontwait t))))))

(test req-correlate-and-relaxed
  (with-ctx ()
    (let* ((router (sock :router)) (ep (bind-fresh router :tcp))
           (req (sock :req :req-correlate t :req-relaxed t)))
      (connect req ep)
      (send req "q1")
      (destructuring-bind (id1 rid1 empty1 body1) (recv-multipart router)
        (is (= 4 (length rid1)) "requests carry a 4-octet request id")
        (is (zerop (length empty1)))
        (is (equalp (str "q1") body1))
        ;; Relaxed: a new request without waiting for the first reply.
        (send req "q2")
        (destructuring-bind (id2 rid2 empty2 body2) (recv-multipart router)
          (declare (ignore empty2))
          (is (equalp (str "q2") body2))
          (is (not (equalp rid1 rid2)))
          ;; The stale reply to q1 is discarded; the reply to q2 is delivered.
          (send-multipart router (list id1 rid1 "" "r1"))
          (send-multipart router (list id2 rid2 "" "r2"))
          (is (string= "r2" (recv-string req)))))))
  ;; Strict (default): a second send before the reply is an FSM error.
  (with-ctx ()
    (let* ((rep (sock :rep)) (ep (bind-fresh rep :inproc)) (req (sock :req)))
      (connect req ep)
      (send req "q")
      (signals zmtp:fsm-error (send req "again"))))
  ;; Correlated requests also work against a plain REP, which echoes the id.
  (with-ctx ()
    (let* ((rep (sock :rep)) (ep (bind-fresh rep :tcp)) (req (sock :req :req-correlate t)))
      (connect req ep)
      (send req "ping")
      (is (string= "ping" (recv-string rep)))
      (send rep "pong")
      (is (string= "pong" (recv-string req))))))

(test xpub-nodrop-applies-back-pressure
  (flet ((sends-before-again (nodrop)
           (with-ctx ()
             (let* ((pub (sock :xpub :sndhwm 2 :xpub-nodrop nodrop)) (ep (bind-fresh pub :inproc))
                    (sub (sock :sub :rcvhwm 2 :subscribe "")))
               (connect sub ep)
               (recv pub)                 ; the subscription has arrived
               (loop for i from 0 below 50
                     do (handler-case (send pub "m" :dontwait t)
                          (zmtp:again () (return i)))
                     finally (return :never))))))
    (is (eql 4 (sends-before-again t)) "inproc HWM is 2 + 2: then AGAIN")
    (is (eq :never (sends-before-again nil)) "without it, excess messages are dropped")))

;;; ZAP over inproc://zeromq.zap.01

(defun run-zap-handler (ctx requests)
  "Serve ZAP on inproc://zeromq.zap.01: accept admin/secret.  Pushes each request onto
the cons REQUESTS.  Returns the thread; it ends when the context is terminated."
  (let ((rep (make-socket ctx :rep :linger 0)))
    (bind rep "inproc://zeromq.zap.01")
    (sb-thread:make-thread
     (lambda ()
       (handler-case
           (loop
             (let* ((frames (recv-multipart rep))
                    (strings (mapcar #'zmtp::octets-to-string (subseq frames 0 6))))
               (push frames (car requests))
               (destructuring-bind (version id domain address identity mechanism) strings
                 (declare (ignore domain address identity))
                 (let ((ok (and (string= mechanism "PLAIN")
                                (string= "admin" (zmtp::octets-to-string (nth 6 frames)))
                                (string= "secret" (zmtp::octets-to-string (nth 7 frames))))))
                   (send-multipart rep (list version id (if ok "200" "400") (if ok "OK" "No")
                                             (if ok "admin" "")
                                             (if ok (zmtp::encode-metadata '(("Dept" . "ops")))
                                                 (zmtp::make-octets 0))))))))
         (zmtp:zmtp-error () nil)))
     :name "zap handler")))

(test zap-over-inproc
  (let* ((*ctx* (make-context)) (requests (list '())))
    (unwind-protect
         (progn
           (run-zap-handler *ctx* requests)
           (let* ((server (sock :pull :plain-server t :zap-domain "global"))
                  (ep (bind-fresh server :tcp))
                  (good (sock :push :plain-username "admin" :plain-password "secret"))
                  (bad (sock :push :plain-username "admin" :plain-password "wrong")))
             (connect good ep)
             (send good "hello")
             (is (string= "hello" (recv-string server)))
             (is (string= "admin" (zmtp:message-property server "User-Id")))
             (is (string= "ops" (zmtp:message-property server "Dept")))
             (let ((request (mapcar #'zmtp::octets-to-string (first (car requests)))))
               (is (equal '("1.0") (subseq request 0 1)))
               (is (equal '("global" "127.0.0.1") (subseq request 2 4)) "domain, then IP without port")
               (is (equal '("PLAIN" "admin" "secret") (subseq request 5 8))))
             (connect bad ep)
             (send bad "intruder")
             (signals zmtp:again (progn (sleep 0.5) (recv server :dontwait t)))))
      (context-term *ctx* :timeout 3000))))

;;; Steerable proxy

(test steerable-proxy
  (with-ctx ()
    (let* ((front (sock :pull)) (front-ep (bind-fresh front :inproc))
           (back (sock :push)) (back-ep (bind-fresh back :inproc))
           (control (sock :pair)) (control-ep (bind-fresh control :inproc))
           (producer (sock :push)) (consumer (sock :pull)) (steer (sock :pair))
           (result :running))
      (connect producer front-ep)
      (connect consumer back-ep)
      (connect steer control-ep)
      (let ((thread (sb-thread:make-thread
                     (lambda () (setf result (proxy front back :control control)))
                     :name "proxy")))
        (send producer "one")
        (is (string= "one" (recv-string consumer)))
        (send steer "PAUSE")
        (settle)
        (send producer "two")
        (signals zmtp:again (progn (settle) (recv consumer :dontwait t)) "paused")
        (send steer "RESUME")
        (is (string= "two" (recv-string consumer)) "resumed")
        (send steer "STATISTICS")
        (let ((counts (mapcar (lambda (f) (loop for i below 8 sum (ash (aref f i) (* 8 i))))
                              (recv-multipart steer))))
          (is (equal '(2 6 0 0 0 0 2 6) counts)
              "frontend: 2 in (6 octets), backend: 2 out"))
        (send steer "TERMINATE")
        (sb-thread:join-thread thread :timeout 3)
        (is (eq :terminated result))))))

;;; Capabilities

(test has-reports-capabilities
  (is (eq t (zmtp:has :curve)))
  (is (eq t (zmtp:has "IPC")) "strings, any case")
  (is (eq t (zmtp:has "curve")))
  (dolist (c '(:draft :pgm :tipc :norm :vmci :gssapi "ws"))
    (multiple-value-bind (v known) (zmtp:has c)
      (is (null v) "~S is not supported" c)
      (is (eq t known) "~S is a known name" c)))
  (multiple-value-bind (v known) (zmtp:has :no-such-thing)
    (is (null v))
    (is (null known) "unknown names are told apart"))
  ;; The OS-dependent ones agree with what the transport code uses.
  (is (eq (and (zmtp::bindtodevice-supported-p) t) (zmtp:has :bindtodevice)))
  (is (eq (and (zmtp::ipc-pid-supported-p) t) (zmtp:has :ipc-filter-pid)))
  #+(or linux darwin)
  (progn (is (eq t (zmtp:has :tcp-maxrt)))
         (is (eq t (zmtp:has :nonblocking-connect)))))

(test capabilities-lists-what-has-reports
  (let ((supported (zmtp:capabilities))
        (all (zmtp:capabilities :all t)))
    (is (member :curve supported))
    (is (member :ipc supported))
    (is (not (member :draft supported)))
    (is (every (lambda (c) (eq t (zmtp:has c))) supported))
    (is (equal '(:draft . nil) (assoc :draft all)))
    (is (every (lambda (e) (eq (cdr e) (zmtp:has (car e)))) all))
    (is (equal supported (loop for (n . s) in all when s collect n)))))

(test capabilities-lists-each-name-once
  (let ((zmtp::*capabilities* (cons '(:draft . t) zmtp::*capabilities*)))
    (let ((all (zmtp:capabilities :all t)))
      (is (= 1 (count :draft all :key #'car)))
      (is (equal '(:draft . t) (assoc :draft all)) "the first entry wins, as in HAS"))))

;;; Context options and CONTEXT-SHUTDOWN

(test context-options-defaults-and-validation
  (let ((ctx (make-context)))
    (unwind-protect
         (progn
           (is (= 1023 (zmtp:context-option ctx :max-sockets)))
           (is (eq t (zmtp:context-option ctx :blocky)))
           (is (null (zmtp:context-option ctx :ipv6)))
           (is (= -1 (zmtp:context-option ctx :max-msgsz)))
           (is (null (zmtp:context-option ctx :thread-name-prefix)))
           (setf (zmtp:context-option ctx :max-sockets) 5)
           (is (= 5 (zmtp:context-option ctx :max-sockets)))
           (signals zmtp:invalid-argument (zmtp:context-option ctx :no-such-option))
           (signals zmtp:invalid-argument (setf (zmtp:context-option ctx :max-sockets) 0))
           (signals zmtp:invalid-argument (setf (zmtp:context-option ctx :max-msgsz) -2))
           (signals zmtp:invalid-argument (setf (zmtp:context-option ctx :thread-name-prefix) 7))
           (signals zmtp:invalid-argument (make-context :bogus 1)))
      (context-term ctx))))

(test context-max-sockets
  (let ((ctx (make-context :max-sockets 2)))
    (unwind-protect
         (let ((a (make-socket ctx :pair :linger 0))
               (b (make-socket ctx :pair :linger 0)))
           (declare (ignore b))
           (signals zmtp:too-many-sockets (make-socket ctx :pair))
           (close a)
           (is (typep (make-socket ctx :pair :linger 0) 'zmtp:socket)
               "a closed socket no longer counts"))
      (context-term ctx))))

(test context-ipv6-and-blocky-set-socket-defaults
  (let ((ctx (make-context :ipv6 t :blocky nil)))
    (unwind-protect
         (let ((s (make-socket ctx :push))
               (own (make-socket ctx :push :linger 100 :ipv6 nil)))
           (is (eq t (socket-option s :ipv6)))
           (is (= 0 (socket-option s :linger)) ":blocky nil means :linger 0")
           (is (null (socket-option own :ipv6)) "socket options override the context's")
           (is (= 100 (socket-option own :linger))))
      (context-term ctx))))

(test context-max-msgsz-limits-every-socket
  (let ((ctx (make-context :max-msgsz 100)))
    (unwind-protect
         (let* ((pull (make-socket ctx :pull :linger 0 :rcvtimeo 500))
                (ep (bind pull "tcp://127.0.0.1:*"))
                (push (make-socket ctx :push :linger 0)))
           (is (= 100 (zmtp::effective-maxmsgsize pull)))
           (setf (socket-option pull :maxmsgsize) 50)
           (is (= 50 (zmtp::effective-maxmsgsize pull)) "the smaller limit applies")
           (setf (socket-option pull :maxmsgsize) -1)
           (connect push ep)
           (send push (make-array 80 :element-type '(unsigned-byte 8)))
           (is (= 80 (length (recv pull))))
           ;; Too big: the connection is dropped instead of delivering it.
           (send push (make-array 200 :element-type '(unsigned-byte 8)))
           (signals zmtp:again (recv pull)))
      (context-term ctx))))

(test context-thread-name-prefix
  (let ((ctx (make-context :thread-name-prefix "orders")))
    (unwind-protect
         (let ((s (make-socket ctx :pull :linger 0)))
           (bind s "tcp://127.0.0.1:*")
           (is (find-if (lambda (th) (eql 0 (search "orders/" (sb-thread:thread-name th))))
                        (sb-thread:list-all-threads))))
      (context-term ctx))))

(test context-shutdown-wakes-calls-but-keeps-sockets-open
  (let* ((ctx (make-context))
         (pull (make-socket ctx :pull :linger 0))
         (result nil))
    (bind pull "inproc://shutdown")
    (let ((thread (sb-thread:make-thread
                   (lambda () (handler-case (recv pull) (zmtp:terminated () (setf result :terminated)))))))
      (sleep 0.1)
      (zmtp:context-shutdown ctx)
      (sb-thread:join-thread thread :default nil :timeout 2)
      (is (eq :terminated result) "a blocked RECV wakes with TERMINATED")
      (is (not (zmtp::socket-closed-p pull)) "the socket stays open")
      (signals zmtp:terminated (send pull "x"))
      (signals zmtp:terminated (make-socket ctx :push))
      (is (eq t (close pull)) "CLOSE still works")
      (zmtp:context-shutdown ctx)                    ; idempotent
      (context-term ctx :timeout 1000))))

(test make-socket-with-a-bad-option-does-not-use-up-a-slot
  (let ((ctx (make-context :max-sockets 1)))
    (unwind-protect
         (progn
           (signals zmtp:invalid-argument (make-socket ctx :pair :no-such-option 1))
           (is (typep (make-socket ctx :pair :linger 0) 'zmtp:socket)))
      (context-term ctx))))

;;; RECV-INTO

(test recv-into-fills-a-buffer-like-zmq-recv
  (let ((ctx (make-context)))
    (unwind-protect
         (let ((pull (make-socket ctx :pull :linger 0 :rcvtimeo 1000))
               (push (make-socket ctx :push :linger 0))
               (buf (make-array 8 :element-type '(unsigned-byte 8) :initial-element 0)))
           (bind pull "inproc://recv-into")
           (connect push "inproc://recv-into")
           ;; Fits: the frame's size, and the octets in place.
           (send push "abc")
           (multiple-value-bind (size more) (zmtp:recv-into pull buf)
             (is (= 3 size))
             (is (null more))
             (is (equalp #(97 98 99 0 0 0 0 0) buf)))
           ;; Too long: truncated, but the full size is reported.
           (send push "0123456789")
           (is (= 10 (zmtp:recv-into pull buf)))
           (is (equalp (map 'vector #'char-code "01234567") buf))
           ;; START and END, and multipart frames one at a time.
           (fill buf 0)
           (send-multipart push '("xy" "z"))
           (multiple-value-bind (size more) (zmtp:recv-into pull buf :start 2 :end 4)
             (is (= 2 size))
             (is (eq t more)))
           (multiple-value-bind (size more) (zmtp:recv-into pull buf :start 6)
             (is (= 1 size))
             (is (null more)))
           (is (equalp #(0 0 120 121 0 0 122 0) buf))
           ;; A reusable buffer with a fill pointer works too.
           (let ((adjustable (make-array 4 :element-type '(unsigned-byte 8) :fill-pointer 4)))
             (send push "hi")
             (is (= 2 (zmtp:recv-into pull adjustable))))
           (signals zmtp:again (zmtp:recv-into pull buf :dontwait t))
           (signals zmtp:invalid-argument (zmtp:recv-into pull (make-string 4)))
           (signals zmtp:invalid-argument (zmtp:recv-into pull buf :start 5 :end 3)))
      (context-term ctx))))
