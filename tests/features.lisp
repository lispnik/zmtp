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
        (is (eq :connect-retried (first (first (events-until mon :connect-retried)))))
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
        (is (equal '(:connected :handshake-succeeded) (mapcar #'first events)))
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
      (let ((e (first (events-until mon :connect-retried))))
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
