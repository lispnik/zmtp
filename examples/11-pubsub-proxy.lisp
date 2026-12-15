;;;; examples/11-pubsub-proxy.lisp -- an XSUB/XPUB forwarder you can steer
;;;;
;;;; Many publishers, many subscribers, and neither side should need to know the
;;;; other's addresses.  A forwarder sits in the middle:
;;;;
;;;;   PUB publishers --> XSUB [ proxy ] XPUB --> SUB subscribers
;;;;
;;;; XSUB and XPUB are PUB/SUB sockets that expose subscriptions as messages: the
;;;; XPUB receives each subscriber's subscriptions, the proxy passes them to the
;;;; XSUB, which sends them upstream, so publishers only send what someone wants.
;;;;
;;;; Two optional extras:
;;;; - :capture, a socket that receives a copy of every message (for logging);
;;;; - :control, a socket over which the proxy obeys "PAUSE", "RESUME",
;;;;   "TERMINATE" and "STATISTICS" (libzmq's zmq_proxy_steerable).

(in-package #:zmtp-examples)

(defun pubsub-proxy ()
  (zmtp:with-context (ctx)
    (let ((frontend (zmtp:make-socket ctx :xsub))
          (backend (zmtp:make-socket ctx :xpub))
          (capture (zmtp:make-socket ctx :push))
          (control (zmtp:make-socket ctx :rep)))
      (zmtp:bind frontend "inproc://publishers")
      (zmtp:bind backend "inproc://subscribers")
      (zmtp:bind capture "inproc://capture")
      (zmtp:bind control "inproc://control")
      (let ((proxy-thread (sb-thread:make-thread
                           (lambda () (zmtp:proxy frontend backend :capture capture
                                                                   :control control))
                           :name "proxy")))
        (zmtp:with-socket (publisher ctx :pub)
          (zmtp:with-socket (subscriber ctx :sub :rcvtimeo 2000)
            (zmtp:with-socket (log ctx :pull)
              (zmtp:with-socket (steer ctx :req)
                (zmtp:connect publisher "inproc://publishers")
                (zmtp:connect log "inproc://capture")
                (zmtp:connect steer "inproc://control")
                (zmtp:subscribe subscriber "news")
                (zmtp:connect subscriber "inproc://subscribers")
                ;; Wait until the subscription has made it through the proxy to
                ;; the publisher: publish until the subscriber hears something.
                (loop (zmtp:send publisher "news: warming up")
                      (when (zmtp:poll `((,subscriber :pollin)) :timeout 50) (return)))
                (zmtp:recv-string subscriber)
                (zmtp:send publisher "news: the proxy works")
                (zmtp:send publisher "sport: not subscribed, filtered out")
                (zmtp:send publisher "news: goodbye")
                (format t "~&subscriber: ~A~%" (zmtp:recv-string subscriber))
                (format t "~&subscriber: ~A~%" (zmtp:recv-string subscriber))
                ;; The capture socket saw every message crossing the proxy,
                ;; subscriptions included.
                (loop for m = (handler-case (zmtp:recv log :dontwait t)
                                (zmtp:again () nil))
                      while m
                      count t into n
                      finally (format t "~&capture saw ~D messages~%" n))
                ;; STATISTICS: eight 64-bit little-endian counters.
                (zmtp:send steer "STATISTICS")
                (let ((counts (mapcar (lambda (frame)
                                        (loop for i below 8 sum (ash (aref frame i) (* 8 i))))
                                      (zmtp:recv-multipart steer))))
                  (format t "~&statistics: frontend in ~D msgs/~D bytes, backend out ~D msgs/~D bytes~%"
                          (nth 0 counts) (nth 1 counts) (nth 6 counts) (nth 7 counts)))
                ;; TERMINATE makes PROXY return :TERMINATED.
                (zmtp:send steer "TERMINATE")
                (format t "~&proxy returned ~S~%" (sb-thread:join-thread proxy-thread))
                t))))))))
