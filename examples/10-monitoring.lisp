;;;; examples/10-monitoring.lisp -- SOCKET-MONITOR: watching connections come and go
;;;;
;;;; ZeroMQ hides connections: you bind and connect, and messages flow.  When you
;;;; need to know what is happening underneath (for logging, health checks, or to
;;;; react to a peer leaving) attach a monitor.  SOCKET-MONITOR publishes the
;;;; socket's connection events on an inproc:// endpoint; connect a PAIR socket
;;;; there and read them with RECV-EVENT, which returns (values event value
;;;; endpoint).

(in-package #:zmtp-examples)

(defun monitoring ()
  (zmtp:with-context (ctx)
    (zmtp:with-socket (client ctx :dealer :reconnect-ivl 100 :linger 0)
      ;; Watch every event (the default); :events takes a list to filter them.
      (zmtp:socket-monitor client "inproc://client-events")
      (zmtp:with-socket (events ctx :pair :rcvtimeo 2000)
        (zmtp:connect events "inproc://client-events")
        (flet ((show-events-until (last)
                 (loop
                   (multiple-value-bind (event value endpoint) (zmtp:recv-event events)
                     (format t "~&  ~(~A~)~28T~A  (value ~D)~%" event endpoint value)
                     (when (eq event last) (return))))))
          ;; Pick a free port by binding and unbinding a throwaway socket, so the
          ;; first connect attempts find nobody listening.
          (let ((endpoint (zmtp:with-socket (probe ctx :router)
                            (zmtp:bind probe "tcp://127.0.0.1:*"))))
            (format t "~&connecting to ~A, where nothing listens yet:~%" endpoint)
            (zmtp:connect client endpoint)
            (show-events-until :connect-retried)   ; value: ms until the next try
            (format t "~&starting a server there:~%")
            (zmtp:with-socket (server ctx :router :linger 0)
              (zmtp:bind server endpoint)
              (show-events-until :handshake-succeeded)
              (format t "~&stopping the server:~%"))
            (show-events-until :disconnected)
            ;; Monitoring stops when the socket closes or with an endpoint of NIL.
            (zmtp:socket-monitor client nil)
            (show-events-until :monitor-stopped)
            t))))))
