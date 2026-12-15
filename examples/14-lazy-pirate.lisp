;;;; examples/14-lazy-pirate.lisp -- reliable request/reply: timeouts and retries
;;;;
;;;; A plain REQ socket waits forever if the server never answers, and it won't
;;;; let you send again until a reply arrives.  The "lazy pirate" pattern adds
;;;; reliability on the client side: wait a limited time, and if no reply comes,
;;;; send the request again, giving up after a few tries.
;;;;
;;;; Two REQ options make this easy:
;;;; - :req-relaxed lets the REQ send again without having received a reply;
;;;; - :req-correlate tags each request with an id and discards replies to older
;;;;   attempts, so a slow reply to try 1 can't be mistaken for the answer to try 2.
;;;;
;;;; (Without them, the classic recipe is to close the REQ and open a new one.)
;;;; :rcvtimeo makes RECV give up after that many milliseconds by signalling
;;;; ZMTP:AGAIN.

(in-package #:zmtp-examples)

(defun lazy-pirate (&key (timeout-ms 300) (retries 4))
  (zmtp:with-context (ctx)
    ;; The server is a ROUTER so it can ignore requests, to simulate one that is
    ;; overloaded or restarting.  A ROUTER sees the REQ's whole envelope:
    ;; (peer-id request-id "" body).  It replies by sending the envelope back.
    (zmtp:with-socket (server ctx :router)
      (let* ((endpoint (zmtp:bind server "tcp://127.0.0.1:*"))
             (thread
               (sb-thread:make-thread
                (lambda ()
                  (loop for n from 1
                        do (destructuring-bind (peer request-id empty body)
                               (zmtp:recv-multipart server)
                             (let ((text (sb-ext:octets-to-string body :external-format :utf-8)))
                               (cond ((< n 3)
                                      (format t "~&server: ignoring attempt ~D at ~S~%" n text))
                                     (t
                                      (format t "~&server: answering attempt ~D~%" n)
                                      (zmtp:send-multipart
                                       server (list peer request-id empty
                                                    (format nil "result for ~A" text)))
                                      (return)))))))
                :name "unreliable server")))
        (zmtp:with-socket (client ctx :req :req-relaxed t :req-correlate t
                                           :rcvtimeo timeout-ms :linger 0)
          (zmtp:connect client endpoint)
          (prog1
              (loop for attempt from 1 to retries
                    do (format t "~&client: attempt ~D~%" attempt)
                       (zmtp:send client "the question")
                       (handler-case
                           (let ((reply (zmtp:recv-string client)))
                             (format t "~&client: got ~S~%" reply)
                             (return reply))
                         (zmtp:again ()
                           (format t "~&client: no reply within ~D ms~%" timeout-ms)))
                    finally (format t "~&client: server seems to be down, giving up~%")
                            (return nil))
            (sb-thread:join-thread thread)))))))
