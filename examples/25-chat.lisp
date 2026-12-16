;;;; examples/25-chat.lisp -- a chat room: ROUTER in, PUB out
;;;;
;;;; A chat server needs to hear from everyone and talk to everyone:
;;;;
;;;;   client DEALER --lines-->  ROUTER [ server ] PUB  --"<nick>: text"--> client SUB
;;;;
;;;; - Each client sends its lines on a DEALER to the server's ROUTER, which sees
;;;;   who sent each one by its routing id.
;;;; - The nickname is not sent with every line.  The client puts it in its
;;;;   handshake with :metadata '(("X-Nick" . "alice")), and the server reads it
;;;;   with ZMTP:MESSAGE-PROPERTY on whatever it receives from that connection.
;;;; - :router-notify '(:connect :disconnect) makes the ROUTER deliver (id "") as a
;;;;   client arrives or leaves, so the server can announce "* alice joined" and
;;;;   "* alice left".  A leave arrives after everything the client sent.
;;;; - Everything said is re-published on a PUB socket that every client's SUB
;;;;   listens to.  A SUB receives nothing until the PUB has its subscription,
;;;;   which takes a moment after connecting.  So the server publishes a heartbeat
;;;;   ("!tick") a few times a second, and a client waits for one before it joins:
;;;;   that way it cannot miss its own arrival.
;;;;
;;;; Here three clients, in threads, follow a short script; bob leaves early.  Each
;;;; waits to see the previous line of the script before saying its own, so every
;;;; client's screen comes out in the same order.  A screen starts at its owner's
;;;; own arrival.
;;;;
;;;; To run the parts in separate processes, start the server in one REPL:
;;;;
;;;;   (zmtp:with-context (ctx)
;;;;     (zmtp:with-socket (in ctx :router :router-notify '(:connect :disconnect))
;;;;       (zmtp:with-socket (out ctx :pub)
;;;;         (zmtp:bind in "tcp://*:5555")
;;;;         (zmtp:bind out "tcp://*:5556")
;;;;         (zmtp-examples::chat-serve in out))))       ; runs until interrupted
;;;;
;;;; and in each other REPL make a DEALER (with the X-Nick metadata) connected to
;;;; port 5555 and a SUB subscribed to "" connected to port 5556: SEND lines on
;;;; the first, RECV-STRING them from the second.  CHAT-CLIENT below does just
;;;; that, with a script instead of a keyboard, so you can also call it there:
;;;;
;;;;   (zmtp:with-context (ctx)
;;;;     (zmtp-examples::chat-client ctx "dave" "tcp://localhost:5555"
;;;;                                 "tcp://localhost:5556"
;;;;                                 '(("dave" . :join) ("dave" . "hi all"))))

(in-package #:zmtp-examples)

(defun chat-serve (router pub)
  "Relay lines from ROUTER to PUB, announcing joins and leaves, until the
context is terminated."
  (let ((present (make-hash-table :test #'equalp))   ; routing id -> nick
        (next-tick 0))
    (handler-case
        (loop
          ;; Wake at least every 100 ms, for the heartbeat.
          (when (zmtp:poll `((,router :pollin)) :timeout 100)
            (destructuring-bind (id text) (zmtp:recv-multipart router)
              ;; The nick of whoever sent this, from its handshake metadata.
              (let ((nick (zmtp:message-property router "X-Nick")))
                (cond ((plusp (length text))
                       (zmtp:send pub (format nil "~A: ~A" nick
                                              (sb-ext:octets-to-string text :external-format :utf-8))))
                      ;; (id "") is a notification: a new id has just connected,
                      ;; a known one has gone (after everything it sent).
                      ((gethash id present)
                       (remhash id present)
                       (zmtp:send pub (format nil "* ~A left" nick)))
                      (t
                       (setf (gethash id present) nick)
                       (zmtp:send pub (format nil "* ~A joined" nick)))))))
          (when (>= (get-internal-real-time) next-tick)
            (setf next-tick (+ (get-internal-real-time) (floor internal-time-units-per-second 10)))
            (zmtp:send pub "!tick")))
      ((or zmtp:terminated zmtp:socket-closed) () nil))))

(defun chat-client (ctx nick router-endpoint pub-endpoint script)
  "Be NICK in the chat at the two endpoints, playing NICK's part of SCRIPT, a list
of (nick . :join), (nick . :leave) or (nick . text).  Returns the lines it heard
between joining and leaving."
  (let ((sub (zmtp:make-socket ctx :sub))
        (dealer nil)
        (heard '())                     ; every line, to know whose turn it is
        (screen '())                    ; what the user sees: lines since joining
        (deadline (+ (get-internal-real-time) (* 5 internal-time-units-per-second))))
    (labels ((hear ()
               ;; The next line from the server, or an error after 5 seconds.
               (let ((ms (floor (* 1000 (- deadline (get-internal-real-time)))
                                internal-time-units-per-second)))
                 (unless (and (plusp ms) (zmtp:poll `((,sub :pollin)) :timeout ms))
                   (error "~A timed out" nick)))
               (let ((line (zmtp:recv-string sub)))
                 (unless (string= line "!tick")
                   (push line heard)
                   (when dealer (push line screen)))
                 line))
             (wait-for (line)
               (loop until (member line heard :test #'string=) do (hear)))
             (broadcast (item)
               ;; What the server publishes for one item of the script.
               (destructuring-bind (who . what) item
                 (case what
                   (:join (format nil "* ~A joined" who))
                   (:leave (format nil "* ~A left" who))
                   (t (format nil "~A: ~A" who what))))))
      (unwind-protect
           (progn
             (zmtp:subscribe sub "")
             (zmtp:connect sub pub-endpoint)
             ;; Once a heartbeat arrives the subscription is in place.
             (loop until (string= (hear) "!tick"))
             (loop for item in script
                   for previous = nil then line
                   for line = (broadcast item)
                   do (when (string= (car item) nick)
                        ;; Our turn: wait until the line before ours has been said.
                        (when previous (wait-for previous))
                        (case (cdr item)
                          (:join (setf dealer (zmtp:make-socket ctx :dealer
                                                                :metadata `(("X-Nick" . ,nick))))
                           (zmtp:connect dealer router-endpoint))
                          (:leave (return))
                          (t (zmtp:send dealer (cdr item)))))
                   ;; Stay until the end of the conversation.
                   finally (wait-for line)))
        ;; Closing the DEALER is what makes the server announce our leaving.
        (when dealer (zmtp:close dealer :linger 0))
        (zmtp:close sub)))
    (reverse screen)))

(defun chat ()
  (let* ((ctx (zmtp:make-context))
         (router (zmtp:make-socket ctx :router :router-notify '(:connect :disconnect)))
         (pub (zmtp:make-socket ctx :pub))
         (router-endpoint (zmtp:bind router "tcp://127.0.0.1:*"))
         (pub-endpoint (zmtp:bind pub "tcp://127.0.0.1:*"))
         (server (sb-thread:make-thread (lambda () (chat-serve router pub)) :name "chat server"))
         (script '(("alice" . :join)
                   ("bob" . :join)
                   ("alice" . "hi bob!")
                   ("bob" . "hi alice, I can't stay long")
                   ("carol" . :join)
                   ("carol" . "hello everyone")
                   ("bob" . "hello and goodbye, carol")
                   ("bob" . :leave)
                   ("alice" . "that was quick")
                   ("carol" . "see you, alice")))
         (nicks '("alice" "bob" "carol"))
         (clients (loop for nick in nicks
                        collect (let ((nick nick))
                                  (sb-thread:make-thread
                                   (lambda ()
                                     (handler-case
                                         (chat-client ctx nick router-endpoint pub-endpoint script)
                                       (error (e) (list (format nil "FAILED: ~A" e)))))
                                   :name nick))))
         (screens (mapcar #'sb-thread:join-thread clients)))
    (loop for nick in nicks
          for screen in screens
          do (format t "~&~%~A's screen:~%~{  ~A~%~}" nick screen))
    ;; CONTEXT-TERM wakes the server with ZMTP:TERMINATED and closes its sockets.
    (zmtp:context-term ctx)
    (sb-thread:join-thread server)
    (notany (lambda (screen) (search "FAILED" (first screen))) screens)))
