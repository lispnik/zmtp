;;;; examples/package.lisp -- the package every example lives in
;;;;
;;;; Each example is one file defining one function, named after the file.  Load
;;;; the system and call any of them from the REPL:
;;;;
;;;;   (asdf:load-system "zmtp/examples")
;;;;   (zmtp-examples:hello-world)
;;;;   (zmtp-examples:run-all)          ; every example, in order
;;;;
;;;; The examples use only zmtp's exported API, always with the ZMTP: prefix, so you
;;;; can tell at a glance what comes from the library.  Everything else is portable
;;;; Common Lisp: bordeaux-threads (BT2:) for threads, babel for turning octets
;;;; into text, UIOP for child processes and, in the event-loop example, CFFI for
;;;; a few OS calls.  They run on SBCL, Clozure CL and ECL.

(defpackage #:zmtp-examples
  (:use #:cl)
  (:export #:hello-world #:pub-sub #:pipeline #:router-dealer #:broker #:polling
           #:pair-signaling #:curve-security #:plain-and-zap #:monitoring
           #:pubsub-proxy #:last-value-cache #:stream-http #:lazy-pirate
           #:event-loop #:metadata-and-notifications #:reusable-buffer
           #:paranoid-pirate #:clone-state #:back-pressure #:graceful-shutdown
           #:python-interop #:two-processes #:http-gateway #:chat #:run-all))

(in-package #:zmtp-examples)

(defun run-all ()
  "Run every example in order.  Returns T if all of them finished."
  (dolist (example '(hello-world pub-sub pipeline router-dealer broker polling
                     pair-signaling curve-security plain-and-zap monitoring
                     pubsub-proxy last-value-cache stream-http lazy-pirate
                     event-loop metadata-and-notifications reusable-buffer
                     paranoid-pirate clone-state back-pressure graceful-shutdown
                     python-interop two-processes http-gateway chat)
                   t)
    (format t "~&~%=== ~(~A~) ===~%" example)
    (funcall example)))
