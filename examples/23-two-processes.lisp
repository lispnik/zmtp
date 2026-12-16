;;;; examples/23-two-processes.lisp -- a worker in another SBCL process, over ipc://
;;;;
;;;; The other examples keep every socket in one Lisp image, but ZeroMQ is for
;;;; talking between programs.  Here the parent starts a second SBCL as a worker
;;;; and the two talk over ipc://, a Unix-domain socket: a file in /tmp that both
;;;; processes open, much faster than TCP and never visible on the network.
;;;;
;;;;   parent PUSH --tasks-->   worker PULL
;;;;   parent PULL <--results-- worker PUSH
;;;;
;;;; The parent binds both endpoints; the worker connects to them.  A few points
;;;; that matter whenever you run peers as separate processes:
;;;;
;;;; - The child must be able to load zmtp.  It runs the same SBCL binary and core
;;;;   as the parent, and is told where Quicklisp (if any) and zmtp's sources are.
;;;; - The child takes a while to start and load, so it says "READY" first.  The
;;;;   parent waits for that with a timeout, and gives up (showing the child's
;;;;   error output) if the child dies or is too slow.  Never wait forever for
;;;;   another process.
;;;; - To finish, the parent sends "STOP"; the worker leaves its loop and exits,
;;;;   and the parent waits for it, killing it if it doesn't exit in time.

(in-package #:zmtp-examples)

(defparameter *tp-worker-code* "
(zmtp:with-context (ctx)
  (zmtp:with-socket (tasks ctx :pull :rcvtimeo 10000)    ; never wait forever
    (zmtp:with-socket (results ctx :push :linger 2000)
      (zmtp:connect tasks *tasks-endpoint*)
      (zmtp:connect results *results-endpoint*)
      (zmtp:send results \"READY\")
      (loop for task = (zmtp:recv-string tasks)
            until (string= task \"STOP\")
            do (let ((n (parse-integer task)))
                 (format t \"worker: squaring ~D~%\" n)
                 (zmtp:send results (format nil \"~D squared is ~D\" n (* n n))))))))
(format t \"worker: got STOP, exiting~%\")
"
  "What the worker process runs once zmtp is loaded.")

(defun tp-child-setup (out)
  "Write forms to OUT that let a fresh SBCL load zmtp the way this one did."
  (with-standard-io-syntax
    (let ((*print-readably* nil))
      (format out "(require \"asdf\")~%")
      ;; If this image uses Quicklisp, so does the child (for zmtp's dependencies).
      ;; QL may not exist when this file is compiled, hence FIND-SYMBOL.
      (when (find-package "QL")
        (format out "(load ~S)~%"
                (namestring
                 (merge-pathnames "setup.lisp"
                                  (symbol-value (find-symbol "*QUICKLISP-HOME*" "QL"))))))
      ;; Tell ASDF where zmtp itself lives.
      (format out "(push ~S asdf:*central-registry*)~%"
              (namestring (asdf:system-source-directory "zmtp")))
      (format out "(asdf:load-system \"zmtp\")~%"))))

(defun two-processes ()
  (let* ((base (format nil "/tmp/zmtp-two-processes-~36R"
                       (random (expt 2 40) (make-random-state t))))
         (tasks-path (concatenate 'string base "-tasks.ipc"))
         (results-path (concatenate 'string base "-results.ipc"))
         (script (concatenate 'string base "-worker.lisp"))
         (stdout (concatenate 'string base "-worker.out"))
         (stderr (concatenate 'string base "-worker.err"))
         (process nil))
    (flet ((show-child-output ()
             (dolist (file (list stdout stderr))
               (when (probe-file file)
                 (with-open-file (in file)
                   (loop for line = (read-line in nil)
                         while line
                         do (format t "~&  | ~A~%" line)))))))
      (unwind-protect
           (zmtp:with-context (ctx)
             (zmtp:with-socket (tasks ctx :push :sndtimeo 5000)
               (zmtp:with-socket (results ctx :pull :rcvtimeo 500)
                 (zmtp:bind tasks (concatenate 'string "ipc://" tasks-path))
                 (zmtp:bind results (concatenate 'string "ipc://" results-path))
                 ;; The worker's program: setup, the endpoints, then its loop.
                 (with-open-file (out script :direction :output :if-exists :supersede)
                   (tp-child-setup out)
                   (format out "(defvar *tasks-endpoint* ~S)~%(defvar *results-endpoint* ~S)~%"
                           (concatenate 'string "ipc://" tasks-path)
                           (concatenate 'string "ipc://" results-path))
                   (write-string *tp-worker-code* out))
                 ;; Same runtime and core as us.  Output goes to files, which can't
                 ;; fill up and block the child the way an unread pipe can.
                 (setf process
                       (sb-ext:run-program
                        sb-ext:*runtime-pathname*
                        (list "--core" (namestring sb-ext:*core-pathname*)
                              "--noinform" "--non-interactive" "--load" script)
                        :wait nil
                        :output stdout :if-output-exists :supersede
                        :error stderr :if-error-exists :supersede))
                 (format t "~&parent: started worker process ~D~%"
                         (sb-ext:process-pid process))
                 ;; Wait for READY, half a second at a time, checking that the child
                 ;; is still alive in between.  Starting SBCL and loading zmtp takes
                 ;; a second or two, longer on a busy machine; give up after 60 s.
                 (loop with deadline = (+ (get-internal-real-time)
                                          (* 60 internal-time-units-per-second))
                       do (handler-case
                              (when (string= (zmtp:recv-string results) "READY")
                                (return))
                            (zmtp:again ()))
                          (unless (sb-ext:process-alive-p process)
                            (format t "~&parent: the worker exited before it was ready:~%")
                            (show-child-output)
                            (error "worker failed to start"))
                          (when (> (get-internal-real-time) deadline)
                            (format t "~&parent: the worker is not ready after 60 s:~%")
                            (show-child-output)
                            (error "worker timed out")))
                 (format t "~&parent: worker is ready~%")
                 ;; The real work: tasks out, results back.
                 (dolist (n '(3 7 12))
                   (zmtp:send tasks (princ-to-string n)))
                 (setf (zmtp:socket-option results :rcvtimeo) 5000)
                 (dotimes (i 3)
                   (format t "~&parent: got ~S~%" (zmtp:recv-string results)))
                 ;; Ask the worker to stop and wait for it to exit.
                 (zmtp:send tasks "STOP")
                 (loop repeat 100
                       while (sb-ext:process-alive-p process)
                       do (sleep 0.05))
                 (format t "~&parent: worker exited with code ~A; its output:~%"
                         (sb-ext:process-exit-code process))
                 (show-child-output)
                 (eql 0 (sb-ext:process-exit-code process)))))
        ;; Clean up whatever happened: the child, then the files.
        (when process
          (when (sb-ext:process-alive-p process)
            (sb-ext:process-kill process 9))
          (sb-ext:process-wait process)
          (sb-ext:process-close process))
        (dolist (file (list tasks-path results-path script stdout stderr))
          (when (probe-file file)
            (delete-file file)))))))
