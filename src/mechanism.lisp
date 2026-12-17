;;;; mechanism.lisp -- ZMTP security mechanisms as pure state machines
;;;;
;;;; NULL (RFC 23), PLAIN (RFC 24) and CURVE (RFC 25/26), client and server roles.
;;;; A mechanism never touches the network: MECHANISM-START returns the
;;;; command bodies to send first, MECHANISM-PROCESS consumes one received
;;;; command body and returns (values commands-to-send done-p).  Failures are
;;;; signalled as HANDSHAKE-ERROR, optionally carrying an ERROR command to send.
;;;;
;;;; ZAP (RFC 27) is offered as an in-process hook: a function receiving the
;;;; request as a plist and returning (values status-code user-id metadata).

(in-package #:zmtp)

(defclass mechanism ()
  ((socket-type :initarg :socket-type :reader mechanism-socket-type)
   (routing-id :initarg :routing-id :initform nil)
   (zap-handler :initarg :zap-handler :initform nil)
   (zap-domain :initarg :zap-domain :initform "")
   (zap-enforce :initarg :zap-enforce :initform nil) ; :zap-enforce-domain
   (peer-address :initarg :peer-address :initform "")
   (metadata :initarg :metadata :initform nil
             :documentation "The :metadata option: extra (name . value) properties to send.")
   (peer-metadata :initform nil :accessor mechanism-peer-metadata)
   (user-id :initform nil :accessor mechanism-user-id)
   (zap-metadata :initform nil :accessor mechanism-zap-metadata)))

(defgeneric mechanism-name (m))
(defgeneric mechanism-as-server-p (m))
(defgeneric mechanism-start (m))
(defgeneric mechanism-process (m body))

(defgeneric mechanism-encode (m body more command)
  (:documentation "Transform an outgoing frame after the handshake.
Returns (values wire-body wire-more wire-command).")
  (:method ((m mechanism) body more command) (values body more command)))

(defgeneric mechanism-decode (m body more command)
  (:documentation "Transform an incoming frame after the handshake.
Returns (values body more command).")
  (:method ((m mechanism) body more command) (values body more command)))

(defun handshake-fail (fmt &rest args)
  (error 'handshake-error :message (apply #'format nil fmt args)))

(defun error-command (reason)
  "An ERROR command carrying REASON (a string or octets), truncated to 255 octets."
  (let* ((r (to-octets reason))
         (n (min 255 (length r))))
    (make-command "ERROR" (octets n) (subseq r 0 n))))

(defun local-metadata (m)
  (with-slots (socket-type routing-id metadata) m
    (append (list (cons "Socket-Type" (socket-type-name socket-type)))
            (when (or (member socket-type '(:req :dealer :router))
                      (and routing-id (plusp (length routing-id))))
              (list (cons "Identity" (or routing-id (make-octets 0)))))
            metadata)))

(defun accept-peer-metadata (m data &key (start 0))
  (let* ((props (decode-metadata data :start start))
         (type-name (metadata-get props "Socket-Type"))
         (type (and type-name (socket-type-from-name (octets-ascii type-name)))))
    (unless type
      (handshake-fail "Peer did not send a valid Socket-Type"))
    (unless (compatible-socket-types-p (mechanism-socket-type m) type)
      (handshake-fail "Incompatible socket types ~A and ~A"
                      (mechanism-socket-type m) type))
    (setf (mechanism-peer-metadata m) props)))

(defun check-error-command (body)
  "If BODY is an ERROR command, signal a handshake failure with its reason."
  (when (command-name-p body "ERROR")
    (multiple-value-bind (name data) (parse-command body)
      (declare (ignore name))
      (error 'handshake-error
             :auth t
             :message (format nil "Peer rejected handshake: ~A"
                              (if (plusp (length data))
                                  (octets-ascii data :start 1 :end (min (length data) (1+ (aref data 0))))
                                  ""))))))

(defun expect-command (body name)
  (check-error-command body)
  (unless (command-name-p body name)
    (handshake-fail "Expected ~A command, got ~S" name
                    (ignore-errors (nth-value 0 (parse-command body)))))
  (nth-value 1 (parse-command body)))

;;; ZMQ_PROTOCOL_ERROR_ZAP_INVALID_STATUS_CODE, the value libzmq's monitor gives
;;; :handshake-failed-protocol for a ZAP reply with a status other than 200/300/400/500.
(defconstant +protocol-error-zap-invalid-status-code+ #x20000004)

(define-condition zap-failure (handshake-error)
  ((value :initarg :value :initform 0 :reader zap-failure-value
          :documentation "The monitor event value: the ZAP status code (300, 400, 500)
for an authentication failure, else a ZMQ_PROTOCOL_ERROR_ZAP_* code."))
  (:documentation "A handshake failed because of the ZAP handler's answer."))

(defun handshake-error-value (c)
  "The value for the monitor event that reports the handshake failure C: the ZAP status
code (or ZAP protocol error code) for a ZAP failure, as in libzmq, else 0."
  (if (typep c 'zap-failure) (zap-failure-value c) 0))

(defun zap-status-code (status)
  "STATUS as one of the strings \"200\" \"300\" \"400\" \"500\", or NIL if it is anything
else.  Like libzmq, only those four are valid ZAP status codes."
  (let ((code (typecase status
                (integer (format nil "~D" status))
                (string status)
                ((vector (unsigned-byte 8))
                 (and (every (lambda (b) (< 31 b 127)) status) (octets-ascii (to-octets status))))
                (t nil))))
    (and code (find code '("200" "300" "400" "500") :test #'string=))))

(defun zap-user-id (user-id)
  "The ZAP handler's user id as a string (\"\" for none); invalid UTF-8 octets are replaced."
  (etypecase user-id
    (null "")
    (string user-id)
    ((vector (unsigned-byte 8)) (octets-to-string (to-octets user-id) :replace-invalid t))))

(defun zap-authenticate (m mechanism credentials)
  "Run the ZAP hook, if any.  On rejection signal ZAP-FAILURE (a HANDSHAKE-ERROR).
As in libzmq: 200 accepts; 300 (temporary failure) closes without an ERROR command;
400 and 500 send ERROR with the status code; any other status is a ZAP protocol error,
closing without ERROR.  A handler that signals an error, or whose user id is unusable,
counts as 500.
Without a hook the peer is accepted, unless :zap-enforce-domain is set (libzmq 4.3's
ZMQ_ZAP_ENFORCE_DOMAIN): then the handshake fails.  NULL only gets here when the socket
has a :zap-domain; PLAIN and CURVE always do, so enforcement applies to them even
without a domain, as in libzmq."
  (with-slots (zap-handler zap-domain peer-address routing-id zap-enforce) m
    (if (null zap-handler)
        (if zap-enforce
            ;; Not a HANDSHAKE-ERROR: like libzmq (EFAULT) this is reported as
            ;; :handshake-failed-no-detail, and no ERROR command is sent.
            (error 'zmtp-error :code :efault
                               :message (format nil "No ZAP handler for ~A peer (:zap-enforce-domain)" mechanism))
            (setf (mechanism-user-id m) ""))
        (multiple-value-bind (code user-id metadata)
            (handler-case
                (multiple-value-bind (status user-id metadata)
                    (funcall zap-handler
                             (list :domain zap-domain :address peer-address
                                   :routing-id (or routing-id (make-octets 0))
                                   :mechanism mechanism :credentials credentials))
                  (let ((code (zap-status-code status)))
                    (values code (if (equal code "200") (zap-user-id user-id) "") metadata)))
              (error (c)
                (debug-log "ZAP handler failed: ~A" c)
                (values "500" "" nil)))
          (cond ((null code)
                 (error 'zap-failure
                        :message (format nil "ZAP handler gave an invalid status code for ~A peer"
                                         mechanism)
                        :value +protocol-error-zap-invalid-status-code+))
                ((string= code "200")
                 (setf (mechanism-user-id m) user-id
                       (mechanism-zap-metadata m) metadata))
                (t
                 (error 'zap-failure
                        :message (format nil "ZAP rejected ~A peer: ~A" mechanism code)
                        :auth t
                        :value (parse-integer code)
                        ;; 300 is a temporary failure: disconnect without ERROR (RFC 27, libzmq).
                        :reply (and (string/= code "300") (error-command code)))))))))

;;; NULL

(defclass null-mechanism (mechanism)
  ((state :initform :expect-ready)))

(defmethod mechanism-name ((m null-mechanism)) "NULL")
(defmethod mechanism-as-server-p ((m null-mechanism)) nil)

(defmethod mechanism-start ((m null-mechanism))
  (list (make-command "READY" (encode-metadata (local-metadata m)))))

(defmethod mechanism-process ((m null-mechanism) body)
  (with-slots (state zap-handler zap-domain) m
    (unless (eq state :expect-ready)
      (handshake-fail "Unexpected command after NULL handshake"))
    (accept-peer-metadata m (expect-command body "READY"))
    ;; As in libzmq, NULL consults ZAP only for a socket with a ZAP domain.
    (when (plusp (length zap-domain))
      (zap-authenticate m "NULL" '()))
    (setf state :done)
    (values '() t)))

;;; PLAIN

(defclass plain-client (mechanism)
  ((username :initarg :username :initform "")
   (password :initarg :password :initform "")
   (state :initform :expect-welcome)))

(defclass plain-server (mechanism)
  ((state :initform :expect-hello)))

(defmethod mechanism-name ((m plain-client)) "PLAIN")
(defmethod mechanism-name ((m plain-server)) "PLAIN")
(defmethod mechanism-as-server-p ((m plain-client)) nil)
(defmethod mechanism-as-server-p ((m plain-server)) t)

(defmethod mechanism-start ((m plain-client))
  (with-slots (username password) m
    (let ((u (to-octets username)) (p (to-octets password)))
      (unless (and (<= (length u) 255) (<= (length p) 255))
        (error 'invalid-argument :message "PLAIN username/password longer than 255 octets"))
      (list (make-command "HELLO" (octets (length u)) u (octets (length p)) p)))))

(defmethod mechanism-process ((m plain-client) body)
  (with-slots (state) m
    (ecase state
      (:expect-welcome
       ;; As in libzmq (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_WELCOME).
       (unless (zerop (length (expect-command body "WELCOME")))
         (handshake-fail "Malformed WELCOME: PLAIN's WELCOME has no body"))
       (setf state :expect-ready)
       (values (list (make-command "INITIATE" (encode-metadata (local-metadata m)))) nil))
      (:expect-ready
       (accept-peer-metadata m (expect-command body "READY"))
       (setf state :done)
       (values '() t))
      (:done (handshake-fail "Unexpected command after PLAIN handshake")))))

(defmethod mechanism-start ((m plain-server)) '())

(defmethod mechanism-process ((m plain-server) body)
  (with-slots (state) m
    (ecase state
      (:expect-hello
       (let* ((data (expect-command body "HELLO"))
              (ulen (if (plusp (length data)) (aref data 0) (handshake-fail "Malformed HELLO")))
              (ppos (1+ ulen)))
         (unless (< ppos (length data))
           (handshake-fail "Malformed HELLO"))
         (let ((plen (aref data ppos)))
           (unless (= (length data) (+ ppos 1 plen))
             (handshake-fail "Malformed HELLO"))
           (zap-authenticate m "PLAIN" (list (sub-octets data 1 ppos)
                                             (sub-octets data (1+ ppos)))))
         (setf state :expect-initiate)
         (values (list (make-command "WELCOME")) nil)))
      (:expect-initiate
       (accept-peer-metadata m (expect-command body "INITIATE"))
       (setf state :done)
       (values (list (make-command "READY" (encode-metadata (local-metadata m)))) t))
      (:done (handshake-fail "Unexpected command after PLAIN handshake")))))

;;; CURVE

(defun nonce (prefix suffix)
  (concat-octets (ascii-octets prefix) suffix))

(defclass curve-mechanism (mechanism)
  ((public-key :initarg :public-key)
   (secret-key :initarg :secret-key)
   (cn-public :initform nil)
   (cn-secret :initform nil)
   (precom :initform nil)
   (send-nonce :initform 1)
   (peer-nonce :initform 0)
   (state :initform nil)))

(defmethod mechanism-name ((m curve-mechanism)) "CURVE")

(defun wipe (&rest arrays)
  "Zero each non-NIL octet vector in ARRAYS."
  (dolist (a arrays)
    (when a (fill a 0))))

(defgeneric mechanism-wipe (m)
  (:documentation "Zero and drop the secret key material M holds.  Call once the
connection is closed (the mechanism can no longer encode or decode); safe to call
more than once.  Never touches arrays the user passed as socket options.")
  (:method ((m mechanism)) nil))

(defmethod mechanism-wipe ((m curve-mechanism))
  (with-slots (secret-key cn-secret precom) m
    (wipe secret-key cn-secret precom)
    (setf secret-key nil cn-secret nil precom nil)))

(defun drop-transient-secret (m)
  "The handshake no longer needs our transient secret key: zero it."
  (with-slots (cn-secret) m
    (wipe cn-secret)
    (setf cn-secret nil)))

;;; A failed CURVE handshake leaves nothing secret behind.
(defmethod mechanism-start :around ((m curve-mechanism))
  (let ((ok nil))
    (unwind-protect (multiple-value-prog1 (call-next-method) (setf ok t))
      (unless ok (mechanism-wipe m)))))

(defmethod mechanism-process :around ((m curve-mechanism) body)
  (declare (ignore body))
  (let ((ok nil))
    (unwind-protect (multiple-value-prog1 (call-next-method) (setf ok t))
      (unless ok (mechanism-wipe m)))))

(defun next-short-nonce (m)
  (with-slots (send-nonce) m
    (when (>= send-nonce #xFFFFFFFFFFFFFFFF)
      (error 'protocol-error :message "CURVE nonce exhausted"))
    (prog1 (u64be-octets send-nonce)
      (incf send-nonce))))

(defun make-transient-keys (m)
  (with-slots (cn-public cn-secret) m
    (setf cn-secret (random-octets 32)
          cn-public (x25519-public cn-secret))))

(defclass curve-client (curve-mechanism)
  ((server-key :initarg :server-key)
   (hello-key :initform nil
              :documentation "box-beforenm(S, c'), for HELLO and WELCOME (one X25519).")
   (cn-server :initform nil)
   (cookie :initform nil)))

(defclass curve-server (curve-mechanism)
  ((state :initform :expect-hello)
   (cookie-key :initform nil)
   (cn-client :initform nil)))

(defmethod mechanism-as-server-p ((m curve-client)) nil)
(defmethod mechanism-as-server-p ((m curve-server)) t)

(defmethod mechanism-wipe :after ((m curve-client))
  (with-slots (hello-key) m
    (wipe hello-key)
    (setf hello-key nil)))

(defmethod mechanism-wipe :after ((m curve-server))
  (with-slots (cookie-key) m
    (wipe cookie-key)
    (setf cookie-key nil)))

(defmethod mechanism-start ((m curve-client))
  (with-slots (cn-public cn-secret server-key hello-key state) m
    (make-transient-keys m)
    (setf hello-key (box-beforenm server-key cn-secret))
    (let* ((short (next-short-nonce m))
           (hello-box (secretbox (make-octets 64) (nonce "CurveZMQHELLO---" short) hello-key)))
      (setf state :expect-welcome)
      (list (make-command "HELLO" (octets 1 0) (make-octets 72) cn-public short hello-box)))))

(defmethod mechanism-process ((m curve-client) body)
  (with-slots (state cn-secret cn-public cn-server cookie precom server-key hello-key
               public-key secret-key peer-nonce) m
    (ecase state
      (:expect-welcome
       (let ((data (expect-command body "WELCOME")))
         (unless (= (length data) 160)
           (handshake-fail "Malformed WELCOME (~D octets)" (length data)))
         (let ((plain (secretbox-open (sub-octets data 16) (nonce "WELCOME-" (sub-octets data 0 16))
                                      hello-key)))
           (wipe hello-key)
           (setf hello-key nil)
           (unless plain
             (handshake-fail "Cannot open WELCOME box (wrong server key?)"))
           (setf cn-server (sub-octets plain 0 32)
                 cookie (sub-octets plain 32 128)
                 precom (box-beforenm cn-server cn-secret))
           (drop-transient-secret m)
           (let* ((vouch-nonce (random-octets 16))
                  (vouch-box (prog1 (box (concat-octets cn-public server-key)
                                         (nonce "VOUCH---" vouch-nonce) cn-server secret-key)
                               ;; The vouch is the long-term secret key's last use.
                               (wipe secret-key)
                               (setf secret-key nil)))
                  (plaintext (concat-octets public-key vouch-nonce vouch-box
                                            (encode-metadata (local-metadata m))))
                  (short (next-short-nonce m))
                  (initiate-box (secretbox plaintext (nonce "CurveZMQINITIATE" short) precom)))
             (setf state :expect-ready)
             (values (list (make-command "INITIATE" cookie short initiate-box)) nil)))))
      (:expect-ready
       (let ((data (expect-command body "READY")))
         (unless (>= (length data) (+ 8 16))
           (handshake-fail "Malformed READY"))
         (let* ((short (sub-octets data 0 8))
                (plain (secretbox-open (sub-octets data 8) (nonce "CurveZMQREADY---" short) precom)))
           (unless plain
             (handshake-fail "Cannot open READY box"))
           (setf peer-nonce (u64be short 0))
           (accept-peer-metadata m plain)
           (setf state :done)
           (values '() t))))
      (:done (handshake-fail "Unexpected command after CURVE handshake")))))

(defmethod mechanism-start ((m curve-server))
  (setf (slot-value m 'state) :expect-hello)
  '())

(defmethod mechanism-process ((m curve-server) body)
  (with-slots (state public-key secret-key cn-public cn-secret cn-client cookie-key
               precom peer-nonce) m
    (ecase state
      (:expect-hello
       (let ((data (expect-command body "HELLO")))
         (unless (= (length data) 194)
           (handshake-fail "Malformed HELLO (~D octets)" (length data)))
         (unless (and (= (aref data 0) 1) (= (aref data 1) 0))
           (handshake-fail "Unsupported CURVE version ~D.~D" (aref data 0) (aref data 1)))
         (let* ((client-transient (sub-octets data 74 106))
                (short (sub-octets data 106 114))
                ;; HELLO's box and WELCOME's box share the key X25519(s, C').
                (key (box-beforenm client-transient secret-key)))
           (unwind-protect
                (let ((plain (secretbox-open (sub-octets data 114 194)
                                             (nonce "CurveZMQHELLO---" short) key)))
                  (unless (and plain (every #'zerop plain))
                    (handshake-fail "Cannot open HELLO box (client has wrong server key?)"))
                  (setf cn-client client-transient
                        peer-nonce (u64be short 0))
                  (make-transient-keys m)
                  (setf cookie-key (random-octets 32))
                  (let* ((cookie-nonce (random-octets 16))
                         (cookie-plain (concat-octets cn-client cn-secret))
                         (cookie-box (prog1 (secretbox cookie-plain (nonce "COOKIE--" cookie-nonce)
                                                       cookie-key)
                                       (wipe cookie-plain)))
                         (welcome-nonce (random-octets 16))
                         (welcome-box (secretbox (concat-octets cn-public cookie-nonce cookie-box)
                                                 (nonce "WELCOME-" welcome-nonce) key)))
                    ;; WELCOME is the long-term secret key's last use.
                    (wipe secret-key)
                    (setf secret-key nil)
                    (setf state :expect-initiate)
                    (values (list (make-command "WELCOME" welcome-nonce welcome-box)) nil)))
             (fill key 0)))))
      (:expect-initiate
       (let ((data (expect-command body "INITIATE")))
         (unless (>= (length data) (+ 96 8 16 128))
           (handshake-fail "Malformed INITIATE"))
         (let* ((cookie (secretbox-open (sub-octets data 16 96)
                                        (nonce "COOKIE--" (sub-octets data 0 16)) cookie-key))
                (valid (and cookie
                            (= (length cookie) 64)
                            (loop for i below 32
                                  always (and (= (aref cookie i) (aref cn-client i))
                                              (= (aref cookie (+ 32 i)) (aref cn-secret i)))))))
           (wipe cookie-key cookie)
           (setf cookie-key nil)
           (unless valid
             (handshake-fail "Invalid INITIATE cookie"))
           (setf precom (box-beforenm cn-client cn-secret))
           (let* ((short (sub-octets data 96 104))
                  (plain (secretbox-open (sub-octets data 104)
                                         (nonce "CurveZMQINITIATE" short) precom)))
             (unless (and plain (>= (length plain) 128))
               (handshake-fail "Cannot open INITIATE box"))
             (let* ((client-key (sub-octets plain 0 32))
                    (vouch (box-open (sub-octets plain 48 128)
                                     (nonce "VOUCH---" (sub-octets plain 32 48))
                                     client-key cn-secret)))
               (drop-transient-secret m)
               (unless (and vouch (octets= vouch (concat-octets cn-client public-key)))
                 (handshake-fail "Invalid INITIATE vouch"))
               (setf peer-nonce (u64be short 0))
               (zap-authenticate m "CURVE" (list client-key))
               (accept-peer-metadata m plain :start 128)
               (let* ((ready-short (next-short-nonce m))
                      (ready-box (secretbox (encode-metadata (local-metadata m))
                                            (nonce "CurveZMQREADY---" ready-short) precom)))
                 (setf state :done)
                 (values (list (make-command "READY" ready-short ready-box)) t)))))))
      (:done (handshake-fail "Unexpected command after CURVE handshake")))))

(defparameter +message-command-name+ (ascii-octets "MESSAGE"))
(defparameter +message-nonce-prefix-c+ (ascii-octets "CurveZMQMESSAGEC"))
(defparameter +message-nonce-prefix-s+ (ascii-octets "CurveZMQMESSAGES"))

(defun message-nonce (m decode short start)
  "The 24-octet MESSAGE nonce: our direction's prefix (the peer's when DECODE), then
the 8-octet short nonce at SHORT[START]."
  (let ((n (make-octets 24)))
    (replace n (if (eq (not decode) (typep m 'curve-server))
                   +message-nonce-prefix-s+
                   +message-nonce-prefix-c+))
    (replace n short :start1 16 :start2 start :end2 (+ start 8))))

(defmethod mechanism-encode ((m curve-mechanism) body more command)
  ;; Build the MESSAGE command in one vector: name, short nonce, tag, then the
  ;; flags octet and BODY, sealed in place.
  (let* ((short (next-short-nonce m))
         (n (length body))
         (wire (make-octets (+ 33 n))))
    (setf (aref wire 0) 7)
    (replace wire +message-command-name+ :start1 1)
    (replace wire short :start1 8)
    (setf (aref wire 32) (logior (if more 1 0) (if command 2 0)))
    (replace wire body :start1 33)
    (secretbox-into wire 32 (+ 33 n) (message-nonce m nil short 0) (slot-value m 'precom))
    (values wire nil nil)))

(defmethod mechanism-decode ((m curve-mechanism) body more command)
  (declare (ignore more command))
  (unless (and (command-name-p body "MESSAGE") (>= (length body) (+ 8 8 16 1)))
    (error 'protocol-error :message "Expected CURVE MESSAGE"))
  (with-slots (peer-nonce precom) m
    (let ((n (u64be body 8)))
      (unless (> n peer-nonce)
        (error 'protocol-error :message "CURVE nonce replay or reordering"))
      ;; Authenticate the ciphertext where it lies, then decrypt the body straight
      ;; into its own vector (the flags octet separately).
      (multiple-value-bind (plain flags-octet)
          (secretbox-open body (message-nonce m t body 8) precom :start 16 :skip 1)
        (unless plain
          (error 'protocol-error :message "CURVE MESSAGE failed authentication"))
        (setf peer-nonce n)
        (let ((flags (aref flags-octet 0)))
          (unless (zerop (logand flags #xFC))
            (error 'protocol-error :message "Reserved CURVE message flags set"))
          (values plain (logtest flags 1) (logtest flags 2)))))))

;;; Construction from socket options

(defun key-octets (key name)
  (cond ((null key) (error 'invalid-argument :message (format nil "CURVE option ~A not set" name)))
        ((and (stringp key) (= (length key) 40)) (z85-decode key))
        ;; A copy, so that MECHANISM-WIPE never zeroes the caller's array.
        ((= (length key) 32) (copy-seq (to-octets key)))
        (t (error 'invalid-argument :message (format nil "Bad CURVE key for ~A" name)))))

(defun mechanism-option-name (options)
  "The :mechanism option: which mechanism MAKE-MECHANISM would choose, as libzmq reports it."
  (cond ((or (funcall options :curve-server) (funcall options :curve-serverkey)) :curve)
        ((or (funcall options :plain-server) (funcall options :plain-username)) :plain)
        (t :null)))

(defun make-mechanism (options &key socket-type routing-id zap-handler peer-address)
  "OPTIONS is a function of one keyword returning the socket option value."
  (let ((common (list :socket-type socket-type :routing-id routing-id
                      :zap-handler zap-handler :peer-address (or peer-address "")
                      :zap-domain (or (funcall options :zap-domain) "")
                      :zap-enforce (and (funcall options :zap-enforce-domain) t)
                      :metadata (funcall options :metadata))))
    (cond ((funcall options :curve-server)
           (let ((secret (key-octets (funcall options :curve-secretkey) :curve-secretkey)))
             (apply #'make-instance 'curve-server
                    :secret-key secret :public-key (x25519-public secret) common)))
          ((funcall options :curve-serverkey)
           (let ((secret (key-octets (funcall options :curve-secretkey) :curve-secretkey)))
             (apply #'make-instance 'curve-client
                    :server-key (key-octets (funcall options :curve-serverkey) :curve-serverkey)
                    :secret-key secret
                    :public-key (if (funcall options :curve-publickey)
                                    (key-octets (funcall options :curve-publickey) :curve-publickey)
                                    (x25519-public secret))
                    common)))
          ((funcall options :plain-server)
           (apply #'make-instance 'plain-server common))
          ((funcall options :plain-username)
           (apply #'make-instance 'plain-client
                  :username (funcall options :plain-username)
                  :password (or (funcall options :plain-password) "")
                  common))
          (t (apply #'make-instance 'null-mechanism common)))))
