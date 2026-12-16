;;;; package.lisp

(defpackage #:zmtp
  (:use #:common-lisp)
  (:shadow #:close)
  (:export
   ;; context
   #:context #:make-context #:context-term #:with-context #:*zap-handler*
   #:context-zap-handler #:context-option #:context-shutdown
   ;; sockets
   #:socket #:make-socket #:close #:with-socket #:socket-type
   #:bind #:connect #:unbind #:disconnect
   #:socket-option #:subscribe #:unsubscribe
   #:send #:recv #:recv-into #:recv-string #:send-multipart #:recv-multipart
   #:message-metadata #:message-property #:has #:capabilities
   #:poll #:proxy
   #:socket-monitor #:recv-event
   ;; curve / z85
   #:z85-encode #:z85-decode #:curve-keypair #:curve-public
   ;; conditions
   #:zmtp-error #:zmtp-error-code
   #:again #:fsm-error #:terminated #:not-supported #:host-unreachable
   #:invalid-argument #:address-in-use #:too-many-sockets #:protocol-error #:handshake-error
   #:socket-closed
   ;; low level (exported for tests and advanced use)
   #:*debug*))
