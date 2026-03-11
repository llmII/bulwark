### protocol.janet — Length-prefixed JDN message protocol
###
### Messages are: 4-byte big-endian length prefix + JDN payload.
### Shared by both bulwarkd and bulwark.

(defn encode-message
  "Encode a Janet value as a length-prefixed JDN message (buffer)."
  [value]
  (def payload (string/format "%j" value))
  (def len (length payload))
  (def buf (buffer/new (+ 4 len)))
  # 4-byte big-endian length prefix
  (buffer/push-byte buf (band (brshift len 24) 0xFF))
  (buffer/push-byte buf (band (brshift len 16) 0xFF))
  (buffer/push-byte buf (band (brshift len 8) 0xFF))
  (buffer/push-byte buf (band len 0xFF))
  (buffer/push-string buf payload)
  buf)

(defn read-length-prefix
  "Read 4 bytes from stream, return message length as integer. Returns nil on EOF."
  [stream]
  (def header (ev/read stream 4))
  (when (or (nil? header) (< (length header) 4))
    (break nil))
  (bor
    (blshift (get header 0) 24)
    (blshift (get header 1) 16)
    (blshift (get header 2) 8)
    (get header 3)))

(defn read-message
  "Read one length-prefixed JDN message from stream. Returns parsed Janet value or nil on EOF."
  [stream]
  (def len (read-length-prefix stream))
  (when (nil? len) (break nil))
  (when (> len 10485760)  # 10 MB max message size
    (error (string "message too large: " len " bytes")))
  (def payload (ev/read stream len))
  (when (or (nil? payload) (< (length payload) len))
    (error "incomplete message"))
  (parse payload))

(defn send-message
  "Send a length-prefixed JDN message over a stream."
  [stream value]
  (net/write stream (encode-message value)))

(defn send-ok
  "Send an OK response."
  [stream &opt data]
  (send-message stream {:status "OK" :data (or data {})}))

(defn send-error
  "Send an ERROR response."
  [stream code reason]
  (send-message stream {:status "ERROR" :code code :reason reason}))
