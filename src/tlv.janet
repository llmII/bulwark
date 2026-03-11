### tlv.janet — Binary TLV protocol for internal daemon IPC
###
### Lightweight 64-bit header for zero-parse routing between
### master and workers. Network byte order.
###
### Header layout (8 bytes):
###   Bytes 0-1: Target worker ID (uint16, big-endian)
###   Bytes 2-3: Command opcode (uint16, big-endian)
###   Bytes 4-7: Payload length (uint32, big-endian)
###
### The master reads only the 8-byte header to route.
### It never loads the payload into its own address space.

# --------------------------------------------------------------------------- #
# Worker IDs
# --------------------------------------------------------------------------- #

(def WORKER_MANAGER 0x0000)   # supervisor/master process
(def WORKER_FW 0x0001)      # fw-worker: kernel mutations
(def WORKER_DB 0x0002)      # db-worker: store/audit writes
(def WORKER_BROADCAST 0xFFFF) # all workers

# --------------------------------------------------------------------------- #
# Command opcodes
# --------------------------------------------------------------------------- #

(def OP_APPLY         0x0001)
(def OP_SET_ADD       0x0010)
(def OP_SET_DEL       0x0011)
(def OP_SET_FLUSH     0x0012)
(def OP_SET_LIST      0x0013)
(def OP_MAP_ADD       0x0020)
(def OP_MAP_DEL       0x0021)
(def OP_ELEMENT_ADD   0x0030)  # db-worker: track element
(def OP_ELEMENT_DEL   0x0031)  # db-worker: untrack element
(def OP_QUERY         0x0040)
(def OP_DUMP          0x0050)
(def OP_GET_RESTORABLE 0x0051)
(def OP_STATE_KILL    0x0060)
(def OP_COUNTER_RESET 0x0061)
(def OP_QUERY_COUNTERS 0x0062)
(def OP_SHUTDOWN      0x00FF)

# Opcode → string name (for logging)
(def opcode-names
  {OP_APPLY "APPLY" OP_SET_ADD "SET_ADD" OP_SET_DEL "SET_DEL"
   OP_SET_FLUSH "SET_FLUSH" OP_SET_LIST "SET_LIST"
   OP_MAP_ADD "MAP_ADD" OP_MAP_DEL "MAP_DEL"
   OP_ELEMENT_ADD "ELEMENT_ADD" OP_ELEMENT_DEL "ELEMENT_DEL"
   OP_QUERY "QUERY" OP_DUMP "DUMP"
   OP_GET_RESTORABLE "GET_RESTORABLE"
   OP_STATE_KILL "STATE_KILL" OP_COUNTER_RESET "COUNTER_RESET"
   OP_QUERY_COUNTERS "QUERY_COUNTERS" OP_SHUTDOWN "SHUTDOWN"})

# --------------------------------------------------------------------------- #
# Encoding / Decoding
# --------------------------------------------------------------------------- #

(defn encode-header
  "Encode TLV header. Returns 8-byte buffer."
  [target opcode payload-len]
  (def buf (buffer/new 8))
  # Target worker (uint16 big-endian)
  (buffer/push-byte buf (band (brshift target 8) 0xFF))
  (buffer/push-byte buf (band target 0xFF))
  # Opcode (uint16 big-endian)
  (buffer/push-byte buf (band (brshift opcode 8) 0xFF))
  (buffer/push-byte buf (band opcode 0xFF))
  # Payload length (uint32 big-endian)
  (buffer/push-byte buf (band (brshift payload-len 24) 0xFF))
  (buffer/push-byte buf (band (brshift payload-len 16) 0xFF))
  (buffer/push-byte buf (band (brshift payload-len 8) 0xFF))
  (buffer/push-byte buf (band payload-len 0xFF))
  buf)

(defn decode-header
  "Decode TLV header from 8-byte buffer.
   Returns {:target :opcode :length} or nil."
  [buf]
  (when (< (length buf) 8) (break nil))
  (def target (bor (blshift (get buf 0) 8) (get buf 1)))
  (def opcode (bor (blshift (get buf 2) 8) (get buf 3)))
  (def plen (bor (blshift (get buf 4) 24)
                 (blshift (get buf 5) 16)
                 (blshift (get buf 6) 8)
                 (get buf 7)))
  {:target target :opcode opcode :length plen})

(defn encode-message
  "Encode a full TLV message: header + JDN payload."
  [target opcode msg]
  (def payload (string/format "%j" msg))
  (def header (encode-header target opcode (length payload)))
  (buffer/push-string header payload)
  header)

(defn read-header
  "Read TLV header from a stream/pipe. Returns decoded header or nil."
  [stream &opt is-file]
  (var buf nil)
  (if is-file
    (do
      (def b (file/read stream 8))
      (if (and b (= (length b) 8))
        (set buf b)))
    (do
      (def b (ev/read stream 8))
      (if (and b (= (length b) 8))
        (set buf b))))
  (when buf
    (decode-header buf)))

(defn read-payload
  "Read TLV payload from a stream given decoded header."
  [stream header &opt is-file]
  (if (> (header :length) 0)
    (let [payload (if is-file
                    (file/read stream (header :length))
                    (ev/read stream (header :length)))]
      (if payload (parse payload) nil))
    @{}))

# --------------------------------------------------------------------------- #
# Routing table: opcode → target worker
# --------------------------------------------------------------------------- #

(def default-routing
  "Default opcode → worker routing.
   Master uses this to decide where to send incoming commands."
  {OP_APPLY WORKER_FW
   OP_SET_ADD WORKER_FW
   OP_SET_DEL WORKER_FW
   OP_SET_FLUSH WORKER_FW
   OP_SET_LIST WORKER_FW
   OP_MAP_ADD WORKER_FW
   OP_MAP_DEL WORKER_FW
   OP_DUMP WORKER_FW
   OP_STATE_KILL WORKER_FW
   OP_COUNTER_RESET WORKER_FW
   OP_QUERY_COUNTERS WORKER_FW
   OP_ELEMENT_ADD WORKER_DB
   OP_ELEMENT_DEL WORKER_DB
   OP_QUERY WORKER_DB
   OP_GET_RESTORABLE WORKER_DB
   OP_SHUTDOWN WORKER_BROADCAST})

(defn route-opcode
  "Look up which worker handles a given opcode."
  [opcode &opt routing]
  (get (or routing default-routing) opcode))
