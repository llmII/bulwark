### db-worker.janet — Store writer worker process
###
### Reads audit/tracking commands from stdin (pipe from master).
### Writes to the store (V1: in-memory + JDN persistence, V2: SQLite).
### Queries are handled inline — worker reads, processes, responds.
###
### This worker can run with reduced privileges since it doesn't
### touch the kernel. If OOM-killed, master respawns it and fw-worker
### keeps defending.

(import ./store)
(import ./tlv)

# --------------------------------------------------------------------------- #
# Pipe IPC
# --------------------------------------------------------------------------- #

(defn respond [target opcode data]
  (def encoded-msg (tlv/encode-message target opcode data))
  (file/write stdout encoded-msg)
  (file/flush stdout))

# --------------------------------------------------------------------------- #
# Periodic persistence
# --------------------------------------------------------------------------- #

(var test-mode false)
(var output-dir "/tmp")
(var store-path "/var/lib/bulwark/store.jdn")
(var save-pending false)

(defn schedule-save []
  (set save-pending true))

(defn save-loop []
  "Background fiber: saves store state every 30 seconds if dirty."
  (forever
    (ev/sleep 30)
    (when (and save-pending store-path)
      (store/save-state store-path)
      (set save-pending false)
      (eprintf "[db-worker] state saved to %s" store-path))))

# --------------------------------------------------------------------------- #
# Command handlers
# --------------------------------------------------------------------------- #

(defn handle-element-add [msg]
  (def set-name (get msg :set))
  (def element (get msg :element))
  (def caller (or (get msg :caller) "unknown"))
  (def session (or (get msg :session) "unknown"))
  (def ttl (get msg :ttl))
  (store/element-add set-name element :caller caller :session session :ttl ttl)
  (schedule-save)
  (respond tlv/WORKER_MANAGER tlv/OP_ELEMENT_ADD {:status "OK" :_corr (get msg :_corr)}))

(defn handle-element-del [msg]
  (def set-name (get msg :set))
  (def element (get msg :element))
  (def caller (or (get msg :caller) "unknown"))
  (def session (or (get msg :session) "unknown"))
  (store/element-del set-name element :caller caller :session session)
  (schedule-save)
  (respond tlv/WORKER_MANAGER tlv/OP_ELEMENT_DEL {:status "OK" :_corr (get msg :_corr)}))

(defn handle-set-flush [msg]
  (def set-name (get msg :set))
  (def caller (or (get msg :caller) "unknown"))
  (def session (or (get msg :session) "unknown"))
  (store/set-flush set-name :caller caller :session session)
  (schedule-save)
  (respond tlv/WORKER_MANAGER tlv/OP_SET_FLUSH {:status "OK" :_corr (get msg :_corr)}))

(defn handle-query [msg]
  (def query-type (get msg :query))
  (case query-type
    "element"
    (respond tlv/WORKER_MANAGER tlv/OP_QUERY {:status "OK"
                                              :data {:matches (store/query-element (get msg :element))}
                                              :_corr (get msg :_corr)})

    "set"
    (respond tlv/WORKER_MANAGER tlv/OP_QUERY {:status "OK"
                                              :data {:elements (store/query-set (get msg :set))}
                                              :_corr (get msg :_corr)})

    "audit"
    (respond tlv/WORKER_MANAGER tlv/OP_QUERY {:status "OK"
                                              :data {:entries (store/query-audit
                                                               :set (get msg :set)
                                                               :element (get msg :element)
                                                               :caller (get msg :caller)
                                                               :limit (or (get msg :limit) 100))}
                                              :_corr (get msg :_corr)})

    (respond tlv/WORKER_MANAGER tlv/OP_QUERY {:status "ERROR"
                                              :reason (string "unknown query: " query-type)
                                              :_corr (get msg :_corr)})))

(defn handle-get-restorable [msg]
  (respond tlv/WORKER_MANAGER tlv/OP_GET_RESTORABLE {:status "OK"
                                                     :data {:elements (store/get-restorable-elements)}
                                                     :_corr (get msg :_corr)}))

# --------------------------------------------------------------------------- #
# Main loop
# --------------------------------------------------------------------------- #

(defn main [& args]
  # Parse args
  (each arg args
    (when (= arg "--test-mode") (set test-mode true))
    (when (string/has-prefix? "--output-dir=" arg)
      (set output-dir (string/slice arg 13)))
    (when (string/has-prefix? "--store-path=" arg)
      (set store-path (string/slice arg 14))))

  (when store-path
    (store/load-state store-path)
    (eprintf "[db-worker] loaded state from %s" store-path))

  (eprintf "[db-worker] started")

  # Start periodic save fiber
  (ev/spawn (save-loop))

  # Read commands from stdin
  (forever
    (def header (tlv/read-header stdin true))
    (unless header (break))
    (def msg (tlv/read-payload stdin header true))
    (unless msg (break))

    (case (header :opcode)
      tlv/OP_ELEMENT_ADD (handle-element-add msg)
      tlv/OP_ELEMENT_DEL (handle-element-del msg)
      tlv/OP_SET_FLUSH (handle-set-flush msg)
      tlv/OP_QUERY (handle-query msg)
      tlv/OP_GET_RESTORABLE (handle-get-restorable msg)
      tlv/OP_SHUTDOWN (do (eprintf "[db-worker] shutdown") (break))
      (respond tlv/WORKER_MANAGER (header :opcode) {:status "ERROR" :reason (string "unknown opcode: " (header :opcode))
                                                    :_corr (get msg :_corr)})))

  (eprintf "[db-worker] exiting"))
