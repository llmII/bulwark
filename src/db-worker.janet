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

# --------------------------------------------------------------------------- #
# Pipe IPC (same format as supervisor.janet / fw-worker.janet)
# --------------------------------------------------------------------------- #

(defn pipe-send [pipe msg]
  (def payload (string/format "%j" msg))
  (def len (length payload))
  (def header (buffer/new 4))
  (buffer/push-byte header (band (brshift len 24) 0xFF))
  (buffer/push-byte header (band (brshift len 16) 0xFF))
  (buffer/push-byte header (band (brshift len 8) 0xFF))
  (buffer/push-byte header (band len 0xFF))
  (ev/write pipe header)
  (ev/write pipe payload))

(defn pipe-recv [pipe]
  (def header (ev/read pipe 4))
  (when (or (nil? header) (< (length header) 4)) (break nil))
  (def len (bor (blshift (get header 0) 24)
                (blshift (get header 1) 16)
                (blshift (get header 2) 8)
                (get header 3)))
  (when (or (<= len 0) (> len 4194304)) (break nil))
  (def payload (ev/read pipe len))
  (when (or (nil? payload) (< (length payload) len)) (break nil))
  (parse payload))

(defn respond [msg]
  (pipe-send stdout msg))

# --------------------------------------------------------------------------- #
# Periodic persistence
# --------------------------------------------------------------------------- #

(var store-path nil)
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
  (respond {:status "OK" :_corr (get msg :_corr)}))

(defn handle-element-del [msg]
  (def set-name (get msg :set))
  (def element (get msg :element))
  (def caller (or (get msg :caller) "unknown"))
  (def session (or (get msg :session) "unknown"))
  (store/element-del set-name element :caller caller :session session)
  (schedule-save)
  (respond {:status "OK" :_corr (get msg :_corr)}))

(defn handle-set-flush [msg]
  (def set-name (get msg :set))
  (def caller (or (get msg :caller) "unknown"))
  (def session (or (get msg :session) "unknown"))
  (store/set-flush set-name :caller caller :session session)
  (schedule-save)
  (respond {:status "OK" :_corr (get msg :_corr)}))

(defn handle-query [msg]
  (def query-type (get msg :query))
  (case query-type
    "element"
    (respond {:status "OK"
              :data {:matches (store/query-element (get msg :element))}
              :_corr (get msg :_corr)})

    "set"
    (respond {:status "OK"
              :data {:elements (store/query-set (get msg :set))}
              :_corr (get msg :_corr)})

    "audit"
    (respond {:status "OK"
              :data {:entries (store/query-audit
                               :set (get msg :set)
                               :element (get msg :element)
                               :caller (get msg :caller)
                               :limit (or (get msg :limit) 100))}
              :_corr (get msg :_corr)})

    (respond {:status "ERROR"
              :reason (string "unknown query: " query-type)
              :_corr (get msg :_corr)})))

(defn handle-get-restorable [msg]
  (respond {:status "OK"
            :data {:elements (store/get-restorable-elements)}
            :_corr (get msg :_corr)}))

# --------------------------------------------------------------------------- #
# Main loop
# --------------------------------------------------------------------------- #

(defn main [& args]
  # Parse args
  (each arg args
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
    (def msg (pipe-recv stdin))
    (unless msg (break))

    (def command (get msg :command))
    (case command
      "ELEMENT_ADD"     (handle-element-add msg)
      "ELEMENT_DEL"     (handle-element-del msg)
      "SET_FLUSH"       (handle-set-flush msg)
      "QUERY"           (handle-query msg)
      "GET_RESTORABLE"  (handle-get-restorable msg)
      "SHUTDOWN"
      (do
        (when store-path (store/save-state store-path))
        (eprintf "[db-worker] shutdown (state saved)")
        (break))
      (respond {:status "ERROR" :reason (string "unknown: " command)
                :_corr (get msg :_corr)})))

  (eprintf "[db-worker] exiting"))
