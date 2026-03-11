### fw-worker.janet — Kernel mutator worker process
###
### Reads commands from stdin (length-prefixed JDN via pipe from master).
### Applies firewall mutations: ruleset apply, set/map operations.
### Writes responses to stdout (length-prefixed JDN back to master).
###
### This worker runs as root and holds the direct kernel interface.
### In V2, this will use C-FFI netlink bindings instead of shelling out.

(import ./nft)

# --------------------------------------------------------------------------- #
# Pipe IPC helpers (same format as supervisor.janet)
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
# Test mode: write to files instead of kernel
# --------------------------------------------------------------------------- #

(var test-mode false)
(var output-dir "./test-output")

(defn test-apply [ruleset]
  (def ts (os/time))
  (def filename (string output-dir "/ruleset-" ts ".nft"))
  (os/mkdir output-dir)
  (spit filename ruleset)
  {:ok (string "sha256:test-" ts) :file filename})

# --------------------------------------------------------------------------- #
# Command handlers
# --------------------------------------------------------------------------- #

(defn handle-apply [msg]
  (def ruleset (get msg :ruleset))
  (unless ruleset
    (respond {:status "ERROR" :reason "missing :ruleset" :_corr (get msg :_corr)})
    (break))
  (def result
    (if test-mode
      (test-apply ruleset)
      (nft/apply-ruleset ruleset)))
  (if (result :err)
    (respond {:status "ERROR" :reason (result :err) :_corr (get msg :_corr)})
    (respond {:status "OK" :data {:applied true :hash (result :ok)}
              :_corr (get msg :_corr)})))

(defn handle-set-add [msg]
  (def table (or (get msg :table) "inet filter"))
  (def set-name (get msg :set))
  (def elements (get msg :elements))
  (def ttl (get msg :ttl))
  (if test-mode
    (respond {:status "OK" :data {:added (length elements)} :_corr (get msg :_corr)})
    (do
      (def result (nft/set-add table set-name elements ttl))
      (if (result :err)
        (respond {:status "ERROR" :reason (result :err) :_corr (get msg :_corr)})
        (respond {:status "OK" :data {:added (length elements)}
                  :_corr (get msg :_corr)})))))

(defn handle-set-del [msg]
  (def table (or (get msg :table) "inet filter"))
  (def set-name (get msg :set))
  (def elements (get msg :elements))
  (if test-mode
    (respond {:status "OK" :data {:removed (length elements)} :_corr (get msg :_corr)})
    (do
      (def result (nft/set-del table set-name elements))
      (if (result :err)
        (respond {:status "ERROR" :reason (result :err) :_corr (get msg :_corr)})
        (respond {:status "OK" :data {:removed (length elements)}
                  :_corr (get msg :_corr)})))))

(defn handle-set-flush [msg]
  (def table (or (get msg :table) "inet filter"))
  (def set-name (get msg :set))
  (if test-mode
    (respond {:status "OK" :data {:flushed set-name} :_corr (get msg :_corr)})
    (do
      (def result (nft/set-flush table set-name))
      (if (result :err)
        (respond {:status "ERROR" :reason (result :err) :_corr (get msg :_corr)})
        (respond {:status "OK" :data {:flushed set-name}
                  :_corr (get msg :_corr)})))))

(defn handle-dump [msg]
  (if test-mode
    (respond {:status "OK" :data {:ruleset "# test mode"} :_corr (get msg :_corr)})
    (do
      (def rs (nft/dump-ruleset))
      (respond {:status "OK" :data {:ruleset rs} :_corr (get msg :_corr)}))))

# --------------------------------------------------------------------------- #
# Main loop
# --------------------------------------------------------------------------- #

(defn main [& args]
  # Parse args
  (each arg args
    (when (= arg "--test-mode") (set test-mode true))
    (when (string/has-prefix? "--output-dir=" arg)
      (set output-dir (string/slice arg 14))))

  (eprintf "[fw-worker] started (test-mode: %s)" (string test-mode))

  # Read commands from stdin forever
  (forever
    (def msg (pipe-recv stdin))
    (unless msg (break))  # EOF = master died or shutdown

    (def command (get msg :command))
    (case command
      "APPLY"     (handle-apply msg)
      "SET_ADD"   (handle-set-add msg)
      "SET_DEL"   (handle-set-del msg)
      "SET_FLUSH" (handle-set-flush msg)
      "DUMP"      (handle-dump msg)
      "SHUTDOWN"  (do (eprintf "[fw-worker] shutdown") (break))
      (respond {:status "ERROR" :reason (string "unknown: " command)
                :_corr (get msg :_corr)})))

  (eprintf "[fw-worker] exiting"))
