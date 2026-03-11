### fw-worker.janet — Kernel mutator worker process
###
### Reads commands from stdin (length-prefixed JDN via pipe from master).
### Applies firewall mutations: ruleset apply, set/map operations.
### Writes responses to stdout (length-prefixed JDN back to master).
###
### This worker runs as root and holds the direct kernel interface.
### In V2, this will use C-FFI netlink bindings instead of shelling out.

(import ./nft)
(import ./tlv)

# --------------------------------------------------------------------------- #
# Pipe IPC helpers
# --------------------------------------------------------------------------- #

(defn respond [target opcode msg]
  (def encoded (tlv/encode-message target opcode msg))
  (ev/write stdout encoded))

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
    (respond tlv/WORKER_MANAGER tlv/OP_APPLY {:status "ERROR" :reason "missing :ruleset" :_corr (get msg :_corr)})
    (break))
  (def result
    (if test-mode
      (test-apply ruleset)
      (nft/apply-ruleset ruleset)))
  (if (result :err)
    (respond tlv/WORKER_MANAGER tlv/OP_APPLY {:status "ERROR" :reason (result :err) :_corr (get msg :_corr)})
    (respond tlv/WORKER_MANAGER tlv/OP_APPLY {:status "OK" :data {:applied true :hash (result :ok)}
                                              :_corr (get msg :_corr)})))

(defn handle-set-add [msg]
  (def table (or (get msg :table) "inet filter"))
  (def set-name (get msg :set))
  (def elements (get msg :elements))
  (def ttl (get msg :ttl))
  (def caller (or (get msg :caller) "unknown"))
  (def session (or (get msg :session) "unknown"))
  (if test-mode
    (do
      (each elem elements
        (respond tlv/WORKER_DB tlv/OP_ELEMENT_ADD {:set set-name :element elem :ttl ttl :caller caller :session session}))
      (respond tlv/WORKER_MANAGER tlv/OP_SET_ADD {:status "OK" :data {:added (length elements)} :_corr (get msg :_corr)}))
    (do
      (def result (nft/set-add table set-name elements ttl))
      (if (result :err)
        (respond tlv/WORKER_MANAGER tlv/OP_SET_ADD {:status "ERROR" :reason (result :err) :_corr (get msg :_corr)})
        (do
          (each elem elements
            (respond tlv/WORKER_DB tlv/OP_ELEMENT_ADD {:set set-name :element elem :ttl ttl :caller caller :session session}))
          (respond tlv/WORKER_MANAGER tlv/OP_SET_ADD {:status "OK" :data {:added (length elements)}
                                                      :_corr (get msg :_corr)}))))))

(defn handle-set-del [msg]
  (def table (or (get msg :table) "inet filter"))
  (def set-name (get msg :set))
  (def elements (get msg :elements))
  (def caller (or (get msg :caller) "unknown"))
  (def session (or (get msg :session) "unknown"))
  (if test-mode
    (do
      (each elem elements
        (respond tlv/WORKER_DB tlv/OP_ELEMENT_DEL {:set set-name :element elem :caller caller :session session}))
      (respond tlv/WORKER_MANAGER tlv/OP_SET_DEL {:status "OK" :data {:removed (length elements)} :_corr (get msg :_corr)}))
    (do
      (def result (nft/set-del table set-name elements))
      (if (result :err)
        (respond tlv/WORKER_MANAGER tlv/OP_SET_DEL {:status "ERROR" :reason (result :err) :_corr (get msg :_corr)})
        (do
          (each elem elements
            (respond tlv/WORKER_DB tlv/OP_ELEMENT_DEL {:set set-name :element elem :caller caller :session session}))
          (respond tlv/WORKER_MANAGER tlv/OP_SET_DEL {:status "OK" :data {:removed (length elements)}
                                                      :_corr (get msg :_corr)}))))))

(defn handle-set-flush [msg]
  (def table (or (get msg :table) "inet filter"))
  (def set-name (get msg :set))
  (def caller (or (get msg :caller) "unknown"))
  (def session (or (get msg :session) "unknown"))
  (if test-mode
    (do
      (respond tlv/WORKER_DB tlv/OP_SET_FLUSH {:set set-name :caller caller :session session})
      (respond tlv/WORKER_MANAGER tlv/OP_SET_FLUSH {:status "OK" :data {:flushed set-name} :_corr (get msg :_corr)}))
    (do
      (def result (nft/set-flush table set-name))
      (if (result :err)
        (respond tlv/WORKER_MANAGER tlv/OP_SET_FLUSH {:status "ERROR" :reason (result :err) :_corr (get msg :_corr)})
        (do
          (respond tlv/WORKER_DB tlv/OP_SET_FLUSH {:set set-name :caller caller :session session})
          (respond tlv/WORKER_MANAGER tlv/OP_SET_FLUSH {:status "OK" :data {:flushed set-name}
                                                        :_corr (get msg :_corr)}))))))

(defn handle-dump [msg]
  (if test-mode
    (respond tlv/WORKER_MANAGER tlv/OP_DUMP {:status "OK" :data {:ruleset "# test mode"} :_corr (get msg :_corr)})
    (do
      (def rs (nft/dump-ruleset))
      (respond tlv/WORKER_MANAGER tlv/OP_DUMP {:status "OK" :data {:ruleset rs} :_corr (get msg :_corr)}))))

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
    (def header (tlv/read-header stdin))
    (unless header (break))  # EOF = master died or shutdown
    (def msg (tlv/read-payload stdin header))
    (unless msg (break))

    (case (header :opcode)
      tlv/OP_APPLY     (handle-apply msg)
      tlv/OP_SET_ADD   (handle-set-add msg)
      tlv/OP_SET_DEL   (handle-set-del msg)
      tlv/OP_SET_FLUSH (handle-set-flush msg)
      tlv/OP_DUMP      (handle-dump msg)
      tlv/OP_SHUTDOWN  (do (eprintf "[fw-worker] shutdown") (break))
      (respond tlv/WORKER_MANAGER (header :opcode) {:status "ERROR" :reason (string "unknown opcode: " (header :opcode))
                                                    :_corr (get msg :_corr)})))

  (eprintf "[fw-worker] exiting"))
