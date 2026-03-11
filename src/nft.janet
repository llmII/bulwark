### nft.janet — nftables backend execution layer
###
### Handles running nft commands: apply rulesets, manage sets/maps,
### query state. All nftables interaction goes through this module.

# --------------------------------------------------------------------------- #
# nft command execution
# --------------------------------------------------------------------------- #

(defn nft-exec
  "Execute an nft command. Returns {:ok output} or {:err stderr exit-code}."
  [& args]
  (def cmd ["nft" ;args])
  (def proc (os/spawn cmd :px {:out :pipe :err :pipe}))
  (def out (ev/read (proc :out) :all))
  (def err (ev/read (proc :err) :all))
  (def exit (os/proc-wait proc))
  (if (= exit 0)
    {:ok (string (or out ""))}
    {:err (string (or err "")) :exit exit}))

(defn nft-exec-stdin
  "Execute nft -f - with ruleset piped via stdin.
   Returns {:ok output} or {:err stderr exit-code}."
  [ruleset &opt dry-run]
  (def args (if dry-run
              ["nft" "-c" "-f" "-"]
              ["nft" "-f" "-"]))
  (def proc (os/spawn args :px {:in :pipe :out :pipe :err :pipe}))
  (ev/write (proc :in) ruleset)
  (ev/close (proc :in))
  (def out (ev/read (proc :out) :all))
  (def err (ev/read (proc :err) :all))
  (def exit (os/proc-wait proc))
  (if (= exit 0)
    {:ok (string (or out ""))}
    {:err (string (or err "")) :exit exit}))

# --------------------------------------------------------------------------- #
# Ruleset application
# --------------------------------------------------------------------------- #

(defn apply-ruleset
  "Apply a complete ruleset blob via nft -f -.
   Returns {:ok hash} or {:err reason}."
  [ruleset]
  # Dry-run first
  (def dry (nft-exec-stdin ruleset true))
  (when (dry :err)
    (break {:err (string "dry-run failed: " (dry :err))}))
  # Apply for real
  (def result (nft-exec-stdin ruleset))
  (when (result :err)
    (break {:err (string "apply failed: " (result :err))}))
  # Compute hash
  (def hash (string "sha256:" (math/abs (hash ruleset))))
  {:ok hash})

(defn apply-incremental
  "Apply a batch of chain operations atomically.
   ops is an array of {:action :table :chain :rules} structs.
   Returns {:ok count} or {:err reason}."
  [ops]
  # Build a single nft script from all ops
  (def buf (buffer/new 4096))
  (each op ops
    (def action (get op :action))
    (def table (get op :table))
    (def chain (get op :chain))
    (def rules (get op :rules))
    (case action
      "add_chain"
      (do
        (buffer/push-string buf (string "add chain " table " " chain " {\n"))
        (when rules (buffer/push-string buf (string rules "\n")))
        (buffer/push-string buf "}\n"))

      "replace_chain"
      (do
        (buffer/push-string buf (string "flush chain " table " " chain "\n"))
        (when rules
          (each rule (if (string? rules) [rules] rules)
            (buffer/push-string buf
              (string "add rule " table " " chain " " rule "\n")))))

      "delete_chain"
      (buffer/push-string buf (string "delete chain " table " " chain "\n"))

      (break {:err (string "unknown action: " action)})))

  (def script (string buf))
  # Dry-run first
  (def dry (nft-exec-stdin script true))
  (when (dry :err)
    (break {:err (string "incremental dry-run failed: " (dry :err))}))
  # Apply
  (def result (nft-exec-stdin script))
  (when (result :err)
    (break {:err (string "incremental apply failed: " (result :err))}))
  {:ok (length ops)})

# --------------------------------------------------------------------------- #
# Set operations
# --------------------------------------------------------------------------- #

(defn format-elements
  "Format elements for nft add/delete element command."
  [elements &opt ttl]
  (def parts @[])
  (each el elements
    (if ttl
      (array/push parts (string el " timeout " ttl "s"))
      (array/push parts (string el))))
  (string/join parts ", "))

(defn set-add
  "Add elements to a named set. Optional TTL in seconds."
  [table set-name elements &opt ttl]
  # nft add element <table> <set> { elem1, elem2 timeout Xs }
  (def formatted (format-elements elements ttl))
  (nft-exec "add" "element" table set-name
            (string "{ " formatted " }")))

(defn set-del
  "Remove elements from a named set."
  [table set-name elements]
  (def formatted (format-elements elements))
  (nft-exec "delete" "element" table set-name
            (string "{ " formatted " }")))

(defn set-flush
  "Flush all elements from a named set."
  [table set-name]
  (nft-exec "flush" "set" table set-name))

(defn set-list
  "List elements in a named set. Returns parsed elements or error."
  [table set-name]
  (def result (nft-exec "list" "set" table set-name))
  (if (result :ok)
    {:ok (result :ok)}  # Raw nft output; could parse further
    result))

# --------------------------------------------------------------------------- #
# Map operations
# --------------------------------------------------------------------------- #

(defn format-map-entries
  "Format map entries for nft add/delete element command."
  [entries]
  (def parts @[])
  (each entry entries
    (def key-val (get entry :key))
    (def val-val (get entry :value))
    # Format key and value — handle structured keys/values
    (def key-str
      (if (dictionary? key-val)
        (string/join (map string (values key-val)) " . ")
        (string key-val)))
    (def val-str
      (if (dictionary? val-val)
        (string/join (map string (values val-val)) " . ")
        (string val-val)))
    (array/push parts (string key-str " : " val-str)))
  (string/join parts ", "))

(defn map-add
  "Add entries to a named map."
  [table map-name entries]
  (def formatted (format-map-entries entries))
  (nft-exec "add" "element" table map-name
            (string "{ " formatted " }")))

(defn map-del
  "Remove entries from a named map."
  [table map-name entries]
  # Only need keys for deletion
  (def parts @[])
  (each entry entries
    (def key-val (get entry :key))
    (def key-str
      (if (dictionary? key-val)
        (string/join (map string (values key-val)) " . ")
        (string key-val)))
    (array/push parts key-str))
  (def formatted (string/join parts ", "))
  (nft-exec "delete" "element" table map-name
            (string "{ " formatted " }")))

# --------------------------------------------------------------------------- #
# State management
# --------------------------------------------------------------------------- #

(defn dump-ruleset
  "Dump the current live ruleset. Returns string or nil on error."
  []
  (def result (nft-exec "list" "ruleset"))
  (when (result :ok) (result :ok)))

(defn ruleset-hash
  "Hash the current live ruleset."
  []
  (when-let [rs (dump-ruleset)]
    (string "sha256:" (math/abs (hash rs)))))

# --------------------------------------------------------------------------- #
# Conntrack / state kill
# --------------------------------------------------------------------------- #

(defn state-kill
  "Kill tracked connections matching criteria.
   Criteria is a struct with optional :src :dst :dport :sport :proto keys."
  [criteria]
  (def args @["conntrack" "-D"])
  (when-let [src (get criteria :src)]
    (array/push args "-s" (string src)))
  (when-let [dst (get criteria :dst)]
    (array/push args "-d" (string dst)))
  (when-let [dport (get criteria :dport)]
    (array/push args "--dport" (string dport)))
  (when-let [sport (get criteria :sport)]
    (array/push args "--sport" (string sport)))
  (when-let [proto (get criteria :proto)]
    (array/push args "-p" (string proto)))
  (def proc (os/spawn args :px {:out :pipe :err :pipe}))
  (def out (ev/read (proc :out) :all))
  (def err (ev/read (proc :err) :all))
  (def exit (os/proc-wait proc))
  (if (= exit 0)
    {:ok (string (or out ""))}
    {:err (string (or err ""))}))

# --------------------------------------------------------------------------- #
# Counter operations
# --------------------------------------------------------------------------- #

(defn counter-reset
  "Reset counters for a chain, or all chains."
  [&opt table chain]
  (if (and table chain)
    (nft-exec "reset" "counters" "chain" table chain)
    (nft-exec "reset" "counters")))

(defn query-counters
  "List all counters."
  []
  (nft-exec "list" "counters"))
