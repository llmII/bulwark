### bulwarkd.janet — Bulwark daemon
###
### Minimal root daemon (or test-mode user daemon).
### Listens on Unix socket, accepts commands, manages firewall state.
### Phase 2: Full 20-command IPC protocol.

(import ./protocol)
(import ./nft)
(import ./store)

# --------------------------------------------------------------------------- #
# State
# --------------------------------------------------------------------------- #

(def state
  @{:test-mode false
    :output-dir nil
    :socket-path nil
    :server nil
    :clients @{}           # session-id -> {:type :session-id :resources :on_disconnect ...}
    :manifest @{}          # {:sets {name {:type :table}} :maps {name {:type :table}}}
    :acl @{}               # per-unit ACL config
    :snapshot nil           # in-memory ruleset blob (string)
    :snapshot-hash nil      # expected hash of live ruleset
    :rollback nil           # pre-change ruleset blob
    :log-level :error       # current log level
    :tentative-timer nil    # fiber for tentative timeout
    :next-session-id 0
    :subscribers @{}        # session-id -> set of event types
    :translation @{}        # mark/set name -> source file mapping
    :store-path nil         # path to persist store state
    :watchdog-fiber nil     # integrity watchdog fiber
    :watchdog-interval 60}) # seconds between watchdog checks

# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #

(def log-levels {:trace 0 :debug 1 :info 2 :warn 3 :error 4})

(defn log [level fmt & args]
  (when (>= (get log-levels level 0)
            (get log-levels (state :log-level) 0))
    (def msg (if (empty? args) fmt (string/format fmt ;args)))
    (eprintf "[bulwarkd %s] %s" (string level) msg)))

# --------------------------------------------------------------------------- #
# Event bus
# --------------------------------------------------------------------------- #

(defn emit-event
  "Send an event to all subscribers who subscribed to this event type."
  [event-type data]
  (log :debug "emitting event: %s" (string event-type))
  (each [sid info] (pairs (state :subscribers))
    (when (get info event-type)
      (when-let [stream (get-in state [:clients sid :stream])]
        (try
          (protocol/send-message stream
            {:status "EVENT" :type event-type :data data})
          ([err] (log :warn "failed to send event to %s: %s" sid (string err))))))))

# --------------------------------------------------------------------------- #
# Test mode helpers
# --------------------------------------------------------------------------- #

(defn test-mode-apply [_backend ruleset]
  (def dir (state :output-dir))
  (def ts (os/time))
  (def filename (string dir "/ruleset-" ts ".nft"))
  (os/mkdir dir)
  (spit filename ruleset)
  (log :info "test-mode: wrote ruleset to %s" filename)
  {:applied true :hash (string "sha256:test-" ts) :file filename})

(defn test-mode-journal [entry]
  (def dir (state :output-dir))
  (os/mkdir dir)
  (def path (string dir "/journal.jdn"))
  (def f (file/open path :a))
  (file/write f (string/format "%j\n" entry))
  (file/close f)
  (log :trace "test-mode: journaled"))

# --------------------------------------------------------------------------- #
# Session management
# --------------------------------------------------------------------------- #

(defn new-session-id []
  (def id (state :next-session-id))
  (put state :next-session-id (+ id 1))
  (string "session-" id))

(defn register-client [session-id info]
  (put-in state [:clients session-id] info)
  (log :debug "registered client: %s (type=%s)" session-id (get info :type)))

(defn flush-client-resources
  "Flush all sets/maps owned by a client. Used on disconnect."
  [session-id]
  (def client (get-in state [:clients session-id]))
  (when-let [resources (get client :resources)]
    (each res resources
      (when-let [res-info (or (get-in state [:manifest :sets (keyword res)])
                              (get-in state [:manifest :maps (keyword res)]))]
        (def table (get res-info :table "inet filter"))
        (if (state :test-mode)
          (test-mode-journal {:command "FLUSH_ON_DISCONNECT"
                              :resource res :client session-id})
          (do
            (def result (nft/set-flush table res))
            (if (result :err)
              (log :warn "failed to flush %s for %s: %s" res session-id (result :err))
              (log :info "flushed %s for disconnected client %s" res session-id))))))
    (emit-event :discover_disconnect {:session session-id :resources resources})))

(defn unregister-client [session-id]
  (def client (get-in state [:clients session-id]))
  (when client
    (def on-disconnect (get client :on_disconnect "keep"))
    (cond
      (= on-disconnect "flush")
      (do
        (log :info "flushing resources for disconnected client %s" session-id)
        (flush-client-resources session-id))

      (string/has-prefix? "keep_ttl" on-disconnect)
      (let [ttl-str (string/trim (string/slice on-disconnect 8))
            ttl (scan-number ttl-str)]
        (when ttl
          (log :info "keeping resources for %s, flush in %ds" session-id ttl)
          (ev/spawn
            (try
              (do (ev/sleep ttl)
                  (log :info "TTL expired for %s, flushing" session-id)
                  (flush-client-resources session-id))
              ([_] nil)))))

      # "keep" — do nothing
      (log :debug "keeping resources for disconnected client %s" session-id))
    # Remove subscriber entries
    (put-in state [:subscribers session-id] nil)
    (put-in state [:clients session-id] nil)
    (log :debug "unregistered client: %s" session-id)))

# --------------------------------------------------------------------------- #
# ACL enforcement
# --------------------------------------------------------------------------- #

(defn check-acl
  "Check if a UID is allowed to manage the claimed resources.
   Returns true if allowed, false otherwise."
  [msg _uid]
  # For app type, always allowed (app sends the ACL)
  (def client-type (get msg :type))
  (when (= client-type "app") (break true))
  # For discover type, check ACL
  (def unit (get msg :unit))
  (def identity-name (get msg :identity))
  (def acl (state :acl))
  (when (empty? acl) (break true))  # No ACL set yet — allow all
  (def path
    (if identity-name
      [:acl (keyword unit) :identities (keyword identity-name)]
      [:acl (keyword unit) (keyword (get msg :service "default"))]))
  (def entry (get-in acl path))
  (unless entry (break false))
  # Check UID matches
  # TODO: actual getpeerid() UID check when not in test mode
  true)

# --------------------------------------------------------------------------- #
# Manifest validation
# --------------------------------------------------------------------------- #

(defn validate-resource
  "Check if a set/map name is declared in the manifest.
   Returns {:ok table} or {:err reason}."
  [resource-name resource-type]
  (def manifest (state :manifest))
  (when (empty? manifest) (break {:ok "inet filter"}))  # No manifest yet
  (def key (keyword resource-name))
  (def info (get-in manifest [resource-type key]))
  (if info
    {:ok (or (get info :table) "inet filter")}
    {:err (string "unknown " (string resource-type) ": " resource-name)}))

# --------------------------------------------------------------------------- #
# Snapshot management
# --------------------------------------------------------------------------- #

(var snapshot-timer nil)
(var snapshot-pending false)

(defn update-snapshot
  "Dump and store the current live ruleset as the known-good snapshot."
  []
  (if (state :test-mode)
    (log :trace "test-mode: skip snapshot update")
    (do
      (def rs (nft/dump-ruleset))
      (when rs
        (put state :snapshot rs)
        (put state :snapshot-hash (string "sha256:" (math/abs (hash rs))))
        (log :trace "snapshot updated: %s" (state :snapshot-hash))))))

(defn schedule-snapshot
  "Schedule a snapshot update. Coalesces rapid-fire mutations."
  []
  (set snapshot-pending true)
  (unless snapshot-timer
    (set snapshot-timer
      (ev/spawn
        (try
          (do
            (ev/sleep 5)  # 5-second coalesce window
            (when snapshot-pending
              (update-snapshot)
              (set snapshot-pending false))
            (set snapshot-timer nil))
          ([_] (set snapshot-timer nil)))))))



# --------------------------------------------------------------------------- #
# Integrity watchdog
# --------------------------------------------------------------------------- #

(defn start-watchdog []
  (when (state :test-mode) (break))  # No watchdog in test mode
  (put state :watchdog-fiber
    (ev/spawn
      (try
        (forever
          (ev/sleep (state :watchdog-interval))
          (when-let [expected (state :snapshot-hash)]
            (def live-hash (nft/ruleset-hash))
            (when (and live-hash (not= live-hash expected))
              (log :error "INTEGRITY MISMATCH: expected %s, got %s"
                   expected live-hash)
              (emit-event :integrity_mismatch
                {:expected expected :actual live-hash}))))
        ([err] (log :debug "watchdog stopped: %s" (string err)))))))

# --------------------------------------------------------------------------- #
# Command handlers
# --------------------------------------------------------------------------- #

(defn handle-announce [stream msg session-id]
  (def client-type (get msg :type))
  (unless client-type
    (protocol/send-error stream "INVALID" "missing :type in ANNOUNCE")
    (break nil))
  # ACL check
  (unless (check-acl msg nil)
    (protocol/send-error stream "DENIED" "UID does not match ACL")
    (break nil))
  (def info @{:type client-type
              :session-id session-id
              :stream stream})  # Keep stream ref for events
  (each key [:unit :service :identity :sets :maps :on_disconnect]
    (when-let [v (get msg key)]
      (put info key v)))
  (register-client session-id info)
  (protocol/send-ok stream {:session session-id})
  session-id)

(defn handle-apply-ruleset [stream msg]
  (def backend (get msg :backend "nft"))
  (def ruleset (get msg :ruleset))
  (unless ruleset
    (protocol/send-error stream "INVALID" "missing :ruleset")
    (break nil))
  # Store manifest and ACL if provided
  (when-let [m (get msg :manifest)] (put state :manifest m))
  (when-let [a (get msg :acl)] (put state :acl a))
  (when-let [t (get msg :translation)] (put state :translation t))
  # Save rollback snapshot
  (put state :rollback (state :snapshot))
  (if (state :test-mode)
    (let [result (test-mode-apply backend ruleset)]
      (put state :snapshot ruleset)
      (put state :snapshot-hash (get result :hash))
      (protocol/send-ok stream result))
    (do
      (def result (nft/apply-ruleset ruleset))
      (if (result :err)
        (do
          (log :error "apply failed: %s" (result :err))
          (protocol/send-error stream "APPLY_FAILED" (result :err)))
        (do
          (put state :snapshot ruleset)
          (put state :snapshot-hash (result :ok))
          (log :info "ruleset applied, hash: %s" (result :ok))
          (protocol/send-ok stream {:applied true :hash (result :ok)}))))))

(defn do-rollback []
  "Apply the rollback snapshot. Returns true on success."
  (when-let [rb (state :rollback)]
    (if (state :test-mode)
      (do
        (put state :snapshot rb)
        (test-mode-journal {:command "ROLLBACK"})
        true)
      (let [result (nft/apply-ruleset rb)]
        (if (result :err)
          (do (log :error "rollback FAILED: %s" (result :err)) false)
          (do
            (put state :snapshot rb)
            (put state :snapshot-hash (result :ok))
            (emit-event :rollback_executed {:hash (result :ok)})
            true))))))

(defn handle-apply-tentative [stream msg]
  (def timeout (get msg :timeout 120))
  (log :info "tentative apply with timeout %d seconds" timeout)
  (handle-apply-ruleset stream msg)
  # Start rollback timer
  (when (state :tentative-timer)
    (ev/cancel (state :tentative-timer) "replaced"))
  (put state :tentative-timer
    (ev/spawn
      (try
        (do
          (ev/sleep timeout)
          (log :warn "tentative timeout expired, rolling back")
          (emit-event :tentative_expiring {:timeout timeout})
          (do-rollback)
          (put state :tentative-timer nil))
        ([err] (log :debug "tentative timer cancelled: %s" (string err)))))))

(defn handle-apply-incremental [stream msg]
  (def ops (get msg :ops))
  (unless ops
    (protocol/send-error stream "INVALID" "missing :ops")
    (break nil))
  (if (state :test-mode)
    (do
      (test-mode-journal {:command "APPLY_INCREMENTAL" :ops ops})
      (protocol/send-ok stream {:applied (length ops)}))
    (do
      (def result (nft/apply-incremental ops))
      (if (result :err)
        (protocol/send-error stream "APPLY_FAILED" (result :err))
        (do
          (schedule-snapshot)
          (protocol/send-ok stream {:applied (result :ok)}))))))

(defn handle-confirm [stream _msg]
  (if (state :tentative-timer)
    (do
      (ev/cancel (state :tentative-timer) "confirmed")
      (put state :tentative-timer nil)
      (put state :rollback nil)
      (log :info "tentative install confirmed")
      (protocol/send-ok stream {:confirmed true}))
    (protocol/send-error stream "NO_TENTATIVE" "no tentative install active")))

(defn handle-rollback [stream _msg]
  (if (state :rollback)
    (do
      (when (state :tentative-timer)
        (ev/cancel (state :tentative-timer) "manual rollback")
        (put state :tentative-timer nil))
      (if (do-rollback)
        (do
          (put state :rollback nil)
          (log :info "manual rollback applied")
          (protocol/send-ok stream {:rolled-back true}))
        (protocol/send-error stream "ROLLBACK_FAILED" "could not apply rollback snapshot")))
    (protocol/send-error stream "NO_ROLLBACK" "no rollback snapshot available")))

(defn handle-set-add [stream msg session-id]
  (def set-name (get msg :set))
  (def elements (get msg :elements))
  (def ttl (get msg :ttl))
  (def caller (or (get msg :caller)
                  (get-in state [:clients session-id :type])
                  session-id))
  (def origin (get msg :origin)) # New: origin tracking
  (unless (and set-name elements)
    (protocol/send-error stream "INVALID" "missing :set or :elements")
    (break nil))
  # Validate against manifest
  (def validation (validate-resource set-name :sets))
  (when (validation :err)
    (protocol/send-error stream "UNKNOWN_RESOURCE" (validation :err))
    (break nil))
  (def table (validation :ok))
  (if (state :test-mode)
    (do
      (test-mode-journal {:command "SET_ADD" :set set-name
                          :elements elements :ttl ttl :caller caller :origin origin})
      # Record in store (write-through: test mode always succeeds)
      (each elem elements
        (store/element-add set-name elem :caller caller :session session-id :ttl ttl :origin origin))
      (protocol/send-ok stream {:added (length elements)}))
    (do
      (def result (nft/set-add table set-name elements ttl))
      (if (result :err)
        (protocol/send-error stream "NFT_ERROR" (result :err))
        (do
          # Write-through: only record after kernel ACK
          (each elem elements
            (store/element-add set-name elem :caller caller :session session-id :ttl ttl :origin origin))
          (schedule-snapshot)
          (protocol/send-ok stream {:added (length elements)}))))))

(defn handle-set-del [stream msg session-id]
  (def set-name (get msg :set))
  (def elements (get msg :elements))
  (def caller (or (get msg :caller) session-id))
  (def origin (get msg :origin)) # New: origin tracking
  (unless (and set-name elements)
    (protocol/send-error stream "INVALID" "missing :set or :elements")
    (break nil))
  (def validation (validate-resource set-name :sets))
  (when (validation :err)
    (protocol/send-error stream "UNKNOWN_RESOURCE" (validation :err))
    (break nil))
  (def table (validation :ok))
  (if (state :test-mode)
    (do
      (test-mode-journal {:command "SET_DEL" :set set-name :elements elements :caller caller :origin origin})
      (each elem elements
        (store/element-del set-name elem :caller caller :session session-id :origin origin))
      (protocol/send-ok stream {:removed (length elements)}))
    (do
      (def result (nft/set-del table set-name elements))
      (if (result :err)
        (protocol/send-error stream "NFT_ERROR" (result :err))
        (do
          (each elem elements
            (store/element-del set-name elem :caller caller :session session-id :origin origin))
          (schedule-snapshot)
          (protocol/send-ok stream {:removed (length elements)}))))))

(defn handle-set-flush [stream msg session-id]
  (def set-name (get msg :set))
  (def caller (or (get msg :caller) session-id))
  (def origin (get msg :origin)) # New: origin tracking
  (unless set-name
    (protocol/send-error stream "INVALID" "missing :set")
    (break nil))
  (def validation (validate-resource set-name :sets))
  (when (validation :err)
    (protocol/send-error stream "UNKNOWN_RESOURCE" (validation :err))
    (break nil))
  (def table (validation :ok))
  (if (state :test-mode)
    (do
      (test-mode-journal {:command "SET_FLUSH" :set set-name :caller caller :origin origin})
      (store/set-flush set-name :caller caller :session session-id :origin origin)
      (protocol/send-ok stream {:flushed set-name}))
    (do
      (def result (nft/set-flush table set-name))
      (if (result :err)
        (protocol/send-error stream "NFT_ERROR" (result :err))
        (do
          (store/set-flush set-name :caller caller :session session-id :origin origin)
          (schedule-snapshot)
          (protocol/send-ok stream {:flushed set-name}))))))

(defn handle-set-list [stream msg]
  (def set-name (get msg :set))
  (unless set-name
    (protocol/send-error stream "INVALID" "missing :set")
    (break nil))
  (def validation (validate-resource set-name :sets))
  (when (validation :err)
    (protocol/send-error stream "UNKNOWN_RESOURCE" (validation :err))
    (break nil))
  (def table (validation :ok))
  (if (state :test-mode)
    (protocol/send-ok stream {:elements [] :note "test-mode"})
    (do
      (def result (nft/set-list table set-name))
      (if (result :err)
        (protocol/send-error stream "NFT_ERROR" (result :err))
        (protocol/send-ok stream {:raw (result :ok)})))))

(defn handle-map-add [stream msg]
  (def map-name (get msg :map))
  (def entries (get msg :entries))
  (unless (and map-name entries)
    (protocol/send-error stream "INVALID" "missing :map or :entries")
    (break nil))
  (def validation (validate-resource map-name :maps))
  (when (validation :err)
    (protocol/send-error stream "UNKNOWN_RESOURCE" (validation :err))
    (break nil))
  (def table (validation :ok))
  (if (state :test-mode)
    (do
      (test-mode-journal {:command "MAP_ADD" :map map-name :entries entries})
      (protocol/send-ok stream {:added (length entries)}))
    (do
      (def result (nft/map-add table map-name entries))
      (if (result :err)
        (protocol/send-error stream "NFT_ERROR" (result :err))
        (do
          (schedule-snapshot)
          (protocol/send-ok stream {:added (length entries)}))))))

(defn handle-map-del [stream msg]
  (def map-name (get msg :map))
  (def entries (get msg :entries))
  (unless (and map-name entries)
    (protocol/send-error stream "INVALID" "missing :map or :entries")
    (break nil))
  (def validation (validate-resource map-name :maps))
  (when (validation :err)
    (protocol/send-error stream "UNKNOWN_RESOURCE" (validation :err))
    (break nil))
  (def table (validation :ok))
  (if (state :test-mode)
    (do
      (test-mode-journal {:command "MAP_DEL" :map map-name :entries entries})
      (protocol/send-ok stream {:removed (length entries)}))
    (do
      (def result (nft/map-del table map-name entries))
      (if (result :err)
        (protocol/send-error stream "NFT_ERROR" (result :err))
        (do
          (schedule-snapshot)
          (protocol/send-ok stream {:removed (length entries)}))))))

(defn handle-state-kill [stream msg]
  (def criteria (get msg :criteria))
  (unless criteria
    (protocol/send-error stream "INVALID" "missing :criteria")
    (break nil))
  (if (state :test-mode)
    (do
      (test-mode-journal {:command "STATE_KILL" :criteria criteria})
      (protocol/send-ok stream {:killed true}))
    (do
      (def result (nft/state-kill criteria))
      (if (result :err)
        (protocol/send-error stream "NFT_ERROR" (result :err))
        (do
          (emit-event :state_killed criteria)
          (protocol/send-ok stream {:killed true :output (result :ok)}))))))

(defn handle-counter-reset [stream msg]
  (def table (get msg :table))
  (def chain (get msg :chain))
  (if (state :test-mode)
    (do
      (test-mode-journal {:command "COUNTER_RESET" :table table :chain chain})
      (protocol/send-ok stream {:reset true}))
    (do
      (def result (nft/counter-reset table chain))
      (if (result :err)
        (protocol/send-error stream "NFT_ERROR" (result :err))
        (protocol/send-ok stream {:reset true})))))

(defn handle-query-counters [stream _msg]
  (if (state :test-mode)
    (protocol/send-ok stream {:counters {} :note "test-mode"})
    (do
      (def result (nft/query-counters))
      (if (result :err)
        (protocol/send-error stream "NFT_ERROR" (result :err))
        (protocol/send-ok stream {:raw (result :ok)})))))

(defn handle-status [stream _msg]
  (protocol/send-ok stream
    {:test-mode (state :test-mode)
     :snapshot-hash (state :snapshot-hash)
     :tentative-active (not (nil? (state :tentative-timer)))
     :log-level (state :log-level)
     :client-count (length (state :clients))
     :watchdog-active (not (nil? (state :watchdog-fiber)))}))

(defn handle-log-level [stream msg]
  (def level (get msg :level))
  (if (get log-levels level)
    (do
      (put state :log-level level)
      (log :info "log level changed to %s" (string level))
      (protocol/send-ok stream {:level level}))
    (protocol/send-error stream "INVALID" (string "unknown level: " level))))

(defn handle-query-manifest [stream _msg]
  (protocol/send-ok stream (state :manifest)))

(defn handle-register-resources [stream msg session-id]
  (def resources (get msg :resources))
  (when resources
    (put-in state [:clients session-id :resources] resources)
    (log :info "client %s registered resources: %j" session-id resources))
  (protocol/send-ok stream {:registered (or resources [])}))

(defn handle-subscribe [stream msg session-id]
  (def events (get msg :events))
  (unless events
    (protocol/send-error stream "INVALID" "missing :events")
    (break nil))
  (def sub-set @{})
  (each ev events (put sub-set (keyword ev) true))
  (put-in state [:subscribers session-id] sub-set)
  (log :info "client %s subscribed to: %j" session-id events)
  (protocol/send-ok stream {:subscribed events}))

(defn handle-query [stream msg]
  (def query-type (get msg :query))
  (case query-type
    "element"
    (let [element (get msg :element)]
      (if element
        (let [matches (store/query-element element)]
          # Enrich with translation map for source file info
          (each match matches
            (when-let [trans (get-in state [:translation :sets (keyword (match :set))])]
              (put match :source-file (get trans :file))))
          (protocol/send-ok stream {:matches matches}))
        (protocol/send-error stream "INVALID" "missing :element")))

    "set"
    (let [set-name (get msg :set)]
      (if set-name
        (protocol/send-ok stream {:elements (store/query-set set-name)})
        (protocol/send-error stream "INVALID" "missing :set")))

    "audit"
    (let [results (store/query-audit
                    :set (get msg :set)
                    :element (get msg :element)
                    :caller (get msg :caller)
                    :limit (get msg :limit 100))]
      (protocol/send-ok stream {:entries results}))

    (protocol/send-error stream "INVALID"
      (string "unknown query type: " (or query-type "nil")))))

# --------------------------------------------------------------------------- #
# Command dispatch
# --------------------------------------------------------------------------- #

(def command-handlers
  {"ANNOUNCE" handle-announce
   "APPLY_RULESET" handle-apply-ruleset
   "APPLY_TENTATIVE" handle-apply-tentative
   "APPLY_INCREMENTAL" handle-apply-incremental
   "CONFIRM" handle-confirm
   "ROLLBACK" handle-rollback
   "SET_ADD" handle-set-add
   "SET_DEL" handle-set-del
   "SET_FLUSH" handle-set-flush
   "SET_LIST" handle-set-list
   "MAP_ADD" handle-map-add
   "MAP_DEL" handle-map-del
   "STATE_KILL" handle-state-kill
   "COUNTER_RESET" handle-counter-reset
   "QUERY_MANIFEST" handle-query-manifest
   "QUERY_COUNTERS" handle-query-counters
   "QUERY" handle-query
   "LOG_LEVEL" handle-log-level
   "REGISTER_RESOURCES" handle-register-resources
   "SUBSCRIBE" handle-subscribe
   "STATUS" handle-status})

# Commands that need session-id passed as third arg
(def session-commands
  {"ANNOUNCE" true "REGISTER_RESOURCES" true "SUBSCRIBE" true
   "SET_ADD" true "SET_DEL" true "SET_FLUSH" true})

# --------------------------------------------------------------------------- #
# Client connection handler
# --------------------------------------------------------------------------- #

(defn handle-client [stream]
  (var session-id nil)
  (defer (do
           (when session-id (unregister-client session-id))
           (net/close stream))
    (log :debug "new connection")
    # First message must be ANNOUNCE
    (def first-msg (protocol/read-message stream))
    (unless first-msg
      (log :debug "client disconnected before announce")
      (break))
    (def command (get first-msg :command))
    (unless (= command "ANNOUNCE")
      (protocol/send-error stream "PROTOCOL" "first message must be ANNOUNCE")
      (break))
    (set session-id (handle-announce stream first-msg (new-session-id)))
    (unless session-id (break))
    # Message loop
    (forever
      (def msg (protocol/read-message stream))
      (unless msg (break))  # EOF / disconnect
      (def cmd (get msg :command))
      (log :trace "command: %s from %s" (or cmd "nil") session-id)
      (if-let [handler (get command-handlers cmd)]
        (if (get session-commands cmd)
          (handler stream msg session-id)
          (handler stream msg))
        (protocol/send-error stream "UNKNOWN" (string "unknown command: " cmd))))))

# --------------------------------------------------------------------------- #
# CLI and main
# --------------------------------------------------------------------------- #

(defn parse-args [args]
  (def opts @{:test-mode false
              :output-dir "./test-output"
              :socket-path nil
              :watchdog-interval 60})
  (var i 0)
  (while (< i (length args))
    (def arg (get args i))
    (cond
      (= arg "--test-mode")
      (put opts :test-mode true)

      (= arg "--output-dir")
      (do (++ i) (put opts :output-dir (get args i)))

      (= arg "--socket")
      (do (++ i) (put opts :socket-path (get args i)))

      (= arg "--log-level")
      (do (++ i) (put opts :log-level (keyword (get args i))))

      (= arg "--watchdog-interval")
      (do (++ i) (put opts :watchdog-interval (scan-number (get args i))))

      (= arg "--help")
      (do
        (print "bulwarkd - Bulwark firewall daemon")
        (print "")
        (print "Usage: bulwarkd [options]")
        (print "")
        (print "Options:")
        (print "  --test-mode              Run in test mode (no root, no nft)")
        (print "  --output-dir DIR         Output directory for test mode (default: ./test-output)")
        (print "  --socket PATH            Unix socket path")
        (print "  --log-level LEVEL        Log level: trace, debug, info, warn, error")
        (print "  --watchdog-interval SECS Integrity check interval (default: 60)")
        (print "  --help                   Show this help")
        (os/exit 0)))
    (++ i))
  opts)

(defn resolve-socket-path [opts]
  (or (opts :socket-path)
      (if (opts :test-mode)
        (let [xdg (os/getenv "XDG_RUNTIME_DIR")]
          (if xdg
            (string xdg "/bulwark.sock")
            "./bulwark.sock"))
        "/run/bulwark/bulwark.sock")))

(defn main [& args]
  (def opts (parse-args (slice args 1)))

  (put state :test-mode (opts :test-mode))
  (put state :output-dir (opts :output-dir))
  (put state :watchdog-interval (opts :watchdog-interval))
  (when-let [ll (opts :log-level)]
    (put state :log-level ll))

  (def sock-path (resolve-socket-path opts))
  (put state :socket-path sock-path)

  (when (os/stat sock-path)
    (os/rm sock-path))

  (when (and (opts :test-mode) (opts :output-dir))
    (os/mkdir (opts :output-dir)))

  (log :info "starting bulwarkd%s on %s"
       (if (state :test-mode) " (test mode)" "")
       sock-path)

  (def server (net/listen :unix sock-path))
  (put state :server server)

  # Start integrity watchdog
  (start-watchdog)

  (log :info "listening for connections")

  # Accept loop
  (forever
    (def conn (net/accept server))
    (ev/spawn (handle-client conn))))
