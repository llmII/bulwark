### store.janet — Bulwark storage abstraction
###
### Provides an audit trail and element tracking layer.
### V1: in-memory with optional JDN persistence
### V2: SQLite backend (future)
###
### Key design: event-sourced write-through. Only kernel-ACK'd
### operations get recorded. The store records reality, not intent.

# --------------------------------------------------------------------------- #
# Audit log — append-only record of all mutations
# --------------------------------------------------------------------------- #

(def audit-log @[])

(defn audit-append
  "Record an auditable event. Timestamp auto-added."
  [entry]
  (def record (merge @{:timestamp (os/time)} entry))
  (array/push audit-log record)
  record)

# --------------------------------------------------------------------------- #
# Active elements — track who added what to which set
# --------------------------------------------------------------------------- #

(def active-elements
  @{})  # set-name -> {element -> {:caller :session :added-at :ttl}}

(defn element-add
  "Record that an element was added to a set."
  [set-name element &keys {:caller caller :session session :ttl ttl}]
  (unless (get active-elements set-name)
    (put active-elements set-name @{}))
  (def info @{:caller (or caller "unknown")
              :session (or session "unknown")
              :added-at (os/time)})
  (when ttl (put info :ttl ttl)
    (put info :expires-at (+ (os/time) ttl)))
  (put-in active-elements [set-name element] info)
  # Audit
  (audit-append {:action "ADD" :set set-name :element element
                 :caller (or caller "unknown")
                 :session (or session "unknown")
                 :ttl ttl}))

(defn element-del
  "Record that an element was removed from a set."
  [set-name element &keys {:caller caller :session session}]
  (when-let [set-data (get active-elements set-name)]
    (put set-data element nil))
  (audit-append {:action "DEL" :set set-name :element element
                 :caller (or caller "unknown")
                 :session (or session "unknown")}))

(defn set-flush
  "Record that a set was flushed."
  [set-name &keys {:caller caller :session session}]
  (put active-elements set-name @{})
  (audit-append {:action "FLUSH" :set set-name
                 :caller (or caller "unknown")
                 :session (or session "unknown")}))

# --------------------------------------------------------------------------- #
# Query functions — used by `bulwark query`
# --------------------------------------------------------------------------- #

(defn query-element
  "Look up an element across all sets. Returns array of matches with provenance."
  [element]
  (def matches @[])
  (each [set-name elements] (pairs active-elements)
    (when-let [info (get elements element)]
      (array/push matches
        (merge @{:set set-name :element element} info))))
  matches)

(defn query-set
  "List all tracked elements in a set with their provenance."
  [set-name]
  (def elements (get active-elements set-name))
  (if elements
    (do
      (def result @[])
      (each [elem info] (pairs elements)
        (array/push result (merge @{:element elem} info)))
      result)
    @[]))

(defn query-audit
  "Query audit log. Optional filters: :set, :element, :caller, :limit."
  [&keys {:set set-name :element element :caller caller :limit limit}]
  (var results audit-log)
  (when set-name
    (set results (filter |(= (get $ :set) set-name) results)))
  (when element
    (set results (filter |(= (get $ :element) element) results)))
  (when caller
    (set results (filter |(= (get $ :caller) caller) results)))
  (when limit
    (if (> (length results) limit)
      (set results (array/slice results (- (length results) limit)))
      results))
  results)

# --------------------------------------------------------------------------- #
# Persistence — V1: JDN flat file
# --------------------------------------------------------------------------- #

(defn save-state
  "Persist active elements and audit log to a file."
  [path]
  (spit path (string/format "%j"
    {:active-elements active-elements
     :audit-log audit-log})))

(defn load-state
  "Load persisted state from file."
  [path]
  (when (os/stat path)
    (def data (parse (slurp path)))
    (when data
      (when-let [ae (get data :active-elements)]
        (each [k v] (pairs ae)
          (put active-elements k v)))
      (when-let [al (get data :audit-log)]
        (array/concat audit-log al)))))

# --------------------------------------------------------------------------- #
# Boot recovery — elements to restore to kernel on startup
# --------------------------------------------------------------------------- #

(defn get-restorable-elements
  "Get all active elements that should be restored to the kernel after reboot.
   Filters out expired elements."
  []
  (def now (os/time))
  (def result @{})
  (each [set-name elements] (pairs active-elements)
    (def valid @{})
    (each [elem info] (pairs elements)
      (def expires (get info :expires-at))
      (when (or (nil? expires) (> expires now))
        (put valid elem info)))
    (when (not (empty? valid))
      (put result set-name valid)))
  result)
