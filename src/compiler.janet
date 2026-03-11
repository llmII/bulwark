### compiler.janet — Bulwark compiler core
###
### PEG-based compilation pipeline. Reads template directory,
### expands macros, validates constraints, assembles dispatch chains,
### emits nftables ruleset + manifest.
###
### Rules are direction-aware: each service declares rules per-direction
### (input/output/forward). Only the directions declared are emitted.

# --------------------------------------------------------------------------- #
# Tag database: persistent name → integer mapping
# --------------------------------------------------------------------------- #

(def tag-db @{:next-id 1 :tags @{}})

(defn tag-db-load
  "Load tag database from file if it exists."
  [path]
  (when (os/stat path)
    (def data (parse (slurp path)))
    (when data
      (put tag-db :next-id (or (get data :next-id) 1))
      (put tag-db :tags (or (get data :tags) @{})))))

(defn tag-db-save
  "Save tag database to file."
  [path]
  (spit path (string/format "%j" tag-db)))

(defn tag-id
  "Get or assign a stable integer ID for a tag name."
  [name]
  (def key (keyword name))
  (or (get (tag-db :tags) key)
      (let [id (tag-db :next-id)]
        (put-in tag-db [:tags key] id)
        (put tag-db :next-id (+ id 1))
        id)))

# --------------------------------------------------------------------------- #
# PEG-based macro parser
# --------------------------------------------------------------------------- #

# PEG that matches a single % macro invocation
# Captures: [name args-or-nil]
(def macro-peg
  (peg/compile
    ~{:main (* "%" (<- :name) (? :args))
      :name (some (+ :a :d (set "_")))
      :args (+ :parens-args :space-args)
      :parens-args (* "(" (<- (any (if-not ")" 1))) ")")
      :space-args (* " " (<- (to (+ "%" -1))))}))

# PEG that finds macros within a rule string, yielding
# alternating text and macro tokens
(def rule-peg
  (peg/compile
    ~{:main (any (+ :macro :quoted :plain))
      :quoted (* (<- (* "\"" (any (+ "\\\""  (if-not "\"" 1))) "\"")) )
      :plain (<- (some (if-not (+ "%" "\"") 1)))
      :macro (/ (* "%" (<- :name) (? :args))
                ,(fn [name &opt args] {:type :macro :name name :args args}))
      :name (some (+ :a :d (set "_")))
      :args (+ :parens-args :space-args)
      :parens-args (* "(" (<- (any (if-not ")" 1))) ")")
      :space-args (* " " (<- (to (+ "%" -1))))}))

(defn parse-macros
  "Parse a rule string. Returns array of strings (text) and
   {:type :macro :name :args} structs."
  [rule-str]
  (def tokens (peg/match rule-peg rule-str))
  (or tokens @[rule-str]))

# --------------------------------------------------------------------------- #
# Variable expansion
# --------------------------------------------------------------------------- #

(defn expand-vars
  "Expand $var_name references in a rule string using the var table."
  [rule-str vars]
  (var result rule-str)
  (each [name value] (pairs vars)
    (set result (string/replace-all (string "$" (string name)) (string value) result)))
  result)

(defn parse-var-declarations
  "Parse %var declarations from a :vars field.
   Returns table of name -> value."
  [vars-field]
  (def result @{})
  (def entries (if (string? vars-field) [vars-field] vars-field))
  (each entry entries
    (def tokens (parse-macros entry))
    (each tok tokens
      (when (and (dictionary? tok) (= (get tok :name) "var"))
        (when-let [args (get tok :args)]
          (def args-trimmed (string/trim args))
          (def sp (string/find " " args-trimmed))
          (when sp
            (put result
              (string/slice args-trimmed 0 sp)
              (string/trim (string/slice args-trimmed (+ sp 1)))))))))
  result)

# --------------------------------------------------------------------------- #
# Constraint validation
# --------------------------------------------------------------------------- #

(def forbidden-in-tags
  ["accept" "drop" "reject" "queue" "continue" "return" "jump" "goto"])

# PEG that detects forbidden whole-words outside quoted strings
(def forbidden-peg
  (peg/compile
    ~{:main (any (+ :quoted :word :skip))
      :quoted (* "\"" (any (+ (* "\\" 1) (if-not "\"" 1))) "\"")
      :word (/ (* (> 0 (+ :s+ -1 (> -1 :s+)))
                  (<- (+ ,;(map |(string $) forbidden-in-tags)))
                  (> 0 (+ :s+ -1)))
               ,(fn [w] w))
      :skip 1}))

(defn validate-tags
  "Validate that tag rules don't contain forbidden keywords outside quotes."
  [rule-str unit service]
  (def matches (peg/match forbidden-peg rule-str))
  (when matches
    (each m matches
      (when (string? m)
        (error (string "forbidden keyword in tags [" unit "/" service "]: "
                       m " in: " rule-str))))))

# --------------------------------------------------------------------------- #
# Bogon / martian networks (RFC 5735 / RFC 6890)
# --------------------------------------------------------------------------- #

(def bogon-networks
  "Well-known bogon/martian networks that should never appear on the wire."
  ["0.0.0.0/8"         # This network
   "10.0.0.0/8"        # RFC 1918
   "100.64.0.0/10"     # Shared address space (CGN)
   "127.0.0.0/8"       # Loopback
   "169.254.0.0/16"    # Link-local
   "172.16.0.0/12"     # RFC 1918
   "192.0.0.0/24"      # IETF protocol assignments
   "192.0.2.0/24"      # TEST-NET-1
   "192.168.0.0/16"    # RFC 1918
   "198.18.0.0/15"     # Benchmarking
   "198.51.100.0/24"   # TEST-NET-2
   "203.0.113.0/24"    # TEST-NET-3
   "224.0.0.0/4"       # Multicast
   "240.0.0.0/4"       # Reserved
   "255.255.255.255/32"]) # Limited broadcast

(def bogon-set-emitted @{:done false})

# --------------------------------------------------------------------------- #
# Negation: compiler-resolved exclusion sets
# --------------------------------------------------------------------------- #

(def negation-db @{})

(defn register-negation
  "Register a %negate declaration. Builds exclusion set for a service."
  [target-mark set-ref]
  (def key (keyword target-mark))
  (unless (get negation-db key)
    (put negation-db key @[]))
  (array/push (get negation-db key) set-ref))

(defn get-negation-set-name
  "Get the nftables set name for a negation."
  [mark-name]
  (string "neg_" (string/replace-all ":" "_" mark-name)))

(defn emit-negation-sets
  "Emit nftables set definitions for all negation exclusions. Returns array of set definition strings."
  []
  (def sets @[])
  (each [mark-name refs] (pairs negation-db)
    (def sname (get-negation-set-name (string mark-name)))
    (array/push sets
      (string "  set " sname " {\n"
              "    type ipv4_addr\n"
              "    comment \"negation exclusion for " (string mark-name) "\"\n"
              "  }\n")))
  sets)

# --------------------------------------------------------------------------- #
# Macro expansion for tags (native syntax + macros)
# --------------------------------------------------------------------------- #

(defn expand-tag-rule
  "Expand macros in a tag rule. Returns nft rule string.
   Optional prefix prepended to every rule (used for identity meta skuid injection)."
  [rule-str vars unit service &opt prefix]
  (var result (expand-vars rule-str vars))
  (def tokens (parse-macros result))
  (def buf (buffer/new 256))
  # Prepend identity prefix if present
  (when prefix
    (buffer/push-string buf prefix)
    (buffer/push-string buf " "))
  (each tok tokens
    (if (string? tok)
      (buffer/push-string buf tok)
      (let [name (get tok :name)
            args (string/trim (or (get tok :args) ""))]
        (case name
          "mark"
          (do
            (def id (tag-id args))
            (buffer/push-string buf (string "meta mark set 0x" (string/format "%x" id))))

          "tagged"
          (do
            (def id (tag-id args))
            (buffer/push-string buf (string "meta mark 0x" (string/format "%x" id))))

          "discover"
          (if (string/has-prefix? "file:" args)
            (buffer/push-string buf (string "@_discover_" (math/abs (hash args))))
            (buffer/push-string buf (string "@" args)))

          "negate"
          # %negate unit:mark for @set — register and inject != @neg_set
          (let [parts (string/split " for " args)]
            (when (>= (length parts) 2)
              (def target-mark (string/trim (first parts)))
              (def set-ref (string/trim (get parts 1)))
              (register-negation target-mark set-ref)
              (def neg-set (get-negation-set-name target-mark))
              (buffer/push-string buf (string "ip saddr != @" neg-set))))

          "bogon"
          # %bogon — emit reference to compiler-managed bogon set
          (do
            (put bogon-set-emitted :done true)
            (buffer/push-string buf "ip saddr @_bogon_nets"))

          "antispoof"
          # %antispoof <interface> — BCP38 anti-spoofing on specified iface
          (if (not (empty? args))
            (buffer/push-string buf
              (string "iifname " (string/trim args)
                      " fib saddr . iif oif missing"))
            (buffer/push-string buf "fib saddr . iif oif missing"))

          "route"
          # %route name — set routing fwmark for policy routing
          (let [mark-val (math/abs (hash (string "route:" args)))]
            (buffer/push-string buf (string "meta mark set 0x" (string/format "%x" mark-val))))

          "counter"
          (buffer/push-string buf "counter")

          "log"
          (if (not (empty? args))
            (let [comma (string/find "," args)
                  level (if comma (string/trim (string/slice args 0 comma)) "info")
                  msg (if comma (string/trim (string/slice args (+ comma 1))) "")]
              (def clean-msg (string/replace-all "\"" "" msg))
              (buffer/push-string buf
                (string "log prefix \"[bulwark:" clean-msg "] \" level " level)))
            (buffer/push-string buf "log"))

          "comment"
          (let [clean (string/replace-all "\"" "" args)]
            (buffer/push-string buf (string "comment \"" clean " [" unit "/" service "]\"")))

          # Unknown macro — pass through
          (buffer/push-string buf (string "%" name (if (empty? args) "" (string "(" args ")"))))))))
  (string buf))

# --------------------------------------------------------------------------- #
# Policy expansion (DSL-only)
# --------------------------------------------------------------------------- #

(defn expand-policy-rule
  "Expand a %match policy rule. Returns nft rule string with implicit counter/log/comment.
   Also supports %route in policy for routing verdicts."
  [rule-str unit service]
  (def tokens (parse-macros rule-str))
  (var match-name nil)
  (var verdict nil)
  (var has-log false)
  (var user-log-args nil)
  (var has-comment false)
  (var user-comment nil)

  # Extract macro values
  (each tok tokens
    (when (dictionary? tok)
      (case (get tok :name)
        "match"
        (when-let [args (get tok :args)]
          (def args-trimmed (string/trim args))
          (def sp (string/find " " args-trimmed))
          (when sp
            (set match-name (string/trim (string/slice args-trimmed 0 sp)))
            (set verdict (string/trim (string/slice args-trimmed (+ sp 1))))))

        "log"
        (do (set has-log true)
            (set user-log-args (get tok :args)))

        "comment"
        (do (set has-comment true)
            (set user-comment (string/replace-all "\"" "" (or (get tok :args) "")))))))

  (unless (and match-name verdict)
    (error (string "invalid policy rule [" unit "/" service "]: " rule-str)))

  # Look up tag ID (must already exist from tags phase)
  (def id (tag-id match-name))

  # Build the nft rule
  (def buf (buffer/new 256))
  (buffer/push-string buf (string "meta mark 0x" (string/format "%x" id)))

  # Implicit counter (always)
  (buffer/push-string buf " counter")

  # Log: user override or implicit
  (if has-log
    (if user-log-args
      (let [comma (string/find "," (string user-log-args))
            level (if comma (string/trim (string/slice (string user-log-args) 0 comma)) "info")
            msg (if comma (string/trim (string/slice (string user-log-args) (+ comma 1))) "")]
        (def clean-msg (string/replace-all "\"" "" msg))
        (buffer/push-string buf
          (string " log prefix \"[bulwark:" clean-msg "] \" level " level)))
      (buffer/push-string buf
        (string " log prefix \"[bulwark:" match-name ":" verdict "] \" level info")))
    # Implicit log at trace
    (buffer/push-string buf
      (string " log prefix \"[bulwark:" match-name ":" verdict "] \" level debug")))

  # Comment: user comment + compiler origin appended
  (def origin (string unit "/" service))
  (if has-comment
    (buffer/push-string buf (string " comment \"" user-comment " [" origin "]\""))
    (buffer/push-string buf (string " comment \"" origin "\"")))

  # Verdict
  (buffer/push-string buf (string " " verdict))

  (string buf))

# --------------------------------------------------------------------------- #
# Discover file loading
# --------------------------------------------------------------------------- #

(defn load-discover-file
  "Load discover data from a file. Returns array of elements."
  [path]
  (unless (os/stat path)
    (error (string "discover file not found: " path)))
  (def content (string/trim (slurp path)))
  (def lines (string/split "\n" content))
  (def result @[])
  (each line lines
    (def trimmed (string/trim line))
    (when (and (not (empty? trimmed))
              (not (string/has-prefix? "#" trimmed)))
      (array/push result trimmed)))
  result)

# --------------------------------------------------------------------------- #
# Rule helpers
# --------------------------------------------------------------------------- #

(defn normalize-rules
  "Normalize rules to an array of strings."
  [rules]
  (cond
    (nil? rules) @[]
    (string? rules) @[rules]
    (indexed? rules) (array/slice rules)
    (error (string "invalid rules format: " (type rules)))))

(defn select-backend-rules
  "Select the rules for the target backend from a rules struct."
  [rules-field backend]
  (cond
    (nil? rules-field) @[]
    (string? rules-field) @[rules-field]
    (indexed? rules-field) (array/slice rules-field)
    (dictionary? rules-field)
    (normalize-rules (get rules-field backend (get rules-field :nft)))
    (error (string "unexpected rules type: " (type rules-field)))))

# --------------------------------------------------------------------------- #
# Compilation pipeline
# --------------------------------------------------------------------------- #

(def directions ["input" "output" "forward"])

(defn read-jdn
  "Read and parse a JDN file."
  [path]
  (unless (os/stat path)
    (error (string "file not found: " path)))
  (parse (slurp path)))

(defn compile-service-rules
  "Compile a single service's rules.jdn into direction-keyed tag/policy arrays.
   Returns {:input {:tags [...] :policy [...]}, :output {...}, :forward {...}}.
   Optional tag-prefix prepended to every tag rule (for identity meta skuid injection)."
  [rules-data backend vars unit-name svc-name &opt tag-prefix]
  (def result @{})
  (each dir directions
    (put result dir @{:tags @[] :policy @[]}))

  # Detect format: direction-keyed (new) vs flat (legacy)
  (def has-directions
    (or (get rules-data :input)
        (get rules-data :output)
        (get rules-data :forward)))

  (if has-directions
    # Direction-keyed format: {:input {:tags ... :policy ...} :output ...}
    (each dir directions
      (when-let [dir-block (get rules-data (keyword dir))]
        (def tag-rules (select-backend-rules (get dir-block :tags) backend))
        (each rule tag-rules
          (validate-tags rule unit-name svc-name)
          (def expanded (expand-tag-rule rule vars unit-name svc-name tag-prefix))
          (array/push (get-in result [dir :tags]) expanded))
        (def policy-rules (normalize-rules (get dir-block :policy)))
        (each rule policy-rules
          (def expanded (expand-policy-rule rule unit-name svc-name))
          (array/push (get-in result [dir :policy]) expanded))))
    # Flat format (legacy compat): assume rules apply to input only
    (do
      (def tag-rules (select-backend-rules (get rules-data :tags) backend))
      (each rule tag-rules
        (validate-tags rule unit-name svc-name)
        (def expanded (expand-tag-rule rule vars unit-name svc-name tag-prefix))
        (array/push (get-in result ["input" :tags]) expanded))
      (def policy-rules (normalize-rules (get rules-data :policy)))
      (each rule policy-rules
        (def expanded (expand-policy-rule rule unit-name svc-name))
        (array/push (get-in result ["input" :policy]) expanded))))

  result)

(defn resolve-service-params
  "Resolve params for a service. Merges: site params → unit params → service defaults → config.jdn.
   Config values can reference site params via $name (aliasing).
   Errors on missing required params."
  [svc-params config-values site-vars unit-name svc-name]
  (def resolved @{})
  # Start with site vars
  (merge-into resolved site-vars)
  # Apply service defaults, validate required
  (when svc-params
    (each [k info] (pairs svc-params)
      (def param-name (string k))
      (def config-val (get config-values k))
      (def default-val (when (dictionary? info) (get info :default)))
      (def required (if (dictionary? info) (get info :required) false))
      (cond
        config-val (put resolved param-name (string config-val))
        default-val (put resolved param-name (string default-val))
        required (error (string "missing required param '" param-name
                                "' for service " unit-name "/" svc-name))
        # else: not required, no default — leave unset
        )))
  # Expand $refs in resolved values against site vars (aliasing)
  (each [k v] (pairs resolved)
    (when (string/find "$" v)
      (put resolved k (expand-vars v site-vars))))
  resolved)

(defn compile-template
  "Compile a template directory into a complete nftables ruleset.
   Returns {:ruleset string :manifest struct :acl struct}."
  [template-dir &opt tag-db-path]
  (when tag-db-path (tag-db-load tag-db-path))

  # 1. Parse site.jdn
  (def site (read-jdn (string template-dir "/site.jdn")))
  (def backend (or (get site :backend) :nft))

  # Per-direction compiled rules: direction -> {:tags [] :policy []}
  (def compiled @{})
  (each dir directions
    (put compiled dir @{:tags @[] :policy @[]}))

  # 2. Seed vars from site params (base layer)
  (def site-vars @{})
  (when-let [site-params (get site :params)]
    (each [k v] (pairs site-params)
      (put site-vars (string k) (string v))))

  # 3. Walk units/
  (def units-dir (string template-dir "/units"))
  (def units @[])

  (when (os/stat units-dir)
    (each entry (sort (os/dir units-dir))
      (def unit-dir (string units-dir "/" entry))
      (when (= :directory (get (os/stat unit-dir) :mode))
        (def unit-jdn-path (string unit-dir "/unit.jdn"))
        (when (os/stat unit-jdn-path)
          (def unit-config (read-jdn unit-jdn-path))
          (array/push units {:name entry :dir unit-dir :config unit-config})))))

  # 4. Compile services per unit
  (each unit units
    (def unit-name (get unit :name))
    (def unit-dir (get unit :dir))
    (def unit-config (get unit :config))

    # Layer unit params on top of site params
    (def unit-vars (table/clone site-vars))
    (when-let [unit-params (get unit-config :params)]
      (each [k v] (pairs unit-params)
        (put unit-vars (string k) (string v))))

    (def unit-config-path (string unit-dir "/config.jdn"))
    (def unit-user-config
      (if (os/stat unit-config-path)
        (read-jdn unit-config-path)
        @{}))

    # Compile @defaults/ hierarchy based on entity type
    (when-let [entity-type (get unit-config :type)]
      (var current-path (string template-dir "/@defaults"))
      (each part (string/split "/" entity-type)
        (set current-path (string current-path "/" part))
        (def rules-path (string current-path "/rules.jdn"))
        (when (os/stat rules-path)
          (def rules-data (read-jdn rules-path))
          (def def-config-path (string current-path "/config.jdn"))
          (def def-user-config (if (os/stat def-config-path) (read-jdn def-config-path) @{}))
          (def merged-config (table/clone unit-user-config))
          (merge-into merged-config def-user-config)
          (def def-vars (resolve-service-params (get rules-data :params) merged-config unit-vars unit-name (string "@defaults/" part)))
          (when-let [vars-field (get rules-data :vars)] (merge-into def-vars (parse-var-declarations vars-field)))
          (def def-compiled (compile-service-rules rules-data backend def-vars unit-name (string "@defaults/" part)))
          (each dir directions
            (array/concat (get-in compiled [dir :tags]) (get-in def-compiled [dir :tags]))
            (array/concat (get-in compiled [dir :policy]) (get-in def-compiled [dir :policy]))))))

    (def services-dir (string unit-dir "/services"))
    (when (os/stat services-dir)
      (each svc-name (sort (os/dir services-dir))
        (def svc-dir (string services-dir "/" svc-name))
        (when (= :directory (get (os/stat svc-dir) :mode))
          (def rules-path (string svc-dir "/rules.jdn"))
          (when (os/stat rules-path)
            (def rules-data (read-jdn rules-path))

            # Load service-level config.jdn (user values for this service)
            (def svc-config-path (string svc-dir "/config.jdn"))
            (def svc-user-config
              (if (os/stat svc-config-path)
                (read-jdn svc-config-path)
                @{}))

            # Merge: unit config → service config (service wins)
            (def merged-config (table/clone unit-user-config))
            (merge-into merged-config svc-user-config)

            # Resolve params: declarations + user config + defaults
            (def svc-params (get rules-data :params))
            (def svc-vars
              (resolve-service-params svc-params merged-config
                                      unit-vars unit-name svc-name))

            # Also parse any %var declarations (backward compat)
            (when-let [vars-field (get rules-data :vars)]
              (merge-into svc-vars (parse-var-declarations vars-field)))

            # Compile
            (def svc-compiled
              (compile-service-rules rules-data backend svc-vars unit-name svc-name))
            (each dir directions
              (array/concat (get-in compiled [dir :tags])
                            (get-in svc-compiled [dir :tags]))
              (array/concat (get-in compiled [dir :policy])
                            (get-in svc-compiled [dir :policy])))))))

    # Compile identity units (identities/ under each unit)
    (def ident-dir (string unit-dir "/identities"))
    (when (os/stat ident-dir)
      (each ident-name (sort (os/dir ident-dir))
        (def ident-path (string ident-dir "/" ident-name))
        (when (= :directory (get (os/stat ident-path) :mode))
          (def identity-jdn-path (string ident-path "/identity.jdn"))
          (when (os/stat identity-jdn-path)
            (def identity-config (read-jdn identity-jdn-path))
            (def uid (get identity-config :uid))
            (def gid (get identity-config :gid))
            # Build the prefix that gets auto-injected to every tag rule
            (def id-prefix
              (cond
                uid (string "meta skuid " uid)
                gid (string "meta skgid " gid)
                (error (string "identity " unit-name "/" ident-name
                               " must have :uid or :gid"))))
            (def rules-path (string ident-path "/rules.jdn"))
            (when (os/stat rules-path)
              (def rules-data (read-jdn rules-path))
              (def ident-svc-name (string ident-name "@" unit-name))
              # Load identity config.jdn if present
              (def ident-config-path (string ident-path "/config.jdn"))
              (def ident-user-config
                (if (os/stat ident-config-path)
                  (read-jdn ident-config-path)
                  @{}))
              (def merged-config (table/clone unit-user-config))
              (merge-into merged-config ident-user-config)
              (def ident-params (get rules-data :params))
              (def ident-vars
                (resolve-service-params ident-params merged-config
                                        unit-vars unit-name ident-svc-name))
              (def ident-compiled
                (compile-service-rules rules-data backend ident-vars
                                       unit-name ident-svc-name id-prefix))
              (each dir directions
                (array/concat (get-in compiled [dir :tags])
                              (get-in ident-compiled [dir :tags]))
                (array/concat (get-in compiled [dir :policy])
                              (get-in ident-compiled [dir :policy])))))))))

  # 5. Load @global — direction-aware too
  (def global-dir (string template-dir "/@global"))
  (when (os/stat (string global-dir "/rules.jdn"))
    (def global (read-jdn (string global-dir "/rules.jdn")))
    (def global-compiled
      (compile-service-rules global backend site-vars "@global" "global"))
    # Prepend globals before service rules
    (each dir directions
      (def g-tags (get-in global-compiled [dir :tags]))
      (def g-policy (get-in global-compiled [dir :policy]))
      (def existing-tags (get-in compiled [dir :tags]))
      (def existing-policy (get-in compiled [dir :policy]))
      (put-in compiled [dir :tags] (array/concat @[] g-tags existing-tags))
      (put-in compiled [dir :policy] (array/concat @[] g-policy existing-policy))))

  # 5. Load @blocklists
  (def blocklists-dir (string template-dir "/@blocklists"))
  (def blocklists @{:pre-filter @{} :post-policy @{}})
  (def manifest-sets @{})

  (when (os/stat (string blocklists-dir "/definitions.jdn"))
    (def bl (read-jdn (string blocklists-dir "/definitions.jdn")))
    (when (get bl :pre-filter) (put blocklists :pre-filter (get bl :pre-filter)))
    (when (get bl :post-policy) (put blocklists :post-policy (get bl :post-policy))))

  # 6. Assemble nftables ruleset
  (def out (buffer/new 4096))

  (buffer/push-string out "#!/usr/sbin/nft -f\n")
  (buffer/push-string out "# Generated by Bulwark\n")
  (buffer/push-string out "# Do not edit manually\n\n")
  (buffer/push-string out "flush ruleset\n\n")
  (buffer/push-string out "table inet filter {\n\n")

  # Emit bogon set if any rule used %bogon
  (when (bogon-set-emitted :done)
    (buffer/push-string out "  set _bogon_nets {\n")
    (buffer/push-string out "    type ipv4_addr\n")
    (buffer/push-string out "    flags interval\n")
    (buffer/push-string out "    comment \"RFC 5735/6890 martian networks\"\n")
    (buffer/push-string out (string "    elements = { "
                                    (string/join bogon-networks ", ")
                                    " }\n"))
    (buffer/push-string out "  }\n\n"))

  # Emit negation exclusion sets
  (each set-def (emit-negation-sets)
    (buffer/push-string out set-def)
    (buffer/push-string out "\n"))

  # Emit blocklist sets
  (each position [:pre-filter :post-policy]
    (each [set-name set-info] (pairs (get blocklists position))
      (def sname (string/slice (string set-name) 1))  # Remove leading :
      (buffer/push-string out (string "  set " sname " {\n"))
      (buffer/push-string out (string "    type " (get set-info :type) "\n"))
      (when-let [flags (get set-info :flags)]
        (buffer/push-string out (string "    flags " (string/join flags ", ") "\n")))
      (when-let [comment (get set-info :comment)]
        (buffer/push-string out (string "    comment \"" comment "\"\n")))
      (buffer/push-string out "  }\n\n")
      (put manifest-sets set-name {:type (get set-info :type) :table "inet filter"})))

  # Emit hook chains
  (each dir directions
    (def policy-action (if (= dir "output") "accept" "drop"))
    (buffer/push-string out
      (string "  chain " dir " {\n"
              "    type filter hook " dir " priority 0; policy " policy-action ";\n\n"))

    # ct state fast path
    (buffer/push-string out "    # Stateful fast path\n")
    (buffer/push-string out "    ct state { established, related } accept\n")
    (buffer/push-string out "    ct state invalid drop\n\n")

    # Pre-filter blocklists
    (when (not (empty? (blocklists :pre-filter)))
      (buffer/push-string out "    # Pre-filter: blocklists\n")
      (each [set-name _] (pairs (blocklists :pre-filter))
        (def sname (string/slice (string set-name) 1))
        (buffer/push-string out (string "    ip saddr @" sname " drop\n")))
      (buffer/push-string out "\n"))

    # Jump to direction-specific tag and policy chains
    (buffer/push-string out (string "    jump " dir "_tags\n"))
    (buffer/push-string out (string "    jump " dir "_policy\n\n"))

    # Post-policy blocklists
    (when (not (empty? (blocklists :post-policy)))
      (buffer/push-string out "    # Post-policy\n")
      (each [set-name _] (pairs (blocklists :post-policy))
        (def sname (string/slice (string set-name) 1))
        (buffer/push-string out (string "    ip saddr @" sname " drop\n")))
      (buffer/push-string out "\n"))

    # Catch-all drop (except output)
    (unless (= dir "output")
      (buffer/push-string out "    # Catch-all\n")
      (buffer/push-string out
        (string "    log prefix \"[bulwark:DROP:" dir "] \" level err counter drop\n")))
    (buffer/push-string out "  }\n\n"))

  # Emit direction-specific tag chains
  (each dir directions
    (buffer/push-string out (string "  chain " dir "_tags {\n"))
    (each rule (get-in compiled [dir :tags])
      (buffer/push-string out (string "    " rule "\n")))
    (buffer/push-string out "  }\n\n"))

  # Emit direction-specific policy chains
  (each dir directions
    (buffer/push-string out (string "  chain " dir "_policy {\n"))
    (each rule (get-in compiled [dir :policy])
      (buffer/push-string out (string "    " rule "\n")))
    (buffer/push-string out "  }\n\n"))

  (buffer/push-string out "}\n")

  # Save tag database
  (when tag-db-path (tag-db-save tag-db-path))

  # Build manifest
  (def manifest-marks @{})
  (each [name id] (pairs (tag-db :tags))
    (put manifest-marks name id))

  {:ruleset (string out)
   :manifest {:marks manifest-marks
              :sets manifest-sets
              :maps @{}}
   :acl @{}})

# --------------------------------------------------------------------------- #
# Inspect: surface service documentation and params
# --------------------------------------------------------------------------- #

(defn inspect-template
  "Inspect a template directory. Returns structured info about all services.
   Pure template parsing — no daemon interaction."
  [template-dir &opt filter-name]
  (def results @[])

  (def units-dir (string template-dir "/units"))
  (unless (os/stat units-dir) (break results))

  (each entry (sort (os/dir units-dir))
    (def unit-dir (string units-dir "/" entry))
    (when (= :directory (get (os/stat unit-dir) :mode))
      (def services-dir (string unit-dir "/services"))
      (when (os/stat services-dir)
        (each svc-name (sort (os/dir services-dir))
          (def svc-dir (string services-dir "/" svc-name))
          (when (= :directory (get (os/stat svc-dir) :mode))
            (def rules-path (string svc-dir "/rules.jdn"))
            (when (os/stat rules-path)
              (def path-key (string entry "/" svc-name))
              (when (or (nil? filter-name) (= filter-name path-key)
                        (= filter-name svc-name))
                (def rules-data (read-jdn rules-path))
                (def info @{:unit entry
                            :service svc-name
                            :path path-key
                            :doc (or (get rules-data :doc) "No documentation.")
                            :params @[]
                            :directions @[]})

                # Collect params
                (when-let [params (get rules-data :params)]
                  (each [k v] (pairs params)
                    (def param-info @{:name (string k)})
                    (when (dictionary? v)
                      (when (get v :type) (put param-info :type (get v :type)))
                      (when (get v :default) (put param-info :default (string (get v :default))))
                      (when (get v :required) (put param-info :required true))
                      (when (get v :comment) (put param-info :comment (get v :comment))))
                    (array/push (info :params) param-info)))

                # Detect directions
                (each dir ["input" "output" "forward"]
                  (when (get rules-data (keyword dir))
                    (array/push (info :directions) dir)))
                # Flat format → input
                (when (and (empty? (info :directions))
                           (or (get rules-data :tags) (get rules-data :policy)))
                  (array/push (info :directions) "input"))

                # Check for config.jdn
                (def config-path (string svc-dir "/config.jdn"))
                (put info :has-config (truthy? (os/stat config-path)))

                (array/push results info))))))

      # Check identities
      (def ident-dir (string unit-dir "/identities"))
      (when (os/stat ident-dir)
        (each ident-name (sort (os/dir ident-dir))
          (def ident-path (string ident-dir "/" ident-name))
          (when (= :directory (get (os/stat ident-path) :mode))
            (def id-jdn (string ident-path "/identity.jdn"))
            (when (os/stat id-jdn)
              (def path-key (string entry "/identities/" ident-name))
              (when (or (nil? filter-name) (= filter-name path-key)
                        (= filter-name ident-name))
                (def id-config (read-jdn id-jdn))
                (def rules-path (string ident-path "/rules.jdn"))
                (def has-rules (truthy? (os/stat rules-path)))
                (def info @{:unit entry
                            :service ident-name
                            :path path-key
                            :identity true
                            :uid (get id-config :uid)
                            :gid (get id-config :gid)
                            :negatable (get id-config :negatable)
                            :doc (or (get id-config :doc) "Identity unit.")
                            :has-rules has-rules
                            :directions @["output"]})
                (when has-rules
                  (def rd (read-jdn rules-path))
                  (when (get rd :doc) (put info :doc (get rd :doc)))
                  (each dir ["input" "output" "forward"]
                    (when (get rd (keyword dir))
                      (unless (find |(= $ dir) (info :directions))
                        (array/push (info :directions) dir)))))
                (array/push results info))))))))
  results)
