### bulwark.janet — Bulwark application
###
### Unprivileged compiler/app. Connects to bulwarkd over Unix socket.
### Phase 1: Real compiler integration.

(import ./protocol)
(import ./compiler)

# --------------------------------------------------------------------------- #
# Connection
# --------------------------------------------------------------------------- #

(defn connect-to-daemon [socket-path]
  (def stream (net/connect :unix socket-path))
  # Announce
  (protocol/send-message stream {:command "ANNOUNCE" :type "app"})
  (def resp (protocol/read-message stream))
  (unless (and resp (= (get resp :status) "OK"))
    (error (string "daemon rejected ANNOUNCE: "
                    (or (get resp :reason) (string/format "%j" resp)))))
  (eprintf "[bulwark] connected, session: %s"
           (get-in resp [:data :session]))
  stream)

# --------------------------------------------------------------------------- #
# Subcommands
# --------------------------------------------------------------------------- #

(defn cmd-status [stream]
  (protocol/send-message stream {:command "STATUS"})
  (def resp (protocol/read-message stream))
  (printf "Daemon status: %j" (get resp :data)))

(defn do-compile [opts]
  "Run the compiler against the template directory. Returns {:ruleset :manifest :acl}."
  (def template-dir (or (opts :template-dir) "./template"))
  (def tag-db-path (or (opts :tag-db) (string template-dir "/.tag-db.jdn")))
  (eprintf "[bulwark] compiling template: %s" template-dir)
  (def result (compiler/compile-template template-dir tag-db-path))
  (eprintf "[bulwark] compiled: %d bytes, %d marks, %d sets"
           (length (get result :ruleset))
           (length (get-in result [:manifest :marks]))
           (length (get-in result [:manifest :sets])))
  result)

(defn cmd-compile-only [opts]
  "Compile and print the ruleset without sending to daemon."
  (def result (do-compile opts))
  (print (get result :ruleset))
  (eprintf "\n--- Manifest ---")
  (eprintf "Marks: %j" (get-in result [:manifest :marks]))
  (eprintf "Sets: %j" (get-in result [:manifest :sets])))

(defn cmd-compile [stream opts]
  "Compile and send to daemon."
  (def result (do-compile opts))

  (def command
    (if (opts :tentative)
      "APPLY_TENTATIVE"
      "APPLY_RULESET"))

  (def msg @{:command command
             :backend "nft"
             :ruleset (get result :ruleset)
             :manifest (get result :manifest)
             :acl (get result :acl)})

  (when (opts :tentative)
    (put msg :timeout (or (opts :timeout) 120)))

  (eprintf "[bulwark] sending %s..." command)
  (protocol/send-message stream msg)
  (def resp (protocol/read-message stream))
  (if (= (get resp :status) "OK")
    (printf "Applied: %j" (get resp :data))
    (eprintf "Error: %s" (get resp :reason))))

(defn cmd-confirm [stream]
  (protocol/send-message stream {:command "CONFIRM"})
  (def resp (protocol/read-message stream))
  (if (= (get resp :status) "OK")
    (print "Confirmed.")
    (eprintf "Error: %s" (get resp :reason))))

(defn cmd-rollback [stream]
  (protocol/send-message stream {:command "ROLLBACK"})
  (def resp (protocol/read-message stream))
  (if (= (get resp :status) "OK")
    (print "Rolled back.")
    (eprintf "Error: %s" (get resp :reason))))

(defn cmd-set-add [stream set-name elements]
  (protocol/send-message stream
    {:command "SET_ADD" :set set-name :elements elements})
  (def resp (protocol/read-message stream))
  (if (= (get resp :status) "OK")
    (printf "Added %d elements to %s" (get-in resp [:data :added]) set-name)
    (eprintf "Error: %s" (get resp :reason))))

(defn cmd-inspect [opts]
  "Inspect services: show docs, params, directions."
  (def template-dir (or (opts :template-dir) "./template"))
  (def filter-name (first (opts :extra-args)))
  (def services (compiler/inspect-template template-dir filter-name))
  (if (empty? services)
    (if filter-name
      (eprintf "No service found matching '%s'" filter-name)
      (eprintf "No services found in %s" template-dir))
    (each svc services
      (printf "\n=== %s ===%s"
              (svc :path)
              (if (svc :identity) " [identity]" ""))
      (printf "  %s" (svc :doc))
      (when (svc :uid) (printf "  UID: %s" (svc :uid)))
      (when (svc :gid) (printf "  GID: %s" (svc :gid)))
      (printf "  Directions: %s" (string/join (svc :directions) ", "))
      (when (svc :has-config)
        (printf "  Config: config.jdn present"))
      (when (and (svc :params) (not (empty? (svc :params))))
        (print "  Params:")
        (each p (svc :params)
          (def parts @[(string "    " (p :name))])
          (when (p :type) (array/push parts (string " (" (p :type) ")")))
          (when (p :required) (array/push parts " [REQUIRED]"))
          (when (p :default) (array/push parts (string " default=" (p :default))))
          (when (p :comment) (array/push parts (string " — " (p :comment))))
          (print (string/join parts "")))))))

(defn cmd-query [stream opts]
  "Query element/set provenance from daemon."
  (def ea (opts :extra-args))
  (def query-target (if (not (empty? ea)) (first ea) nil))
  (cond
    # bulwark query 10.0.0.5 — look up an element
    (and query-target (not (= query-target "audit")))
    (do
      (protocol/send-message stream
        {:command "QUERY" :query "element" :element query-target})
      (def resp (protocol/read-message stream))
      (if (= (get resp :status) "OK")
        (let [matches (get-in resp [:data :matches])]
          (if (empty? matches)
            (printf "No matches found for '%s'" query-target)
            (each m matches
              (printf "\n  Set: %s" (m :set))
              (printf "  Added by: %s" (or (m :caller) "unknown"))
              (printf "  Session: %s" (or (m :session) "unknown"))
              (printf "  Added at: %s" (string (or (m :added-at) "unknown")))
              (when (m :ttl) (printf "  TTL: %ds" (m :ttl)))
              (when (m :source-file) (printf "  Source: %s" (m :source-file))))))
        (eprintf "Error: %s" (get resp :reason))))

    # bulwark query audit — show recent audit entries
    (= query-target "audit")
    (do
      (def filter-set (when (>= (length ea) 2) (get ea 1)))
      (protocol/send-message stream
        {:command "QUERY" :query "audit" :set filter-set :limit 20})
      (def resp (protocol/read-message stream))
      (if (= (get resp :status) "OK")
        (each entry (get-in resp [:data :entries])
          (printf "%s %s %s by %s (session: %s)"
                  (string (or (entry :timestamp) "?"))
                  (or (entry :action) "?")
                  (or (entry :set) "?")
                  (or (entry :caller) "?")
                  (or (entry :session) "?"))
          (when (entry :element) (printf "  element: %s" (entry :element))))
        (eprintf "Error: %s" (get resp :reason))))

    # No args — show usage
    (do
      (print "Usage: bulwark query <element|audit> [filter]")
      (print "  bulwark query 10.0.0.5     — trace who added this IP")
      (print "  bulwark query audit        — show recent audit log")
      (print "  bulwark query audit @sshguard — audit for specific set"))))

# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

(defn parse-args [args]
  (def opts @{:test-mode false
              :socket-path nil
              :subcommand nil
              :tentative false
              :timeout 120
              :template-dir nil
              :tag-db nil
              :extra-args @[]})
  (var i 0)
  (while (< i (length args))
    (def arg (get args i))
    (cond
      (= arg "--test-mode")
      (put opts :test-mode true)

      (= arg "--socket")
      (do (++ i) (put opts :socket-path (get args i)))

      (= arg "--tentative")
      (put opts :tentative true)

      (= arg "--timeout")
      (do (++ i) (put opts :timeout (scan-number (get args i))))

      (= arg "--template")
      (do (++ i) (put opts :template-dir (get args i)))

      (= arg "--tag-db")
      (do (++ i) (put opts :tag-db (get args i)))

      (= arg "--help")
      (do
        (print "bulwark - Bulwark firewall application")
        (print "")
        (print "Usage: bulwark [options] <command> [args]")
        (print "")
        (print "Commands:")
        (print "  compile          Compile and send ruleset to daemon")
        (print "  compile-only     Compile and print ruleset (no daemon)")
        (print "  inspect [SVC]    Inspect services (docs, params, directions)")
        (print "  query [IP|audit] Trace element provenance or audit log")
        (print "  confirm          Confirm tentative install")
        (print "  rollback         Rollback to previous ruleset")
        (print "  status           Query daemon status")
        (print "  set-add SET EL.. Add elements to a set")
        (print "")
        (print "Options:")
        (print "  --test-mode      Connect to test-mode daemon")
        (print "  --socket PATH    Unix socket path")
        (print "  --template DIR   Template directory (default: ./template)")
        (print "  --tag-db PATH    Tag database file path")
        (print "  --tentative      Use tentative install for compile")
        (print "  --timeout SECS   Tentative timeout (default 120)")
        (print "  --help           Show this help")
        (os/exit 0))

      # Subcommand
      (nil? (opts :subcommand))
      (put opts :subcommand arg)

      # Extra positional args
      (array/push (opts :extra-args) arg))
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

  (unless (opts :subcommand)
    (eprint "error: no command specified. Use --help for usage.")
    (os/exit 1))

  # compile-only and inspect don't need daemon
  (if (or (= (opts :subcommand) "compile-only")
          (= (opts :subcommand) "inspect"))
    (case (opts :subcommand)
      "compile-only" (cmd-compile-only opts)
      "inspect" (cmd-inspect opts))
    (do
      (def sock-path (resolve-socket-path opts))
      (def stream (connect-to-daemon sock-path))
      (defer (net/close stream)
        (case (opts :subcommand)
          "compile"  (cmd-compile stream opts)
          "confirm"  (cmd-confirm stream)
          "rollback" (cmd-rollback stream)
          "status"   (cmd-status stream)
          "set-add"  (let [ea (opts :extra-args)]
                       (if (>= (length ea) 2)
                         (cmd-set-add stream (first ea) (slice ea 1))
                         (eprint "usage: bulwark set-add SET-NAME ELEMENT...")))
          "query"    (cmd-query stream opts)
          (eprintf "unknown command: %s" (opts :subcommand)))))))
