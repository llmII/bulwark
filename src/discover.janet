### discover.janet — Bulwark discover process manager
###
### Manages simple discover scripts: launches them, reads their stdout,
### translates output into SET_ADD/SET_DEL/MAP_ADD commands, sends to
### bulwarkd via Unix socket. Restarts on failure with exponential backoff.
###
### Discover scripts are found under service directories as executables
### named "discover" or files referenced by %discover macros.

(import ./protocol)

# --------------------------------------------------------------------------- #
# Script lifecycle
# --------------------------------------------------------------------------- #

(defn parse-discover-line
  "Parse a single line from a discover script's stdout.
   Expected formats:
     ADD <set> <element> [ttl=SECONDS]
     DEL <set> <element>
     FLUSH <set>
   Returns a command struct or nil for comments/blank."
  [line]
  (def trimmed (string/trim line))
  (when (or (empty? trimmed) (string/has-prefix? "#" trimmed))
    (break nil))
  (def parts (string/split " " trimmed))
  (when (< (length parts) 2)
    (break nil))
  (def action (string/ascii-upper (first parts)))
  (case action
    "ADD"
    (when (>= (length parts) 3)
      (def msg @{:command "SET_ADD"
                 :set (get parts 1)
                 :elements [(get parts 2)]})
      # Check for ttl=N
      (when (>= (length parts) 4)
        (def ttl-part (get parts 3))
        (when (string/has-prefix? "ttl=" ttl-part)
          (put msg :ttl (scan-number (string/slice ttl-part 4)))))
      msg)

    "DEL"
    (when (>= (length parts) 3)
      {:command "SET_DEL"
       :set (get parts 1)
       :elements [(get parts 2)]})

    "FLUSH"
    {:command "SET_FLUSH"
     :set (get parts 1)}

    "MAP_ADD"
    (when (>= (length parts) 4)
      {:command "MAP_ADD"
       :map (get parts 1)
       :key (get parts 2)
       :value (get parts 3)})

    "MAP_DEL"
    (when (>= (length parts) 3)
      {:command "MAP_DEL"
       :map (get parts 1)
       :key (get parts 2)})

    # Unknown action
    nil))

(defn discover-script-loop
  "Run a single discover script and forward its output to the daemon.
   Returns on script exit or error."
  [script-path set-prefix stream &opt caller-id]
  (def proc (os/spawn [script-path]
              :px {:out :pipe :err :pipe}))
  (def stdout (get proc :out))
  (def stderr (get proc :err))
  (def caller (or caller-id (string "discover:" script-path)))

  (eprintf "[discover] started: %s (pid: managed)" script-path)

  # Read stdout line by line
  (def buf (buffer/new 4096))
  (var running true)

  (while running
    (def n (ev/read stdout 4096 buf))
    (if (nil? n)
      (set running false)
      (do
        # Process complete lines
        (while (def nl (string/find "\n" buf))
          (def line (string/slice buf 0 nl))
          (buffer/blit buf buf 0 (+ nl 1))
          (buffer/popn buf (- (length buf) (max 0 (- (length buf) (+ nl 1)))))
          # Parse and forward
          (def cmd (parse-discover-line line))
          (when cmd
            (put cmd :caller caller)
            (protocol/send-message stream cmd)
            (def resp (protocol/read-message stream))
            (when (not= (get resp :status) "OK")
              (eprintf "[discover] %s: error: %s" script-path
                       (or (get resp :reason) "unknown"))))))))

  # Read stderr for error info
  (def err-buf (buffer/new 1024))
  (ev/read stderr 1024 err-buf)
  (when (> (length err-buf) 0)
    (eprintf "[discover] %s stderr: %s" script-path (string/trim (string err-buf))))

  (os/proc-wait proc))

(defn run-with-backoff
  "Run a discover script with exponential backoff on failure."
  [script-path set-prefix stream &opt caller-id max-backoff]
  (def max-wait (or max-backoff 300))
  (var backoff 1)
  (while true
    (try
      (do
        (discover-script-loop script-path set-prefix stream caller-id)
        # Normal exit — reset backoff
        (set backoff 1)
        (eprintf "[discover] %s exited normally, restarting in %ds" script-path backoff))
      ([err]
        (eprintf "[discover] %s error: %s, restarting in %ds"
                 script-path (string err) backoff)))
    (ev/sleep backoff)
    (set backoff (min (* backoff 2) max-wait))))

# --------------------------------------------------------------------------- #
# Walk template and find discover scripts
# --------------------------------------------------------------------------- #

(defn find-discover-scripts
  "Walk a template directory and find all discover executables."
  [template-dir]
  (def scripts @[])
  (def units-dir (string template-dir "/units"))
  (unless (os/stat units-dir) (break scripts))

  (each unit-entry (sort (os/dir units-dir))
    (def unit-dir (string units-dir "/" unit-entry))
    (when (= :directory (get (os/stat unit-dir) :mode))
      (def services-dir (string unit-dir "/services"))
      (when (os/stat services-dir)
        (each svc-name (sort (os/dir services-dir))
          (def svc-dir (string services-dir "/" svc-name))
          (when (= :directory (get (os/stat svc-dir) :mode))
            (def discover-path (string svc-dir "/discover"))
            (when (os/stat discover-path)
              (array/push scripts
                {:path discover-path
                 :unit unit-entry
                 :service svc-name
                 :caller (string "discover:" unit-entry "/" svc-name)})))))))
  scripts)

# --------------------------------------------------------------------------- #
# Main: discover daemon
# --------------------------------------------------------------------------- #

(defn connect-and-announce [socket-path]
  (def stream (net/connect :unix socket-path))
  (protocol/send-message stream {:command "ANNOUNCE" :type "discover"})
  (def resp (protocol/read-message stream))
  (unless (and resp (= (get resp :status) "OK"))
    (error (string "daemon rejected ANNOUNCE: "
                    (or (get resp :reason) (string/format "%j" resp)))))
  (eprintf "[discover] connected to daemon")
  stream)

(defn main [& args]
  (def opts @{:socket-path nil
              :template-dir "./template"
              :test-mode false})
  (var i 1)
  (while (< i (length args))
    (def arg (get args i))
    (cond
      (= arg "--socket") (do (++ i) (put opts :socket-path (get args i)))
      (= arg "--template") (do (++ i) (put opts :template-dir (get args i)))
      (= arg "--test-mode") (put opts :test-mode true)
      (= arg "--help")
      (do
        (print "bulwark-discover - Discover process manager")
        (print "")
        (print "Usage: bulwark-discover [options]")
        (print "")
        (print "Options:")
        (print "  --socket PATH    Unix socket path")
        (print "  --template DIR   Template directory (default: ./template)")
        (print "  --test-mode      Connect to test-mode daemon")
        (print "  --help           Show this help")
        (os/exit 0)))
    (++ i))

  (def socket-path
    (or (opts :socket-path)
        (if (opts :test-mode)
          (let [xdg (os/getenv "XDG_RUNTIME_DIR")]
            (if xdg (string xdg "/bulwark.sock") "./bulwark.sock"))
          "/run/bulwark/bulwark.sock")))

  # Find discover scripts
  (def scripts (find-discover-scripts (opts :template-dir)))
  (if (empty? scripts)
    (do
      (eprintf "[discover] no discover scripts found in %s" (opts :template-dir))
      (os/exit 0))
    (eprintf "[discover] found %d discover script(s)" (length scripts)))

  # Connect to daemon
  (def stream (connect-and-announce socket-path))

  # Register resources for managed sets
  (protocol/send-message stream
    {:command "REGISTER_RESOURCES"
     :resources (map |(get $ :caller) scripts)})
  (def reg-resp (protocol/read-message stream))
  (when (not= (get reg-resp :status) "OK")
    (eprintf "[discover] REGISTER_RESOURCES warning: %s"
             (or (get reg-resp :reason) "unknown")))

  # Launch each discover script in its own fiber
  (each script scripts
    (eprintf "[discover] launching: %s" (script :path))
    (ev/spawn
      (run-with-backoff (script :path) "" stream (script :caller))))

  # Keep main alive
  (while true
    (ev/sleep 3600)))
