### supervisor.janet — Multi-process supervisor pattern
###
### Master process spawns worker children via os/pipe + os/spawn.
### Workers communicate via length-prefixed JDN over pipes.
### Master routes commands to workers by opcode.
### Workers are independently restartable: if one crashes,
### the others keep running and master respawns the dead one.
###
### Architecture:
###   Master (this process)
###   ├── fw-worker  (kernel mutator: applies rulesets, SET_ADD/DEL)
###   └── db-worker  (store writer: audit log, element tracking)

(import ./protocol)

# --------------------------------------------------------------------------- #
# Worker definition
# --------------------------------------------------------------------------- #

(defn make-worker-env
  "Create environment for a worker subprocess."
  [name role]
  @{:name name
    :role role
    :process nil         # os/spawn result
    :pipe-in nil         # pipe to send TO worker (master writes)
    :pipe-out nil        # pipe to read FROM worker (master reads)
    :alive false
    :restarts 0
    :last-crash nil})

# --------------------------------------------------------------------------- #
# Pipe-based IPC (length-prefixed JDN, same as socket protocol)
# --------------------------------------------------------------------------- #

(defn pipe-send
  "Send a JDN message over a pipe (file handle).
   Format: 4-byte big-endian length + JDN payload."
  [pipe msg]
  (def payload (string/format "%j" msg))
  (def len (length payload))
  (def header (buffer/new 4))
  (buffer/push-byte header (band (brshift len 24) 0xFF))
  (buffer/push-byte header (band (brshift len 16) 0xFF))
  (buffer/push-byte header (band (brshift len 8) 0xFF))
  (buffer/push-byte header (band len 0xFF))
  (ev/write pipe header)
  (ev/write pipe payload))

(defn pipe-recv
  "Read a JDN message from a pipe. Returns parsed struct or nil on EOF."
  [pipe]
  (def header (ev/read pipe 4))
  (when (or (nil? header) (< (length header) 4))
    (break nil))
  (def len (bor (blshift (get header 0) 24)
                (blshift (get header 1) 16)
                (blshift (get header 2) 8)
                (get header 3)))
  (when (or (<= len 0) (> len 4194304))  # 4MB max
    (break nil))
  (def payload (ev/read pipe len))
  (when (or (nil? payload) (< (length payload) len))
    (break nil))
  (parse payload))

# --------------------------------------------------------------------------- #
# Worker process lifecycle
# --------------------------------------------------------------------------- #

(defn spawn-worker
  "Spawn a worker subprocess. Returns updated worker env.
   The worker is a Janet script that reads commands from stdin
   and writes responses to stdout, length-prefixed JDN."
  [worker script-path &opt extra-args]
  (def to-worker (os/pipe))    # master writes → worker reads (stdin)
  (def from-worker (os/pipe))  # worker writes → master reads (stdout)

  (def args @["janet" script-path])
  (when extra-args (array/concat args extra-args))

  (def proc (os/spawn args :px
              {:in (to-worker 0)    # worker reads from pipe[0]
               :out (from-worker 1)} # worker writes to pipe[1]
              ))

  # Master side: write to pipe[1], read from pipe[0]
  (put worker :process proc)
  (put worker :pipe-in (to-worker 1))   # master writes here
  (put worker :pipe-out (from-worker 0)) # master reads here
  (put worker :alive true)
  worker)

(defn stop-worker
  "Stop a worker gracefully, then forcefully if needed."
  [worker]
  (when (worker :alive)
    (try
      (do
        # Send shutdown command
        (pipe-send (worker :pipe-in) {:command "SHUTDOWN"})
        # Wait briefly for graceful exit
        (os/proc-wait (worker :process))
        (put worker :alive false))
      ([_]
        # Force kill
        (try (os/proc-kill (worker :process)) ([_] nil))
        (put worker :alive false)))))

(defn respawn-worker
  "Respawn a crashed worker."
  [worker script-path &opt extra-args]
  (put worker :restarts (+ (worker :restarts) 1))
  (put worker :last-crash (os/time))
  (spawn-worker worker script-path extra-args))

# --------------------------------------------------------------------------- #
# Response reader — runs in its own fiber per worker
# --------------------------------------------------------------------------- #

(defn worker-response-reader
  "Fiber that reads responses from a worker and dispatches them.
   Calls `on-response` for each message, `on-crash` when pipe closes."
  [worker on-response on-crash]
  (try
    (forever
      (def msg (pipe-recv (worker :pipe-out)))
      (unless msg
        # EOF — worker died
        (put worker :alive false)
        (on-crash worker)
        (break))
      (on-response worker msg))
    ([err]
      (put worker :alive false)
      (on-crash worker))))

# --------------------------------------------------------------------------- #
# Supervisor — manages worker pool
# --------------------------------------------------------------------------- #

(defn create-supervisor
  "Create a supervisor that manages named workers."
  []
  @{:workers @{}
    :pending-responses @{}  # correlation-id -> {:stream :command}
    :next-corr-id 0})

(defn supervisor-add-worker
  "Add a worker to the supervisor."
  [sup name worker]
  (put-in sup [:workers name] worker))

(defn supervisor-route
  "Route a command to the appropriate worker."
  [sup worker-name msg &opt corr-id]
  (def worker (get-in sup [:workers worker-name]))
  (unless (and worker (worker :alive))
    (break {:err (string "worker " worker-name " not available")}))
  (def send-msg (merge @{} msg))
  (when corr-id (put send-msg :_corr corr-id))
  (try
    (do
      (pipe-send (worker :pipe-in) send-msg)
      {:ok true})
    ([err]
      {:err (string "failed to send to " worker-name ": " err)})))

(defn supervisor-broadcast
  "Send a message to all alive workers."
  [sup msg]
  (each [name worker] (pairs (sup :workers))
    (when (worker :alive)
      (try
        (pipe-send (worker :pipe-in) msg)
        ([_] nil)))))

# --------------------------------------------------------------------------- #
# OOM Score management (Linux-specific)
# --------------------------------------------------------------------------- #

(defn set-oom-score
  "Set OOM score adjustment for the current process.
   -1000 = unkillable, 1000 = kill first."
  [score]
  (try
    (spit "/proc/self/oom_score_adj" (string score))
    ([err]
      # Non-fatal: works only on Linux with sufficient privileges
      nil)))

(defn protect-master
  "Make the master process unkillable by OOM killer."
  []
  (set-oom-score -1000))
