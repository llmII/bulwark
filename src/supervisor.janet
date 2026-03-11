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
(import ./tlv)

# --------------------------------------------------------------------------- #
# Worker definition
# --------------------------------------------------------------------------- #

(defn make-worker-env
  "Create environment for a worker subprocess."
  [name role worker-id]
  @{:name name
    :role role
    :worker-id worker-id
    :process nil         # os/spawn result
    :pipe-in nil         # pipe to send TO worker (master writes)
    :pipe-out nil        # pipe to read FROM worker (master reads)
    :alive false
    :restarts 0
    :last-crash nil})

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
        # Send shutdown command (to target worker)
        (def encoded (tlv/encode-message (worker :worker-id) tlv/OP_SHUTDOWN {}))
        (ev/write (worker :pipe-in) encoded)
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
# Supervisor — manages worker pool
# --------------------------------------------------------------------------- #

(defn create-supervisor
  "Create a supervisor that manages named workers."
  []
  @{:workers @{}               # name -> worker
    :workers-by-id @{}         # id -> worker
    :pending-responses @{}  # correlation-id -> {:stream :command}
    :next-corr-id 0})

(defn supervisor-add-worker
  "Add a worker to the supervisor."
  [sup name worker]
  (put-in sup [:workers name] worker)
  (put-in sup [:workers-by-id (worker :worker-id)] worker))

(defn supervisor-forward
  "Zero-parse forward of a TLV payload to a worker by ID."
  [sup header payload-bytes]
  (def target-id (header :target))
  (def target-worker (get-in sup [:workers-by-id target-id]))
  (if (and target-worker (target-worker :alive))
    (try
      (do
        (ev/write (target-worker :pipe-in) (tlv/encode-header target-id (header :opcode) (length payload-bytes)))
        (ev/write (target-worker :pipe-in) payload-bytes)
        {:ok true})
      ([err] {:err (string "failed to forward to worker " target-id ": " err)}))
    {:err (string "worker " target-id " not alive or unknown")}))

# --------------------------------------------------------------------------- #
# Response reader — runs in its own fiber per worker
# --------------------------------------------------------------------------- #

(defn worker-response-reader
  "Fiber that reads responses from a worker and dispatches them.
   Calls `on-manager-msg` for manager-bound messages, routes others to workers."
  [worker sup on-manager-msg on-crash]
  (try
    (forever
      (def header (tlv/read-header (worker :pipe-out)))
      (unless header
        # EOF — worker died
        (put worker :alive false)
        (on-crash worker)
        (break))
      
      (def payload (ev/read (worker :pipe-out) (header :length)))
      (if (= (header :target) tlv/WORKER_MANAGER)
        (on-manager-msg worker (parse payload))
        (supervisor-forward sup header payload)))
    ([err]
      (put worker :alive false)
      (on-crash worker))))

(defn supervisor-route
  "Route a parsed command to the appropriate worker from manager."
  [sup worker-name opcode msg &opt corr-id]
  (def worker (get-in sup [:workers worker-name]))
  (unless (and worker (worker :alive))
    (break {:err (string "worker " worker-name " not available")}))
  (def send-msg (merge @{} msg))
  (when corr-id (put send-msg :_corr corr-id))
  (try
    (do
      (def encoded (tlv/encode-message (worker :worker-id) opcode send-msg))
      (ev/write (worker :pipe-in) encoded)
      {:ok true})
    ([err]
      {:err (string "failed to send to " worker-name ": " err)})))

(defn supervisor-broadcast
  "Send a parsed message to all alive workers."
  [sup opcode msg]
  (each [name worker] (pairs (sup :workers))
    (when (worker :alive)
      (try
        (let [encoded (tlv/encode-message (worker :worker-id) opcode msg)]
          (ev/write (worker :pipe-in) encoded))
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
