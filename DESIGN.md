# Bulwark Design Document

> Developer-facing reference. See [README.md](README.md) for the user-facing overview.

---

## 1. Architecture: Privilege Separation

```
┌──────────────────────────────┐     ┌───────────────────────────────┐
│         bulwark (app)        │     │       bulwarkd (daemon)       │
│                              │     │                               │
│  Runs as: user:bulwark       │     │  Runs as: root                │
│  Does:                       │     │  Does:                        │
│   • Parse template dir       │     │   • Apply compiled rulesets   │
│   • PEG-expand % macros      │────▶│   • Manage sets/maps          │
│   • Resolve vars/params      │ IPC │   • Tentative install/rollback│
│   • Run discover scripts     │     │   • Serve manifest queries    │
│   • Compile to native syntax │     │   • Verify client UID/GID     │
│   • Send commands to daemon  │     │   • React to predefined cmds  │
│   • Query SQLite read-only   │     │   • Origin tracking (audit)   │
│                              │     │                               │
│  Does NOT:                   │     │  Does NOT:                    │
│   • Run as root              │     │   • Parse any files           │
│   • Apply firewall rules     │     │   • Execute any scripts       │
│   • Modify nftables directly │     │   • Read config/template dirs │
│                              │     │   • Expand macros             │
│                              │     │   • Resolve variables         │
└──────────────────────────────┘     └───────────────────────────────┘
         │                                         │
         │   Unix Socket: /run/bulwark/bulwark.sock│
         │   owner: root:bulwark  mode: 0660       │
         └─────────────────────────────────────────┘
```

The daemon uses `getpeerid()` (portable across Linux/BSD) to verify every connecting process.

---

## 2. Compiler DSL

Bulwark is **not** a firewall language. **Tags** use native syntax (nftables/PF) with `%` macros. **Policy is DSL-only** — it exclusively uses `%match` with a verdict. `%` is illegal in nftables and PF identifiers.

> Re-tagging (matching a prior tag to apply a new mark) uses native syntax + `%tagged` in the **tags** section, not policy.

### Policy Implicit Behavior

Every policy rule gets these automatically unless the user provides their own:
- `%counter` — always added (no opt-out)
- `%log(trace, "unit/service tag_name verdict")` — default level is **trace**. Catch-all drops use **error** level.
- `%comment "unit/service"` — compiler origin comment. If the user writes their own `%comment "my note"`, the compiler **appends** its origin: `"my note [host/ssh]"`.

User overrides replace the default (e.g., `%log(info, "SSH")` replaces the implicit trace), but `%comment` always appends.

### Macros

| Macro | Purpose | Context |
|---|---|---|
| `%var name value` | DSL variable | vars |
| `%mark name` | Set tag | tags only |
| `%match name accept\|drop` | Match tag + verdict | policy only |
| `%negate unit:mark for @set` | Compiler exclusion set | tags only |
| `%discover("query")` | Dynamic set via discover executable | anywhere a set ref is valid |
| `%discover("file:/path")` | Dynamic set read from a file | anywhere a set ref is valid |
| `%tagged name` | Match prior tag (re-tagging) | tags only |
| `%log(level, "msg")` | Conditional log with rate limit | implicit in policy, explicit in tags |
| `%counter` | Packet/byte counter | implicit in policy, explicit in tags |
| `%comment "note"` | User comment (compiler origin appended) | implicit in policy, explicit in tags |
| `%route(name)` | Policy routing (Phase 4) | policy only |
| `%antispoof $if` | Anti-spoofing rules | tags (future) |
| `%bogon` | Martian network drop | tags (future) |

### Direction-Aware Rules

Every rule is bound to a direction: **input**, **output**, or **forward**. The compiler generates separate tag and policy chains per direction. Rules only appear in their declared direction — services that only accept inbound traffic don't pollute the output chain.

```jdn
# SSH — input only
{:input
  {:tags {:nft "ip saddr $allowed_sources ip daddr $host_ip tcp dport $listen_port ct state new %mark host_ssh"}
   :policy "%match host_ssh accept"}}

# Host outbound — output only
{:output
  {:tags {:nft ["ip saddr $host_ip tcp dport $allowed_ports_tcp ct state new %mark host_outbound"
                "ip saddr $host_ip udp dport $allowed_ports_udp ct state new %mark host_outbound"]}
   :policy "%match host_outbound accept"}}

# VM forwarded traffic — forward chain
{:forward
  {:tags {:nft "ip saddr $vm_ip ip daddr $host_ip tcp dport 22 ct state new %mark vm_to_host_ssh"}
   :policy "%match vm_to_host_ssh accept"}}
```

Legacy flat format (`:tags`/`:policy` at top level) auto-maps to input for backward compatibility.

### JDN Rule Format

Rules are **strings or arrays of strings**. Arrays are the standard format for multi-line rules — each element is one rule. No string mangling.

```jdn
# Single rule (string)
{:input {:tags {:nft "tcp dport 22 %mark host_ssh"}
         :policy "%match host_ssh accept"}}

# Multiple rules (array)
{:input {:tags {:nft ["tcp dport 22 ip saddr @trusted_ips %mark host_ssh_trusted"
                      "tcp dport 22 %mark host_ssh"]}
         :policy ["%match host_ssh_trusted accept"
                  "%match host_ssh accept"]}}
```

Policy has no backend key — it's pure DSL. Tags use per-backend blocks. Backend key optional for single-platform.

> **Current target: nftables.** PF backend is designed for but not implemented (Phase 4).

### Constraint Validation

The compiler enforces structural constraints:

**Forbidden in `:tags`** — these are verdict/flow-control keywords that break tag→policy separation:

`accept` `drop` `reject` `queue` `continue` `return` `jump` `goto`

If any of these appear as whole words in a tag rule (outside quoted strings), the compiler errors. Users should never construct chain flow — dispatch chains are compiler-generated.

**Forbidden in `:policy`** — any native firewall syntax. Policy is DSL-only (`%match name accept|drop`).

---

## 3. Service Params and Configuration

### The "Everything is Hostile" Principle

Rules must be maximally specific. **No bare IPs, ports, or UIDs in rule templates.** All concrete values come through params or sets, forcing the deploying user to explicitly declare what they're allowing.

### Param Declaration

Services declare required params with types, defaults, and documentation:

```jdn
# rules.jdn
{:params {:listen_port {:type "inet_service" :default 22
                        :comment "SSH port"}
          :allowed_sources {:type "ipv4_addr" :required true
                            :comment "Source IPs/subnets allowed to SSH in"}}
 :doc "Inbound SSH access. Requires explicit source restriction."
 :input
  {:tags {:nft "ip saddr $allowed_sources ip daddr $host_ip tcp dport $listen_port ct state new %mark host_ssh"}
   :policy "%match host_ssh accept"}}
```

### Param Resolution Layering

```
site.jdn :params      →  base layer (host_ip, local_net, vm_net)
  unit.jdn :params    →  unit layer (overrides site)
    config.jdn         →  user-supplied per-service values
      service defaults →  fallback from :params :default
```

Missing required params with no default → **compile error**.

### Config.jdn Aliasing

`config.jdn` values can reference site/unit params via `$name`:

```jdn
# site.jdn
{:params {:host_ip "10.127.0.4"
          :local_net "10.127.0.0/24"}}

# services/ssh/config.jdn — references site param
{:allowed_sources "$local_net"}
```

`$local_net` expands to `10.127.0.0/24` from site params. This enables define-once, use-everywhere.

### Per-Unit Documentation

Services declare `:doc` strings. `bulwark inspect <service>` surfaces:
- Service description
- Required params with types and comments
- Example config.jdn values
- Which directions the service uses

Zero daemon interaction — pure template parsing.

### Discover-Supported Params

Params can be resolved via `%discover`:
```jdn
{:params {:dynamic_ports {:type "inet_service"
                          :source "%discover(\"query_ports\")"}}}
```

---

## 4. Abstractions (12)

| # | Abstraction | Description |
|---|---|---|
| 1 | **Unit** | Firewallable object. Directory under `units/`. Declares entity type in `unit.jdn`. |
| 2 | **Entity Type** | `machine` (host/vm/container) or `tunnel`. Determines @defaults inheritance. |
| 3 | **Service** | App/protocol within a unit. `services/name/rules.jdn`. Installable into multiple unit types. |
| 4 | **Tag (Mark)** | Named label. `%mark` sets, `%match` checks. One per packet, last-match-wins. |
| 5 | **Set** | Dynamic collection (IPs, ports). Static or discover-populated. |
| 6 | **Dispatch Chain** | Compiler-generated skeleton. Users never write these. Per-direction. |
| 7 | **Log Level** | Global, per-rule via `%log()`. Levels: trace/debug/info/warn/error. |
| 8 | **Blocklist** | Pre-filter/post-policy deny sets. Populated by external tools via socket. |
| 9 | **@global** | Cross-cutting grants (ICMP). Evaluated first. Minimal — no blanket loopback. |
| 10 | **NAT Layer** | Optional `:nat` per-unit/service. Dynamic via maps. |
| 11 | **User Parameter** | Declared in service `rules.jdn :params`. User fills in `config.jdn`. |
| 12 | **Identity** | UID/GID-scoped sub-unit under host `identities/`. |

### Dispatch Chain Order

The compiler generates this fixed dispatch skeleton **per direction** (input/output/forward):

```
1. ct state established/related → accept       (stateful fast path)
2. ct state invalid → drop                     (invalid packets)
3. Pre-filter (@blocklists, pre-tag) → drop     (sshguard, kill_list, geoblock)
4. Tags phase (per-unit/service/identity)       (%mark, no verdicts)
5. Policy phase (per-unit/service/identity)     (%match → accept/drop)
6. Post-policy (@blocklists, post-policy)       (optional, rarely needed)
7. Catch-all drop + %log(error)                 (everything untagged)
```

Output chain can use `policy accept` when appropriate. Users write rules for steps 4 and 5. Steps 1-3, 6-7 are compiler-generated.

### Blocklist Definitions

```jdn
# @blocklists/definitions.jdn
{:pre-filter
   {:@sshguard {:type "ipv4_addr"
                :flags ["dynamic" "timeout"]
                :comment "sshguard / fail2ban auto-populated"}
    :@kill_list {:type "ipv4_addr"
                 :comment "manual admin blocklist"}}
 :post-policy
   {:@honeypot {:type "ipv4_addr"
                :comment "IPs that hit honeypot ports"}}}
```

Set element persistence is optional (see §6 SQLite).

---

## 5. IPC Protocol (20 Commands)

Socket: `/run/bulwark/bulwark.sock`, `root:bulwark`, `0660`. Length-prefixed JDN. Platform-agnostic names.

| Command | Sender | Purpose |
|---|---|---|
| `ANNOUNCE` | any | Client ID + ACL verification |
| `APPLY_RULESET` | app | Full atomic replacement |
| `APPLY_INCREMENTAL` | app | Transactional chain add/replace/delete |
| `APPLY_TENTATIVE` | app | Ruleset with rollback timer |
| `CONFIRM` | app | Confirm tentative |
| `ROLLBACK` | app | Rollback to snapshot |
| `SET_ADD` | app, discover | Add set elements (optional TTL, caller ID) |
| `SET_DEL` | app, discover | Remove set elements |
| `SET_FLUSH` | app | Flush set |
| `SET_LIST` | app | List set elements |
| `MAP_ADD` | app, discover | Add map entries (NAT/RDR) |
| `MAP_DEL` | app, discover | Remove map entries |
| `STATE_KILL` | app | Scoped session kill |
| `COUNTER_RESET` | app | Reset counters |
| `QUERY_MANIFEST` | app | Tag/set/map manifest |
| `QUERY_COUNTERS` | app | Counter values |
| `LOG_LEVEL` | app | Change log level |
| `REGISTER_RESOURCES` | discover | Declare managed sets/maps |
| `SUBSCRIBE` | any | Subscribe to events |
| `STATUS` | app | Health, hash, timers |

Responses: `OK {data}` or `ERROR {code, reason}`.

### Origin Tracking

Every `SET_ADD` / `MAP_ADD` includes caller identification:

```jdn
{:command "SET_ADD"
 :set "@sshguard"
 :element "10.0.0.5"
 :ttl 3600
 :caller "fail2ban_watcher"
 :session "session-42"}
```

The daemon records who added what, when, enabling `bulwark query 10.0.0.5` to trace: *"IP blocked in @sshguard by fail2ban_watcher at 22:04, defined in ssh/rules.jdn"*. The app cross-references daemon audit data with local template files — daemon stays dumb, app gets smart.

### Translation Maps

On `APPLY_RULESET`, the app can include a translation map:

```jdn
{:translation {:marks {:host_ssh {:unit "host" :service "ssh"
                                   :file "services/ssh/rules.jdn"}}
               :sets {:@sshguard {:file "@blocklists/definitions.jdn"}}}}
```

The daemon stores this alongside the manifest. When the app queries "why is 10.0.0.5 blocked?", it can map from the runtime set name back to the source file.

### Client Categories

- **Oneshot:** `bulwark` app, management commands
- **Persistent (managed):** `bulwark-discover` manages simple scripts via stdin/stdout
- **Persistent (direct):** complex programs connect to socket themselves

### On-Disconnect

| Mode | Behavior |
|---|---|
| `"flush"` | Sets/maps revoked instantly |
| `"keep"` (default) | Stale but functional |
| `"keep_ttl N"` | Keep N seconds, then flush |

### ACL

Only the app can send ACL. Hierarchical, UID arrays, covers sets and maps.

---

## 6. V2 Daemon Architecture: Multi-Process Supervisor

### Problem: Throughput Under DDoS

A single-threaded daemon spawning `nft` processes cannot handle 50+ IP/sec influx during a DDoS event. The architecture must scale to hundreds of thousands of updates per second.

### Direct Kernel API (No Process Spawning)

| Platform | API | Library | Mechanism |
|---|---|---|---|
| **Linux** | Netlink | `libnftnl` + `libmnl` | Binary Netlink messages, atomic batch commits |
| **FreeBSD** | ioctl | `/dev/pf` | `DIOCRADDADDRS` / `DIOCRDELADDRS` |

Janet C-FFI bindings expose these directly. A single Netlink payload can batch 10,000 IP block commands and commit atomically in microseconds.

For V1, `nft -f -` via stdin remains the APPLY path. The direct API is used for hot-path operations (SET_ADD/SET_DEL) in V2.

### Process Architecture

```
bulwarkd (Master / Router)
├── OOM score: -1000 (unkillable)
├── Binds /run/bulwark/bulwark.sock
├── Authenticates clients (getpeerid)
├── Routes by opcode (zero-copy when possible)
│
├── [pipe] → fw-worker (Kernel Mutator)
│            C-FFI: libnftnl/libmnl or /dev/pf ioctl
│            Sends ACK/ERR back to Master
│
├── [pipe] → db-worker (SQLite Writer)
│            Receives only ACK'd operations
│            Runs as reduced privileges
│            Independently restartable
│
└── [pipe] → (future: per-opcode workers for flood isolation)
```

**Self-Healing:** Master watches children via `SIGCHLD` / `waitpid`. If db-worker OOM-kills, fw-worker keeps defending. Master respawns dead workers transparently.

**Flood Isolation:** Discover clients that exceed rate limits get disconnected from master. Future: dedicated per-opcode worker processes that bad clients connect to directly, isolating them from the main socket.

### Event-Sourced Write-Through

```
discover-proc → master → fw-worker → kernel
                                    ↓ (ACK)
                              master → db-worker → SQLite
```

SQLite records **reality, not intent**. Only operations ACK'd by the kernel get written. This eliminates phantom state (database says IP is blocked, kernel isn't blocking it).

**Eventual Consistency:** 2ms lag between kernel block and SQLite commit is acceptable. The shield is instant; the paperwork catches up.

### Internal Binary Protocol (V2)

Between master and workers, a TLV header for zero-parse routing:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Target Worker (16-bit)     |      Command Opcode (16-bit)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Payload Length (32-bit)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Network byte order (`ntohl`/`ntohs`). Master reads 8 bytes, routes by target worker, never loads payload into its own memory space.

### SQLite State Persistence

Database: `/var/lib/bulwark/state.db`

```sql
PRAGMA journal_mode = WAL;      -- readers don't block writers
PRAGMA synchronous = NORMAL;    -- crash-safe in WAL mode
```

Tables: `orchestrators`, `firewall_sets`, `active_elements` (with `expires_at` for TTL), `audit_log` (append-only).

**Boot recovery:** Daemon queries `active_elements WHERE expires_at IS NULL OR expires_at > now()`, batches into single Netlink payload, injects into kernel before opening socket.

**Read separation:** `bulwark` app opens SQLite read-only (WAL allows concurrent readers). Complex queries happen in user-space without touching daemon. File permissions: `root:bulwark 0640`.

### Storage Backend Abstraction

V1: flat JDN files (tag-db). V2: SQLite. The storage layer should be abstracted so future backends (e.g., specialized K/V stores) can be swapped.

---

## 7. Negation: Compiler-Resolved Exclusion Sets

Negation is compile-time only. No ct mark.

1. Service declares `{:negatable true}` in metadata.
2. Another unit declares `%negate host:nfs for @vm_01_ips`.
3. Compiler creates set `@neg_host_nfs_ips`, populates with VM-01's IPs.
4. Tagging rule compiles to: `ip saddr != @neg_host_nfs_ips ...`

Dimensions: IP sets, UID, GID. Multiple units can negate the same service.

---

## 8. Identity Units (UID/GID)

Host-scoped sub-units under `identities/`. Compiler auto-injects `meta skuid`/`meta skgid`.

```text
units/host/identities/qbittorrent/
  identity.jdn    # {:uid "qbittorrent" :negatable true}
  rules.jdn       # Rules WITHOUT meta skuid — compiler adds it
  discover         # Optional
```

User writes tags normally; compiler prepends `meta skuid qbittorrent` to every rule. Unlisted UIDs are denied by default.

---

## 9. NAT Maps

nftables named maps enable dynamic NAT/RDR via `MAP_ADD`/`MAP_DEL`.

| Type | Key | Value |
|---|---|---|
| DNAT | dport | ip . port |
| DNAT (scoped) | subnet . dport | ip . port |
| SNAT | src_ip | translated_ip |
| Redirect | dport | redirect_port |

On-disconnect `"flush"` revokes NAT entries too.

---

## 10. Compilation Pipeline

```
bulwark app (non-root)
═══════════════════════
1. Parse site.jdn (backend, params, log level)
2. Walk units/, read unit.jdn, determine entity types
3. Load @defaults/ (cascade: machine/ → machine/{subtype}/)
4. Load @global/, @blocklists/
5. For each unit:
   a. Load unit.jdn params, config.jdn
   b. For each service:
      - Read rules.jdn, resolve :params from config.jdn (aliasing via $ref)
      - PEG-parse for % macros per direction (input/output/forward)
      - Expand vars/marks/matches per direction
      - Validate constraints
6. Assemble direction-specific dispatch chains
7. Emit compiled blob + manifest + ACL + translation map
8. Connect to bulwarkd, ANNOUNCE, APPLY_TENTATIVE
         │
         ▼
bulwarkd (root)
═══════════════
9.  Verify UID/GID via getpeerid()
10. Save current as rollback snapshot (in-memory)
11. Apply via direct kernel API (V2) or pipe to nft (V1)
12. If success: start tentative timer, store manifest + translation map
13. If failure: ERROR, keep old ruleset
```

---

## 11. Staging Security

- Rulesets **never written to /tmp**. Pipe to `nft -f -` via stdin (in-memory preferred), or daemon-owned `/run/bulwark/staging/` (root:root, 0700).
- Rollback snapshots and hashes always in-memory.

---

## 12. Testing Mode

`bulwarkd --test-mode --output-dir ./test-output/`:
- Both daemon and app run as current user (non-root)
- Socket at `$XDG_RUNTIME_DIR/bulwark.sock` or `./bulwark.sock`
- APPLY commands write timestamped files instead of executing nft
- SET/MAP ops logged to journal file
- `nft -c -f` dry-run still runs if available
- Integrity watchdog disabled

---

## 13. Daemon Capabilities

- **Set TTL**: auto-expiring elements (sshguard bans) — nftables `timeout` flag, kernel-managed
- **Set Persistence**: optional SQLite-backed recovery after reboot (V2)
- **State Kill**: scoped session termination (conntrack -D / pfctl -k)
- **Counter Reset**: per-chain or all
- **Integrity Watchdog**: periodic hash, detects external nft changes
- **Event Subscription**: tentative_expiring, discover_disconnect, integrity_mismatch
- **Coalesced Commits**: high-frequency SET_ADD batched into single kernel payload + single audit write

### Phase 4 Macros

- **`%route(name)`**: Policy-level routing. PF: `reply-to`/`route-to`. nft: routing fwmark for `ip rule`.

---

## 14. Directory Structure

```text
template/
├── site.jdn                       # Site config + :params (host_ip, local_net)
├── @global/rules.jdn              # ICMP echo (minimal, no blanket loopback)
├── @defaults/
│   ├── machine/
│   │   ├── rules.jdn              # All-machine defaults
│   │   ├── host/rules.jdn
│   │   ├── vm/rules.jdn
│   │   └── container/rules.jdn
│   └── tunnel/rules.jdn
├── @blocklists/definitions.jdn
├── @log-channels/default.jdn
└── units/
    ├── host/
    │   ├── unit.jdn                # {:type "machine" :subtype "host"}
    │   ├── config.jdn              # Unit-level user values
    │   ├── services/
    │   │   ├── ssh/
    │   │   │   ├── rules.jdn       # :params, :doc, :input/:output
    │   │   │   └── config.jdn      # {:allowed_sources "$local_net"}
    │   │   ├── navidrome/
    │   │   │   ├── rules.jdn
    │   │   │   └── config.jdn
    │   │   ├── outbound/
    │   │   │   ├── rules.jdn
    │   │   │   └── config.jdn
    │   │   └── nfs/
    │   │       ├── rules.jdn
    │   │       └── config.jdn
    │   └── identities/
    │       └── qbittorrent/
    ├── vm-01/
    │   ├── unit.jdn
    │   └── services/               # Can reuse same service templates
    └── wireguard/
        └── unit.jdn
```

---

## 15. Ordering

- `@global` first → regular units → `host` last (anti-lockout)
- Within a unit: non-prefixed (alphabetical), then numeric-prefixed descending (50 before 10). Lower prefix = higher priority = last word.

---

## 16. Discover Process Management

Three patterns:
1. **`bulwark-discover`**: manages simple scripts (stdin/stdout/stderr). Translates to SET_ADD/MAP_ADD.
2. **Direct socket**: complex programs connect directly. Ephemeral via `on_disconnect: "flush"`.
3. **`bulwark-shim`** (future): JSON→JDN bridge for non-JDN programs.

Discovery protocol: stdin/stdout JSON. stderr = error → restart with exponential backoff.

`%discover("file:/path/to/portlist")` reads set values from a file — useful for static-ish data managed by external tools. File type annotation determines parser: pairs, tuples, or one-per-line.

---

## 17. Security Properties

| Property | Mechanism |
|---|---|
| Parser bugs can't escalate to root | Parsing in unprivileged app |
| Discover scripts can't escalate | Managed by bulwark-discover, never daemon |
| Malicious JDN can't compromise firewall | Daemon never reads JDN |
| Socket access control | root:bulwark, 0660, getpeerid() |
| Per-unit authorization | ACL restricts UIDs → resources |
| Accidental lockout | Tentative install + auto-rollback |
| Ephemeral services | on_disconnect: "flush" |
| Unauthorized changes | Integrity watchdog |
| Incremental atomicity | APPLY_INCREMENTAL all-or-nothing |
| Staging security | Never /tmp, in-memory preferred |
| Daemon OOM resistance | Master process: oom_score_adj -1000 |
| Worker crash isolation | Master respawns dead workers |
| Audit immutability | SQLite records kernel ACKs only |

---

## 18. Testing Infrastructure

Primary testing uses **testing mode** (non-root, output to files). For integration testing with a live firewall:

- Ephemeral VM (qemu, minimal image, ram-only / tmpfs root) spun up for each test run
- Bulwark applied inside the VM, connectivity assertions run from host
- VM torn down after test — no persistent state
- Scaffolding for automated VM creation/teardown to be designed when Phase 2 reaches integration testing
