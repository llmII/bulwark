# Bulwark

A privilege-separated policy firewall system for nftables (PF planned).

## What It Does

Bulwark manages your firewall through **policy firewalling**: traffic is first classified with tags, then verdicts are applied based on tags alone. Nothing is accepted in the tagging phase. Nothing is dropped without a tag check. Every dropped packet is logged.

The system is built around **Default Hostile** — every entity (host, VM, container, tunnel) is treated as already compromised. All traffic is denied unless explicitly allowed.

## How It Works

You write firewall rules in your target system's native syntax (nftables, PF) with a few `%` macros that Bulwark expands:

```jdn
{:tags {:nft ["tcp dport 22 ip saddr @trusted %mark host_ssh_trusted"
              "tcp dport 22 %mark host_ssh"]}
 :policy ["%match host_ssh_trusted accept"
          "%match host_ssh accept"]}
```

Bulwark compiles your template directory into a complete ruleset and safely applies it through a privilege-separated daemon.

## Architecture

- **`bulwark`** (unprivileged) — parses your templates, expands macros, compiles the ruleset
- **`bulwarkd`** (root, minimal) — applies the compiled ruleset, manages dynamic sets, handles rollback. Does not parse files or execute scripts.
- **`bulwark-discover`** — manages scripts that dynamically populate sets (ports, IPs)

Communication is over a Unix socket with UID/GID verification. The root daemon never reads config files or executes user scripts.

## Key Features

- **Tentative install with auto-rollback** — Juniper-style `commit confirmed`. If you don't confirm within the timeout, the old ruleset is restored automatically.
- **Dynamic sets and NAT maps** — discover processes populate firewall sets in real-time. Ephemeral services auto-revoke on disconnect.
- **Identity units** — per-UID/GID network policy on the host. The qbittorrent user can only reach the ports you allow.
- **Distributable units** — software authors can ship firewall units. Users import and configure them.
- **Testing mode** — run everything as your user. Compiled output goes to a local directory. No root, no live firewall changes.
- **Multi-backend** — nftables now, PF architecture in place for later.

## Quick Start

```sh
# Testing mode (no root needed)
bulwarkd --test-mode --output-dir ./test-output/ &
bulwark --test-mode compile
# Inspect ./test-output/ for the compiled ruleset

# Production
sudo systemctl start bulwarkd
bulwark compile --tentative --timeout 120
# Verify connectivity, then:
bulwark confirm
```

## Directory Structure

```
template/
├── site.jdn              # Your site config (interfaces, IPs, log level)
├── @global/              # Cross-cutting grants (DNS, ICMP)
├── @defaults/            # Per-entity-type constraints
│   ├── machine/          # All machines
│   │   ├── host/         # Host-specific
│   │   ├── vm/           # VM-specific
│   │   └── container/    # Container-specific
│   └── tunnel/           # All tunnels
├── @blocklists/          # Dynamic deny sets
└── units/                # Your firewallable objects
    ├── host/
    │   ├── unit.jdn      # Entity type declaration
    │   ├── config.jdn    # User-provided params
    │   ├── services/     # SSH, NFS, torrents, etc.
    │   └── identities/   # Per-UID policies
    ├── vm-01/
    └── wireguard/
```

## Documentation

- [DESIGN.md](DESIGN.md) — full technical design (developer reference)
