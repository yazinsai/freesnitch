# FreeSnitch

Headless, per-app and per-host bandwidth tracker and CLI for **macOS** and **Linux**.

Forked from [isaaclins/freesnitch](https://github.com/isaaclins/freesnitch) and stripped down to remove the GUI, world map, menubar, profiles, DNS proxy, blocklists, and `pfctl` — leaving lightweight background metering into SQLite, a shared CLI (`freesnitch`), and optional per-`(app, host)` blocking on macOS.

## What it does

- **Per-`(app, host)` bandwidth metering** into a local SQLite database (`usage.sqlite`) with 1-minute (2d), 1-hour (45d), and 1-day (400d) rollups.
- **No VPN double-counting:** VPN/tunnel interfaces and daemons (Proton VPN, Tailscale, WireGuard, OpenVPN, etc.) are tracked separately and excluded from primary totals by default (`--include-tunnels` to show them).
- **Consistent CLI across macOS and Linux:** identical `usage`, `live`, `status`, `doctor`, and `version` commands, table output, and `--json` envelope.
- **macOS per-`(app, host)` firewall rules:** default-allow Network System Extension with `block`, `allow`, `rules`, and `unblock`.
- **Linux Docker-aware metering:** passive CO-RE eBPF socket hooks with container name attribution (`comm [container-name]`), passive DNS hostname resolution, and automatic exclusion of on-host Docker/VM bridge subnets so container-to-container chatter never inflates WAN totals.
- **Zero telemetry, zero accounts:** everything stays local on disk.

## CLI

```bash
# Bandwidth queries (macOS + Linux)
freesnitch usage --since 7d --by app --sort total --top 15
freesnitch usage --since 7d --by app-host --sort out --top 15
freesnitch usage --since 24h --app Safari --by host
freesnitch usage --since 30d --by host --sort total --json
freesnitch live --interval 2 --top 15

# Health & status (macOS + Linux)
freesnitch doctor
freesnitch status
freesnitch version

# Per-(app, host) firewall rules (macOS only, default-allow)
freesnitch block curl example.com
freesnitch allow curl example.com --port 443 --direction out
freesnitch rules
freesnitch unblock <id-prefix>
```

### `usage` flags

| Flag | Values / Notes |
|---|---|
| `--since` | `1h`, `24h`, `7d`, `30d`, `YYYY-MM-DD`, or RFC 3339 |
| `--until` | End timestamp (defaults to now) |
| `--by` | `app`, `host`, or `app-host` |
| `--sort` | `total`, `out`, or `in` |
| `--app` | Filter by app/process name |
| `--host` | Filter by host (supports `*.example.com`) |
| `--top` | Limit output rows |
| `--include-tunnels` | Include VPN/tunnel rows in totals |
| `--json` | Machine-readable JSON envelope |

## macOS

### Architecture

- **`FreeSnitch.app`** (`Sources/GUI/FreeSnitchApp.swift`): background-only host app (`NSApplication.ActivationPolicy.prohibited`) that registers itself as a login item, registers the privileged helper via `SMAppService.daemon`, and activates the Network System Extension.
- **`FreeSnitchHelper`** (`Sources/Helper/`): root daemon that meters flows (`UsageMeter`), persists rollups to `/Library/Application Support/FreeSnitch/usage.sqlite` (`UsageStore`), and manages rules in `rules.sqlite` (`RuleStore`).
- **`NetExt`** (`Sources/NetExt/`): `NEFilterDataProvider` system extension that observes per-process flows and enforces `block`/`allow` rules.
- **`freesnitch`** (`Sources/CLI/`): CLI binary bundled at `/Applications/FreeSnitch.app/Contents/Helpers/freesnitch` (typically symlinked into `/opt/homebrew/bin/freesnitch` or `/usr/local/bin/freesnitch`).

### Build & install

Requires macOS 13+, Xcode, and `xcodegen` (`brew install xcodegen`).

```bash
# Signed/notarized fork build with Network System Extension (project-netext.yml):
bash Scripts/fork/build.sh

# Or generate an unsigned contributor project without the system extension:
xcodegen generate --spec project.yml
xcodebuild -project FreeSnitch.xcodeproj -scheme FreeSnitch -configuration Release \
  -derivedDataPath build build
```

Install `FreeSnitch.app` in `/Applications`, launch it once, approve the background helper in **System Settings > General > Login Items & Extensions**, and approve the Network System Extension when prompted.

### Tests & uninstall

```bash
bash Scripts/test_cli.sh
bash Scripts/test_usage.sh
bash Scripts/test_recent_host_names.sh

# Uninstall (after disabling helper/extension in System Settings):
sudo bash Scripts/uninstall_freesnitch.sh --yes
# Also delete usage/rule SQLite databases:
sudo bash Scripts/uninstall_freesnitch.sh --yes --remove-database
```

## Linux

Passive eBPF metering daemon + CLI (`freesnitch`) for Ubuntu/Debian (Linux 5.8+ with kernel BTF). No firewall interception, zero runtime dependencies (single static `CGO_ENABLED=0` Go binary).

### How it works

- **CO-RE eBPF metering (`linux/internal/ebpf`):** attaches BTF `fentry`/`fexit` probes (`tcp_sendmsg`, `tcp_cleanup_rbuf`, `udp_sendmsg`, `udpv6_sendmsg`, `udp_recvmsg`, `udpv6_recvmsg`), capturing `comm` in-kernel so short-lived processes (`curl`, etc.) are attributed accurately.
- **Passive DNS resolution (`linux/internal/dns`):** sniffs UDP/53 replies via `AF_PACKET` across all interfaces (including `lo`/`127.0.0.53` for `systemd-resolved`, Wi-Fi/Ethernet, Docker bridges, and `tailscale0`), follows CNAME chains, and falls back to `/etc/hosts`.
- **Docker & local bridge filtering (`linux/internal/proc`, `linux/internal/daemon`):** labels container processes as `comm [container-name]`, automatically excludes loopback, host self-IPs, and local bridge subnets (`docker*`, `br-*`, `/sys/class/net/*/bridge`), and classifies VPN/tunnel daemons (`tailscaled`, WireGuard, OpenVPN, etc.) as tunnels.
- **SQLite & IPC:** writes `/var/lib/freesnitch/usage.sqlite` (WAL mode, `0644`, readable without `sudo`) and serves live flushes over `/run/freesnitch/freesnitchd.sock`.

### Build & install

```bash
# Cross-compile static linux/amd64 binary (e.g. from macOS or Linux) and run tests:
cd linux
make test
make build-linux

# Copy dist/freesnitch, packaging/freesnitchd.service, and packaging/install.sh
# to the Linux host, then install and start the systemd unit:
sudo bash install.sh

# Verify (no sudo needed):
freesnitch doctor
freesnitch status
freesnitch usage --since 1h --by app-host --sort total
```

See [linux/README.md](linux/README.md) for eBPF regeneration (`make generate`) and Linux-specific details.

## Shared SQLite schema

Both macOS (`/Library/Application Support/FreeSnitch/usage.sqlite`) and Linux (`/var/lib/freesnitch/usage.sqlite`) use the same schema:

- `usage_apps` — app/process/container identity and `kind` (`process`, `app`, `tunnel`)
- `usage_hosts` — resolved domain names or remote IPs
- `usage_buckets` (`WITHOUT ROWID`) — `(resolution, bucket_start, app_id, host_id, bytes_in, bytes_out)` for `60`, `3600`, and `86400` second buckets
- `settings` — metadata (`measuring_since`)

## Project structure

```text
freesnitch/
├── Sources/
│   ├── CLI/             # macOS freesnitch CLI
│   ├── GUI/             # Minimal headless macOS host app
│   ├── Helper/          # Privileged macOS helper (UsageMeter, UsageStore, RuleStore)
│   ├── NetExt/          # macOS Network System Extension (NEFilterDataProvider)
│   └── Shared/          # Shared models, XPC protocol, rule matcher
├── linux/
│   ├── cmd/freesnitch/  # Linux single-binary entrypoint (CLI + daemon)
│   ├── internal/
│   │   ├── cli/         # CLI parser, formatter, runner
│   │   ├── daemon/      # Metering loop & local/Docker bridge filter
│   │   ├── dns/         # AF_PACKET passive DNS sniffer & LRU/TTL cache
│   │   ├── ebpf/        # CO-RE eBPF C probes & embedded bpf2go objects
│   │   ├── ipc/         # Unix socket IPC for live flush & status
│   │   ├── proc/        # /proc, Docker container & tunnel resolver
│   │   └── store/       # Pure-Go SQLite store (modernc.org/sqlite)
│   └── packaging/       # systemd unit & install.sh
├── Scripts/             # macOS fork build, tests, and uninstall scripts
├── project.yml          # macOS XcodeGen spec (without NetExt)
└── project-netext.yml   # macOS XcodeGen spec (with NetExt)
```

## Acknowledgments

- Forked from [isaaclins/freesnitch](https://github.com/isaaclins/freesnitch), itself a continuation of [PureSnitch](https://github.com/momenbasel/puresnitch) by Moamen Basel.

## License

MIT. See [LICENSE](LICENSE).
