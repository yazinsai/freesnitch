# FreeSnitch for Linux

Lightweight, passive Linux bandwidth-metering daemon and CLI (`freesnitch`) matching the SQLite schema, retention/bucketing model, CLI flags, table formatting, and `--json` envelope of headless macOS FreeSnitch (`feat/headless-cli`).

## Architecture

- **CO-RE eBPF metering (`internal/ebpf`)**: Attaches BTF `fentry`/`fexit` hooks (`tcp_sendmsg`, `tcp_cleanup_rbuf`, `udp_sendmsg`, `udpv6_sendmsg`, `udp_recvmsg`, `udpv6_recvmsg`) to aggregate per-`(pid, remote IP, port, proto)` bytes in kernel space, capturing `comm` via `bpf_get_current_comm` so short-lived processes like `curl` are attributed accurately. Excludes loopback (`127.0.0.0/8`, `::1`) and skips IPv4-mapped `udpv6_sendmsg` calls to avoid double-counting with `udp_sendmsg`.
- **Passive DNS mapping (`internal/dns`)**: Sniffs UDP port 53 responses across all interfaces (including `lo`/`127.0.0.53` for `systemd-resolved`, Wi-Fi/Ethernet, Docker bridges, and `tailscale0`) using `AF_PACKET` `SOCK_DGRAM` + a 17-instruction classic BPF filter. Tracks CNAME chains back to the queried hostname with bounded LRU/TTL caching and `/etc/hosts` fallback.
- **Process, Docker & local-bridge filtering (`internal/proc`, `internal/daemon`)**: Attributes PIDs via `/proc/<pid>` (`comm`, `exe`, `cgroup`), resolves Docker containers to `comm [container-name]` via `config.v2.json` (falling back to the short container ID), automatically excludes on-host Docker/VM bridge subnets (`docker*`, `br-*`, `/sys/class/net/*/bridge`), host self-IPs, link-local, and multicast, and classifies VPN/tunnel daemons (`tailscaled`, `openvpn`, `wireguard-go`, `cloudflared`, etc.) as `kind = 'tunnel'` so primary totals exclude tunnel traffic by default.
- **SQLite storage (`internal/store`)**: Pure-Go SQLite (`modernc.org/sqlite`) at `/var/lib/freesnitch/usage.sqlite` (WAL mode, `0644`), matching `usage_apps`, `usage_hosts`, `usage_buckets` (minute `60` / 2d, hour `3600` / 45d, day `86400` / 400d), and `settings` (`measuring_since`).
- **Daemon & CLI (`internal/daemon`, `internal/ipc`, `internal/cli`)**: Single static binary serving both `freesnitch daemon` (under `systemd`) and non-root CLI queries (`usage`, `live`, `status`, `doctor`, `version`) over `/run/freesnitch/freesnitchd.sock` with direct read-only SQLite fallback.

## Build & Test

```bash
cd linux
make test
make build-linux
# Regenerate eBPF bytecode if editing internal/ebpf/bpf/meter.c:
make generate
```

## Install on Ubuntu/Debian (Linux 5.8+ with BTF)

```bash
sudo bash install.sh
freesnitch doctor
freesnitch status
freesnitch usage --since 1h --by app-host --sort total
```
