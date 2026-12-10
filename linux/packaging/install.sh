#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Please run as root (e.g. sudo bash $0)." >&2
  exit 1
fi

BIN_SRC="$SCRIPT_DIR/freesnitch"
UNIT_SRC="$SCRIPT_DIR/freesnitchd.service"

if [[ ! -x "$BIN_SRC" && ! -f "$BIN_SRC" ]]; then
  echo "Missing binary at $BIN_SRC" >&2
  exit 1
fi
if [[ ! -f "$UNIT_SRC" ]]; then
  echo "Missing systemd unit at $UNIT_SRC" >&2
  exit 1
fi

echo "Installing /usr/local/bin/freesnitch..."
install -m 0755 "$BIN_SRC" /usr/local/bin/freesnitch

echo "Installing /etc/systemd/system/freesnitchd.service..."
install -m 0644 "$UNIT_SRC" /etc/systemd/system/freesnitchd.service

mkdir -p /var/lib/freesnitch
chmod 0755 /var/lib/freesnitch

echo "Reloading and starting freesnitchd.service..."
systemctl daemon-reload
systemctl enable freesnitchd.service
systemctl restart freesnitchd.service

sleep 1
systemctl --no-pager --full status freesnitchd.service | head -n 15 || true
echo ""
echo "Install complete. Try:"
echo "  freesnitch doctor"
echo "  freesnitch status"
echo "  freesnitch usage --since 1h --by app-host"
