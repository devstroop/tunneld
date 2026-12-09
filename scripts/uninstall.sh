#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-/usr/local}"
CONFIG_DIR="${CONFIG_DIR:-/etc/tunneld}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"

if [ "$(id -u)" -ne 0 ]; then
  echo "uninstall.sh must be run as root" >&2
  exit 1
fi

systemctl disable --now tunneld-relay tunneld-origin tunneld-client 2>/dev/null || true
rm -f "${SYSTEMD_DIR}/tunneld-relay.service" "${SYSTEMD_DIR}/tunneld-origin.service" "${SYSTEMD_DIR}/tunneld-client.service"
systemctl daemon-reload

rm -f "${PREFIX}/bin/tunneld-relay" "${PREFIX}/bin/tunneld-origin" "${PREFIX}/bin/tunneld-client"
echo "Binaries and units removed. Config left in ${CONFIG_DIR}."
