#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-/usr/local}"
CONFIG_DIR="${CONFIG_DIR:-/etc/tunneld}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"

if [ "$(id -u)" -ne 0 ]; then
  echo "install.sh must be run as root" >&2
  exit 1
fi

echo "Building release binaries..."
cargo build --release

echo "Creating tunneld user..."
if ! id -u tunneld >/dev/null 2>&1; then
  useradd --system --home /var/lib/tunneld --create-home --shell /usr/sbin/nologin tunneld
fi

echo "Installing binaries..."
install -m 0755 target/release/tunneld-relay  "${PREFIX}/bin/tunneld-relay"
install -m 0755 target/release/tunneld-origin "${PREFIX}/bin/tunneld-origin"
install -m 0755 target/release/tunneld-client "${PREFIX}/bin/tunneld-client"

echo "Installing config directory..."
mkdir -p "${CONFIG_DIR}"
if [ ! -f "${CONFIG_DIR}/relay.toml" ]; then
  install -m 0640 examples/relay.toml "${CONFIG_DIR}/relay.toml"
fi
if [ ! -f "${CONFIG_DIR}/origin.toml" ]; then
  install -m 0640 examples/origin.toml "${CONFIG_DIR}/origin.toml"
fi
if [ ! -f "${CONFIG_DIR}/client.toml" ]; then
  install -m 0640 examples/client.toml "${CONFIG_DIR}/client.toml"
fi
chown -R tunneld:tunneld "${CONFIG_DIR}"

echo "Installing systemd units..."
install -m 0644 deploy/systemd/tunneld-relay.service  "${SYSTEMD_DIR}/tunneld-relay.service"
install -m 0644 deploy/systemd/tunneld-origin.service "${SYSTEMD_DIR}/tunneld-origin.service"
install -m 0644 deploy/systemd/tunneld-client.service "${SYSTEMD_DIR}/tunneld-client.service"
systemctl daemon-reload

echo "Done. Enable services with:"
echo "  systemctl enable --now tunneld-relay"
echo "  systemctl enable --now tunneld-origin"
echo "  systemctl enable --now tunneld-client"
