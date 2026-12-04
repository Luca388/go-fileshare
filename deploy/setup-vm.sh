#!/usr/bin/env bash
set -euo pipefail

# Idempotent GCE Debian/Ubuntu setup script for go-fileshare + Caddy automatic HTTPS.
BINARY_SRC="${1:-/tmp/go-fileshare-linux}"

if [[ ! -f "$BINARY_SRC" ]]; then
  echo "Error: binary not found at $BINARY_SRC" >&2
  exit 1
fi

echo "==> Installing system user and secure storage directory"
if ! id -u fileshare >/dev/null 2>&1; then
  sudo useradd --system --no-create-home --shell /usr/sbin/nologin fileshare
fi

sudo mkdir -p /var/lib/go-fileshare
sudo chown -R fileshare:fileshare /var/lib/go-fileshare
sudo chmod 700 /var/lib/go-fileshare

echo "==> Installing go-fileshare binary"
sudo install -m 0755 "$BINARY_SRC" /usr/local/bin/go-fileshare

echo "==> Detecting GCE external IP for sslip.io HTTPS domain"
EXT_IP=$(curl -sS -H "Metadata-Flavor: Google" \
  "http://metadata.google.internal/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip")
if [[ -z "$EXT_IP" ]]; then
  echo "Error: could not resolve GCE external IP" >&2
  exit 1
fi
DOMAIN="files-${EXT_IP//./-}.sslip.io"
echo "    External IP: $EXT_IP"
echo "    HTTPS Domain: https://$DOMAIN"

echo "==> Installing Caddy for automatic HTTPS (Let's Encrypt)"
if ! command -v caddy >/dev/null 2>&1; then
  sudo apt-get update -qq
  sudo apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https curl gnupg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list >/dev/null
  sudo apt-get update -qq
  sudo apt-get install -y -qq caddy
fi

echo "==> Writing systemd unit (/etc/systemd/system/go-fileshare.service)"
sudo tee /etc/systemd/system/go-fileshare.service >/dev/null <<EOF
[Unit]
Description=Go FileShare Secure File Upload & Share Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=fileshare
Group=fileshare
ExecStart=/usr/local/bin/go-fileshare
Environment=BIND_ADDR=127.0.0.1
Environment=PORT=8080
Environment=STORAGE_DIR=/var/lib/go-fileshare
Environment=BASE_URL=https://${DOMAIN}
Environment=MAX_UPLOAD_MB=10
Environment=MAX_STORAGE_MB=500
Environment=MAX_DOWNLOADS_PER_FILE=100
Environment=DAILY_EGRESS_MB=300
Environment=FILE_TTL_HOURS=24
Environment=RATE_LIMIT_PER_MIN=30
Environment=DOWNLOAD_RATE_LIMIT_PER_MIN=60
Environment=TRUST_PROXY=true
Restart=on-failure
RestartSec=3

# Systemd sandboxing hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/go-fileshare

[Install]
WantedBy=multi-user.target
EOF

echo "==> Writing Caddyfile (/etc/caddy/Caddyfile)"
sudo tee /etc/caddy/Caddyfile >/dev/null <<EOF
${DOMAIN} {
    encode gzip
    reverse_proxy 127.0.0.1:8080
}
EOF

echo "==> Enabling and starting go-fileshare & caddy"
sudo systemctl daemon-reload
sudo systemctl enable --now go-fileshare
sudo systemctl restart go-fileshare
sudo systemctl enable --now caddy
sudo systemctl reload-or-restart caddy

echo "==> Checking service health"
sleep 2
curl -fsS http://127.0.0.1:8080/health
echo ""
echo "DEPLOY_SUCCESS_URL=https://${DOMAIN}"
