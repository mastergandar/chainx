#!/bin/sh
# ChainX installer — safe to run side-by-side with fscarmen/ArgoX
# Uses /opt/chainx, chainx-* services, ports 40001..40006, API 40999, panel 48080,
# HY2 port hopping 52000:53000 with iptables comment "ChainX".
set -eu

INSTALL_DIR="/opt/chainx"
BIN_DIR="${INSTALL_DIR}/bin"
DATA_DIR="${INSTALL_DIR}/data"
XRAY_BIN="${BIN_DIR}/xray"
CHAINX_BIN="${BIN_DIR}/chainx"
CF_BIN="${BIN_DIR}/cloudflared"

BASE_PORT=40001
API_PORT=40999
PANEL_PORT=48080
HOP_RANGE="52000:53000"
INSTALL_ARGO="no"
ARGO_TOKEN=""
LOCAL_BINARY=""
UNINSTALL="no"
UPDATE_ONLY="no"
CERT_DOMAIN=""

log() { printf '[ChainX] %s\n' "$*"; }
warn() { printf '[ChainX WARN] %s\n' "$*" >&2; }
die() { printf '[ChainX ERROR] %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --binary) LOCAL_BINARY="$2"; shift 2 ;;
    --panel-port) PANEL_PORT="$2"; shift 2 ;;
    --api-port) API_PORT="$2"; shift 2 ;;
    --base-port) BASE_PORT="$2"; shift 2 ;;
    --hop-range) HOP_RANGE="$2"; shift 2 ;;
    --argo) INSTALL_ARGO="yes"; shift ;;
    --argo-token) INSTALL_ARGO="yes"; ARGO_TOKEN="$2"; shift 2 ;;
    --update) UPDATE_ONLY="yes"; shift ;;
    --cert-domain) CERT_DOMAIN="$2"; shift 2 ;;
    --uninstall) UNINSTALL="yes"; shift ;;
    *) die "Unknown flag: $1" ;;
  esac
done

detect_arch() {
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64|amd64) XRAY_ARCH="64"; GO_ARCH="amd64"; CF_ARCH="amd64" ;;
    aarch64|arm64) XRAY_ARCH="arm64-v8a"; GO_ARCH="arm64"; CF_ARCH="arm64" ;;
    *) die "Unsupported architecture: $ARCH" ;;
  esac
}

detect_init() {
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    INIT_SYS="systemd"
  elif command -v rc-service >/dev/null 2>&1; then
    INIT_SYS="openrc"
  else
    INIT_SYS="manual"
  fi
}

uninstall_chainx() {
  log "Removing ChainX services and /opt/chainx (ArgoX is NOT touched)..."
  detect_init
  if [ "$INIT_SYS" = "systemd" ]; then
    for svc in chainx-argo chainx-panel chainx-xray; do
      systemctl disable --now "$svc" >/dev/null 2>&1 || true
      rm -f "/etc/systemd/system/${svc}.service"
    done
    systemctl daemon-reload >/dev/null 2>&1 || true
  elif [ "$INIT_SYS" = "openrc" ]; then
    for svc in chainx-argo chainx-panel chainx-xray; do
      rc-service "$svc" stop >/dev/null 2>&1 || true
      rc-update del "$svc" default >/dev/null 2>&1 || true
      rm -f "/etc/init.d/${svc}"
    done
  fi

  # Remove only iptables rules tagged with comment "ChainX"
  if command -v iptables >/dev/null 2>&1; then
    iptables -t nat -S PREROUTING 2>/dev/null | grep -F 'comment "ChainX"' | sed 's/^-A /-D /' | while IFS= read -r rule; do
      # shellcheck disable=SC2086
      iptables -t nat $rule >/dev/null 2>&1 || true
    done
    iptables -S INPUT 2>/dev/null | grep -F 'comment "ChainX"' | sed 's/^-A /-D /' | while IFS= read -r rule; do
      # shellcheck disable=SC2086
      iptables $rule >/dev/null 2>&1 || true
    done
  fi
  rm -f /etc/sysctl.d/99-chainx-quic.conf
  rm -rf "$INSTALL_DIR"
  log "ChainX removed cleanly."
  exit 0
}

port_in_use() {
  p="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tuln 2>/dev/null | awk '{print $5}' | grep -qE "[:.]${p}$"
  elif command -v netstat >/dev/null 2>&1; then
    netstat -tuln 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${p}$"
  else
    return 1
  fi
}

preflight_argox_audit() {
  log "Running pre-flight coexistence check..."
  if [ -d /etc/argox ]; then
    log "Detected fscarmen/ArgoX at /etc/argox — running in isolated coexistence mode."
    log "Will NOT touch /etc/argox, xray.service, argo.service, nginx, or ArgoX iptables rules."
  fi

  while port_in_use "$PANEL_PORT"; do
    warn "Panel port $PANEL_PORT is busy, shifting..."
    PANEL_PORT=$((PANEL_PORT + 1))
  done
  while port_in_use "$API_PORT"; do
    warn "Xray API port $API_PORT is busy, shifting..."
    API_PORT=$((API_PORT + 1))
  done

  end_port=$((BASE_PORT + 5))
  for p in $(seq "$BASE_PORT" "$end_port"); do
    if port_in_use "$p"; then
      warn "Inbound port $p is busy! Re-run with --base-port <free_port> if needed."
    fi
  done

  if command -v iptables >/dev/null 2>&1; then
    if iptables -t nat -S PREROUTING 2>/dev/null | grep -qF "ArgoX"; then
      log "Existing ArgoX NAT rules detected; ChainX will tag its own rules with comment \"ChainX\"."
    fi
  fi
  log "Selected ports: panel=${PANEL_PORT}, xray-api=${API_PORT}, inbounds=${BASE_PORT}..$((BASE_PORT + 5)), hy2-hop=${HOP_RANGE}"
}

install_xray() {
  if [ -x "$XRAY_BIN" ]; then
    log "Xray already installed at $XRAY_BIN"
    return
  fi
  log "Downloading Xray-core (${XRAY_ARCH})..."
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT
  url="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${XRAY_ARCH}.zip"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "${tmp_dir}/xray.zip"
  else
    wget -qO "${tmp_dir}/xray.zip" "$url"
  fi
  if ! command -v unzip >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      apt-get update -qq && apt-get install -y -qq unzip >/dev/null
    elif command -v apk >/dev/null 2>&1; then
      apk add --no-cache unzip >/dev/null
    else
      die "unzip is required to extract Xray-core"
    fi
  fi
  unzip -qo "${tmp_dir}/xray.zip" xray geoip.dat geosite.dat -d "$BIN_DIR"
  chmod +x "$XRAY_BIN"
  rm -rf "$tmp_dir"
}

install_chainx_bin() {
  if [ -n "$LOCAL_BINARY" ]; then
    [ -f "$LOCAL_BINARY" ] || die "Binary not found: $LOCAL_BINARY"
    cp "$LOCAL_BINARY" "$CHAINX_BIN"
    chmod +x "$CHAINX_BIN"
    log "Installed ChainX binary from $LOCAL_BINARY"
    return
  fi
  if [ -f "./dist/chainx-linux-${GO_ARCH}" ]; then
    cp "./dist/chainx-linux-${GO_ARCH}" "$CHAINX_BIN"
    chmod +x "$CHAINX_BIN"
    log "Installed ChainX binary from ./dist/chainx-linux-${GO_ARCH}"
    return
  fi
  url="https://github.com/mastergandar/chainx/releases/latest/download/chainx-linux-${GO_ARCH}"
  log "Downloading ChainX binary (${GO_ARCH}) from GitHub Releases..."
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$CHAINX_BIN" || die "Failed to download $url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$CHAINX_BIN" "$url" || die "Failed to download $url"
  else
    die "Neither curl nor wget found"
  fi
  chmod +x "$CHAINX_BIN"
  log "Installed ChainX binary from $url"
}

install_cloudflared() {
  [ "$INSTALL_ARGO" = "yes" ] || return 0
  if [ ! -x "$CF_BIN" ]; then
    log "Downloading cloudflared (${CF_ARCH}) to $CF_BIN..."
    url="https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${CF_ARCH}"
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL "$url" -o "$CF_BIN"
    else
      wget -qO "$CF_BIN" "$url"
    fi
    chmod +x "$CF_BIN"
  fi
}

setup_quic_buffers() {
  if command -v sysctl >/dev/null 2>&1; then
    command -v modprobe >/dev/null 2>&1 && modprobe tcp_bbr >/dev/null 2>&1 || true
    mkdir -p /etc/sysctl.d
    cat > /etc/sysctl.d/99-chainx-quic.conf <<EOF
# ChainX Low-Latency & QUIC / Hysteria2 / HTTP3 tuning
net.ipv4.tcp_congestion_control = bbr
net.core.default_qdisc = fq
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.core.somaxconn = 8192
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_keepalive_time = 60
net.ipv4.tcp_keepalive_intvl = 15
EOF
    if sysctl -p /etc/sysctl.d/99-chainx-quic.conf >/dev/null 2>&1; then
      log "Applied ChainX low-latency sysctl profile (BBR, FQ, 16 MB UDP buffers, TFO, lowat)"
    else
      warn "Could not apply some sysctl tuning keys (container restriction?)"
    fi
  fi
}

setup_hy2_hopping() {
  [ -n "$HOP_RANGE" ] || return 0
  hy2_port=$((BASE_PORT + 1))
  if ! command -v iptables >/dev/null 2>&1; then
    log "Installing iptables for HY2 UDP port hopping..."
    if command -v apt-get >/dev/null 2>&1; then
      apt-get update -qq && apt-get install -y -qq iptables >/dev/null || warn "Failed to install iptables via apt-get"
    elif command -v apk >/dev/null 2>&1; then
      apk add --no-cache iptables >/dev/null || warn "Failed to install iptables via apk"
    fi
  fi
  if ! command -v iptables >/dev/null 2>&1; then
    warn "iptables not found; HY2 UDP port hopping (${HOP_RANGE} -> :${hy2_port}) is NOT active"
    return 0
  fi
  # Remove any legacy DNAT rule tagged with ChainX for this hopping range to avoid duplicates on upgrade
  while iptables -t nat -C PREROUTING -p udp --dport "$HOP_RANGE" -m comment --comment "ChainX" -j DNAT --to-destination ":${hy2_port}" >/dev/null 2>&1; do
    iptables -t nat -D PREROUTING -p udp --dport "$HOP_RANGE" -m comment --comment "ChainX" -j DNAT --to-destination ":${hy2_port}" >/dev/null 2>&1 || break
  done
  if ! iptables -t nat -C PREROUTING -p udp --dport "$HOP_RANGE" -m comment --comment "ChainX" -j REDIRECT --to-ports "${hy2_port}" >/dev/null 2>&1; then
    if iptables -t nat -A PREROUTING -p udp --dport "$HOP_RANGE" -m comment --comment "ChainX" -j REDIRECT --to-ports "${hy2_port}"; then
      log "Enabled HY2 UDP port hopping ${HOP_RANGE} -> :${hy2_port}"
    else
      warn "Could not add iptables NAT REDIRECT rule for HY2 hopping (${HOP_RANGE} -> :${hy2_port})"
    fi
  else
    log "Enabled HY2 UDP port hopping ${HOP_RANGE} -> :${hy2_port} (already active)"
  fi
}

setup_firewall_ports() {
  end_port=$((BASE_PORT + 5))
  hy2_port=$((BASE_PORT + 1))
  h3_port=$((BASE_PORT + 5))
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "${BASE_PORT}:${end_port}/tcp" comment 'ChainX' >/dev/null 2>&1 || true
    ufw allow "${hy2_port}/udp" comment 'ChainX' >/dev/null 2>&1 || true
    ufw allow "${h3_port}/udp" comment 'ChainX' >/dev/null 2>&1 || true
    [ -n "$HOP_RANGE" ] && ufw allow "${HOP_RANGE}/udp" comment 'ChainX' >/dev/null 2>&1 || true
  fi
  if command -v iptables >/dev/null 2>&1; then
    add_input_allow() {
      proto="$1"
      dport="$2"
      if ! iptables -C INPUT -p "$proto" --dport "$dport" -m comment --comment "ChainX" -j ACCEPT >/dev/null 2>&1; then
        # Insert at top of INPUT so rules apply before any final REJECT/DROP (matches ArgoX v2.1.8 fix)
        iptables -I INPUT 1 -p "$proto" --dport "$dport" -m comment --comment "ChainX" -j ACCEPT >/dev/null 2>&1 || true
      fi
    }
    add_input_allow tcp "${BASE_PORT}:${end_port}"
    add_input_allow udp "$hy2_port"
    add_input_allow udp "$h3_port"
    [ -n "$HOP_RANGE" ] && add_input_allow udp "$HOP_RANGE"
  fi
}

detect_public_ip() {
  ip=""
  if command -v curl >/dev/null 2>&1; then
    ip="$(curl -4 -fsS --max-time 4 https://api.ipify.org 2>/dev/null || true)"
  fi
  if [ -z "$ip" ]; then
    ip="127.0.0.1"
  fi
  printf '%s' "$ip"
}

write_systemd_units() {
  pub_ip="$(detect_public_ip)"
  cat > /etc/systemd/system/chainx-panel.service <<EOF
[Unit]
Description=ChainX Control Plane Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=CHAINX_DATA_DIR=${DATA_DIR}
Environment=CHAINX_XRAY_BIN=${XRAY_BIN}
Environment=CHAINX_LISTEN=127.0.0.1
Environment=CHAINX_PORT=${PANEL_PORT}
Environment=CHAINX_XRAY_API_PORT=${API_PORT}
Environment=CHAINX_SERVER_HOST=${pub_ip}
ExecStart=${CHAINX_BIN}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

  cat > /etc/systemd/system/chainx-xray.service <<EOF
[Unit]
Description=ChainX Xray Core (isolated from ArgoX)
After=network-online.target chainx-panel.service

[Service]
Type=simple
ExecStart=${XRAY_BIN} run -c ${DATA_DIR}/xray/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

  if [ "$INSTALL_ARGO" = "yes" ]; then
    if [ -n "$ARGO_TOKEN" ]; then
      argo_cmd="${CF_BIN} tunnel --edge-ip-version auto --protocol http2 run --token ${ARGO_TOKEN}"
    else
      argo_cmd="${CF_BIN} tunnel --edge-ip-version auto --protocol http2 --no-autoupdate --url http://127.0.0.1:${PANEL_PORT}"
    fi
    cat > /etc/systemd/system/chainx-argo.service <<EOF
[Unit]
Description=ChainX Cloudflared Argo Tunnel
After=network-online.target chainx-panel.service

[Service]
Type=simple
ExecStart=${argo_cmd}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  fi

  systemctl daemon-reload
  systemctl enable --now chainx-panel
  sleep 2
  systemctl enable --now chainx-xray || warn "chainx-xray will start once config is generated"
  if [ "$INSTALL_ARGO" = "yes" ]; then
    systemctl enable --now chainx-argo
  fi
}

update_chainx() {
  log "Updating ChainX binary (data in ${DATA_DIR} and ArgoX are NOT touched)..."
  mkdir -p "$BIN_DIR"
  tmp_bin="${CHAINX_BIN}.new"
  if [ -n "$LOCAL_BINARY" ]; then
    [ -f "$LOCAL_BINARY" ] || die "Binary not found: $LOCAL_BINARY"
    cp "$LOCAL_BINARY" "$tmp_bin"
  elif [ -f "./dist/chainx-linux-${GO_ARCH}" ]; then
    cp "./dist/chainx-linux-${GO_ARCH}" "$tmp_bin"
  else
    url="https://github.com/mastergandar/chainx/releases/latest/download/chainx-linux-${GO_ARCH}"
    log "Downloading ${url}..."
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL "$url" -o "$tmp_bin" || die "Failed to download $url"
    elif command -v wget >/dev/null 2>&1; then
      wget -qO "$tmp_bin" "$url" || die "Failed to download $url"
    else
      die "Neither curl nor wget found"
    fi
  fi
  chmod +x "$tmp_bin"
  setup_quic_buffers
  setup_hy2_hopping
  setup_firewall_ports
  if [ "$INIT_SYS" = "systemd" ]; then
    systemctl stop chainx-panel >/dev/null 2>&1 || true
    mv "$tmp_bin" "$CHAINX_BIN"
    systemctl start chainx-panel
    sleep 1
    systemctl restart chainx-xray >/dev/null 2>&1 || true
    log "Updated and restarted chainx-panel & chainx-xray."
  else
    mv "$tmp_bin" "$CHAINX_BIN"
    log "Updated binary at ${CHAINX_BIN}. Restart ChainX manually."
  fi
}

issue_cert() {
  domain="$1"
  [ -n "$domain" ] || return 0
  log "Issuing free Let's Encrypt TLS certificate for ${domain}..."
  if port_in_use 80; then
    die "Port 80 is currently busy; stop the service holding port 80 briefly for standalone HTTP-01 validation."
  fi
  mkdir -p "${DATA_DIR}/cert"
  if ! command -v socat >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
    log "Installing socat, openssl, curl, cron for Let's Encrypt HTTP-01..."
    if command -v apt-get >/dev/null 2>&1; then
      DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq socat openssl curl cron >/dev/null || warn "Failed to install some TLS dependencies"
    elif command -v apk >/dev/null 2>&1; then
      apk add --no-cache socat openssl curl >/dev/null || warn "Failed to install some TLS dependencies"
    fi
  fi
  ACME_SH="$HOME/.acme.sh/acme.sh"
  if [ ! -x "$ACME_SH" ]; then
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL https://get.acme.sh | sh -s email="admin@${domain}" || die "acme.sh install failed"
    else
      wget -qO- https://get.acme.sh | sh -s email="admin@${domain}" || die "acme.sh install failed"
    fi
  fi
  "$ACME_SH" --set-default-ca --server letsencrypt >/dev/null 2>&1 || true
  "$ACME_SH" --issue --standalone -d "$domain" --keylength ec-256 || die "Certificate issue failed for ${domain}"
  reload_cmd="true"
  if [ "$INIT_SYS" = "systemd" ]; then
    reload_cmd="systemctl restart chainx-xray chainx-panel"
  fi
  "$ACME_SH" --install-cert -d "$domain" --ecc \
    --fullchain-file "${DATA_DIR}/cert/cert.pem" \
    --key-file "${DATA_DIR}/cert/key.pem" \
    --reloadcmd "$reload_cmd" || die "Certificate install failed"
  log "Certificate installed to ${DATA_DIR}/cert/{cert.pem,key.pem} with auto-renewal."
  log "Next: set 'Публичный IP / домен VPS' to '${domain}' in ChainX Panel -> ArgoX & Настройки."
}

if [ "$UNINSTALL" = "yes" ]; then
  uninstall_chainx
fi

[ "$(id -u)" -eq 0 ] || die "Run as root (sh install.sh)"
detect_arch
detect_init

if [ "$UPDATE_ONLY" = "yes" ]; then
  update_chainx
  if [ -n "$CERT_DOMAIN" ]; then
    issue_cert "$CERT_DOMAIN"
  fi
  exit 0
fi

if [ -n "$CERT_DOMAIN" ] && [ -x "$CHAINX_BIN" ]; then
  issue_cert "$CERT_DOMAIN"
  exit 0
fi

preflight_argox_audit

mkdir -p "$BIN_DIR" "$DATA_DIR"
install_xray
install_chainx_bin
install_cloudflared
setup_quic_buffers
setup_hy2_hopping
setup_firewall_ports

if [ "$INIT_SYS" = "systemd" ]; then
  write_systemd_units
  if [ -n "$CERT_DOMAIN" ]; then
    issue_cert "$CERT_DOMAIN"
  fi
  log "Installation complete!"
  log "Panel (local): http://127.0.0.1:${PANEL_PORT}/panel/"
  log "View initial admin password: journalctl -u chainx-panel -n 30 --no-pager"
else
  log "Files installed to $INSTALL_DIR (non-systemd host detected; start ${CHAINX_BIN} manually)."
fi
