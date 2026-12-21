#!/usr/bin/env bash
# STmini installer
#
#   Iran server (master, with panel):
#     bash <(curl -fsSL https://raw.githubusercontent.com/sahand363/stmini/main/install.sh)
#
#   Remote node (agent, no panel), the command the panel gives you:
#     bash <(curl -fsSL https://raw.githubusercontent.com/sahand363/stmini/main/install.sh) join <master-ip> <fingerprint> <stm1.token>
#
#   Update the binary only (keeps everything):
#     bash <(curl -fsSL https://raw.githubusercontent.com/sahand363/stmini/main/install.sh) update
#
# STmini never touches Sahand Tunnel: separate binary, service, folders,
# ports (24100-24999) and panel cookie.
set -Eeuo pipefail

REPO="sahand363/stmini"
RAW_INSTALLER="https://raw.githubusercontent.com/${REPO}/main/install.sh"
RELEASE_URLS=(
    "https://github.com/${REPO}/releases/latest/download"
    "https://github.com/${REPO}/releases/download/dev"
)

BIN="/usr/local/bin/stmini"
CONFIG_DIR="/etc/stmini"
DATA_DIR="/var/lib/stmini"
CONFIG="${CONFIG_DIR}/config.json"
SERVICE_NAME="stmini"
SERVICE="/etc/systemd/system/${SERVICE_NAME}.service"
DEFAULT_PANEL_PORT=24100
AGENT_PANEL_PORT=24199 # agent panel listens on 127.0.0.1 only
CARRIER_RANGE="24101:24999"

MODE="${1:-master}"
NO_MENU="${STMINI_NO_MENU:-0}"

if [ -t 1 ]; then C="\033[1;35m"; G="\033[1;32m"; Y="\033[1;33m"; R="\033[1;31m"; D="\033[2m"; N="\033[0m"; else C=""; G=""; Y=""; R=""; D=""; N=""; fi

# open_menu: after an install, go straight into the SSH menu (like Sahand
# Tunnel). Skipped for updates, without a terminal, or with STMINI_NO_MENU=1.
open_menu() {
    if [ "$NO_MENU" != "1" ] && [ -r /dev/tty ] && [ -w /dev/tty ]; then
        export STMINI_CONFIG="$CONFIG"
        exec "$BIN" menu </dev/tty >/dev/tty 2>&1
    fi
}

log() { echo -e "\n${C}==>${N} $*"; }
fail() { echo -e "\n${R}ERROR:${N} $*" >&2; exit 1; }
read_tty() { read -r "$@" </dev/tty; }
read_secret_tty() { read -r -s "$@" </dev/tty; echo; }

[ "$EUID" -eq 0 ] || fail "Please run as root (sudo -i)."
[ "$(uname -s)" = "Linux" ] || fail "Only Linux is supported."
command -v systemctl >/dev/null 2>&1 || fail "systemd is required."

case "$(uname -m)" in
    x86_64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) fail "Unsupported CPU architecture: $(uname -m)" ;;
esac

need_pkgs=()
command -v curl >/dev/null 2>&1 || need_pkgs+=(curl ca-certificates)
command -v python3 >/dev/null 2>&1 || need_pkgs+=(python3)
command -v iptables >/dev/null 2>&1 || need_pkgs+=(iptables)
command -v ss >/dev/null 2>&1 || need_pkgs+=(iproute2)
if [ "${#need_pkgs[@]}" -gt 0 ]; then
    log "Installing dependencies: ${need_pkgs[*]}"
    if command -v apt-get >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y --no-install-recommends "${need_pkgs[@]}" >/dev/null
    else
        fail "Please install: ${need_pkgs[*]}"
    fi
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$CONFIG_DIR" "$DATA_DIR"
chmod 0700 "$CONFIG_DIR" "$DATA_DIR"

port_free() {
    ! ss -Htuln 2>/dev/null | awk '{print $5}' | grep -Eq "[:.]$1\$"
}

download_binary() {
    log "Downloading STmini (${ARCH})"
    local name="stmini-linux-${ARCH}" ok=0
    for base in "${RELEASE_URLS[@]}"; do
        if curl -fsSL --connect-timeout 10 --max-time 180 "${base}/${name}" -o "${TMP}/${name}" \
            && curl -fsSL --connect-timeout 10 --max-time 30 "${base}/SHA256SUMS" -o "${TMP}/SHA256SUMS"; then
            if grep -E "  ${name}\$" "${TMP}/SHA256SUMS" > "${TMP}/checksum" && (cd "$TMP" && sha256sum -c checksum >/dev/null 2>&1); then
                ok=1
                break
            fi
        fi
    done
    [ "$ok" -eq 1 ] || fail "Download or SHA-256 verification failed. Check that a release exists on github.com/${REPO}."
    install -m 0755 "${TMP}/${name}" "$BIN"
    echo "Installed $("$BIN" version)"
}

write_service() {
    cat > "$SERVICE" <<EOF
[Unit]
Description=STmini tunnel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=STMINI_CONFIG=${CONFIG}
Environment=GOMEMLIMIT=200MiB
WorkingDirectory=${DATA_DIR}
ExecStart=${BIN} serve
Restart=always
RestartSec=5
User=root
LimitNOFILE=1048576
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=${DATA_DIR} ${CONFIG_DIR}

[Install]
WantedBy=multi-user.target
EOF
    cat > /usr/local/bin/stmini-update <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
bash <(curl -fsSL "${RAW_INSTALLER}") update
EOF
    chmod 0755 /usr/local/bin/stmini-update
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1
    systemctl restart "$SERVICE_NAME"
    sleep 2
    if ! systemctl is-active --quiet "$SERVICE_NAME"; then
        journalctl -u "$SERVICE_NAME" -n 40 --no-pager || true
        fail "STmini service failed to start."
    fi
}

open_firewall() {
    # Only touches UFW when it is active; never enables or resets it.
    # Arguments are ufw rules ("24100/tcp", "24101:24999/udp").
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        log "Opening STmini ports in UFW"
        for p in "$@"; do ufw allow "$p" >/dev/null || true; done
    fi
}

# node_carrier_ports prints the carrier ports this node got from the master
# ("24101 24102 ..."), empty when the config does not have them yet.
node_carrier_ports() {
    python3 - "$CONFIG" <<'PY' 2>/dev/null || true
import json, sys
c = json.load(open(sys.argv[1]))
s = (c.get("servers") or [{}])[0]
print(" ".join(str(t["listen_port"]) for t in s.get("tunnels") or [] if t.get("listen_port")))
PY
}

detect_public_ip() {
    local ip=""
    for u in https://api.ipify.org https://ipv4.icanhazip.com https://checkip.amazonaws.com; do
        ip="$(curl -fsS --max-time 4 "$u" 2>/dev/null | tr -d '[:space:]')" || ip=""
        [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && { echo "$ip"; return; }
    done
    ip -4 route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}'
}

random_secret() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32; }

# ---------------------------------------------------------------- update
if [ "$MODE" = "update" ]; then
    [ -f "$CONFIG" ] || fail "STmini is not installed."
    download_binary
    systemctl restart "$SERVICE_NAME"
    echo -e "${G}Updated.${N}"
    exit 0
fi

# ---------------------------------------------------------------- uninstall
if [ "$MODE" = "uninstall" ]; then
    systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
    rm -f "$SERVICE" "$BIN" /usr/local/bin/stmini-update
    rm -rf "$CONFIG_DIR" "$DATA_DIR"
    systemctl daemon-reload
    echo -e "${G}STmini removed.${N} (Sahand Tunnel, if installed, was not touched.)"
    exit 0
fi

# ---------------------------------------------------------------- join (remote node)
if [ "$MODE" = "join" ]; then
    [ "$#" -eq 4 ] || fail "Usage: install.sh join <master-ip> <fingerprint> <stm1.token>"
    MASTER="$2"; FP="$3"; TOKEN="$4"
    [[ "$TOKEN" == stm1.* ]] || fail "The token must start with stm1. Copy the whole command from the STmini panel again."

    download_binary

    if [ -f "$CONFIG" ]; then
        ROLE="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("role",""))' "$CONFIG" 2>/dev/null || true)"
        [ "$ROLE" = "agent" ] || fail "This server already runs STmini as a master. Use a different server for the remote node."
        log "Existing STmini agent found; re-pairing"
    else
        log "Configuring this server as a remote node (agent)"
        printf '%s\n' "$(random_secret)" | STMINI_CONFIG="$CONFIG" "$BIN" init \
            --role agent \
            --listen "127.0.0.1:${AGENT_PANEL_PORT}" \
            --panel-port "$AGENT_PANEL_PORT" \
            --admin-user "stmini" \
            --admin-password-stdin >/dev/null || fail "Configuration failed."
    fi
    chmod 0600 "$CONFIG"

    log "Pairing with the master at ${MASTER}"
    STMINI_CONFIG="$CONFIG" "$BIN" join "$MASTER" "$FP" "$TOKEN" || fail "Pairing failed (wrong or old command?)."

    # Carrier ports live only on this node (the master dials them).
    open_firewall "${CARRIER_RANGE}/tcp" "${CARRIER_RANGE}/udp"
    write_service
    CPORTS="$(node_carrier_ports)"

    echo
    echo -e "${C}╔══════════════════════════════════════════════╗${N}"
    echo -e "${C}║${N}   STmini connected to ${MASTER}"
    echo -e "${C}╚══════════════════════════════════════════════╝${N}"
    echo
    echo -e "  Build your inbounds (3x-ui or any panel) on the ports the master gave you."
    echo -e "  Users connect to ${G}${MASTER}:<port>${N}."
    echo
    if [ -n "$CPORTS" ]; then
        echo -e "  Carrier ports on this server: ${Y}${CPORTS}${N} (TCP + UDP)"
    else
        echo -e "  Carrier ports on this server: 5 ports in ${Y}24101-24999${N} (TCP + UDP)"
    fi
    echo -e "  ${D}If your provider has its own firewall, open them there. A port that is taken${N}"
    echo -e "  ${D}by another program is moved to a free one automatically (see: stmini).${N}"
    echo -e "  ${D}Your inbound ports do not need to be open to the internet.${N}"
    echo -e "  SSH menu  ${Y}stmini${N}"
    echo
    open_menu
    exit 0
fi

# ---------------------------------------------------------------- master (Iran server)
[ "$MODE" = "master" ] || fail "Unknown mode: $MODE (use: join | update | uninstall)"
[ -r /dev/tty ] || fail "An interactive terminal is required for the master install."

download_binary

if [ -f "$CONFIG" ]; then
    log "Existing STmini config found; keeping it"
    write_service
else
    log "Setting up the Iran (master) server"
    read_tty -p "Panel username [admin]: " ADMIN_USER
    ADMIN_USER="${ADMIN_USER:-admin}"
    while true; do
        read_secret_tty -p "Panel password (min 12 chars): " P1
        read_secret_tty -p "Repeat password: " P2
        [ "$P1" = "$P2" ] || { echo "Passwords do not match."; continue; }
        [ "${#P1}" -ge 12 ] || { echo "Too short."; continue; }
        break
    done

    PANEL_PORT="$DEFAULT_PANEL_PORT"
    if ! port_free "$PANEL_PORT"; then
        for p in $(seq 24190 24198); do port_free "$p" && { PANEL_PORT="$p"; break; }; done
    fi
    read_tty -p "Panel port [${PANEL_PORT}]: " P
    PANEL_PORT="${P:-$PANEL_PORT}"
    [[ "$PANEL_PORT" =~ ^[0-9]+$ ]] && [ "$PANEL_PORT" -ge 1024 ] && [ "$PANEL_PORT" -le 65535 ] || fail "Invalid port."
    port_free "$PANEL_PORT" || fail "Port ${PANEL_PORT} is already in use."

    PUBLIC_IP="$(detect_public_ip)"
    read_tty -p "Public IP or domain of this server [${PUBLIC_IP}]: " PIP
    PUBLIC_IP="${PIP:-$PUBLIC_IP}"

    printf '%s\n' "$P1" | STMINI_CONFIG="$CONFIG" "$BIN" init \
        --role master \
        --listen "0.0.0.0:${PANEL_PORT}" \
        --panel-port "$PANEL_PORT" \
        --public-ip "$PUBLIC_IP" \
        --admin-user "$ADMIN_USER" \
        --admin-password-stdin >/dev/null || fail "Configuration failed."
    unset P1 P2
    chmod 0600 "$CONFIG"
    open_firewall "${PANEL_PORT}/tcp"   # no carrier ports on the master
    write_service
fi

PANEL_PORT="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["panel_port"])' "$CONFIG")"
PUBLIC_IP="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("public_ip",""))' "$CONFIG")"
[ -n "$PUBLIC_IP" ] || PUBLIC_IP="$(detect_public_ip)"

echo
echo -e "${C}╔══════════════════════════════════════════════╗${N}"
echo -e "${C}║${N}   STmini installed (Iran / master)"
echo -e "${C}╚══════════════════════════════════════════════╝${N}"
echo
echo -e "  Panel     ${G}http://${PUBLIC_IP}:${PANEL_PORT}${N}"
echo -e "  Next      Nodes → name, remote IP, ports → Add Node → Copy Install Command"
echo -e "  ${D}On this server only the panel and the forwarded ports are opened (TCP+UDP);${N}"
echo -e "  ${D}open the forwarded ports in your firewall. Carrier ports live on the remote nodes.${N}"
echo -e "  SSH menu  ${Y}stmini${N}   ${D}(update, restart, logs, uninstall)${N}"
echo
open_menu
