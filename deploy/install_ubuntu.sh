#!/usr/bin/env bash
set -euo pipefail

# One-command Ubuntu 24.04 LTS installer for Local Workspace Remote MCP Server.
# Run as root or with sudo: sudo bash deploy/install_ubuntu.sh

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo: sudo bash deploy/install_ubuntu.sh" >&2
  exit 1
fi

MCP_USER="${MCP_USER:-mcp}"
SERVICE_NAME="${SERVICE_NAME:-local-mcp}"
MCP_PORT="${MCP_PORT:-8000}"
INSTALL_DIR="${INSTALL_DIR:-/opt/${SERVICE_NAME}}"
WORKSPACE_DIR="${WORKSPACE_DIR:-/home/${MCP_USER}/workspace}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "==> [1/7] Installing system packages (python3-venv, bubblewrap, git, curl)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip bubblewrap git curl apparmor-utils >/dev/null

echo "==> [2/7] Configuring targeted AppArmor profile for /usr/bin/bwrap (Ubuntu 24.04+)..."
if [[ -d /etc/apparmor.d ]] && [[ -x /usr/bin/bwrap ]]; then
  cat >/etc/apparmor.d/bwrap <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
EOF
  if command -v apparmor_parser >/dev/null 2>&1; then
    apparmor_parser -r /etc/apparmor.d/bwrap || true
  fi
  systemctl reload apparmor >/dev/null 2>&1 || true
fi

echo "==> [3/7] Creating dedicated non-root user '${MCP_USER}' (no sudo)..."
if ! id -u "${MCP_USER}" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash "${MCP_USER}"
fi

echo "==> [4/7] Verifying bubblewrap isolated sandbox as user '${MCP_USER}'..."
if ! su - "${MCP_USER}" -c "/usr/bin/bwrap --ro-bind /usr /usr --ro-bind-try /bin /bin --ro-bind-try /lib /lib --ro-bind-try /lib64 /lib64 --unshare-all -- /usr/bin/true" >/dev/null 2>&1; then
  echo "ERROR: bubblewrap probe failed for user '${MCP_USER}'." >&2
  echo "Ensure your VPS uses KVM virtualization (not OpenVZ/LXC) and unprivileged user namespaces are allowed." >&2
  exit 1
fi
echo "    bubblewrap probe: OK"

echo "==> [5/7] Deploying application to ${INSTALL_DIR} and creating workspace ${WORKSPACE_DIR}..."
mkdir -p "${INSTALL_DIR}" "${INSTALL_DIR}/data" "${INSTALL_DIR}/tests" "${WORKSPACE_DIR}"
for f in requirements.txt pyproject.toml .env.example policy.example.json config.py sandbox.py runner.py oauth_store.py auth.py knowledge.py server.py; do
  if [[ -f "${SRC_DIR}/${f}" ]]; then
    cp "${SRC_DIR}/${f}" "${INSTALL_DIR}/${f}"
  fi
done
if [[ -d "${SRC_DIR}/tests" ]]; then
  cp -r "${SRC_DIR}/tests/." "${INSTALL_DIR}/tests/"
fi
cp -r "${SRC_DIR}/deploy" "${INSTALL_DIR}/deploy"

if [[ ! -f "${INSTALL_DIR}/policy.json" ]]; then
  sed "s|/home/mcp/workspace|${WORKSPACE_DIR}|g" "${INSTALL_DIR}/policy.example.json" > "${INSTALL_DIR}/policy.json"
fi

GENERATED_KEY=""
if [[ ! -f "${INSTALL_DIR}/.env" ]]; then
  GENERATED_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  cat >"${INSTALL_DIR}/.env" <<EOF
MCP_SECRET_KEY=${GENERATED_KEY}
MCP_HOST=127.0.0.1
MCP_PORT=${MCP_PORT}
# After enabling Tailscale Funnel, uncomment and set your public HTTPS URL:
# MCP_PUBLIC_URL=https://your-vps.tailXXXX.ts.net
MCP_POLICY_FILE=${INSTALL_DIR}/policy.json
MCP_DATA_DIR=${INSTALL_DIR}/data
MCP_ALLOW_STATIC_BEARER=false
MCP_CORS_ORIGINS=https://gemini.google.com,https://chatgpt.com,https://claude.ai
MCP_OAUTH_ALLOW_DCR=true
MCP_STATELESS_HTTP=true
MCP_EXEC_MODE=isolated
EOF
fi

chown -R "${MCP_USER}:${MCP_USER}" "${INSTALL_DIR}" "${WORKSPACE_DIR}"
chmod 600 "${INSTALL_DIR}/.env"

echo "==> [6/7] Creating Python venv and installing dependencies..."
su - "${MCP_USER}" -c "python3 -m venv '${INSTALL_DIR}/.venv'"
su - "${MCP_USER}" -c "'${INSTALL_DIR}/.venv/bin/pip' install --quiet --upgrade pip"
su - "${MCP_USER}" -c "'${INSTALL_DIR}/.venv/bin/pip' install --quiet -r '${INSTALL_DIR}/requirements.txt' pytest httpx"

if [[ "${INSTALL_GRAPHIFY:-1}" == "1" ]]; then
  echo "    Installing optional graphifyy package for graph_rebuild (set INSTALL_GRAPHIFY=0 to skip)..."
  su - "${MCP_USER}" -c "'${INSTALL_DIR}/.venv/bin/pip' install --quiet 'graphifyy>=0.9.0'" || \
    echo "    [WARN] graphifyy install skipped/failed; graph_query/workspace_brief still work normally."
fi

echo "==> [7/7] Installing and starting systemd service '${SERVICE_NAME}.service'..."
sed \
  -e "s|__MCP_USER__|${MCP_USER}|g" \
  -e "s|__INSTALL_DIR__|${INSTALL_DIR}|g" \
  "${INSTALL_DIR}/deploy/local-mcp.service.template" > "/etc/systemd/system/${SERVICE_NAME}.service"

systemctl daemon-reload
systemctl enable --now "${SERVICE_NAME}.service"
sleep 2

echo "    Verifying bubblewrap inside systemd service context..."
if command -v systemd-run >/dev/null 2>&1; then
  systemd-run --wait --quiet \
    -p "User=${MCP_USER}" -p "Group=${MCP_USER}" \
    -p "WorkingDirectory=${INSTALL_DIR}" \
    -p "MemoryMax=1G" -p "TasksMax=256" -p "PrivateTmp=yes" \
    "${INSTALL_DIR}/.venv/bin/python" "${INSTALL_DIR}/server.py" --check-bwrap
fi

if curl -fsS "http://127.0.0.1:${MCP_PORT}/health" >/dev/null; then
  echo ""
  echo "=================================================================="
  echo "  LocalWorkspaceMCP (${SERVICE_NAME}) is RUNNING on http://127.0.0.1:${MCP_PORT}/mcp"
  echo "  Workspace directory : ${WORKSPACE_DIR}"
  echo "  Policy (hot-reload) : ${INSTALL_DIR}/policy.json"
  if [[ -n "${GENERATED_KEY}" ]]; then
    echo "  MCP_SECRET_KEY      : ${GENERATED_KEY}"
    echo "  (SAVE THIS KEY NOW — you will enter it once on Gemini OAuth approval)"
  fi
  echo "=================================================================="
  echo "Next step: follow deploy/SETUP_VPS.md to enable Tailscale Funnel (free HTTPS)."
else
  echo "ERROR: Service started but http://127.0.0.1:${MCP_PORT}/health did not respond." >&2
  journalctl -u "${SERVICE_NAME}.service" -n 30 --no-pager >&2
  exit 1
fi
