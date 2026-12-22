#!/usr/bin/env bash
# install.sh - Installer for Gopher 2.0 (server and client)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${SCRIPT_DIR}/.venv"

log() {
    echo "[*] $1" >&2
}

error() {
    echo "[!] $1" >&2
    exit 1
}

# === Requirements check ===
log "Checking requirements..."

if ! command -v python3 &>/dev/null; then
    error "python3 not found. Install Python 3.8+"
fi

if ! python3 -c "import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)" 2>/dev/null; then
    error "Python 3.8 or higher is required"
fi

if ! command -v pip3 &>/dev/null; then
    error "pip3 not found. Install python3-pip"
fi

# === Create virtual environment ===
if [ ! -d "${VENV_DIR}" ]; then
    log "Creating virtual environment in ${VENV_DIR}..."
    python3 -m venv "${VENV_DIR}"
fi

# === Activate and upgrade pip ===
log "Activating virtual environment..."
# shellcheck source=/dev/null
source "${VENV_DIR}/bin/activate"

log "Upgrading pip..."
python3 -m pip install --upgrade pip

# === Install dependencies ===
log "Installing dependencies from requirements.txt..."
if [ ! -f "${SCRIPT_DIR}/requirements.txt" ]; then
    error "requirements.txt not found"
fi
python3 -m pip install -r "${SCRIPT_DIR}/requirements.txt"

# === Create default files ===
if [ ! -f "${SCRIPT_DIR}/selectors.json" ]; then
    log "Creating example selectors.json..."
    cat > "${SCRIPT_DIR}/selectors.json" <<EOF
{
  "/": {
    "content": "Gopher 2.0\\n<python>print(f'\\\\nServer time: {time.strftime(\\\"%Y-%m-%d %H:%M:%S\\\")}')</python>",
    "vars": {}
  },
  "/test": {
    "content": "Test selector\\n<python>for i in range(3): print(f'Item {i}')</python>",
    "vars": {}
  }
}
EOF
fi

# === Permissions ===
chmod +x "${SCRIPT_DIR}/server.py" "${SCRIPT_DIR}/client.py" "${SCRIPT_DIR}/tui.py" "${SCRIPT_DIR}/identity.py" 2>/dev/null || true

log "Installation complete."
log "Run the server with: ./.venv/bin/python server.py"
log "Run the TUI with:    ./.venv/bin/python tui.py gopher://127.0.0.1:7070/"
log "Run the client with: ./.venv/bin/python client.py gopher://127.0.0.1:7070/"
