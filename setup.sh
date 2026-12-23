#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${REPO_DIR}"

SUDO=""
if [[ "${EUID}" -ne 0 ]] && command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
fi

# 1. Ensure Python 3 venv support exists (Ubuntu 24.04 minimal images omit it).
if ! python3 -c "import venv, ensurepip" >/dev/null 2>&1; then
  echo "[setup] Installing python3-venv..."
  DEBIAN_FRONTEND=noninteractive ${SUDO} apt-get update -y
  DEBIAN_FRONTEND=noninteractive ${SUDO} apt-get install -y --no-install-recommends python3-venv
fi

# 2. Verify Docker CLI and daemon access (Docker is preinstalled on the grading VM).
if ! command -v docker >/dev/null 2>&1; then
  echo "[setup] Error: docker CLI not found in PATH." >&2
  exit 1
fi

DOCKER=(docker)
if ! docker info >/dev/null 2>&1; then
  if [[ -n "${SUDO}" ]] && ${SUDO} docker info >/dev/null 2>&1; then
    DOCKER=("${SUDO}" docker)
  else
    echo "[setup] Error: cannot connect to Docker daemon. Ensure Docker is running and your user is in the docker group." >&2
    exit 1
  fi
fi

# 3. Create .venv and install Python dependencies.
if [[ ! -x "${REPO_DIR}/.venv/bin/python" ]]; then
  echo "[setup] Creating .venv..."
  python3 -m venv "${REPO_DIR}/.venv"
fi

echo "[setup] Installing Python requirements..."
"${REPO_DIR}/.venv/bin/pip" install --disable-pip-version-check -r "${REPO_DIR}/requirements.txt"

# 4. Build the sandbox Docker image (needs internet once; runs offline after).
echo "[setup] Building Docker image agentbox-sandbox:latest..."
"${DOCKER[@]}" build -t agentbox-sandbox:latest "${REPO_DIR}"

# 5. Ensure CLI launcher and setup script are executable.
chmod +x "${REPO_DIR}/agentbox" "${REPO_DIR}/setup.sh"

# 6. Quick verification.
"${REPO_DIR}/.venv/bin/python" -c "import pydantic, yaml, pytest"
"${DOCKER[@]}" image inspect agentbox-sandbox:latest >/dev/null

echo "[setup] Done. AgentBox is ready for offline runs."