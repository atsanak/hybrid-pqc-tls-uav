#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${VENV_DIR:-${ROOT_DIR}/.venv}"
LIBOQS_PREFIX="${ROOT_DIR}/.deps/liboqs-install"

HOST="${HOST:-0.0.0.0}"
PORT="${PORT:-12345}"
KEM="${KEM:-ML-KEM-768}"
SIG="${SIG:-ML-DSA-44}"
RUN_ID="${RUN_ID:-ground-station-hybrid}"
MAX_CLIENTS="${MAX_CLIENTS:-1}"
RESULTS_DIR="${RESULTS_DIR:-${ROOT_DIR}/runtime/results/server}"

if [ ! -d "${VENV_DIR}" ]; then
  echo "[fail] Missing ${VENV_DIR}. Run scripts/setup_jetson_orin.sh first." >&2
  exit 1
fi

# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"
export LD_LIBRARY_PATH="${LIBOQS_PREFIX}/lib:${LD_LIBRARY_PATH:-}"

bash "${ROOT_DIR}/scripts/generate_demo_cert.sh"
mkdir -p "${RESULTS_DIR}"

cd "${ROOT_DIR}"
python src/server.py \
  --host "${HOST}" \
  --port "${PORT}" \
  --crypto-mode hybrid \
  --kem "${KEM}" \
  --sig "${SIG}" \
  --results-dir "${RESULTS_DIR}" \
  --run-id "${RUN_ID}" \
  --max-clients "${MAX_CLIENTS}"
