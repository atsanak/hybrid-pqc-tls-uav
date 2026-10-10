#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${VENV_DIR:-${ROOT_DIR}/.venv}"
LIBOQS_PREFIX="${ROOT_DIR}/.deps/liboqs-install"

SERVER_IP="${1:-${SERVER_IP:-}}"
PORT="${PORT:-12345}"
KEM="${KEM:-ML-KEM-768}"
SIG="${SIG:-ML-DSA-44}"
RUN_ID="${RUN_ID:-uav-hybrid-session}"
CHUNK_SIZE="${CHUNK_SIZE:-98304}"
PAYLOAD="${PAYLOAD:-${ROOT_DIR}/sample_data/uav_telemetry_sample.jsonl}"
RESULTS_DIR="${RESULTS_DIR:-${ROOT_DIR}/runtime/results/client}"

if [ -z "${SERVER_IP}" ]; then
  echo "Usage: SERVER_IP=<ground-station-ip> $0" >&2
  echo "   or: $0 <ground-station-ip>" >&2
  exit 2
fi

if [ ! -d "${VENV_DIR}" ]; then
  echo "[fail] Missing ${VENV_DIR}. Run scripts/setup_jetson_orin.sh first." >&2
  exit 1
fi

# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"
export LD_LIBRARY_PATH="${LIBOQS_PREFIX}/lib:${LD_LIBRARY_PATH:-}"

mkdir -p "${RESULTS_DIR}"

cd "${ROOT_DIR}"
python src/client.py \
  --server-ip "${SERVER_IP}" \
  --server-port "${PORT}" \
  --crypto-mode hybrid \
  --kem "${KEM}" \
  --sig "${SIG}" \
  --file "${PAYLOAD}" \
  --results-dir "${RESULTS_DIR}" \
  --run-id "${RUN_ID}" \
  --chunk-size "${CHUNK_SIZE}"

python scripts/verify_reports.py --client "${RESULTS_DIR}/verification_report.json"
