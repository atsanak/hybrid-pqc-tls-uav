#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${VENV_DIR:-${ROOT_DIR}/.venv}"
KEM="${KEM:-ML-KEM-768}"
SIG="${SIG:-ML-DSA-44}"
PORT="${PORT:-12345}"
RUN_ID="${RUN_ID:-jetson-hybrid-demo}"
CHUNK_SIZE="${CHUNK_SIZE:-98304}"
PAYLOAD="${PAYLOAD:-${ROOT_DIR}/sample_data/uav_telemetry_sample.jsonl}"
RUNTIME_DIR="${ROOT_DIR}/runtime"
LIBOQS_PREFIX="${ROOT_DIR}/.deps/liboqs-install"

if [ ! -d "${VENV_DIR}" ]; then
  echo "[fail] Missing ${VENV_DIR}. Run scripts/setup_jetson_orin.sh first." >&2
  exit 1
fi

# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"
export LD_LIBRARY_PATH="${LIBOQS_PREFIX}/lib:${LD_LIBRARY_PATH:-}"

bash "${ROOT_DIR}/scripts/generate_demo_cert.sh"
rm -rf "${RUNTIME_DIR}/results"
mkdir -p "${RUNTIME_DIR}/results/server" "${RUNTIME_DIR}/results/client"

cd "${ROOT_DIR}"

python src/server.py \
  --host 127.0.0.1 \
  --port "${PORT}" \
  --crypto-mode hybrid \
  --kem "${KEM}" \
  --sig "${SIG}" \
  --results-dir "${RUNTIME_DIR}/results/server" \
  --run-id "${RUN_ID}" \
  --max-clients 1 \
  > "${RUNTIME_DIR}/server.log" 2>&1 &

SERVER_PID=$!

cleanup() {
  if ps -p "${SERVER_PID}" >/dev/null 2>&1; then
    kill "${SERVER_PID}" >/dev/null 2>&1 || true
    wait "${SERVER_PID}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

sleep 1

python src/client.py \
  --server-ip 127.0.0.1 \
  --server-port "${PORT}" \
  --crypto-mode hybrid \
  --kem "${KEM}" \
  --sig "${SIG}" \
  --file "${PAYLOAD}" \
  --results-dir "${RUNTIME_DIR}/results/client" \
  --run-id "${RUN_ID}" \
  --chunk-size "${CHUNK_SIZE}"

wait "${SERVER_PID}"
trap - EXIT

python scripts/verify_reports.py \
  --client "${RUNTIME_DIR}/results/client/verification_report.json" \
  --server "${RUNTIME_DIR}/results/server/verification_report.json"

echo "Client report: ${RUNTIME_DIR}/results/client/verification_report.json"
echo "Server report: ${RUNTIME_DIR}/results/server/verification_report.json"
