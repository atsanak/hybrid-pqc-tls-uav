#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${VENV_DIR:-${ROOT_DIR}/.venv}"
LIBOQS_SRC="${ROOT_DIR}/.deps/liboqs"
LIBOQS_PREFIX="${ROOT_DIR}/.deps/liboqs-install"

info() { printf '[info] %s\n' "$*"; }
ok() { printf '[ ok ] %s\n' "$*"; }
fail() { printf '[fail] %s\n' "$*" >&2; exit 1; }

if [ "$(uname -m)" != "aarch64" ]; then
  info "This script is intended for Jetson Orin/aarch64; continuing for reproducibility."
fi

if [ -r /proc/device-tree/model ]; then
  tr -d '\0' < /proc/device-tree/model | grep -qiE 'jetson|orin|nvidia' || \
    info "Device model does not identify as Jetson; continuing."
fi

info "Installing system packages."
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  build-essential cmake ninja-build pkg-config git curl ca-certificates \
  libssl-dev libffi-dev python3 python3-dev python3-venv python3-pip

if [ ! -d "${VENV_DIR}" ]; then
  python3 -m venv "${VENV_DIR}"
fi

# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"
python -m pip install --upgrade pip setuptools wheel
python -m pip install -r "${ROOT_DIR}/requirements.txt"

info "Installing oqs-python."
if ! python -m pip install oqs; then
  info "pip install oqs failed; building liboqs locally."
  mkdir -p "${ROOT_DIR}/.deps"
  if [ ! -d "${LIBOQS_SRC}" ]; then
    git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git "${LIBOQS_SRC}"
  fi
  cmake -S "${LIBOQS_SRC}" -B "${LIBOQS_SRC}/build" \
    -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="${LIBOQS_PREFIX}" \
    -DBUILD_SHARED_LIBS=ON \
    -DOQS_BUILD_ONLY_LIB=ON
  cmake --build "${LIBOQS_SRC}/build"
  cmake --install "${LIBOQS_SRC}/build"
  export LD_LIBRARY_PATH="${LIBOQS_PREFIX}/lib:${LD_LIBRARY_PATH:-}"
  python -m pip install oqs
fi

export LD_LIBRARY_PATH="${LIBOQS_PREFIX}/lib:${LD_LIBRARY_PATH:-}"

python - <<'PY'
import oqs

required_kem = "ML-KEM-768"
required_sig = "ML-DSA-44"
kems = set(oqs.get_enabled_kem_mechanisms())
sigs = set(oqs.get_enabled_sig_mechanisms())
if required_kem not in kems:
    raise SystemExit(f"Missing required KEM: {required_kem}")
if required_sig not in sigs:
    raise SystemExit(f"Missing required signature: {required_sig}")

with oqs.KeyEncapsulation(required_kem) as kem:
    public_key = kem.generate_keypair()
    ciphertext, shared_a = kem.encap_secret(public_key)
    shared_b = kem.decap_secret(ciphertext)
    assert shared_a == shared_b

message = b"jetson-orin-preflight"
with oqs.Signature(required_sig) as signer:
    public_key = signer.generate_keypair()
    secret_key = signer.export_secret_key()
    signature = signer.sign(message)
with oqs.Signature(required_sig, secret_key) as verifier:
    assert verifier.verify(message, signature, public_key)

print("oqs preflight OK: ML-KEM-768 and ML-DSA-44")
PY

ok "Jetson Orin environment ready."
ok "Activate with: source ${VENV_DIR}/bin/activate"
