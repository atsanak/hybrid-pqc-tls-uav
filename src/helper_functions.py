import socket
import ssl
import base64
import json
import time
import logging
import os
import threading
import csv
import subprocess
import math
import statistics
import hashlib

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey, \
    EllipticCurvePublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from crypto_backend import (
    OQSBackend,
    DEFAULT_KEM_FRIENDLY_NAME,
    DEFAULT_SIGNATURE_FRIENDLY_NAME,
    resolve_friendly_name as _backend_resolve_friendly_name,
    resolve_from_env_and_config,
    validate_kem_signature_pair as _backend_validate_kem_signature_pair,
)

# =============================================================================
# EXPERIMENT CONFIGURATION — Change these values to switch between experiments
# =============================================================================
# Environment overrides:
#   export PQC_SIGNATURE_SCHEME="ML-DSA-65"
#   export PQC_KEM_SCHEME="ML-KEM-1024"
SIGNING_SCHEME = os.getenv(
    "PQC_SIGNATURE_SCHEME",
    os.getenv("PQC_SIGNING_SCHEME", DEFAULT_SIGNATURE_FRIENDLY_NAME),
)
KEM_SCHEME = os.getenv("PQC_KEM_SCHEME", DEFAULT_KEM_FRIENDLY_NAME)
# =============================================================================

SCHEMA_VERSION = "2.0"

# Human-readable names for CSV logging. Falls back to the canonical
# friendly name if a scheme is not in this table.
_SIGNING_DISPLAY_NAMES = {
    "ML-DSA-44": "ML-DSA-44",
    "ML-DSA-65": "ML-DSA-65",
    "ML-DSA-87": "ML-DSA-87",
    "Falcon-512": "FN-DSA-512",
    "Falcon-1024": "FN-DSA-1024",
    "Falcon-padded-512": "FN-DSA-padded-512",
    "Falcon-padded-1024": "FN-DSA-padded-1024",
    "SPHINCS+-SHA2-128f-simple": "SLH-DSA-SHA2-128f",
    "SPHINCS+-SHA2-128s-simple": "SLH-DSA-SHA2-128s",
    "SPHINCS+-SHA2-192f-simple": "SLH-DSA-SHA2-192f",
    "SPHINCS+-SHA2-192s-simple": "SLH-DSA-SHA2-192s",
    "SPHINCS+-SHA2-256f-simple": "SLH-DSA-SHA2-256f",
    "SPHINCS+-SHA2-256s-simple": "SLH-DSA-SHA2-256s",
    "SPHINCS+-SHAKE-128f-simple": "SLH-DSA-SHAKE-128f",
    "SPHINCS+-SHAKE-128s-simple": "SLH-DSA-SHAKE-128s",
    "SPHINCS+-SHAKE-192f-simple": "SLH-DSA-SHAKE-192f",
    "SPHINCS+-SHAKE-192s-simple": "SLH-DSA-SHAKE-192s",
    "SPHINCS+-SHAKE-256f-simple": "SLH-DSA-SHAKE-256f",
    "SPHINCS+-SHAKE-256s-simple": "SLH-DSA-SHAKE-256s",
    "SPHINCS+-SHA2-128f": "SLH-DSA-SHA2-128f",
}
_KEM_DISPLAY_NAMES = {
    "ML-KEM-512": "ML-KEM-512",
    "ML-KEM-768": "ML-KEM-768",
    "ML-KEM-1024": "ML-KEM-1024",
    "HQC-128": "HQC-128",
    "HQC-192": "HQC-192",
    "HQC-256": "HQC-256",
    "FrodoKEM-640-AES": "FrodoKEM-640-AES",
    "FrodoKEM-640-SHAKE": "FrodoKEM-640-SHAKE",
    "FrodoKEM-976-AES": "FrodoKEM-976-AES",
    "FrodoKEM-976-SHAKE": "FrodoKEM-976-SHAKE",
    "FrodoKEM-1344-AES": "FrodoKEM-1344-AES",
    "FrodoKEM-1344-SHAKE": "FrodoKEM-1344-SHAKE",
    "BIKE-L1": "BIKE-L1",
    "BIKE-L3": "BIKE-L3",
    "BIKE-L5": "BIKE-L5",
}
_OQS_BACKEND = None
_AVAILABLE_KEMS = []
_AVAILABLE_SIGNATURES = []
SIGNATURE_SIZE = 0
PUBLIC_KEY_SIZE_SIGNING = 0
CIPHERTEXT_SIZE = 0
PUBLIC_KEY_SIZE_KYBER = 0
SELECTED_OQS_KEM_NAME = ""
SELECTED_OQS_SIGNATURE_NAME = ""


def ensure_oqs_backend():
    """Initialise oqs lazily so the classical baseline can run without liboqs."""
    global _OQS_BACKEND, _AVAILABLE_KEMS, _AVAILABLE_SIGNATURES
    if _OQS_BACKEND is None:
        _OQS_BACKEND = OQSBackend()
        _AVAILABLE_KEMS = _OQS_BACKEND.get_enabled_kems()
        _AVAILABLE_SIGNATURES = _OQS_BACKEND.get_enabled_signatures()
    return _OQS_BACKEND


def resolve_crypto_backend(kem_scheme=None, signing_scheme=None):
    """Resolve selected KEM/signature names to available oqs mechanisms."""
    global SIGNING_SCHEME, KEM_SCHEME
    global SIGNATURE_SIZE, PUBLIC_KEY_SIZE_SIGNING, CIPHERTEXT_SIZE, PUBLIC_KEY_SIZE_KYBER
    global SELECTED_OQS_KEM_NAME, SELECTED_OQS_SIGNATURE_NAME
    global pqc_encryption_name, pqc_signing_name

    backend = ensure_oqs_backend()
    resolved = resolve_from_env_and_config(
        _AVAILABLE_KEMS,
        _AVAILABLE_SIGNATURES,
        config_kem=kem_scheme or KEM_SCHEME,
        config_signature=signing_scheme or SIGNING_SCHEME,
        default_kem=DEFAULT_KEM_FRIENDLY_NAME,
        default_signature=DEFAULT_SIGNATURE_FRIENDLY_NAME,
    )
    _backend_validate_kem_signature_pair(
        resolved["kem_oqs"], resolved["signature_oqs"]
    )
    KEM_SCHEME = resolved["kem_friendly"]
    SIGNING_SCHEME = resolved["signature_friendly"]
    SELECTED_OQS_KEM_NAME = resolved["kem_oqs"]
    SELECTED_OQS_SIGNATURE_NAME = resolved["signature_oqs"]

    # Probe sizes from actual backend output to keep legacy constants available.
    kem_public, _ = backend.generate_kem_keypair(SELECTED_OQS_KEM_NAME)
    kem_ciphertext, _ = backend.encapsulate(SELECTED_OQS_KEM_NAME, kem_public)
    sign_public, sign_private = backend.generate_signature_keypair(
        SELECTED_OQS_SIGNATURE_NAME
    )
    signature = backend.sign(
        SELECTED_OQS_SIGNATURE_NAME, sign_private, b"size-probe"
    )

    PUBLIC_KEY_SIZE_KYBER = len(kem_public)
    CIPHERTEXT_SIZE = len(kem_ciphertext)
    PUBLIC_KEY_SIZE_SIGNING = len(sign_public)
    SIGNATURE_SIZE = len(signature)

    pqc_encryption_name = _KEM_DISPLAY_NAMES.get(KEM_SCHEME, KEM_SCHEME)
    pqc_signing_name = _SIGNING_DISPLAY_NAMES.get(SIGNING_SCHEME, SIGNING_SCHEME)
    return get_scheme_metadata()


def get_scheme_metadata():
    if KEM_SCHEME.startswith("CLASSICAL") or SIGNING_SCHEME.startswith("CLASSICAL"):
        return {
            "schema_version": SCHEMA_VERSION,
            "backend_name": "classical-only",
            "backend_version": "n/a",
            "kem_module": "CLASSICAL-ECDH-P256",
            "sig_module": "CLASSICAL-ECDSA-P256",
            "kem_friendly": "CLASSICAL-ECDH-P256",
            "sig_friendly": "CLASSICAL-ECDSA-P256",
            "kem_label": "CLASSICAL-ECDH-P256",
            "sig_label": "CLASSICAL-ECDSA-P256",
        }
    backend = ensure_oqs_backend()
    return {
        "schema_version": SCHEMA_VERSION,
        "backend_name": backend.name,
        "backend_version": backend.get_version(),
        "kem_module": SELECTED_OQS_KEM_NAME,
        "sig_module": SELECTED_OQS_SIGNATURE_NAME,
        "kem_friendly": KEM_SCHEME,
        "sig_friendly": SIGNING_SCHEME,
        "kem_label": _KEM_DISPLAY_NAMES.get(KEM_SCHEME, KEM_SCHEME),
        "sig_label": _SIGNING_DISPLAY_NAMES.get(SIGNING_SCHEME, SIGNING_SCHEME),
    }

classic_encryption_name = "ECDH_SECP256R1"
pqc_encryption_name = KEM_SCHEME
pqc_signing_name = SIGNING_SCHEME


def resolve_friendly_name(name: str) -> str:
    return _backend_resolve_friendly_name(name)


def get_available_kems():
    ensure_oqs_backend()
    return list(_AVAILABLE_KEMS)


def get_available_signatures():
    ensure_oqs_backend()
    return list(_AVAILABLE_SIGNATURES)


def resolve_runtime_schemes(kem_name: str = None, signature_name: str = None):
    ensure_oqs_backend()
    return resolve_from_env_and_config(
        _AVAILABLE_KEMS,
        _AVAILABLE_SIGNATURES,
        config_kem=kem_name or KEM_SCHEME,
        config_signature=signature_name or SIGNING_SCHEME,
        default_kem=DEFAULT_KEM_FRIENDLY_NAME,
        default_signature=DEFAULT_SIGNATURE_FRIENDLY_NAME,
    )


def validate_kem_signature_pair(kem_name: str, signature_name: str):
    resolved = resolve_runtime_schemes(kem_name, signature_name)
    _backend_validate_kem_signature_pair(
        resolved["kem_oqs"], resolved["signature_oqs"]
    )
    return True


def get_crypto_backend_name():
    return ensure_oqs_backend().name


def get_crypto_backend_version():
    return ensure_oqs_backend().get_version()


def get_selected_oqs_kem_name():
    return SELECTED_OQS_KEM_NAME


def get_selected_oqs_signature_name():
    return SELECTED_OQS_SIGNATURE_NAME


# ML-KEM Key Sizes and Shared Secret Lengths (pqcrypto 0.4.0 / FIPS 203)
# -----------------------------------------------------------------------
# | Variant       | Public Key | Secret Key | Ciphertext | Shared Secret |
# |---------------|------------|------------|------------|---------------|
# | ML-KEM-512    | 800 bytes  | 1632 bytes | 768 bytes  | 32 bytes      |
# | ML-KEM-768    | 1184 bytes | 2400 bytes | 1088 bytes | 32 bytes      |
# | ML-KEM-1024   | 1568 bytes | 3168 bytes | 1568 bytes | 32 bytes      |
#
# PQC Signature Sizes (pqcrypto 0.4.0 / FIPS 204, 205, 206)
# ----------------------------------------------------------
# | Variant                   | PK (B) | SK (B) | Sig (B) | FIPS |
# |---------------------------|--------|--------|---------|------|
# | ML-DSA-44                 | 1312   | 2560   | 2420    | 204  |
# | ML-DSA-65                 | 1952   | 4032   | 3309    | 204  |
# | ML-DSA-87                 | 2592   | 4896   | 4627    | 204  |
# | FN-DSA-512  (Falcon-512)  | 897    | 1281   | <=752   | 206  |
# | FN-DSA-1024 (Falcon-1024) | 1793   | 2305   | <=1462  | 206  |
# | SLH-DSA-128f (SPHINCS+)   | 32     | 64     | 17088   | 205  |


# Key Generation Functions
def generate_ecdh_keys():
    privatekey = ec.generate_private_key(ec.SECP256R1())
    publickey = privatekey.public_key()
    # Serialize client's public key
    publickey_bytes = publickey.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return publickey, privatekey, publickey_bytes, len(publickey_bytes)


def generate_mlkem_keys():
    return generate_kem_keypair()


def generate_kem_keypair():
    return ensure_oqs_backend().generate_kem_keypair(SELECTED_OQS_KEM_NAME)


def encrypt(publickey):
    """Compatibility wrapper: returns (ciphertext, shared_secret)."""
    return ensure_oqs_backend().encapsulate(SELECTED_OQS_KEM_NAME, publickey)


def decrypt(privatekey, ciphertext):
    """Compatibility wrapper: returns shared_secret bytes."""
    return ensure_oqs_backend().decapsulate(SELECTED_OQS_KEM_NAME, privatekey, ciphertext)


def generate_signing_keypair():
    return ensure_oqs_backend().generate_signature_keypair(SELECTED_OQS_SIGNATURE_NAME)


def sign(privatekey, message):
    return ensure_oqs_backend().sign(SELECTED_OQS_SIGNATURE_NAME, privatekey, message)


def verify(publickey, message, signature):
    return ensure_oqs_backend().verify(
        SELECTED_OQS_SIGNATURE_NAME, publickey, message, signature
    )


def compute_sha256_hex(data_bytes):
    return hashlib.sha256(data_bytes).hexdigest()


def compute_file_sha256(file_path, chunk_size=65536):
    digest = hashlib.sha256()
    with open(file_path, "rb") as source:
        while True:
            chunk = source.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def write_verification_report(results_dir, report):
    os.makedirs(results_dir, exist_ok=True)
    report_path = os.path.join(results_dir, "verification_report.json")
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
    return report_path


# Key Derivation Functions
def key_derivation_function(classic_shared_secret, pq_shared_secret):
    """Derive 32-byte AES key.

    If ``pq_shared_secret`` is None or empty (classical-mode baseline), derive
    from the classical secret alone — info string is changed so the resulting
    key cannot collide with a hybrid-mode key. Both sides must agree on the
    mode; this is signalled via the scheme-metadata JSON exchanged on the wire.
    """
    if not pq_shared_secret:
        info = b"Classical TLS1.3 ECDH-only baseline"
        material = classic_shared_secret
    else:
        info = b"Hybrid key"
        material = classic_shared_secret + pq_shared_secret
    hkdf = HKDF(
        algorithm=hashes.SHA3_512(),
        length=32,
        salt=None,
        info=info,
    )
    return hkdf.derive(material)


# Logging Functions

# Setting up general logging
def setup_logging(log_filename):
    # Sets up logging for the application, ensuring consistency across modules

    # Ensure the logs directory exists

    os.makedirs(os.path.dirname(log_filename), exist_ok=True)

    # Configure logging settings
    logging.basicConfig(
        filename=log_filename,
        level=logging.INFO,
        format="%(asctime)s - Thread %(thread)d - %(levelname)s - %(message)s",
    )

    logging.info("Logging initialized")


# Setting up logging timing results of a Session in csv
def setup_csv_time_logging(csv_filename):
    csv_headers = ["Timestamp",
                   "Client_IP", "Connection_ID", "TLS_Handshake_Time", "Key_Exchange_Time",
                   "Hybrid_Key_Generation_Time", "Encryption_Time", "Decryption_Time",
                   "Signing_Time",
                   "Signature_Verification_Time",
                   "Total_Signing_Time", "Total_Encryption_Time", "Total_Verifying_Time",
                   "Total_Decryption_Time", "Total_Time_To_Sent_Or_Receive",
                   "Schema_Version", "KEM_Module", "KEM_Label", "Signing_Module", "Signing_Label",
                   "Run_ID"
                   ]
    os.makedirs(os.path.dirname(csv_filename), exist_ok=True)

    with open(csv_filename, mode="w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(csv_headers)  # Write header row


# Setting up logging for size factors of a Session in csv
def setup_csv_size_logging(csv_filename):
    csv_headers = ["Timestamp",
                   "Client_IP", "Connection_ID", "Encryption_Used", "Signing_Used",
                   "Classic_Encryption_SharedSecret_Length", "PQC_Encryption_SharedSecret_Length",
                   "Hybrid_AES_Key_Length", "Classical_Signature_Length",
                   "PQC_Signature_Length", "Signed_Msg_Length", "Encrypted_Msg_Length",
                   "Chunk_Size", "Original_Msg_Size",
                   "Schema_Version", "KEM_Module", "KEM_Label", "Signing_Module", "Signing_Label",
                   "Run_ID"

                   ]
    os.makedirs(os.path.dirname(csv_filename), exist_ok=True)

    with open(csv_filename, mode="w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(csv_headers)  # Write header row


# Logging function for time metrics
def log_time_metrics_to_csv(csv_filename, timestamp, client_ip, connection_id, tls_handshake_time,
                            key_exchange_time,
                            hybrid_key_generation_time, encryption_time, decryption_time,
                            signing_time,
                            signature_verification_time,
                            total_time_to_sign, total_time_to_encrypt, total_time_to_verify,
                            total_time_to_decrypt, total_time_to_sent_or_receive,
                            schema_version=None, kem_module=None, kem_label=None,
                            sig_module=None, sig_label=None, run_id=""):
    with open(csv_filename, mode="a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([timestamp,
                         client_ip, connection_id, tls_handshake_time, key_exchange_time,
                         hybrid_key_generation_time, encryption_time, decryption_time, signing_time,
                         signature_verification_time,
                         total_time_to_sign, total_time_to_encrypt, total_time_to_verify,
                         total_time_to_decrypt, total_time_to_sent_or_receive,
                         schema_version or SCHEMA_VERSION,
                         kem_module or KEM_SCHEME,
                         kem_label or _KEM_DISPLAY_NAMES.get(KEM_SCHEME, KEM_SCHEME),
                         sig_module or SIGNING_SCHEME,
                         sig_label or _SIGNING_DISPLAY_NAMES.get(SIGNING_SCHEME, SIGNING_SCHEME),
                         run_id
                         ])


# Logging function for size metrics
def log_size_metrics_to_csv(csv_filename, timestamp, client_ip, connection_id, encryption_used,
                            signing_used,
                            classic_encryption_key_length, pqc_encryption_key_length,
                            hybrid_aes_key_length, classical_signature_length,
                            pqc_signature_length, signed_msg_length, encrypted_msg_length,
                            chunk_size, original_msg_size, schema_version=None,
                            kem_module=None, kem_label=None, sig_module=None,
                            sig_label=None, run_id=""):
    with open(csv_filename, mode="a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([timestamp,
                         client_ip, connection_id, encryption_used, signing_used,
                         classic_encryption_key_length, pqc_encryption_key_length,
                         hybrid_aes_key_length, classical_signature_length,
                         pqc_signature_length, signed_msg_length, encrypted_msg_length, chunk_size,
                         original_msg_size,
                         schema_version or SCHEMA_VERSION,
                         kem_module or KEM_SCHEME,
                         kem_label or _KEM_DISPLAY_NAMES.get(KEM_SCHEME, KEM_SCHEME),
                         sig_module or SIGNING_SCHEME,
                         sig_label or _SIGNING_DISPLAY_NAMES.get(SIGNING_SCHEME, SIGNING_SCHEME),
                         run_id
                         ])


def setup_csv_transfer_logging(csv_filename):
    csv_headers = [
        "Timestamp", "Client_IP", "Connection_ID", "KEM_Used", "Signing_Used",
        "File_Name", "Payload_Bytes", "Chunk_Count", "Hybrid_Setup_Bytes",
        "Per_File_Control_Bytes", "Protected_Data_Bytes", "Total_App_Bytes",
        "Payload_Goodput_MBps", "Protected_Goodput_MBps",
        "App_Expansion_Ratio_Total",
        "Schema_Version", "KEM_Module", "KEM_Label", "Signing_Module", "Signing_Label", "Run_ID",
    ]
    os.makedirs(os.path.dirname(csv_filename), exist_ok=True)

    with open(csv_filename, mode="w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(csv_headers)


def log_transfer_metrics_to_csv(csv_filename, timestamp, client_ip, connection_id,
                                kem_used, signing_used, file_name, payload_bytes,
                                chunk_count, hybrid_setup_bytes, per_file_control_bytes,
                                protected_data_bytes, total_app_bytes,
                                payload_goodput_mbps, protected_goodput_mbps,
                                app_expansion_ratio_total, schema_version=None,
                                kem_module=None, kem_label=None, sig_module=None,
                                sig_label=None, run_id=""):
    with open(csv_filename, mode="a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([
            timestamp, client_ip, connection_id, kem_used, signing_used, file_name,
            payload_bytes, chunk_count, hybrid_setup_bytes, per_file_control_bytes,
            protected_data_bytes, total_app_bytes,
            f"{payload_goodput_mbps:.6f}", f"{protected_goodput_mbps:.6f}",
            f"{app_expansion_ratio_total:.6f}",
            schema_version or SCHEMA_VERSION,
            kem_module or KEM_SCHEME,
            kem_label or _KEM_DISPLAY_NAMES.get(KEM_SCHEME, KEM_SCHEME),
            sig_module or SIGNING_SCHEME,
            sig_label or _SIGNING_DISPLAY_NAMES.get(SIGNING_SCHEME, SIGNING_SCHEME),
            run_id,
        ])


# =============================================================================
# PER-CHUNK STATISTICAL METRICS
# Adapted from PQClean/metrics principles:
#   cycles.c  → percentiles (p50, p95, p99), MAD, CV, stddev
#   jitter.c  → timing jitter, Welford variance, jitter classification
#   throttle.c → tail amplification factor
# =============================================================================

def _percentile(sorted_data, p):
    """Linear-interpolation percentile on pre-sorted data (Python 3.6+)."""
    n = len(sorted_data)
    k = (n - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, n - 1)
    if f == c:
        return float(sorted_data[f])
    return float(sorted_data[f] + (k - f) * (sorted_data[c] - sorted_data[f]))


def compute_chunk_statistics(times_array):
    """Compute publication-grade statistics from per-chunk timing samples.

    Uses only Python stdlib (statistics + math) -- no numpy required.
    Returns a dict with: count, mean, stddev, min, max, p50, p95, p99,
    mad, cv_pct, jitter, jitter_pct, jitter_class.
    """
    n = len(times_array)
    if n == 0:
        return {k: 0.0 for k in [
            "count", "mean", "stddev", "min", "max",
            "p50", "p95", "p99", "mad", "cv_pct",
            "jitter", "jitter_pct", "jitter_class"
        ]}

    mean_val = statistics.mean(times_array)
    stddev_val = statistics.stdev(times_array) if n > 1 else 0.0
    min_val = min(times_array)
    max_val = max(times_array)

    sorted_data = sorted(times_array)
    p50 = _percentile(sorted_data, 50)
    p95 = _percentile(sorted_data, 95)
    p99 = _percentile(sorted_data, 99)

    median_val = statistics.median(times_array)
    mad_val = statistics.median([abs(x - median_val) for x in times_array])

    cv_pct = (100.0 * stddev_val / mean_val) if mean_val > 0 else 0.0

    jitter_val = max_val - min_val
    jitter_pct = (100.0 * jitter_val / mean_val) if mean_val > 0 else 0.0

    if jitter_pct < 1.0:
        jitter_class = "VERY_LOW"
    elif jitter_pct < 5.0:
        jitter_class = "LOW"
    elif jitter_pct < 15.0:
        jitter_class = "MODERATE"
    else:
        jitter_class = "HIGH"

    return {
        "count": n,
        "mean": mean_val,
        "stddev": stddev_val,
        "min": min_val,
        "max": max_val,
        "p50": p50,
        "p95": p95,
        "p99": p99,
        "mad": mad_val,
        "cv_pct": cv_pct,
        "jitter": jitter_val,
        "jitter_pct": jitter_pct,
        "jitter_class": jitter_class,
    }


def compute_tail_amplification(baseline_stats, stressed_stats):
    """Tail amplification factor (from throttle.c).
    Compares p99/p50 ratio between two stat dicts.
    """
    base_ratio = (baseline_stats["p99"] / baseline_stats["p50"]
                  if baseline_stats["p50"] > 0 else 1.0)
    stress_ratio = (stressed_stats["p99"] / stressed_stats["p50"]
                    if stressed_stats["p50"] > 0 else 1.0)
    factor = stress_ratio / base_ratio if base_ratio > 0 else 1.0
    if factor < 0.5 or factor > 5.0:
        factor = 1.0  # guard against degenerate data
    return factor


def compute_expansion_ratio(chunk_size, encrypted_msg_len):
    """Expansion ratio of a single chunk after sign+encrypt."""
    return encrypted_msg_len / chunk_size if chunk_size > 0 else 0.0


def compute_energy_per_mb(power_watts, transfer_time_s, total_mb):
    """Energy per MB from tegrastats-style power readings.
    Adapted from energy.c principles: E = P × t.
    """
    if total_mb <= 0 or transfer_time_s <= 0:
        return 0.0
    total_energy_j = power_watts * transfer_time_s
    return total_energy_j / total_mb  # Joules per MB


# Chunk stats CSV
def setup_csv_chunk_stats_logging(csv_filename):
    csv_headers = [
        "Timestamp", "Client_IP", "Connection_ID",
        "KEM_Used", "Signing_Used", "File_Name", "File_Size_Bytes",
        "Metric_Type",  # "signing" or "encryption"
        "Chunk_Count", "Mean_s", "Stddev_s", "Min_s", "Max_s",
        "P50_s", "P95_s", "P99_s", "MAD_s",
        "CV_pct", "Jitter_s", "Jitter_pct", "Jitter_Class",
        "Expansion_Ratio",
        "Schema_Version", "KEM_Module", "KEM_Label", "Signing_Module", "Signing_Label", "Run_ID",
    ]
    os.makedirs(os.path.dirname(csv_filename), exist_ok=True)
    with open(csv_filename, mode="w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(csv_headers)


def log_chunk_stats_to_csv(csv_filename, timestamp, client_ip, connection_id,
                           kem_used, signing_used, file_name, file_size,
                           metric_type, stats, expansion_ratio=0.0, schema_version=None,
                           kem_module=None, kem_label=None, sig_module=None,
                           sig_label=None, run_id=""):
    with open(csv_filename, mode="a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([
            timestamp, client_ip, connection_id,
            kem_used, signing_used, file_name, file_size,
            metric_type,
            stats["count"], f'{stats["mean"]:.6f}', f'{stats["stddev"]:.6f}',
            f'{stats["min"]:.6f}', f'{stats["max"]:.6f}',
            f'{stats["p50"]:.6f}', f'{stats["p95"]:.6f}', f'{stats["p99"]:.6f}',
            f'{stats["mad"]:.6f}',
            f'{stats["cv_pct"]:.3f}', f'{stats["jitter"]:.6f}',
            f'{stats["jitter_pct"]:.3f}', stats["jitter_class"],
            f'{expansion_ratio:.4f}',
            schema_version or SCHEMA_VERSION,
            kem_module or KEM_SCHEME,
            kem_label or _KEM_DISPLAY_NAMES.get(KEM_SCHEME, KEM_SCHEME),
            sig_module or SIGNING_SCHEME,
            sig_label or _SIGNING_DISPLAY_NAMES.get(SIGNING_SCHEME, SIGNING_SCHEME),
            run_id,
        ])


# =============================================================================
# ADVANCED STATISTICAL METRICS (Conference Paper v2.1 Extension)
#
# Designed to maximise visibility into per-scheme PQC behaviour:
#   - Distribution shape  : skewness, excess kurtosis
#   - Tail / outliers     : IQR, Tukey fences, p95/p50 and p99/p50 ratios
#   - Robust estimators   : trimmed mean, geometric mean
#   - Determinism         : classifier that fingerprints scheme family
#                           (lattice-deterministic vs Gaussian-variable vs hash)
#   - Welford accumulator : numerically stable streaming variance
#
# All stdlib only (statistics, math) -- no numpy required.
# =============================================================================


def _skewness(data, mean_val, stddev_val):
    """Fisher-Pearson sample skewness (bias-corrected G1).

    >0 : right-skewed (long right tail; typical for variable-time signers)
    <0 : left-skewed
     0 : symmetric (expected for purely deterministic signers + AES-GCM)
    """
    n = len(data)
    if n < 3 or stddev_val <= 0:
        return 0.0
    m3 = sum((x - mean_val) ** 3 for x in data) / n
    g1 = m3 / (stddev_val ** 3)
    return g1 * math.sqrt(n * (n - 1)) / (n - 2)


def _excess_kurtosis(data, mean_val, stddev_val):
    """Sample excess kurtosis (bias-corrected G2).

     0 : Gaussian-like tails
    >0 : heavy tails (outlier-prone; Falcon rejection sampling often heavy)
    <0 : light tails (bounded, sub-Gaussian)
    """
    n = len(data)
    if n < 4 or stddev_val <= 0:
        return 0.0
    m4 = sum((x - mean_val) ** 4 for x in data) / n
    g2 = m4 / (stddev_val ** 4) - 3.0
    return ((n - 1) / ((n - 2) * (n - 3))) * ((n + 1) * g2 + 6)


def _trimmed_mean(sorted_data, trim_fraction=0.10):
    """Symmetric trimmed mean. Default: drop 10% from each tail."""
    n = len(sorted_data)
    if n == 0:
        return 0.0
    k = int(n * trim_fraction)
    trimmed = sorted_data[k:n - k] if n - 2 * k > 0 else sorted_data
    return sum(trimmed) / len(trimmed) if trimmed else 0.0


def _geometric_mean(data):
    """Geometric mean of positive values. Returns 0.0 if any non-positive."""
    if not data or any(x <= 0 for x in data):
        return 0.0
    log_sum = sum(math.log(x) for x in data)
    return math.exp(log_sum / len(data))


def classify_timing_determinism(cv_pct, jitter_pct):
    """Fingerprint timing determinism of a PQC primitive.

    Critical for scheme-family differentiation:
      - ML-DSA (lattice, rejection with bounded norms): VERY_DETERMINISTIC
      - SLH-DSA (hash-based, deterministic):            VERY_DETERMINISTIC/DETERMINISTIC
      - FN-DSA (lattice, Gaussian sampling):            VARIABLE/HIGHLY_VARIABLE
    """
    if cv_pct < 0.5 and jitter_pct < 2.0:
        return "VERY_DETERMINISTIC"
    if cv_pct < 2.0 and jitter_pct < 10.0:
        return "DETERMINISTIC"
    if cv_pct < 10.0 and jitter_pct < 30.0:
        return "SEMI_VARIABLE"
    if cv_pct < 25.0:
        return "VARIABLE"
    return "HIGHLY_VARIABLE"


def compute_advanced_statistics(times_array, base_stats=None):
    """Distribution shape + tail metrics extending compute_chunk_statistics().

    Returns a dict with:
      q1, q3, iqr, tukey_lower, tukey_upper,
      outlier_count, outlier_pct,
      skewness, excess_kurtosis,
      trimmed_mean_10pct, geometric_mean,
      tail_ratio_p99_p50, tail_ratio_p95_p50,
      determinism_class
    """
    n = len(times_array)
    if n == 0:
        empty = {k: 0.0 for k in [
            "q1", "q3", "iqr", "tukey_lower", "tukey_upper",
            "outlier_count", "outlier_pct", "skewness", "excess_kurtosis",
            "trimmed_mean_10pct", "geometric_mean",
            "tail_ratio_p99_p50", "tail_ratio_p95_p50",
        ]}
        empty["determinism_class"] = "UNKNOWN"
        return empty

    if base_stats is None:
        base_stats = compute_chunk_statistics(times_array)

    sorted_data = sorted(times_array)
    mean_val = base_stats["mean"]
    stddev_val = base_stats["stddev"]
    p50 = base_stats["p50"]
    p95 = base_stats["p95"]
    p99 = base_stats["p99"]
    cv_pct = base_stats["cv_pct"]
    jitter_pct = base_stats["jitter_pct"]

    q1 = _percentile(sorted_data, 25)
    q3 = _percentile(sorted_data, 75)
    iqr = q3 - q1
    tukey_lower = q1 - 1.5 * iqr
    tukey_upper = q3 + 1.5 * iqr
    outliers = [x for x in times_array if x < tukey_lower or x > tukey_upper]
    outlier_count = len(outliers)
    outlier_pct = (100.0 * outlier_count / n) if n > 0 else 0.0

    return {
        "q1": q1,
        "q3": q3,
        "iqr": iqr,
        "tukey_lower": tukey_lower,
        "tukey_upper": tukey_upper,
        "outlier_count": outlier_count,
        "outlier_pct": outlier_pct,
        "skewness": _skewness(times_array, mean_val, stddev_val),
        "excess_kurtosis": _excess_kurtosis(times_array, mean_val, stddev_val),
        "trimmed_mean_10pct": _trimmed_mean(sorted_data, 0.10),
        "geometric_mean": _geometric_mean(times_array),
        "tail_ratio_p99_p50": (p99 / p50) if p50 > 0 else 1.0,
        "tail_ratio_p95_p50": (p95 / p50) if p50 > 0 else 1.0,
        "determinism_class": classify_timing_determinism(cv_pct, jitter_pct),
    }


class WelfordAccumulator:
    """Single-pass, numerically stable mean/variance (Welford 1962).

    Constant memory; useful when per-chunk sample arrays are undesirable
    (long transfers, memory-constrained UAV client). Tracks min/max too.
    """

    __slots__ = ("n", "_mean", "_m2", "_min", "_max")

    def __init__(self):
        self.n = 0
        self._mean = 0.0
        self._m2 = 0.0
        self._min = float("inf")
        self._max = float("-inf")

    def update(self, x):
        self.n += 1
        delta = x - self._mean
        self._mean += delta / self.n
        delta2 = x - self._mean
        self._m2 += delta * delta2
        if x < self._min:
            self._min = x
        if x > self._max:
            self._max = x

    @property
    def mean(self):
        return self._mean if self.n > 0 else 0.0

    def variance(self):
        return (self._m2 / (self.n - 1)) if self.n > 1 else 0.0

    def stddev(self):
        return math.sqrt(self.variance())

    @property
    def min(self):
        return self._min if self.n > 0 else 0.0

    @property
    def max(self):
        return self._max if self.n > 0 else 0.0

    def to_dict(self):
        return {
            "count": self.n, "mean": self.mean,
            "stddev": self.stddev(), "variance": self.variance(),
            "min": self.min, "max": self.max,
        }


# =============================================================================
# OPERATIONAL / THROUGHPUT METRICS
# Direct performance numbers for UAV deployment decisions.
# =============================================================================

def compute_throughput_metrics(total_bytes_raw, total_bytes_on_wire,
                               total_time_s, num_chunks=0):
    """Throughput, goodput, chunk/signature rates, bandwidth overhead.

    total_bytes_raw     : original file bytes (useful payload)
    total_bytes_on_wire : bytes actually transmitted (after sign+encrypt expansion)
    total_time_s        : wall-clock transfer duration
    num_chunks          : number of chunks processed
    """
    mb = 1024.0 * 1024.0
    if total_time_s <= 0:
        return {
            "throughput_mbps": 0.0, "goodput_mbps": 0.0,
            "chunk_rate_hz": 0.0, "signature_rate_hz": 0.0,
            "bandwidth_overhead_pct": 0.0,
        }
    throughput_mbps = (total_bytes_on_wire / mb) / total_time_s
    goodput_mbps = (total_bytes_raw / mb) / total_time_s
    chunk_rate_hz = (num_chunks / total_time_s) if num_chunks > 0 else 0.0
    overhead_pct = (100.0 * (total_bytes_on_wire - total_bytes_raw) / total_bytes_raw
                    if total_bytes_raw > 0 else 0.0)
    return {
        "throughput_mbps": throughput_mbps,
        "goodput_mbps": goodput_mbps,
        "chunk_rate_hz": chunk_rate_hz,
        "signature_rate_hz": chunk_rate_hz,  # one hybrid signature per chunk
        "bandwidth_overhead_pct": overhead_pct,
    }


def compute_bottleneck_attribution(sign_time_s, encrypt_time_s, network_time_s):
    """Amdahl-style bottleneck attribution.

    Confirms / quantifies the poster paper's 4x sign:encrypt disparity
    and reveals whether the network or crypto is the bottleneck for each scheme.
    """
    total = sign_time_s + encrypt_time_s + network_time_s
    if total <= 0:
        return {
            "sign_pct": 0.0, "encrypt_pct": 0.0, "network_pct": 0.0,
            "dominant_phase": "UNKNOWN",
            "sign_to_encrypt_ratio": 0.0, "sign_to_network_ratio": 0.0,
        }
    sign_pct = 100.0 * sign_time_s / total
    encrypt_pct = 100.0 * encrypt_time_s / total
    network_pct = 100.0 * network_time_s / total
    phases = {"SIGNING": sign_pct, "ENCRYPTION": encrypt_pct, "NETWORK": network_pct}
    return {
        "sign_pct": sign_pct,
        "encrypt_pct": encrypt_pct,
        "network_pct": network_pct,
        "dominant_phase": max(phases, key=phases.get),
        "sign_to_encrypt_ratio": (sign_time_s / encrypt_time_s) if encrypt_time_s > 0 else 0.0,
        "sign_to_network_ratio": (sign_time_s / network_time_s) if network_time_s > 0 else 0.0,
    }


def compute_vs_baseline(scheme_value, baseline_value, higher_is_better=True):
    """Slowdown / speedup multiplier and overhead percentage.

    higher_is_better=True  (throughput): slowdown>1 means scheme is slower
    higher_is_better=False (latency)   : ratio>1   means scheme is slower
    """
    if baseline_value <= 0:
        return {"ratio": 0.0, "overhead_pct": 0.0, "slowdown": 0.0}
    ratio = scheme_value / baseline_value
    overhead_pct = 100.0 * (scheme_value - baseline_value) / baseline_value
    if higher_is_better:
        slowdown = (baseline_value / scheme_value) if scheme_value > 0 else float("inf")
    else:
        slowdown = ratio
    return {"ratio": ratio, "overhead_pct": overhead_pct, "slowdown": slowdown}


def compute_session_amortization(session_setup_ms, throughput_mbps,
                                 baseline_throughput_mbps):
    """Break-even transfer size (MB) before the PQC session-setup overhead
    is amortized relative to baseline TLS throughput.
    """
    if throughput_mbps <= 0 or baseline_throughput_mbps <= 0:
        return {"break_even_mb": float("inf"), "per_mb_penalty_ms": 0.0,
                "throughput_ratio": 0.0}
    if throughput_mbps >= baseline_throughput_mbps:
        return {"break_even_mb": 0.0, "per_mb_penalty_ms": 0.0,
                "throughput_ratio": throughput_mbps / baseline_throughput_mbps}
    per_mb_pqc_ms = 1000.0 / throughput_mbps
    per_mb_base_ms = 1000.0 / baseline_throughput_mbps
    per_mb_penalty_ms = per_mb_pqc_ms - per_mb_base_ms
    if per_mb_penalty_ms <= 0:
        return {"break_even_mb": 0.0, "per_mb_penalty_ms": 0.0,
                "throughput_ratio": throughput_mbps / baseline_throughput_mbps}
    return {
        "break_even_mb": session_setup_ms / per_mb_penalty_ms,
        "per_mb_penalty_ms": per_mb_penalty_ms,
        "throughput_ratio": throughput_mbps / baseline_throughput_mbps,
    }


# =============================================================================
# RESOURCE MONITORING (Unix: rusage; Windows: graceful zero-fill)
# Captures CPU time, peak RSS, context switches, page faults.
# Memory pressure + preemption (invol_ctxs) correlate directly with jitter.
# =============================================================================

try:
    import resource as _resource  # Unix-only
    _RUSAGE_AVAILABLE = True
except ImportError:  # pragma: no cover
    _resource = None
    _RUSAGE_AVAILABLE = False


def get_resource_snapshot():
    """Capture current process resource usage.

    Returns dict with:
      available      : bool
      user_cpu_s     : CPU seconds in user space
      sys_cpu_s      : CPU seconds in kernel space
      rss_mb         : peak resident set size (MB; cumulative, not per-call)
      vol_ctxs       : voluntary context switches
      invol_ctxs     : involuntary context switches (preemption proxy)
      minor_faults   : soft page faults
      major_faults   : hard page faults (disk I/O; bad for jitter)
    """
    if not _RUSAGE_AVAILABLE:
        return {"available": False, "user_cpu_s": 0.0, "sys_cpu_s": 0.0,
                "rss_mb": 0.0, "vol_ctxs": 0, "invol_ctxs": 0,
                "minor_faults": 0, "major_faults": 0}
    import sys as _sys
    r = _resource.getrusage(_resource.RUSAGE_SELF)
    # Linux: ru_maxrss in KB; macOS (Darwin): ru_maxrss in bytes
    if _sys.platform == "darwin":
        rss_mb = r.ru_maxrss / (1024.0 * 1024.0)
    else:
        rss_mb = r.ru_maxrss / 1024.0
    return {
        "available": True,
        "user_cpu_s": r.ru_utime,
        "sys_cpu_s": r.ru_stime,
        "rss_mb": rss_mb,
        "vol_ctxs": r.ru_nvcsw,
        "invol_ctxs": r.ru_nivcsw,
        "minor_faults": r.ru_minflt,
        "major_faults": r.ru_majflt,
    }


def compute_resource_delta(before, after):
    """Delta between two resource snapshots (peak_rss_mb reports the peak)."""
    if not (before.get("available") and after.get("available")):
        return {k: 0 for k in ["user_cpu_s", "sys_cpu_s", "vol_ctxs",
                               "invol_ctxs", "minor_faults", "major_faults"]} | {"peak_rss_mb": 0.0}
    return {
        "user_cpu_s": after["user_cpu_s"] - before["user_cpu_s"],
        "sys_cpu_s": after["sys_cpu_s"] - before["sys_cpu_s"],
        "vol_ctxs": after["vol_ctxs"] - before["vol_ctxs"],
        "invol_ctxs": after["invol_ctxs"] - before["invol_ctxs"],
        "minor_faults": after["minor_faults"] - before["minor_faults"],
        "major_faults": after["major_faults"] - before["major_faults"],
        "peak_rss_mb": after["rss_mb"],
    }


def compute_cpu_bound_score(cpu_time_s, wall_time_s):
    """cpu_time / wall_time.

     ~1.0 : fully CPU-bound on one core (ideal for signing)
     >1.0 : multi-core utilization (threads / subprocesses)
     <1.0 : waiting on I/O or synchronization (network-bound)
    """
    if wall_time_s <= 0:
        return 0.0
    return cpu_time_s / wall_time_s


# =============================================================================
# EXTENDED CSV LOGGING (Conference Paper v2.1)
# New files, added alongside the existing CSVs. Older analysis scripts keep
# working; new scripts can consume the richer metrics.
# =============================================================================

def setup_csv_advanced_chunk_stats_logging(csv_filename):
    """Per-session distribution-shape + tail statistics."""
    csv_headers = [
        "Timestamp", "Client_IP", "Connection_ID",
        "KEM_Used", "Signing_Used", "File_Name", "File_Size_Bytes",
        "Metric_Type",
        "Q1_s", "Q3_s", "IQR_s",
        "Tukey_Lower_s", "Tukey_Upper_s",
        "Outlier_Count", "Outlier_Pct",
        "Skewness", "Excess_Kurtosis",
        "Trimmed_Mean_10pct_s", "Geometric_Mean_s",
        "Tail_Ratio_P99_P50", "Tail_Ratio_P95_P50",
        "Determinism_Class",
        "Schema_Version", "KEM_Module", "KEM_Label", "Signing_Module", "Signing_Label", "Run_ID",
    ]
    os.makedirs(os.path.dirname(csv_filename), exist_ok=True)
    with open(csv_filename, mode="w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(csv_headers)


def log_advanced_chunk_stats_to_csv(csv_filename, timestamp, client_ip, connection_id,
                                    kem_used, signing_used, file_name, file_size,
                                    metric_type, adv_stats, schema_version=None,
                                    kem_module=None, kem_label=None, sig_module=None,
                                    sig_label=None, run_id=""):
    with open(csv_filename, mode="a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([
            timestamp, client_ip, connection_id,
            kem_used, signing_used, file_name, file_size,
            metric_type,
            f'{adv_stats["q1"]:.6f}', f'{adv_stats["q3"]:.6f}',
            f'{adv_stats["iqr"]:.6f}',
            f'{adv_stats["tukey_lower"]:.6f}', f'{adv_stats["tukey_upper"]:.6f}',
            adv_stats["outlier_count"], f'{adv_stats["outlier_pct"]:.3f}',
            f'{adv_stats["skewness"]:.6f}', f'{adv_stats["excess_kurtosis"]:.6f}',
            f'{adv_stats["trimmed_mean_10pct"]:.6f}',
            f'{adv_stats["geometric_mean"]:.6f}',
            f'{adv_stats["tail_ratio_p99_p50"]:.4f}',
            f'{adv_stats["tail_ratio_p95_p50"]:.4f}',
            adv_stats["determinism_class"],
            schema_version or SCHEMA_VERSION,
            kem_module or KEM_SCHEME,
            kem_label or _KEM_DISPLAY_NAMES.get(KEM_SCHEME, KEM_SCHEME),
            sig_module or SIGNING_SCHEME,
            sig_label or _SIGNING_DISPLAY_NAMES.get(SIGNING_SCHEME, SIGNING_SCHEME),
            run_id,
        ])


def setup_csv_session_metrics_logging(csv_filename):
    """Session-level throughput, bottleneck attribution, and resource usage."""
    csv_headers = [
        "Timestamp", "Client_IP", "Connection_ID",
        "KEM_Used", "Signing_Used", "File_Name", "File_Size_Bytes",
        "Num_Chunks", "Chunk_Size_Bytes",
        "Raw_Payload_Bytes", "On_Wire_Bytes",
        "Total_Wall_Time_s",
        "Throughput_MBps", "Goodput_MBps",
        "Chunk_Rate_Hz", "Signature_Rate_Hz",
        "Bandwidth_Overhead_Pct",
        "Sign_Pct", "Encrypt_Pct", "Network_Pct",
        "Dominant_Phase",
        "Sign_To_Encrypt_Ratio", "Sign_To_Network_Ratio",
        "User_CPU_s", "Sys_CPU_s", "Peak_RSS_MB",
        "Vol_Ctxs", "Invol_Ctxs",
        "Minor_Faults", "Major_Faults",
        "CPU_Bound_Score",
        "Session_Setup_ms",
        # P2 network-timing checkpoints (TCP connect time, time-to-first-byte,
        # time-to-last-byte). All in seconds. -1 means the client did not
        # capture the value (e.g. server-side row).
        "TCP_Connect_Time_s", "TTFB_s", "TTLB_s",
        # P2 amortization columns derived against a baseline session
        # (typically the classical TLS row). All None unless the writer is
        # called with a baseline dict.
        "Vs_Baseline_Throughput_Ratio", "Break_Even_MB", "Per_MB_Penalty_Ms", "Amort_Throughput_Ratio",
        "Schema_Version", "KEM_Module", "KEM_Label", "Signing_Module", "Signing_Label", "Run_ID",
    ]
    os.makedirs(os.path.dirname(csv_filename), exist_ok=True)
    with open(csv_filename, mode="w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(csv_headers)


def log_session_metrics_to_csv(csv_filename, timestamp, client_ip, connection_id,
                               kem_used, signing_used, file_name, file_size,
                               num_chunks, chunk_size, raw_bytes, on_wire_bytes,
                               wall_time_s, throughput, bottleneck, resource_delta,
                               cpu_bound_score, session_setup_ms, schema_version=None,
                               kem_module=None, kem_label=None, sig_module=None,
                               sig_label=None, run_id="",
                               # P2 extras: all optional, default to "" so older callers still work
                               tcp_connect_time_s=None, ttfb_s=None, ttlb_s=None,
                               vs_baseline_throughput_ratio=None, break_even_mb=None,
                               per_mb_penalty_ms=None, amort_throughput_ratio=None):
    with open(csv_filename, mode="a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([
            timestamp, client_ip, connection_id,
            kem_used, signing_used, file_name, file_size,
            num_chunks, chunk_size, raw_bytes, on_wire_bytes,
            f"{wall_time_s:.6f}",
            f'{throughput["throughput_mbps"]:.4f}',
            f'{throughput["goodput_mbps"]:.4f}',
            f'{throughput["chunk_rate_hz"]:.3f}',
            f'{throughput["signature_rate_hz"]:.3f}',
            f'{throughput["bandwidth_overhead_pct"]:.3f}',
            f'{bottleneck["sign_pct"]:.3f}',
            f'{bottleneck["encrypt_pct"]:.3f}',
            f'{bottleneck["network_pct"]:.3f}',
            bottleneck["dominant_phase"],
            f'{bottleneck["sign_to_encrypt_ratio"]:.4f}',
            f'{bottleneck["sign_to_network_ratio"]:.4f}',
            f'{resource_delta["user_cpu_s"]:.6f}',
            f'{resource_delta["sys_cpu_s"]:.6f}',
            f'{resource_delta["peak_rss_mb"]:.3f}',
            resource_delta["vol_ctxs"], resource_delta["invol_ctxs"],
            resource_delta["minor_faults"], resource_delta["major_faults"],
            f'{cpu_bound_score:.4f}',
            f'{session_setup_ms:.4f}',
            # New P2 columns — empty string if not provided
            "" if tcp_connect_time_s is None else f"{tcp_connect_time_s:.6f}",
            "" if ttfb_s is None else f"{ttfb_s:.6f}",
            "" if ttlb_s is None else f"{ttlb_s:.6f}",
            "" if vs_baseline_throughput_ratio is None else f"{vs_baseline_throughput_ratio:.4f}",
            "" if break_even_mb is None else f"{break_even_mb:.4f}",
            "" if per_mb_penalty_ms is None else f"{per_mb_penalty_ms:.4f}",
            "" if amort_throughput_ratio is None else f"{amort_throughput_ratio:.4f}",
            schema_version or SCHEMA_VERSION,
            kem_module or KEM_SCHEME,
            kem_label or _KEM_DISPLAY_NAMES.get(KEM_SCHEME, KEM_SCHEME),
            sig_module or SIGNING_SCHEME,
            sig_label or _SIGNING_DISPLAY_NAMES.get(SIGNING_SCHEME, SIGNING_SCHEME),
            run_id,
        ])


# Setting up logging of the RTT in csv
def setup_client_rtt_logging(filepath, server_addr):
    os.makedirs(os.path.dirname(filepath), exist_ok=True)

    with open(filepath, mode='w', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(server_addr)
        writer.writerow(["Timestamp", "RTT (ms)", "KEM", "SIG", "Run_ID"])


def setup_server_rtt_logging(filepath, client_addr):
    os.makedirs(os.path.dirname(filepath), exist_ok=True)

    with open(filepath, mode='w', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(client_addr)
        writer.writerow(["Timestamp", "RTT (ms)", "KEM", "SIG", "Run_ID"])


# Logging function for the RTT csv
def log_client_rtt_to_csv(filepath, rtt, kem_label="", sig_label="", run_id=""):
    with open(filepath, mode='a', newline='') as file:
        writer = csv.writer(file)
        writer.writerow([time.perf_counter(), rtt, kem_label, sig_label, run_id])


def log_server_rtt_to_csv(filepath, rtt, kem_label="", sig_label="", run_id=""):
    with open(filepath, mode='a', newline='') as file:
        writer = csv.writer(file)
        writer.writerow([time.perf_counter(), rtt, kem_label, sig_label, run_id])


# File Header
class FileHeader:
    def __init__(self, file_name: str, file_size: int, payload_sha256: str = "",
                 status: str = "OK", metadata: dict = None):
        self.file_name = file_name
        self.file_size = file_size
        self.payload_sha256 = payload_sha256
        self.status = status
        self.metadata = metadata or {}

    def to_bytes(self) -> bytes:
        """Convert the file header to a bytes object for transmission."""
        message_dict = {
            "file_name": self.file_name,
            "file_size": self.file_size,
            "payload_sha256": self.payload_sha256,
            "status": self.status,
            "metadata": self.metadata,
        }
        return json.dumps(message_dict).encode()

    @staticmethod
    def from_bytes(data: bytes):
        """Reconstruct the file header object from bytes."""
        message_dict = json.loads(data.decode())
        return FileHeader(
            message_dict["file_name"],
            message_dict["file_size"],
            message_dict.get("payload_sha256", ""),
            message_dict.get("status", "OK"),
            message_dict.get("metadata", {}))



# Hybrid Signing

class SignedMessage:
    def __init__(self, message: bytes, classic_signature: bytes, pqc_signature: bytes):
        self.message = message
        self.classic_signature = classic_signature
        self.pqc_signature = pqc_signature

    def to_bytes(self) -> bytes:
        """Convert the signed message to a bytes object for transmission."""
        message_dict = {
            "message": base64.b64encode(self.message).decode(),
            "classic_signature": base64.b64encode(self.classic_signature).decode(),
            "pqc_signature": base64.b64encode(self.pqc_signature).decode()
        }
        return json.dumps(message_dict).encode()

    @staticmethod
    def from_bytes(data: bytes):
        """Reconstruct the SignedMessage object from bytes."""
        message_dict = json.loads(data.decode())
        return SignedMessage(
            base64.b64decode(message_dict["message"]),
            base64.b64decode(message_dict["classic_signature"]),
            base64.b64decode(message_dict["pqc_signature"]),
        )


def hybrid_sign(ecdsa_private: EllipticCurvePrivateKey, pqc_privatekey, message):
    """Sign ``message`` with ECDSA + (optionally) the PQC sig.

    When ``pqc_privatekey`` is ``None`` or empty the function returns
    ``(ecdsa_signature, b'')`` — used by the classical-mode baseline.
    """
    ecdsa_signature = ecdsa_sign(ecdsa_private, message)
    if not pqc_privatekey:
        return ecdsa_signature, b""
    pqc_signature = pqc_sign(pqc_privatekey, message)
    return ecdsa_signature, pqc_signature


def hybrid_verify(ecdsa_publickey: EllipticCurvePublicKey, pqc_publickey,
                  received_signed_message: SignedMessage):
    """Verify ECDSA + (optionally) the PQC sig.

    When ``pqc_publickey`` is falsy (None or empty bytes) only the ECDSA half
    is verified (classical-mode baseline). The PQC signature field is ignored.
    """
    ecdsa_signature = received_signed_message.classic_signature
    pqc_signature = received_signed_message.pqc_signature
    message = received_signed_message.message
    ec_ok = ecdsa_verify(ecdsa_publickey, message, ecdsa_signature)
    if not pqc_publickey:
        if ec_ok:
            return message
        raise Exception("Classical-mode ECDSA Signature Verification Failed!!!")
    if ec_ok and pqc_verify(pqc_publickey, message, pqc_signature):
        return message
    raise Exception("Hybrid Signature Verification Failed!!!")


# PQC Signing
def pqc_signing_generate_keypair():
    public, private = generate_signing_keypair()
    return public, private


def pqc_sign(privatekey, message):
    return sign(privatekey, message)


def pqc_verify(publickey, message, signature):
    return verify(publickey, message, signature)


# ECDSA Signing

def get_ecdsa_signature_length():
    privatekey = ec.generate_private_key(ec.SECP256R1())
    test_signature = privatekey.sign(b'test', ec.ECDSA(hashes.SHA256()))
    return len(test_signature)


def ecdsa_sign(privatekey: EllipticCurvePrivateKey, message):
    signature = privatekey.sign(
        message,
        ec.ECDSA(hashes.SHA256())
    )
    return signature


def ecdsa_verify(publickey: EllipticCurvePublicKey, message, signature):
    try:
        publickey.verify(
            signature,  # Extract ECDSA part
            message,
            ec.ECDSA(hashes.SHA256())
        )
        return True
    except:
        return False


# AES Message Encryption/Decryption
class EncryptedMessage:
    def __init__(self, ciphertext: bytes, nonce: bytes, tag: bytes):
        self.ciphertext = ciphertext
        self.nonce = nonce
        self.tag = tag

    def to_bytes(self) -> bytes:
        """Convert the encrypted message to a bytes object for transmission."""
        message_dict = {
            "ciphertext": base64.b64encode(self.ciphertext).decode(),
            "nonce": base64.b64encode(self.nonce).decode(),
            "tag": base64.b64encode(self.tag).decode()
        }
        return json.dumps(message_dict).encode()

    @staticmethod
    def from_bytes(data: bytes):
        """Reconstruct the EncryptedMessage object from bytes."""
        message_dict = json.loads(data.decode())
        return EncryptedMessage(
            base64.b64decode(message_dict["ciphertext"]),
            base64.b64decode(message_dict["nonce"]),
            base64.b64decode(message_dict["tag"])
        )


# AES-GCM Encryption Function

# Encrypt a byte stream using AES with GCM (Galois/Counter Mode) mode of cipher operation
def encrypt_message(aes_key: bytes, message: bytes) -> EncryptedMessage:
    nonce = os.urandom(12)  # Secure nonce (IV) for AES-GCM (12 bytes)

    cipher = Cipher(algorithms.AES(aes_key), modes.GCM(nonce))
    encryptor = cipher.encryptor()

    ciphertext = encryptor.update(message) + encryptor.finalize()
    return EncryptedMessage(ciphertext, nonce, encryptor.tag)


# AES-GCM Decryption Function

# Decrypt an EncryptedMessage object using AES with GCM (Galois/Counter Mode) mode of cipher operation
def decrypt_message(aes_key: bytes, encrypted_msg: EncryptedMessage) -> bytes:
    # Using AES with GCM (Galois/Counter Mode) mode of cipher operation
    cipher = Cipher(algorithms.AES(aes_key), modes.GCM(encrypted_msg.nonce, encrypted_msg.tag))
    decryptor = cipher.decryptor()

    return decryptor.update(encrypted_msg.ciphertext) + decryptor.finalize()


# RTT measuring functions
def server_rtt_function(server_ip, server_port, server_csv_filepath, client_addr, connection_id,
                        server_stop_rtt_event):
    setup_server_rtt_logging(server_csv_filepath, client_addr)

    server_rtt_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_rtt_socket.bind((server_ip, server_port))

    print("This is what i received: ", server_rtt_socket.recvfrom(1024))
    start_time = None
    while not server_stop_rtt_event.is_set():
        try:

            data, addr = server_rtt_socket.recvfrom(4)

            if addr != client_addr:
                logging.error(f"RTT Server Error, wrong client ip address detected: {addr}")
            elif data == b'ping':
                server_rtt_socket.sendto(b'pong', addr)
                start_time = time.perf_counter()
            elif data == b'peng' and start_time is not None:
                rtt = (time.perf_counter() - start_time) * 1000  # Convert to ms
                log_server_rtt_to_csv(server_csv_filepath, rtt)
                start_time = None

        except Exception as e:
            print(f"RTT Server Error: {e}")
            logging.error(f"RTT Server Error: {e}")
    print("RTT Server Shutdown Successfully")
    logging.info("RTT Server Shutdown Successfully")


def client_rtt_function(server_ip, server_port, client_csv_filepath, frequency,
                        client_stop_rtt_event):
    setup_client_rtt_logging(client_csv_filepath, server_ip)
    time.sleep(1)
    while not client_stop_rtt_event.is_set():
        try:

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:

                ping_message = b"ping"
                start_time = time.perf_counter()

                sock.sendto(ping_message, (server_ip, server_port))

                try:
                    pong, addr = sock.recvfrom(4)

                    if addr != server_ip:
                        logging.error(f"RTT Client Error, wrong server ip address detected: {addr}")
                    elif pong == b"pong":

                        rtt = (time.perf_counter() - start_time) * 1000  # Convert to milliseconds

                        log_client_rtt_to_csv(client_csv_filepath, rtt)
                        # Send pong_ack to server
                        sock.sendto(b"peng", (server_ip, server_port))

                except socket.timeout:
                    print("RTT request timed out")
                    logging.info("RTT request timed out")
        except Exception as e:
            print(f"CLIENT RTT thread error: {e}")
            logging.error(f"RTT thread error: {e}")

        time.sleep(frequency)
    print("RTT Client Shutdown Successfully")
    logging.info("RTT Client Shutdown Successfully")
