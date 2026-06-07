# Hybrid PQC TLS for UAV Telemetry

> **Public review version.** Representative implementation and sanitized artifact; the full algorithm-sweep and power-telemetry campaign is private. See *Public scope* below.

## What this repo proves

- I can build a **hybrid post-quantum key exchange over TLS 1.3**: ECDH P-256 **+ ML-KEM** for the session key, ECDSA P-256 **+ ML-DSA** for per-header/per-chunk authentication, AES-256-GCM payloads with end-to-end SHA-256 verification.
- I can make hybrid PQC **correct and checkable**: a run emits machine-verifiable reports (shared-secret match, zero signature/decrypt failures, matching payload hashes).
- I can target **constrained endpoints** (NVIDIA Jetson Orin) and instrument timing, byte-expansion, and throughput.

## Public scope (read before judging the numbers)

This is a **representative implementation** and **sanitized artifact**; the checked-in payload is synthetic. The public results show **correctness gates** plus a WiFi throughput campaign (≈22.3 MB/s peak at 96 KiB chunks). The **85-pair algorithm sweep** and the finding that the **dual-signature path is ~4× the AES-GCM cost**, quoted on my CV, come from the **full private campaign** with hardware power/RTT telemetry and are **not** restated as public results here.

## Reviewer guide — start here

1. Read **What This Shows** and **Key Verified Results** below, plus [`docs/results_summary.md`](docs/results_summary.md).
2. Inspect the protocol in [`src/server.py`](src/server.py) / [`src/client.py`](src/client.py) and framing in [`src/helper_functions.py`](src/helper_functions.py).
3. Optional: run the loopback demo (see **Jetson Orin Run Path**); a pass prints `hybrid verification OK`.

**CV → this repo:** evidence for *"hybrid post-quantum TLS 1.3 on NVIDIA Jetson."* The hybrid protocol and correctness are public; the sweep and the ~4× signature-bottleneck finding are private.

## Overview

This repository is the sanitized, reviewer-ready version of a UAV communication prototype that adds a hybrid post-quantum security layer on top of TLS 1.3. It keeps the code needed to run and verify the protocol, the architecture explanation, a concise results summary, and synthetic sample data.

This is a sanitized academic/portfolio version. Proprietary research artifacts, internal documents, and unpublished materials are excluded.

## What This Shows

- TLS 1.3 transport with an application-layer hybrid key exchange.
- ECDH P-256 combined with ML-KEM for session-key derivation.
- ECDSA P-256 combined with ML-DSA for per-header and per-chunk authentication.
- AES-256-GCM encrypted payload transfer with end-to-end SHA-256 verification.
- Timing, byte-expansion, throughput, and correctness metrics emitted as CSV/JSON artifacts.

## Architecture

The protocol has two endpoints:

- `src/server.py`: ground-station receiver.
- `src/client.py`: UAV/edge sender.

Shared cryptographic framing, metrics, and verification helpers live in `src/helper_functions.py`. liboqs name resolution and backend compatibility live in `src/crypto_backend/`.

Detailed architecture: [docs/architecture.md](docs/architecture.md)
Metric and verification guide: [docs/metrics.md](docs/metrics.md)

## Technical Stack

- Python 3.11+ recommended
- TLS 1.3 via Python `ssl`
- `cryptography` for ECDH, ECDSA, HKDF-SHA3-512, and AES-GCM
- `oqs-python` / liboqs for ML-KEM, ML-DSA, and optional PQC schemes
- NVIDIA Jetson Orin target path through `scripts/setup_jetson_orin.sh`

## Repository Structure

```text
.
├── README.md
├── docs/
│   ├── architecture.md
│   ├── metrics.md
│   └── results_summary.md
├── sample_data/
│   └── uav_telemetry_sample.jsonl
├── scripts/
│   ├── generate_demo_cert.sh
│   ├── setup_jetson_orin.sh
│   ├── run_hybrid_demo.sh
│   ├── run_ground_station.sh
│   ├── run_uav_client.sh
│   └── verify_reports.py
├── src/
│   ├── client.py
│   ├── server.py
│   ├── helper_functions.py
│   ├── certificates/
│   └── crypto_backend/
├── requirements.txt
├── requirements-hybrid.txt
├── .gitignore
└── LICENSE
```

## Jetson Orin Run Path

On the Jetson Orin:

```bash
git clone https://github.com/atsanak/hybrid-pqc-tls-uav.git
cd hybrid-pqc-tls-uav
bash scripts/setup_jetson_orin.sh
bash scripts/run_hybrid_demo.sh
```

The default demo runs loopback on the Jetson with:

- KEM: `ML-KEM-768`
- Signature: `ML-DSA-44`
- Chunk size: `98304` bytes
- Payload: `sample_data/uav_telemetry_sample.jsonl`

Override parameters if needed:

```bash
KEM=ML-KEM-1024 SIG=ML-DSA-65 PORT=12346 bash scripts/run_hybrid_demo.sh
```

## Verification Output

A successful run prints `hybrid verification OK` and writes:

```text
runtime/results/client/verification_report.json
runtime/results/server/verification_report.json
logs/client/*.csv
logs/server/*.csv
```

The reports must show:

- `status: "OK"`
- `shared_secret_match: true`
- `signature_failure_count: 0`
- `decrypt_failure_count: 0`
- matching client/server payload SHA-256 hashes

For a two-device run, start the server on the ground station:

```bash
HOST=0.0.0.0 bash scripts/run_ground_station.sh
```

Then run the client on the Jetson Orin:

```bash
bash scripts/run_uav_client.sh <ground-station-ip>
```

## Key Verified Results

- Correctness checks validate shared-secret agreement, zero decrypt/signature failures, and matching payload SHA-256 values.
- In the original optimized WiFi campaign, 96 KiB chunks increased peak throughput to about 22.3 MB/s compared with roughly 14 MB/s at 4 KiB chunks.
- The canonical optimized hybrid cell, ML-KEM-768 with ML-DSA-44 at 96 KiB chunks, showed no measurable throughput penalty versus the classical TLS baseline within observed run noise. The visible tradeoff was higher per-chunk signing cost and modest additional wire expansion.

More detail: [docs/results_summary.md](docs/results_summary.md)

## Excluded

Raw result archives, logs, packet captures, papers, drafts, LaTeX sources, reviewer material, private datasets, device-specific credentials, generated certificates, binaries, virtual environments, and internal reports are intentionally not included.

## Limitations

- This is a research prototype, not a production TLS stack or certified cryptographic module.
- Hybrid mode depends on the local liboqs build and its enabled mechanisms.
- The checked-in payload is synthetic and only intended for reproducible verification.
