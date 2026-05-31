#!/usr/bin/env python3
"""Verify client/server JSON reports from a hybrid PQC transfer."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def load_json(path: Path) -> dict:
    if not path.is_file():
        raise SystemExit(f"Missing report: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"verification failed: {message}")


def check_report(report: dict, label: str) -> None:
    require(report.get("status") == "OK", f"{label} status is not OK")
    require(report.get("shared_secret_match") is True, f"{label} shared secret mismatch")
    require(report.get("signature_failure_count") == 0, f"{label} signature failures")
    require(report.get("decrypt_failure_count") == 0, f"{label} decrypt failures")


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify PQC transfer reports")
    parser.add_argument("--client", default="runtime/results/client/verification_report.json")
    parser.add_argument("--server", default="", help="Optional server report path")
    args = parser.parse_args()

    client = load_json(Path(args.client))
    check_report(client, "client")

    embedded_server = client.get("server_report")
    server = load_json(Path(args.server)) if args.server else embedded_server
    require(isinstance(server, dict), "server report missing")
    check_report(server, "server")

    client_sha = client.get("client_payload_sha256")
    server_sha = server.get("server_payload_sha256")
    require(client_sha and server_sha and client_sha == server_sha, "payload SHA-256 mismatch")

    schemes = server.get("schemes", {})
    kem = schemes.get("kem_label") or schemes.get("kem_module") or "unknown-kem"
    sig = schemes.get("sig_label") or schemes.get("sig_module") or "unknown-sig"
    print("hybrid verification OK")
    print(f"schemes: {kem} + {sig}")
    print(f"payload sha256: {server_sha}")


if __name__ == "__main__":
    main()
