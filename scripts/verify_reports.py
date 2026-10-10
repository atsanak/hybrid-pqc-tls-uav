#!/usr/bin/env python3
"""Verify client/server JSON reports from a hybrid PQC transfer."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


def load_json(path: Path) -> dict:
    if not path.is_file():
        raise SystemExit(f"Missing report: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"verification failed: {message}")


def check_report(report: dict, label: str) -> None:
    require(isinstance(report, dict), f"{label} report is not an object")
    require(report.get("status") == "OK", f"{label} status is not OK")
    require(report.get("shared_secret_match") is True, f"{label} shared secret mismatch")
    require(report.get("signature_failure_count") == 0, f"{label} signature failures")
    require(report.get("decrypt_failure_count") == 0, f"{label} decrypt failures")


def check_pair(client: dict, server: dict, embedded_server: dict | None = None) -> str:
    check_report(client, "client")
    check_report(server, "server")
    require(client.get("role") == "client" and server.get("role") == "server", "report roles mismatch")
    for field in ("schema_version", "run_id"):
        require(client.get(field) and client[field] == server.get(field), f"{field} mismatch")
    if embedded_server is not None:
        require(isinstance(embedded_server, dict), "embedded server report is not an object")
        for field in ("status", "shared_secret_match", "signature_failure_count",
                      "decrypt_failure_count", "client_payload_sha256", "server_payload_sha256",
                      "schema_version", "run_id", "schemes"):
            require(embedded_server.get(field) == server.get(field),
                    f"embedded and saved server reports differ: {field}")
    digest = client.get("client_payload_sha256")
    require(isinstance(digest, str) and re.fullmatch(r"[0-9a-fA-F]{64}", digest) is not None,
            "invalid payload SHA-256")
    require(digest == server.get("client_payload_sha256") == server.get("server_payload_sha256"),
            "payload SHA-256 mismatch")
    return digest


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify PQC transfer reports")
    parser.add_argument("--client", default="runtime/results/client/verification_report.json")
    parser.add_argument("--server", default="", help="Optional server report path")
    args = parser.parse_args()

    client = load_json(Path(args.client))
    require(isinstance(client, dict), "client report is not an object")
    embedded_server = client.get("server_report")
    server = load_json(Path(args.server)) if args.server else embedded_server
    require(isinstance(server, dict), "server report missing")
    server_sha = check_pair(client, server, embedded_server)

    schemes = server.get("schemes", {})
    kem = schemes.get("kem_label") or schemes.get("kem_module") or "unknown-kem"
    sig = schemes.get("sig_label") or schemes.get("sig_module") or "unknown-sig"
    print("hybrid verification OK")
    print(f"schemes: {kem} + {sig}")
    print(f"payload sha256: {server_sha}")


if __name__ == "__main__":
    main()
