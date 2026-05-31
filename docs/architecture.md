# Architecture

```mermaid
flowchart LR
  UAV["UAV / Jetson Orin client"] -->|"TLS 1.3 socket"| GS["Ground-station server"]
  GS --> Meta["Scheme metadata check"]
  Meta --> KEX["ECDH P-256 + ML-KEM exchange"]
  KEX --> KDF["HKDF-SHA3-512 derives AES-256-GCM key"]
  KDF --> Transfer["Dual-signed, AES-GCM encrypted file chunks"]
  Transfer --> Verify["SHA-256 + signature verification report"]
  Verify --> UAV
```

## Components

The prototype has two runtime endpoints:

- `src/server.py`: ground-station receiver. It terminates TLS 1.3, provides the server-side hybrid public material, verifies file headers and chunks, writes received payloads, and records server-side metrics.
- `src/client.py`: UAV-side sender. It connects to the server, validates scheme metadata, derives the hybrid session key, signs/encrypts payload chunks, and records client-side metrics.

Shared protocol and measurement utilities live in `src/helper_functions.py`, while `src/crypto_backend/` isolates liboqs naming and backend compatibility.

## Handshake

The transport starts with standard TLS 1.3. The application then runs a hybrid overlay:

1. Client and server exchange selected KEM/signature metadata.
2. Server sends an ML-KEM public key, ECDH P-256 public key, and PQC signature public key.
3. Client encapsulates to the server ML-KEM key and sends the resulting ciphertext.
4. Client sends its ECDH P-256 public key and PQC signature public key.
5. Each side derives an ECDH shared secret and an ML-KEM shared secret.
6. `HKDF-SHA3-512` derives the AES-GCM session key from the concatenated secrets.
7. A key digest confirmation checks both endpoints derived the same material.

Classical mode uses the same transfer and measurement path but derives from ECDH only and verifies ECDSA only. That mode is useful for local smoke tests and baseline comparison.

## Protected Transfer

Each file transfer is structured as:

- server sends an authenticated encrypted request for the file header;
- client signs and encrypts a JSON file header containing name, size, SHA-256, and scheme metadata;
- client streams chunks, each wrapped as `SignedMessage` then `EncryptedMessage`;
- server decrypts, verifies, writes, hashes, and returns an authenticated verification report.

The protocol records per-chunk timing arrays and session-level metrics so the overhead can be attributed to signing, encryption/decryption, and network transfer.

## Trust Model

The prototype assumes a controlled research environment with self-signed local TLS certificates. Certificates are generated locally by script and are not committed. The hybrid overlay is intended to quantify migration costs and correctness properties, not to replace production certificate management or audited cryptographic libraries.
