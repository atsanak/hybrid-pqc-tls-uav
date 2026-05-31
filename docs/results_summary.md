# Results Summary

This public summary preserves the reviewer-relevant findings from the original research workspace while excluding raw logs, private result archives, papers, and unpublished analysis files.

## Correctness

Successful runs required all of the following:

- matching client/server hybrid key digest;
- zero signature verification failures;
- zero AES-GCM decrypt failures;
- matching client/server SHA-256 over the transferred payload;
- non-empty metric CSVs with scheme metadata.

## Verified Performance Findings

- Increasing chunk size from 4 KiB to 96 KiB reduced per-chunk signing overhead pressure and raised peak observed WiFi throughput from roughly 14 MB/s to about 22.3 MB/s in the optimized campaign.
- The canonical optimized hybrid cell, ML-KEM-768 with ML-DSA-44 at 96 KiB chunks, achieved throughput in the same observed range as the classical baseline for the tested 1 MB payload.
- The main remaining cost moved to per-chunk signing and byte expansion rather than TLS setup. In the referenced comparison, signing time increased substantially relative to ECDSA-only operation, while total wire expansion increased only modestly.

## What The Included Demo Verifies

`scripts/run_hybrid_demo.sh` verifies the implementation path directly by running the server and client, transferring the synthetic payload, checking the hybrid shared secret, validating signatures and AES-GCM decryptions, and comparing client/server SHA-256 hashes.

## Interpretation

The measured result supports a practical migration argument: a TLS 1.3 deployment can add a hybrid post-quantum application layer and preserve usable throughput when chunking and socket options are tuned. The tradeoff is higher signing cost, larger protected chunks, and a dependency on the maturity and availability of liboqs mechanisms.
