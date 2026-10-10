# Metrics and Verification

The public repository keeps the metric schema and verification path, not the private raw campaigns.

## Correctness Reports

Each run writes `verification_report.json` on both endpoints. A run is valid only when:

- `status` is `OK`;
- `shared_secret_match` is `true`;
- `signature_failure_count` is `0`;
- `decrypt_failure_count` is `0`;
- client and server payload SHA-256 values match.
- report roles, schema versions, and run IDs agree;
- the signed embedded server report matches the saved server report when both are supplied.

Use:

```bash
python scripts/verify_reports.py \
  --client runtime/results/client/verification_report.json \
  --server runtime/results/server/verification_report.json
```

The two-device launch scripts now use the same default `RUN_ID`. When overriding it, set the same value on both devices. The verifier rejects missing or malformed SHA-256 digests and inconsistent saved/embedded reports; it does not replace cryptographic signature verification performed during the protocol.

## CSV Outputs

The runtime writes CSVs under `logs/client/` and `logs/server/`.

Important files:

- `*_time_metrics.csv`: TLS, key exchange, signing, encryption, verification, and transfer timings.
- `client_size_metrics.csv`: key, signature, signed-message, encrypted-message, chunk, and payload sizes.
- `client_transfer_metrics.csv`: setup bytes, control bytes, protected data bytes, goodput, protected throughput, and expansion ratio.
- `*_chunk_stats.csv`: per-operation mean, standard deviation, p50, p95, p99, MAD, coefficient of variation, and jitter class.
- `*_advanced_chunk_stats.csv`: IQR, outliers, skewness, kurtosis, tail ratios, and timing determinism class.
- `*_session_metrics.csv`: throughput, goodput, chunk rate, bottleneck attribution, CPU/resource counters, and session setup cost.

## Reviewer Checklist

For a Jetson Orin verification run, inspect:

1. Terminal output from `scripts/run_hybrid_demo.sh` shows `hybrid verification OK`.
2. Client/server `verification_report.json` files satisfy the correctness rules above.
3. `logs/client/client_session_metrics.csv` contains a row for `ML-KEM-768` and `ML-DSA-44`.
4. `logs/client/client_transfer_metrics.csv` reports non-zero protected bytes and an expansion ratio greater than `1.0`.
5. `logs/server/server_session_metrics.csv` records non-zero goodput and no decrypt/signature failures.
