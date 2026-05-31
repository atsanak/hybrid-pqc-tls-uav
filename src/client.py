import argparse
import logging
import struct
import time
from datetime import datetime
from pathlib import Path

from helper_functions import *

DECIMAL_MB = 1_000_000.0
BASE_DIR = Path(__file__).resolve().parent


def _sync_crypto_labels():
    import helper_functions as _hf
    globals()["KEM_SCHEME"] = _hf.KEM_SCHEME
    globals()["SIGNING_SCHEME"] = _hf.SIGNING_SCHEME
    globals()["pqc_encryption_name"] = _hf.pqc_encryption_name
    globals()["pqc_signing_name"] = _hf.pqc_signing_name


def _send_json(tls_conn, payload):
    body = json.dumps(payload).encode("utf-8")
    tls_conn.sendall(struct.pack("!I", len(body)) + body)


def _send_blob(tls_conn, payload: bytes):
    tls_conn.sendall(struct.pack("!I", len(payload)) + payload)


def _recv_exactly(tls_conn, length):
    data = b""
    while len(data) < length:
        chunk = tls_conn.recv(length - len(data))
        if not chunk:
            raise ConnectionError("Peer closed while reading framed payload")
        data += chunk
    return data


def _recv_json(tls_conn):
    size = struct.unpack("!I", _recv_exactly(tls_conn, 4))[0]
    return json.loads(_recv_exactly(tls_conn, size).decode("utf-8"))


def _recv_blob(tls_conn):
    size = struct.unpack("!I", _recv_exactly(tls_conn, 4))[0]
    return _recv_exactly(tls_conn, size)


def wait_for_server_header_request(tls_conn, aes_key, server_ecdh_publickey, server_pqc_signing_publickey):
    while True:
        encrypted_message = _recv_blob(tls_conn)
        control_message_bytes = len(encrypted_message)
        start_decryption = time.perf_counter()
        decrypted_message = decrypt_message(aes_key, EncryptedMessage.from_bytes(encrypted_message))
        decryption_time = time.perf_counter() - start_decryption
        start_verify = time.perf_counter()
        message = hybrid_verify(server_ecdh_publickey, server_pqc_signing_publickey, SignedMessage.from_bytes(decrypted_message))
        signing_verification_time = time.perf_counter() - start_verify
        if message == b"Send File Header":
            return decryption_time, signing_verification_time, control_message_bytes


def wait_for_file(directory):
    while True:
        files = os.listdir(directory)
        if files:
            return os.path.join(directory, files[0])
        time.sleep(2)


def run_client(server_ip, server_port, kem, sig, file_path, run_id, results_dir, chunk_size, socket_timeout,
               client_id=1, connection_id=1, crypto_mode="hybrid"):
    print(f"Client {connection_id} is running (crypto_mode={crypto_mode})...")
    classical_mode = (crypto_mode == "classical")
    if classical_mode:
        # Sentinel scheme metadata — bypasses liboqs entirely. The server must
        # be invoked with --crypto-mode classical too; the JSON match check below
        # enforces that both sides agree.
        scheme_meta = {
            "schema_version": "2.0",
            "backend_name": "classical-only",
            "backend_version": "n/a",
            "kem_module": "CLASSICAL-ECDH-P256",
            "sig_module": "CLASSICAL-ECDSA-P256",
            "kem_friendly": "CLASSICAL-ECDH-P256",
            "sig_friendly": "CLASSICAL-ECDSA-P256",
            "kem_label": "CLASSICAL-ECDH-P256",
            "sig_label": "CLASSICAL-ECDSA-P256",
        }
        # The CSV writers read module-level vars from helper_functions; set them.
        import helper_functions as _hf
        _hf.pqc_encryption_name = "CLASSICAL-ECDH-P256"
        _hf.pqc_signing_name = "CLASSICAL-ECDSA-P256"
        _hf.KEM_SCHEME = "CLASSICAL-ECDH-P256"
        _hf.SIGNING_SCHEME = "CLASSICAL-ECDSA-P256"
        _sync_crypto_labels()
    else:
        resolve_crypto_backend(kem, sig)
        scheme_meta = get_scheme_metadata()
        _sync_crypto_labels()

    # Setup logging
    setup_logging("logs/client/client.log")
    times_csv_filepath = "logs/client/client_time_metrics.csv"
    size_csv_filepath = "logs/client/client_size_metrics.csv"
    chunk_stats_csv_filepath = "logs/client/client_chunk_stats.csv"
    transfer_csv_filepath = "logs/client/client_transfer_metrics.csv"
    advanced_stats_csv_filepath = "logs/client/client_advanced_chunk_stats.csv"
    session_metrics_csv_filepath = "logs/client/client_session_metrics.csv"
    setup_csv_time_logging(times_csv_filepath)
    setup_csv_size_logging(size_csv_filepath)
    setup_csv_chunk_stats_logging(chunk_stats_csv_filepath)
    setup_csv_transfer_logging(transfer_csv_filepath)
    setup_csv_advanced_chunk_stats_logging(advanced_stats_csv_filepath)
    setup_csv_session_metrics_logging(session_metrics_csv_filepath)

    # Generate ECDH key pair (Curve: SECP256R1). PQC sig keypair only in hybrid.
    client_ecdh_publickey, client_ecdh_privatekey, client_ecdh_publickey_bytes, ecdh_publickey_bytes_length = generate_ecdh_keys()
    if classical_mode:
        client_pqc_signing_publickey = b""
        client_pqc_signing_privatekey = None
    else:
        client_pqc_signing_publickey, client_pqc_signing_privatekey = pqc_signing_generate_keypair()

    # Step 1: Create TLS 1.3 SSL context for client
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3  # Enforce TLS 1.3
    context.maximum_version = ssl.TLSVersion.TLSv1_3  # Ensure only TLS 1.3

    # Load CA certificate to verify the server
    context.load_verify_locations(str(BASE_DIR / "certificates" / "server.crt"))
    # Optional but recommended:
    context.check_hostname = False  # Skip CN/SAN matching, since it's self-signed
    context.verify_mode = ssl.CERT_REQUIRED


    # Step 2: Connect to server. Capture TCP-level / TTFB / TTLB timing
    # checkpoints (P2 gap in METRIC_REGISTRY.md §N).
    t_pre_tcp = time.perf_counter()
    with socket.create_connection((server_ip, server_port)) as sock:
        tcp_connect_time_s = time.perf_counter() - t_pre_tcp
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # F4 socket-buffer tuning was tried and reverted: setup grew 3x with no
        # change in mean throughput (variance dropped ~58%, but the setup cost
        # outweighed it). Keep OS-default SO_SNDBUF/SO_RCVBUF.
        ttfb_s = -1.0  # filled when first TLS-level byte arrives
        ttlb_s = -1.0  # filled when last benchmark byte is sent
        start_tls = time.perf_counter()
        with context.wrap_socket(sock, server_hostname=server_ip) as tls_conn:
            tls_conn.settimeout(socket_timeout)

            tls_handshake_time = time.perf_counter() - start_tls

            logging.info(
                f"TLS 1.3 Handshake completed in {tls_handshake_time:.6f} seconds")
            print(f"Connected to server using {tls_conn.version()}")
            print("Server Certificate:", tls_conn.getpeercert())

            server_meta = _recv_json(tls_conn)
            # TTFB = wall-clock since pre-TCP-connect to first byte read off the
            # TLS-wrapped socket (server scheme-metadata JSON).
            ttfb_s = time.perf_counter() - t_pre_tcp
            if (server_meta.get("kem_module") != scheme_meta["kem_module"] or
                    server_meta.get("sig_module") != scheme_meta["sig_module"]):
                raise RuntimeError(f"Scheme mismatch server={server_meta} client={scheme_meta}")
            _send_json(tls_conn, scheme_meta)

            start_keyexchange = time.perf_counter()
            server_mlkem_publickey = _recv_blob(tls_conn)
            server_ecdh_publickey_bytes = _recv_blob(tls_conn)
            server_pqc_signing_publickey = _recv_blob(tls_conn)
            server_ecdh_publickey = serialization.load_pem_public_key(server_ecdh_publickey_bytes)
            if classical_mode:
                # Server sent empty PQC blobs; honour the contract by sending empty back.
                # Keep `server_pqc_signing_publickey` as b"" — empty bytes are falsy so
                # hybrid_verify will skip PQC, but len(b"") works for byte accounting.
                ciphertext = b""
                shared_mlkemsecret_client = b""
            else:
                ciphertext, shared_mlkemsecret_client = encrypt(server_mlkem_publickey)
            _send_blob(tls_conn, ciphertext)
            _send_blob(tls_conn, client_ecdh_publickey_bytes)
            _send_blob(tls_conn, client_pqc_signing_publickey)
            _send_json(tls_conn, {"phase": "key_exchange_payload_sent"})
            key_exchange_time = time.perf_counter() - start_keyexchange
            start_hybrid_key_generation = time.perf_counter()
            shared_ecdhsecret_client = client_ecdh_privatekey.exchange(ec.ECDH(), server_ecdh_publickey)
            aes_key = key_derivation_function(shared_ecdhsecret_client, shared_mlkemsecret_client)
            hybrid_key_generation_time = time.perf_counter() - start_hybrid_key_generation
            client_secret_digest = compute_sha256_hex(aes_key)
            _send_json(tls_conn, {"key_digest": client_secret_digest})
            key_confirmation = _recv_json(tls_conn)
            shared_secret_match = bool(key_confirmation.get("shared_secret_match", False))
            if not shared_secret_match:
                raise RuntimeError("Shared-secret mismatch")

            # Session setup cost in milliseconds (TLS + KEX + hybrid key gen).
            # Used by the amortization metric and the session_metrics CSV.
            session_setup_ms = (
                (tls_handshake_time + key_exchange_time + hybrid_key_generation_time)
                * 1000.0
            )

            hybrid_setup_bytes = (
                len(server_mlkem_publickey) +
                len(server_ecdh_publickey_bytes) +
                len(server_pqc_signing_publickey) +
                len(ciphertext) +
                len(client_ecdh_publickey_bytes) +
                len(client_pqc_signing_publickey)
            )
            logging.info(
                f"Hybrid overlay setup bytes visible to Python: {hybrid_setup_bytes}")


            upload_dir = str(BASE_DIR / "client-side" / "uploads")
            os.makedirs(upload_dir, exist_ok=True)
            signature_failure_count = 0
            decrypt_failure_count = 0
            verification_status = "UNKNOWN"
            report_payload = {}

            while True:
                decryption_time, signing_verification_time, control_request_bytes = wait_for_server_header_request(
                    tls_conn, aes_key, server_ecdh_publickey, server_pqc_signing_publickey)
                source_file_path = file_path or wait_for_file(upload_dir)
                file_name = os.path.basename(source_file_path)
                file_size = os.path.getsize(source_file_path)
                payload_sha256 = compute_file_sha256(source_file_path)
                file_header = FileHeader(file_name, file_size, payload_sha256=payload_sha256, metadata=scheme_meta)
                logging.info(f"New file detected: {file_name} with size {file_size}")
                print(f"New file detected: {file_name} with size {file_size}")

                ecdsa_signature, pqc_signature = hybrid_sign(client_ecdh_privatekey,
                                                             client_pqc_signing_privatekey,
                                                             file_header.to_bytes())
                signed_data_stream = SignedMessage(file_header.to_bytes(), ecdsa_signature,
                                                   pqc_signature)

                encrypted_data_stream = encrypt_message(
                    aes_key, signed_data_stream.to_bytes())
                encrypted_file_header_bytes = encrypted_data_stream.to_bytes()
                _send_blob(tls_conn, encrypted_file_header_bytes)
                print(f"Length {len(encrypted_file_header_bytes)}")
                header_ack = _recv_json(tls_conn)
                if header_ack.get("status") != "header_ok":
                    raise RuntimeError(f"Server rejected header: {header_ack}")

                # Per-file resource + wall-clock baselines for the
                # advanced session metrics CSV.
                res_before = get_resource_snapshot()
                file_wall_start = time.perf_counter()

                total_time_to_sign = 0
                total_time_to_encrypt = 0
                total_time_to_sent = 0

                ecdsa_signature_len = 0
                pqc_signature_len = 0
                signed_data_stream_len = 0
                encrypted_data_stream_len = 0
                total_protected_data_bytes = 0
                chunk_count = 0

                per_chunk_sign_times = []
                per_chunk_encrypt_times = []
                per_chunk_send_times = []

                with open(source_file_path, "rb") as f:
                    while (data_stream := f.read(chunk_size)):
                        temp_time_to_sign = time.perf_counter()
                        ecdsa_signature, pqc_signature = hybrid_sign(client_ecdh_privatekey,
                                                                     client_pqc_signing_privatekey,
                                                                     data_stream)
                        signed_data_stream = SignedMessage(data_stream, ecdsa_signature,
                                                           pqc_signature)
                        chunk_sign_elapsed = time.perf_counter() - temp_time_to_sign
                        total_time_to_sign += chunk_sign_elapsed
                        per_chunk_sign_times.append(chunk_sign_elapsed)

                        temp_time_to_encrypt = time.perf_counter()
                        encrypted_data_stream = encrypt_message(aes_key,
                                                                signed_data_stream.to_bytes())
                        chunk_encrypt_elapsed = time.perf_counter() - temp_time_to_encrypt
                        total_time_to_encrypt += chunk_encrypt_elapsed
                        per_chunk_encrypt_times.append(chunk_encrypt_elapsed)

                        encrypted_chunk_bytes = encrypted_data_stream.to_bytes()
                        temp_time_to_sent = time.perf_counter()
                        _send_blob(tls_conn, encrypted_chunk_bytes)
                        chunk_send_elapsed = time.perf_counter() - temp_time_to_sent
                        total_time_to_sent += chunk_send_elapsed
                        per_chunk_send_times.append(chunk_send_elapsed)

                        chunk_count += 1
                        total_protected_data_bytes += len(encrypted_chunk_bytes)
                        ecdsa_signature_len = max(ecdsa_signature_len, len(ecdsa_signature))
                        pqc_signature_len = max(pqc_signature_len, len(pqc_signature))
                        signed_data_stream_len = max(signed_data_stream_len,
                                                     len(signed_data_stream.to_bytes()))
                        encrypted_data_stream_len = max(encrypted_data_stream_len,
                                                        len(encrypted_chunk_bytes))

                # TTLB = wall-clock since pre-TCP-connect to the moment the last
                # benchmark chunk has hit the socket (last send returned).
                ttlb_s = time.perf_counter() - t_pre_tcp
                logging.info(f"Total Signing Time for Message: {total_time_to_sign:.6f} seconds")
                logging.info(
                    f"Total Encryption Time for Message: {total_time_to_encrypt:.6f} seconds")
                logging.info(
                    f"Total Sent Time for Message: {total_time_to_sent:.6f} seconds")
                timestamp = datetime.now()

                sign_stats = compute_chunk_statistics(per_chunk_sign_times)
                encrypt_stats = compute_chunk_statistics(per_chunk_encrypt_times)
                expansion = compute_expansion_ratio(chunk_size, encrypted_data_stream_len)
                per_file_control_bytes = (
                    control_request_bytes + len(encrypted_file_header_bytes))
                total_app_bytes = per_file_control_bytes + total_protected_data_bytes
                payload_goodput_mbps = (
                    (file_size / DECIMAL_MB) / total_time_to_sent
                    if total_time_to_sent > 0 else 0.0
                )
                protected_goodput_mbps = (
                    (total_app_bytes / DECIMAL_MB) / total_time_to_sent
                    if total_time_to_sent > 0 else 0.0
                )
                app_expansion_ratio_total = (
                    total_app_bytes / file_size if file_size > 0 else 0.0
                )

                logging.info(
                    f"Signing stats: p50={sign_stats['p50']:.6f}s "
                    f"p95={sign_stats['p95']:.6f}s p99={sign_stats['p99']:.6f}s "
                    f"CV={sign_stats['cv_pct']:.2f}% jitter={sign_stats['jitter_class']}")
                logging.info(
                    f"Encryption stats: p50={encrypt_stats['p50']:.6f}s "
                    f"CV={encrypt_stats['cv_pct']:.2f}%")
                logging.info(f"Expansion ratio: {expansion:.4f}x")
                logging.info(
                    f"Application-layer bytes: setup={hybrid_setup_bytes}, "
                    f"control={per_file_control_bytes}, data={total_protected_data_bytes}, "
                    f"total={total_app_bytes}")

                log_time_metrics_to_csv(
                    times_csv_filepath, timestamp, client_id, connection_id, tls_handshake_time,
                    key_exchange_time,
                    hybrid_key_generation_time, -1, decryption_time, -1, signing_verification_time,
                    total_time_to_sign, total_time_to_encrypt, -1, -1, total_time_to_sent,
                    run_id=run_id)

                log_size_metrics_to_csv(size_csv_filepath, timestamp, client_id, connection_id,
                                        classic_encryption_name + "+" + pqc_encryption_name,
                                        pqc_signing_name,
                                        len(shared_ecdhsecret_client),
                                        len(shared_mlkemsecret_client),
                                        len(aes_key), ecdsa_signature_len, pqc_signature_len,
                                        signed_data_stream_len,
                                        encrypted_data_stream_len, chunk_size, file_size,
                                        run_id=run_id)

                log_transfer_metrics_to_csv(
                    transfer_csv_filepath, timestamp, client_id, connection_id,
                    classic_encryption_name + "+" + pqc_encryption_name,
                    pqc_signing_name, file_name, file_size, chunk_count,
                    hybrid_setup_bytes, per_file_control_bytes,
                    total_protected_data_bytes, total_app_bytes,
                    payload_goodput_mbps, protected_goodput_mbps,
                    app_expansion_ratio_total, run_id=run_id)

                log_chunk_stats_to_csv(
                    chunk_stats_csv_filepath, timestamp, client_id, connection_id,
                    classic_encryption_name + "+" + pqc_encryption_name,
                    pqc_signing_name, file_name, file_size,
                    "signing", sign_stats, expansion, run_id=run_id)
                log_chunk_stats_to_csv(
                    chunk_stats_csv_filepath, timestamp, client_id, connection_id,
                    classic_encryption_name + "+" + pqc_encryption_name,
                    pqc_signing_name, file_name, file_size,
                    "encryption", encrypt_stats, expansion, run_id=run_id)

                # ---------------------------------------------------------
                # Advanced per-scheme metrics (conference paper v2.1):
                # distribution shape, tail/outliers, determinism class.
                # ---------------------------------------------------------
                sign_adv = compute_advanced_statistics(
                    per_chunk_sign_times, base_stats=sign_stats)
                encrypt_adv = compute_advanced_statistics(
                    per_chunk_encrypt_times, base_stats=encrypt_stats)

                send_stats = compute_chunk_statistics(per_chunk_send_times)
                send_adv = compute_advanced_statistics(
                    per_chunk_send_times, base_stats=send_stats)

                log_advanced_chunk_stats_to_csv(
                    advanced_stats_csv_filepath, timestamp, client_id, connection_id,
                    classic_encryption_name + "+" + pqc_encryption_name,
                    pqc_signing_name, file_name, file_size, "signing", sign_adv, run_id=run_id)
                log_advanced_chunk_stats_to_csv(
                    advanced_stats_csv_filepath, timestamp, client_id, connection_id,
                    classic_encryption_name + "+" + pqc_encryption_name,
                    pqc_signing_name, file_name, file_size, "encryption", encrypt_adv, run_id=run_id)
                log_advanced_chunk_stats_to_csv(
                    advanced_stats_csv_filepath, timestamp, client_id, connection_id,
                    classic_encryption_name + "+" + pqc_encryption_name,
                    pqc_signing_name, file_name, file_size, "network_send", send_adv, run_id=run_id)

                # ---------------------------------------------------------
                # Session-level metrics: throughput, bottleneck attribution,
                # resource usage. Captures the "per-scheme delta" story
                # in a single row per file transfer.
                # ---------------------------------------------------------
                file_wall_elapsed = time.perf_counter() - file_wall_start
                res_after = get_resource_snapshot()
                res_delta = compute_resource_delta(res_before, res_after)

                throughput_m = compute_throughput_metrics(
                    total_bytes_raw=file_size,
                    total_bytes_on_wire=total_protected_data_bytes,
                    total_time_s=file_wall_elapsed,
                    num_chunks=chunk_count,
                )
                bottleneck_m = compute_bottleneck_attribution(
                    sign_time_s=total_time_to_sign,
                    encrypt_time_s=total_time_to_encrypt,
                    network_time_s=total_time_to_sent,
                )
                cpu_bound = compute_cpu_bound_score(
                    cpu_time_s=res_delta["user_cpu_s"] + res_delta["sys_cpu_s"],
                    wall_time_s=file_wall_elapsed,
                )

                # Compute amortization vs classical-baseline throughput if
                # PQC_BASELINE_THROUGHPUT_MBPS env var is set (Mac-side
                # post-processing can also do this offline).
                _baseline_mbps_env = os.environ.get("PQC_BASELINE_THROUGHPUT_MBPS")
                vs_b_ratio = bre = pmpms = amort_ratio = None
                if _baseline_mbps_env:
                    try:
                        _base_t = float(_baseline_mbps_env)
                        from helper_functions import compute_vs_baseline, compute_session_amortization
                        _vs = compute_vs_baseline(throughput_m["throughput_mbps"], _base_t,
                                                  higher_is_better=True)
                        vs_b_ratio = _vs["ratio"]
                        _amort = compute_session_amortization(
                            session_setup_ms, throughput_m["throughput_mbps"], _base_t)
                        bre = _amort.get("break_even_mb")
                        pmpms = _amort.get("per_mb_penalty_ms")
                        amort_ratio = _amort.get("throughput_ratio")
                    except Exception:
                        pass

                log_session_metrics_to_csv(
                    session_metrics_csv_filepath, timestamp, client_id, connection_id,
                    classic_encryption_name + "+" + pqc_encryption_name,
                    pqc_signing_name, file_name, file_size,
                    chunk_count, chunk_size, file_size, total_protected_data_bytes,
                    file_wall_elapsed, throughput_m, bottleneck_m, res_delta,
                    cpu_bound, session_setup_ms, run_id=run_id,
                    tcp_connect_time_s=tcp_connect_time_s,
                    ttfb_s=ttfb_s, ttlb_s=ttlb_s,
                    vs_baseline_throughput_ratio=vs_b_ratio,
                    break_even_mb=bre, per_mb_penalty_ms=pmpms,
                    amort_throughput_ratio=amort_ratio,
                )

                logging.info(
                    f"Throughput: {throughput_m['throughput_mbps']:.3f} MB/s "
                    f"(goodput {throughput_m['goodput_mbps']:.3f} MB/s); "
                    f"dominant={bottleneck_m['dominant_phase']} "
                    f"(sign={bottleneck_m['sign_pct']:.1f}% "
                    f"enc={bottleneck_m['encrypt_pct']:.1f}% "
                    f"net={bottleneck_m['network_pct']:.1f}%)")
                logging.info(
                    f"Sign determinism: {sign_adv['determinism_class']} "
                    f"skew={sign_adv['skewness']:.3f} "
                    f"kurt={sign_adv['excess_kurtosis']:.3f} "
                    f"tail99/50={sign_adv['tail_ratio_p99_p50']:.2f}x "
                    f"outliers={sign_adv['outlier_pct']:.2f}%")

                try:
                    encrypted_report = _recv_blob(tls_conn)
                    report_msg = decrypt_message(aes_key, EncryptedMessage.from_bytes(encrypted_report))
                    report_payload = json.loads(hybrid_verify(server_ecdh_publickey, server_pqc_signing_publickey,
                                                              SignedMessage.from_bytes(report_msg)).decode("utf-8"))
                    verification_status = report_payload.get("status", "UNKNOWN")
                except Exception:
                    signature_failure_count += 1
                    verification_status = "REPORT_VERIFY_FAILED"

                if not file_path and os.path.exists(source_file_path):
                    os.remove(source_file_path)
                break

            local_report = {
                "schema_version": SCHEMA_VERSION,
                "run_id": run_id,
                "role": "client",
                "status": verification_status,
                "shared_secret_match": shared_secret_match,
                "signature_failure_count": signature_failure_count,
                "decrypt_failure_count": decrypt_failure_count,
                "client_payload_sha256": payload_sha256 if 'payload_sha256' in locals() else "",
                "server_report": report_payload,
                "schemes": scheme_meta,
            }
            report_path = write_verification_report(results_dir, local_report)
            print(f"Verification report written to: {report_path}")


def parse_args():
    parser = argparse.ArgumentParser(description="Hybrid PQC client")
    parser.add_argument("--server-ip", default="127.0.0.1")
    parser.add_argument("--server-port", type=int, default=12345)
    parser.add_argument("--kem", default="ml-kem-768")
    parser.add_argument("--sig", default="ml-dsa-44")
    parser.add_argument("--file", default="", help="Optional file to send once")
    parser.add_argument("--run-id", default=f"run-{int(time.time())}")
    parser.add_argument("--results-dir", default="results")
    parser.add_argument("--chunk-size", type=int, default=4096)
    parser.add_argument("--socket-timeout", type=float, default=30.0)
    parser.add_argument("--crypto-mode", choices=["hybrid", "classical"], default="hybrid",
                        help="hybrid = ECDH+ML-KEM+ECDSA+ML-DSA (default). "
                             "classical = TLS1.3+ECDH-P256+ECDSA-P256+AES-GCM (no liboqs); "
                             "--kem/--sig ignored in classical mode.")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run_client(args.server_ip, args.server_port, args.kem, args.sig, args.file,
               args.run_id, args.results_dir, args.chunk_size, args.socket_timeout,
               crypto_mode=args.crypto_mode)
