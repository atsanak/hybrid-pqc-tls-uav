import argparse
import struct
import time
from datetime import datetime
from pathlib import Path

from helper_functions import *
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


def handle_client(conn, addr, context, connection_id, run_id, results_dir, socket_timeout):
    # thread_id = threading.get_ident()

    start_tls_handshake = time.perf_counter()
    # Step 4: Accept the client and wrap the connection with TLS
    tls_conn = context.wrap_socket(conn, server_side=True)
    tls_conn.settimeout(socket_timeout)

    tls_handshake_time = time.perf_counter() - start_tls_handshake
    logging.info(f"TLS 1.3 Handshake with {addr} completed in {tls_handshake_time:.6f} seconds")
    print(f"Secure connection established with {addr} using {tls_conn.version()}")

    try:
        start_keyexchange = time.perf_counter()
        if CLASSICAL_MODE:
            scheme_meta_local = {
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
            _send_json(tls_conn, scheme_meta_local)
            client_meta = _recv_json(tls_conn)
            if (client_meta.get("kem_module") != "CLASSICAL-ECDH-P256" or
                    client_meta.get("sig_module") != "CLASSICAL-ECDSA-P256"):
                raise RuntimeError(f"Crypto-mode mismatch (server=classical, client={client_meta})")
        else:
            _send_json(tls_conn, get_scheme_metadata())
            client_meta = _recv_json(tls_conn)
            if (client_meta.get("kem_module") != get_selected_oqs_kem_name() or
                    client_meta.get("sig_module") != get_selected_oqs_signature_name()):
                raise RuntimeError(f"Scheme mismatch with client: {client_meta}")

        # Step 5: Send KEM/ECDH/signing public keys securely over TLS connection
        _send_blob(tls_conn, server_mlkem_publickey)
        print("Sent KEM public key to the client.", addr)
        _send_blob(tls_conn, server_ecdh_publickey_bytes)
        print("Sent ECDH public key to the client.", addr)
        _send_blob(tls_conn, server_pqc_signing_publickey)
        print("Sent PQC signing public key to the client.", addr)

        # Step 6: Receive ciphertext, ecdh public key and pqc public key from client securely over TLS
        ciphertext = _recv_blob(tls_conn)
        client_ecdh_publickey_bytes = _recv_blob(tls_conn)
        client_pqc_signing_publickey = _recv_blob(tls_conn)
        _ = _recv_json(tls_conn)

        # Deserialize client's public key
        client_ecdh_publickey = serialization.load_pem_public_key(client_ecdh_publickey_bytes)

        # Log Key Exchange Phase time
        key_exchange_time = time.perf_counter() - start_keyexchange
        logging.info(f"Key Exchange Phase for {addr} completed in {key_exchange_time:.6f} seconds")

        # Step 7: Derive the ECDH and ML-KEM shared secrets and Hybrid Shared Key
        start_hybrid_key_generation = time.perf_counter()
        shared_ecdhsecret_server = server_ecdh_privatekey.exchange(ec.ECDH(), client_ecdh_publickey)
        if CLASSICAL_MODE:
            # Keep client_pqc_signing_publickey as empty bytes (falsy → hybrid_verify skips PQC).
            shared_mlkemsecret_server = b""
        else:
            shared_mlkemsecret_server = decrypt(server_mlkem_privatekey, ciphertext)

        aes_key = key_derivation_function(shared_ecdhsecret_server, shared_mlkemsecret_server)
        hybrid_key_generation_time = time.perf_counter() - start_hybrid_key_generation
        logging.info(
            f"Hybrid Key Generation Phase for {addr} completed in {hybrid_key_generation_time:.6f} seconds")

        # Session setup cost in milliseconds (TLS + KEX + hybrid key gen).
        session_setup_ms = (
            (tls_handshake_time + key_exchange_time + hybrid_key_generation_time)
            * 1000.0
        )

        client_key_digest = _recv_json(tls_conn).get("key_digest", "")
        server_key_digest = compute_sha256_hex(aes_key)
        shared_secret_match = client_key_digest == server_key_digest
        _send_json(tls_conn, {"shared_secret_match": shared_secret_match})
        if not shared_secret_match:
            raise RuntimeError("Shared-secret mismatch")

        signature_failure_count = 0
        decrypt_failure_count = 0
        verification_status = "UNKNOWN"
        payload_sha_client = ""
        payload_sha_server = ""

        while True:
            # Step 8: Sign Message
            message = b"Send File Header"
            start_signing = time.perf_counter()
            ecdsa_signature, pqc_signature = hybrid_sign(server_ecdh_privatekey,
                                                         server_pqc_signing_privatekey, message)
            signed_message = SignedMessage(message, ecdsa_signature, pqc_signature)
            signing_time = time.perf_counter() - start_signing
            logging.info(f"Hybrid signing for {addr} completed in {signing_time:.6f} seconds")
            print("Message Signed")

            # Step 9: Encrypt the message
            start_encryption = time.perf_counter()
            encrypted_message = encrypt_message(aes_key, signed_message.to_bytes())
            encryption_time = time.perf_counter() - start_encryption
            logging.info(
                f"Message Encryption for {addr} completed in {encryption_time:.6f} seconds")
            print("Message Encrypted")

            # Step 10: Send message asking file header
            _send_blob(tls_conn, encrypted_message.to_bytes())
            print("Sent encrypted message of length ", len(encrypted_message.to_bytes()), " to", addr)

            # Step 11: Receive file header (65536 accommodates all signature schemes)
            encrypted_file_header = _recv_blob(tls_conn)

            try:
                decrypted_file_header = decrypt_message(aes_key, EncryptedMessage.from_bytes(encrypted_file_header))
            except Exception:
                decrypt_failure_count += 1
                raise
            received_signed_file_header = SignedMessage.from_bytes(decrypted_file_header)
            try:
                received_file_header = hybrid_verify(client_ecdh_publickey, client_pqc_signing_publickey,
                                                     received_signed_file_header)
            except Exception:
                signature_failure_count += 1
                raise
            file_header = FileHeader.from_bytes(received_file_header)
            file_name = file_header.file_name
            file_size = file_header.file_size
            payload_sha_client = file_header.payload_sha256
            _send_json(tls_conn, {"status": "header_ok", "file_name": file_name})

            print(f"Here is the file name: {file_name} and size: {file_size}")

            # Step 12: Receive image data streams
            total_time_to_verify = 0
            total_time_to_decrypt = 0
            total_time_to_receive = 0
            total_encrypted_bytes_received = 0

            per_chunk_decrypt_times = []
            per_chunk_verify_times = []
            per_chunk_recv_times = []

            receive_dir = "client-side/uploads/"
            os.makedirs(receive_dir, exist_ok=True)

            # Per-file resource + wall-clock baselines.
            res_before = get_resource_snapshot()
            file_wall_start = time.perf_counter()

            receive_dir = BASE_DIR / "server-side"
            receive_dir.mkdir(parents=True, exist_ok=True)
            with open(str(receive_dir / file_name), "wb") as f:
                print(f"Waiting to receive file from {addr} ...")
                logging.info(f"Waiting to receive file from {addr}")
                received_bytes = 0
                while received_bytes < file_size:
                    temp_time_to_receive = time.perf_counter()
                    encrypted_data_stream = _recv_blob(tls_conn)
                    chunk_recv_elapsed = time.perf_counter() - temp_time_to_receive
                    total_time_to_receive += chunk_recv_elapsed
                    per_chunk_recv_times.append(chunk_recv_elapsed)
                    total_encrypted_bytes_received += len(encrypted_data_stream) if encrypted_data_stream else 0
                    if not encrypted_data_stream:
                        break
                    else:
                        temp_time_to_decrypt = time.perf_counter()
                        try:
                            decrypted_data_stream = decrypt_message(aes_key, EncryptedMessage.from_bytes(
                                encrypted_data_stream))
                        except Exception:
                            decrypt_failure_count += 1
                            raise
                        received_signed_data_stream = SignedMessage.from_bytes(decrypted_data_stream)
                        chunk_decrypt_elapsed = time.perf_counter() - temp_time_to_decrypt
                        total_time_to_decrypt += chunk_decrypt_elapsed
                        per_chunk_decrypt_times.append(chunk_decrypt_elapsed)

                        temp_time_to_verify = time.perf_counter()
                        try:
                            data_stream = hybrid_verify(client_ecdh_publickey,
                                                        client_pqc_signing_publickey,
                                                        received_signed_data_stream)
                        except Exception:
                            signature_failure_count += 1
                            logging.error(f"Received Message from {addr} Compromised!!!")
                            print(f"Received Message from {addr} Compromised!!!")
                            break

                        chunk_verify_elapsed = time.perf_counter() - temp_time_to_verify
                        total_time_to_verify += chunk_verify_elapsed
                        per_chunk_verify_times.append(chunk_verify_elapsed)

                    f.write(data_stream)
                    received_bytes += len(data_stream)

            logging.info(
                f"Total Decryption Time for Message from {addr}: {total_time_to_decrypt:.6f} seconds")
            logging.info(
                f"Total Verification Time for Message from {addr}: {total_time_to_verify:.6f} seconds")
            logging.info(
                f"Total Receive Time for Message from {addr}: {total_time_to_receive:.6f} seconds")

            decrypt_stats = compute_chunk_statistics(per_chunk_decrypt_times)
            verify_stats = compute_chunk_statistics(per_chunk_verify_times)

            logging.info(
                f"Verification stats: p50={verify_stats['p50']:.6f}s "
                f"p95={verify_stats['p95']:.6f}s CV={verify_stats['cv_pct']:.2f}% "
                f"jitter={verify_stats['jitter_class']}")

            timestamp = datetime.now()
            log_time_metrics_to_csv(
                times_csv_filepath, timestamp, addr, connection_id, tls_handshake_time,
                key_exchange_time,
                hybrid_key_generation_time, encryption_time, -1, signing_time, -1,
                -1, -1, total_time_to_verify, total_time_to_decrypt, total_time_to_receive,
                run_id=run_id)

            log_chunk_stats_to_csv(
                chunk_stats_csv_filepath, timestamp, addr, connection_id,
                classic_encryption_name + "+" + pqc_encryption_name,
                pqc_signing_name, file_name, file_size,
                "decryption", decrypt_stats, run_id=run_id)
            log_chunk_stats_to_csv(
                chunk_stats_csv_filepath, timestamp, addr, connection_id,
                classic_encryption_name + "+" + pqc_encryption_name,
                pqc_signing_name, file_name, file_size,
                "verification", verify_stats, run_id=run_id)

            # ---------------------------------------------------------
            # Advanced per-scheme metrics (conference paper v2.1):
            # distribution shape, tail/outliers, determinism class.
            # ---------------------------------------------------------
            decrypt_adv = compute_advanced_statistics(
                per_chunk_decrypt_times, base_stats=decrypt_stats)
            verify_adv = compute_advanced_statistics(
                per_chunk_verify_times, base_stats=verify_stats)
            recv_stats = compute_chunk_statistics(per_chunk_recv_times)
            recv_adv = compute_advanced_statistics(
                per_chunk_recv_times, base_stats=recv_stats)

            log_advanced_chunk_stats_to_csv(
                advanced_stats_csv_filepath, timestamp, addr, connection_id,
                classic_encryption_name + "+" + pqc_encryption_name,
                pqc_signing_name, file_name, file_size, "decryption", decrypt_adv, run_id=run_id)
            log_advanced_chunk_stats_to_csv(
                advanced_stats_csv_filepath, timestamp, addr, connection_id,
                classic_encryption_name + "+" + pqc_encryption_name,
                pqc_signing_name, file_name, file_size, "verification", verify_adv, run_id=run_id)
            log_advanced_chunk_stats_to_csv(
                advanced_stats_csv_filepath, timestamp, addr, connection_id,
                classic_encryption_name + "+" + pqc_encryption_name,
                pqc_signing_name, file_name, file_size, "network_recv", recv_adv, run_id=run_id)

            # ---------------------------------------------------------
            # Session-level metrics: throughput (server ingest side),
            # bottleneck attribution, resource usage.
            # ---------------------------------------------------------
            file_wall_elapsed = time.perf_counter() - file_wall_start
            res_after = get_resource_snapshot()
            res_delta = compute_resource_delta(res_before, res_after)

            server_chunk_count = len(per_chunk_decrypt_times)
            throughput_m = compute_throughput_metrics(
                total_bytes_raw=file_size,
                total_bytes_on_wire=total_encrypted_bytes_received,
                total_time_s=file_wall_elapsed,
                num_chunks=server_chunk_count,
            )
            bottleneck_m = compute_bottleneck_attribution(
                sign_time_s=total_time_to_verify,  # server-side cost == verify
                encrypt_time_s=total_time_to_decrypt,
                network_time_s=total_time_to_receive,
            )
            cpu_bound = compute_cpu_bound_score(
                cpu_time_s=res_delta["user_cpu_s"] + res_delta["sys_cpu_s"],
                wall_time_s=file_wall_elapsed,
            )

            # Chunk size: best-effort from the first recv (headers + expansion
            # make the raw chunk size a per-scheme property, not a constant).
            first_chunk_size = 4096

            log_session_metrics_to_csv(
                session_metrics_csv_filepath, timestamp, addr, connection_id,
                classic_encryption_name + "+" + pqc_encryption_name,
                pqc_signing_name, file_name, file_size,
                server_chunk_count, first_chunk_size, file_size,
                total_encrypted_bytes_received,
                file_wall_elapsed, throughput_m, bottleneck_m, res_delta,
                cpu_bound, session_setup_ms, run_id=run_id,
            )

            payload_sha_server = compute_file_sha256(str(receive_dir / file_name))
            sha_match = payload_sha_server == payload_sha_client
            verification_status = "OK" if sha_match else "SHA256_MISMATCH"
            verification_payload = {
                "status": verification_status,
                "shared_secret_match": shared_secret_match,
                "signature_failure_count": signature_failure_count,
                "decrypt_failure_count": decrypt_failure_count,
                "client_payload_sha256": payload_sha_client,
                "server_payload_sha256": payload_sha_server,
                "schema_version": SCHEMA_VERSION,
                "run_id": run_id,
                "schemes": get_scheme_metadata(),
            }
            signed_report = SignedMessage(
                json.dumps(verification_payload).encode("utf-8"),
                *hybrid_sign(server_ecdh_privatekey, server_pqc_signing_privatekey,
                             json.dumps(verification_payload).encode("utf-8"))
            )
            _send_blob(tls_conn, encrypt_message(aes_key, signed_report.to_bytes()).to_bytes())
            write_verification_report(results_dir, {
                **verification_payload,
                "role": "server",
                "client_addr": str(addr),
            })

            logging.info(
                f"Server ingest throughput: {throughput_m['throughput_mbps']:.3f} MB/s "
                f"(goodput {throughput_m['goodput_mbps']:.3f} MB/s); "
                f"dominant={bottleneck_m['dominant_phase']} "
                f"(verify={bottleneck_m['sign_pct']:.1f}% "
                f"dec={bottleneck_m['encrypt_pct']:.1f}% "
                f"net={bottleneck_m['network_pct']:.1f}%)")
            logging.info(
                f"Verify determinism: {verify_adv['determinism_class']} "
                f"skew={verify_adv['skewness']:.3f} "
                f"kurt={verify_adv['excess_kurtosis']:.3f} "
                f"tail99/50={verify_adv['tail_ratio_p99_p50']:.2f}x "
                f"outliers={verify_adv['outlier_pct']:.2f}%")

            logging.info(f"The file {file_name} was received successfully !")
            break


    except Exception as e:
        print(f"Error with {addr}: {e}")
        logging.error(f"Error with {addr}: {e}")

    finally:
        tls_conn.close()

        # server_stop_rtt_event.set()
        # print("Waiting on rtt thread")
        # server_rtt_thread.join()
        print(f"Connection closed: {addr}\n")
        logging.info(f"Connection closed: {addr}")


def parse_args():
    parser = argparse.ArgumentParser(description="Hybrid PQC multithreading server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=12345)
    parser.add_argument("--kem", default="ml-kem-768")
    parser.add_argument("--sig", default="ml-dsa-44")
    parser.add_argument("--results-dir", default="results")
    parser.add_argument("--run-id", default=f"run-{int(time.time())}")
    parser.add_argument("--socket-timeout", type=float, default=30.0)
    parser.add_argument("--max-clients", type=int, default=0, help="0=infinite")
    parser.add_argument("--crypto-mode", choices=["hybrid", "classical"], default="hybrid",
                        help="hybrid = ECDH+ML-KEM+ECDSA+ML-DSA (default). "
                             "classical = TLS1.3+ECDH-P256+ECDSA-P256+AES-GCM (no liboqs); "
                             "--kem/--sig ignored in classical mode.")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    CLASSICAL_MODE = (args.crypto_mode == "classical")
    if CLASSICAL_MODE:
        import helper_functions as _hf
        _hf.pqc_encryption_name = "CLASSICAL-ECDH-P256"
        _hf.pqc_signing_name = "CLASSICAL-ECDSA-P256"
        _hf.KEM_SCHEME = "CLASSICAL-ECDH-P256"
        _hf.SIGNING_SCHEME = "CLASSICAL-ECDSA-P256"
        _sync_crypto_labels()
    else:
        resolve_crypto_backend(args.kem, args.sig)
        _sync_crypto_labels()

    # Setup logging
    setup_logging("logs/server/server.log")
    times_csv_filepath = "logs/server/server_time_metrics.csv"
    chunk_stats_csv_filepath = "logs/server/server_chunk_stats.csv"
    advanced_stats_csv_filepath = "logs/server/server_advanced_chunk_stats.csv"
    session_metrics_csv_filepath = "logs/server/server_session_metrics.csv"
    setup_csv_time_logging(times_csv_filepath)
    setup_csv_chunk_stats_logging(chunk_stats_csv_filepath)
    setup_csv_advanced_chunk_stats_logging(advanced_stats_csv_filepath)
    setup_csv_session_metrics_logging(session_metrics_csv_filepath)
    server_ip = args.host
    server_id = 1
    connection_id = 1
    server_port = args.port
    server_rtt_thread_port = 5005

    # Step 1: Generate Server's keys. In classical mode, only ECDH P-256;
    # PQC KEM and signature keypairs are skipped (sentinel empty / None).
    server_ecdh_publickey, server_ecdh_privatekey, server_ecdh_publickey_bytes, ecdh_publickey_bytes_length = generate_ecdh_keys()
    if CLASSICAL_MODE:
        server_mlkem_publickey, server_mlkem_privatekey = b"", None
        server_pqc_signing_publickey, server_pqc_signing_privatekey = b"", None
    else:
        server_mlkem_publickey, server_mlkem_privatekey = generate_mlkem_keys()
        server_pqc_signing_publickey, server_pqc_signing_privatekey = pqc_signing_generate_keypair()

    # Step 2: Create TLS 1.3 SSL context
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3  # Enforce TLS 1.3
    context.maximum_version = ssl.TLSVersion.TLSv1_3  # Ensure only TLS 1.3

    # Use strong TLS 1.3 cipher suites "TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256"

    # Load server certificate and private key (generate with OpenSSL beforehand)
    context.load_cert_chain(
        certfile=str(BASE_DIR / "certificates" / "server.crt"),
        keyfile=str(BASE_DIR / "certificates" / "server.key"),
    )

    # Step 3: Start server and wait for TLS connection
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((server_ip, server_port))
    server.listen()

    print("Server is listening for secure TLS 1.3 connections...")

    handled_clients = 0
    while True:
        conn, addr = server.accept()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # F4 (socket-buffer tuning) reverted; see client.py for rationale.



        # Note: A daemon thread runs in the background and automatically exits when the main program
        # ends, even if it's still running


        client_thread = threading.Thread(target=handle_client,
                                         args=(
                                             conn, addr, context, connection_id, args.run_id,
                                             args.results_dir, args.socket_timeout))
        client_thread.start()
        client_thread.join()
        handled_clients += 1
        connection_id = connection_id + 1
        if args.max_clients > 0 and handled_clients >= args.max_clients:
            break
    server.close()
