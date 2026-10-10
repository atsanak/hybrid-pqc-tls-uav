#!/usr/bin/env python3
"""Report-pair negative controls, no liboqs or Jetson needed."""

import copy
import unittest

from verify_reports import check_pair


def pair():
    digest = "a" * 64
    core = dict(schema_version="2.0", run_id="test-1", status="OK",
                shared_secret_match=True, signature_failure_count=0,
                decrypt_failure_count=0, client_payload_sha256=digest,
                server_payload_sha256=digest, schemes={"kem_label": "ML-KEM-768"})
    return dict(core, role="client"), dict(core, role="server")


class ReportTests(unittest.TestCase):
    def test_valid_pair(self):
        client, server = pair()
        self.assertEqual(check_pair(client, server, dict(server)), "a" * 64)

    def test_different_run_id(self):
        client, server = pair()
        server["run_id"] = "test-2"
        with self.assertRaisesRegex(SystemExit, "run_id mismatch"):
            check_pair(client, server)

    def test_saved_server_differs_from_embedded(self):
        client, server = pair()
        embedded = copy.deepcopy(server)
        embedded["schemes"]["kem_label"] = "ML-KEM-1024"
        with self.assertRaisesRegex(SystemExit, "embedded and saved"):
            check_pair(client, server, embedded)

    def test_malformed_digest(self):
        client, server = pair()
        client["client_payload_sha256"] = server["client_payload_sha256"] = "not-a-hash"
        with self.assertRaisesRegex(SystemExit, "invalid payload SHA-256"):
            check_pair(client, server)


if __name__ == "__main__":
    unittest.main()
