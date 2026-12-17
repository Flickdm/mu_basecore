## @file
# Tests for the RFC-cited TLS 1.3 conformance checks.
#
# Synthetic evidence exercises each rule. When TLS_ORACLE_SERVER and
# TLS_REFERENCE_OPENSSL point at the built oracle and an OpenSSL 3.5+ client,
# the checks are also run end-to-end against OpenSSL as a reference client.
#
# Copyright (c) Microsoft Corporation.
# SPDX-License-Identifier: BSD-2-Clause-Patent
##

import copy
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import unittest

from fixtures import responses
from tls13_checks import GROUPS, SCHEMES, SUITES, TLS12, TLS13, Expectation, evaluate

HELLO = {
    "legacy_version": TLS12,
    "session_id_length": 32,
    "cipher_suites": [0x1301, 0x1302, 0xC02F],
    "compression_methods": [0],
    "supported_versions": [TLS13, TLS12],
    "supported_groups": [GROUPS["X25519MLKEM768"], GROUPS["x25519"], GROUPS["secp256r1"], GROUPS["secp384r1"]],
    "key_shares": [{"group": GROUPS["X25519MLKEM768"], "length": 1216}],
    "signature_algorithms": [SCHEMES["mldsa65"], 0x0403, 0x0804, 0x0401],
    "extensions": [43, 10, 51, 13],
}
SERVER_HELLO = {"hello_retry_request": False, "legacy_version": TLS12, "cipher_suite": 0x1301,
                "selected_version": TLS13, "key_share_group": GROUPS["X25519MLKEM768"]}


def evidence(**overrides):
    value = {"handshake_complete": True, "failure": "", "client_closure": "close_notify",
             "certificate_verify_scheme": SCHEMES["mldsa65"], "client_hellos": [copy.deepcopy(HELLO)],
             "server_hellos": [copy.deepcopy(SERVER_HELLO)], "events": []}
    value.update(overrides)
    return value


def statuses(report, ident):
    return [check.status for check in report.checks if check.ident == ident]


class SyntheticEvidenceTests(unittest.TestCase):
    def test_conformant_hybrid_handshake_passes(self):
        report = evaluate(evidence(), Expectation(cipher_suite=0x1301, group=4588, signature_scheme=0x0905))
        self.assertTrue(report.passed, [c for c in report.checks if c.status == "FAIL"])

    def test_client_hello_violations_fail(self):
        for field, value, ident in (
            ("legacy_version", TLS13, "CH-LEGACY-VERSION"),
            ("compression_methods", [0, 1], "CH-COMPRESSION"),
            ("session_id_length", 16, "CH-SESSION-ID"),
            ("supported_versions", [TLS12], "CH-SUPPORTED-VERSIONS"),
        ):
            with self.subTest(field=field):
                hello = copy.deepcopy(HELLO)
                hello[field] = value
                self.assertIn("FAIL", statuses(evaluate(evidence(client_hellos=[hello]), Expectation()), ident))

    def test_key_share_rules(self):
        cases = (
            ([{"group": 999, "length": 32}], "CH-KEYSHARE-SUBSET"),
            ([{"group": 23, "length": 65}, {"group": 29, "length": 32}], "CH-KEYSHARE-SUBSET"),
            ([{"group": 29, "length": 32}, {"group": 29, "length": 32}], "CH-KEYSHARE-UNIQUE"),
            ([{"group": 4588, "length": 1184}], "CH-KEYSHARE-LENGTH"),
        )
        for shares, ident in cases:
            with self.subTest(shares=shares):
                hello = copy.deepcopy(HELLO)
                hello["key_shares"] = shares
                self.assertIn("FAIL", statuses(evaluate(evidence(client_hellos=[hello]), Expectation()), ident))

    def test_groups_and_key_share_must_pair(self):
        hello = copy.deepcopy(HELLO)
        del hello["key_shares"]
        self.assertEqual(statuses(evaluate(evidence(client_hellos=[hello]), Expectation()), "CH-GROUPS-KEYSHARE-PAIR"), ["FAIL"])

    def test_mandatory_to_implement(self):
        hello = copy.deepcopy(HELLO)
        hello["cipher_suites"] = [SUITES["TLS_AES_256_GCM_SHA384"]]
        hello["supported_groups"] = [4588]
        hello["signature_algorithms"] = [0x0905]
        report = evaluate(evidence(client_hellos=[hello]), Expectation())
        self.assertEqual(statuses(report, "MTI-CIPHER"), ["FAIL"])
        self.assertEqual(statuses(report, "MTI-GROUP"), ["FAIL"])
        self.assertEqual(statuses(report, "SHOULD-X25519"), ["WARN"])
        self.assertEqual(statuses(report, "MTI-SIGNATURE"), ["FAIL", "FAIL", "FAIL"])
        profile = evaluate(evidence(client_hellos=[hello]), Expectation(mti_cipher_profile_allows=False))
        self.assertEqual(statuses(profile, "MTI-CIPHER"), ["N/A"])

    def test_literal_ip_must_not_be_sent_as_server_name(self):
        hello = copy.deepcopy(HELLO)
        hello["extensions"].append(0)
        self.assertEqual(statuses(evaluate(evidence(client_hellos=[hello]), Expectation()), "SNI-LITERAL-IP"), ["FAIL"])

    def test_hello_retry_for_group(self):
        retry = {"hello_retry_request": True, "selected_version": TLS13, "key_share_group": 24, "cipher_suite": 0x1301}
        second = copy.deepcopy(HELLO)
        second["key_shares"] = [{"group": 24, "length": 97}]
        final = dict(SERVER_HELLO, key_share_group=24)
        good = evidence(client_hellos=[copy.deepcopy(HELLO), second], server_hellos=[retry, final])
        self.assertTrue(evaluate(good, Expectation(group=24, hello_retry="group")).passed)

        bad = copy.deepcopy(good)
        bad["client_hellos"][1]["key_shares"].append({"group": 4588, "length": 1216})
        self.assertIn("FAIL", statuses(evaluate(bad, Expectation(hello_retry="group")), "HRR-KEYSHARE-REPLACED"))
        changed = copy.deepcopy(good)
        changed["client_hellos"][1]["cipher_suites"] = [0x1302]
        self.assertIn("FAIL", statuses(evaluate(changed, Expectation(hello_retry="group")), "HRR-SAME-HELLO"))

    def test_hello_retry_cookie_must_be_echoed(self):
        retry = {"hello_retry_request": True, "selected_version": TLS13, "cookie_length": 132}
        second = dict(copy.deepcopy(HELLO), cookie_length=132)
        good = evidence(client_hellos=[copy.deepcopy(HELLO), second], server_hellos=[retry, SERVER_HELLO])
        self.assertTrue(evaluate(good, Expectation(hello_retry="cookie")).passed)
        del good["client_hellos"][1]["cookie_length"]
        self.assertEqual(statuses(evaluate(good, Expectation(hello_retry="cookie")), "HRR-COOKIE-ECHO"), ["FAIL"])

    def test_key_update_response_ordering(self):
        request = {"dir": "sent", "handshake": 24, "request_update": 1}
        data = {"dir": "received", "application_data": True}
        response = {"dir": "received", "handshake": 24, "request_update": 0}
        self.assertEqual(statuses(evaluate(evidence(events=[request, response, data]), Expectation()), "KU-RESPONSE-BEFORE-DATA"), ["PASS"])
        self.assertEqual(statuses(evaluate(evidence(events=[request, data]), Expectation()), "KU-RESPONSE-BEFORE-DATA"), ["FAIL"])
        self.assertEqual(statuses(evaluate(evidence(events=[request]), Expectation()), "KU-RESPONSE-BEFORE-DATA"), ["N/A"])
        wrong = dict(response, request_update=1)
        self.assertEqual(statuses(evaluate(evidence(events=[request, wrong, data]), Expectation()), "KU-RESPONSE-VALUE"), ["FAIL"])

    def test_close_notify(self):
        for closure, expected in (("close_notify", "PASS"), ("eof_without_close_notify", "FAIL"),
                                  ("tcp_reset_without_close_notify", "FAIL"), ("not_observed", "N/A")):
            with self.subTest(closure=closure):
                self.assertEqual(statuses(evaluate(evidence(client_closure=closure), Expectation()), "CLOSE-NOTIFY"), [expected])

    def test_negotiated_values_and_negative_cases(self):
        self.assertIn("FAIL", statuses(evaluate(evidence(), Expectation(group=GROUPS["SecP256r1MLKEM768"])), "NEGOTIATED"))
        failed = evidence(handshake_complete=False, server_hellos=[])
        self.assertEqual(statuses(evaluate(failed, Expectation(handshake=False)), "NEGATIVE-HANDSHAKE"), ["PASS"])
        self.assertEqual(statuses(evaluate(evidence(), Expectation(handshake=False)), "NEGATIVE-HANDSHAKE"), ["FAIL"])

    def test_tls12_client_hello_need_not_offer_tls13(self):
        hello = copy.deepcopy(HELLO)
        hello["supported_versions"] = []
        report = evaluate(evidence(client_hellos=[hello]), Expectation(version=TLS12))
        self.assertEqual(statuses(report, "CH-SUPPORTED-VERSIONS"), ["N/A"])


@unittest.skipUnless(os.environ.get("TLS_ORACLE_SERVER") and os.environ.get("TLS_REFERENCE_OPENSSL"),
                     "set TLS_ORACLE_SERVER and TLS_REFERENCE_OPENSSL to run against a reference client")
class ReferenceClientTests(unittest.TestCase):
    """OpenSSL is a conformant TLS 1.3 client, so every check must pass for it."""

    def run_case(self, server_args, client_groups):
        openssl = os.environ["TLS_REFERENCE_OPENSSL"]
        # A private OpenSSL build may lack its default config; none is needed here.
        env = dict(os.environ, OPENSSL_CONF=os.devnull)
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            subprocess.run([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                            "-nodes", "-keyout", root / "key.pem", "-out", root / "cert.pem", "-days", "1",
                            "-subj", "/CN=localhost"], check=True, capture_output=True, env=env)
            for name, body in responses().items():
                (root / name).write_bytes(body)
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            server = subprocess.Popen([os.environ["TLS_ORACLE_SERVER"], "--port", str(port), "--cert", root / "cert.pem",
                                       "--key", root / "key.pem", "--root", root, "--json", root / "evidence.json",
                                       "--tls13", *server_args], stdout=subprocess.PIPE, text=True)
            try:
                self.assertEqual(server.stdout.readline().strip(), "SERVER_READY")
                request = b"GET /complete.http HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                client = subprocess.run([openssl, "s_client", "-connect", f"127.0.0.1:{port}", "-CAfile", root / "cert.pem",
                                         "-groups", client_groups, "-quiet"], input=request, capture_output=True,
                                        timeout=30, env=env)
                self.assertEqual(client.stdout, responses()["complete.http"])
                server.wait(timeout=30)
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait()
                server.stdout.close()
            return json.loads((root / "evidence.json").read_text())

    def assert_conformant(self, evidence_json, expect):
        report = evaluate(evidence_json, expect)
        self.assertTrue(report.passed, [vars(c) for c in report.checks if c.status == "FAIL"])

    def test_hybrid_handshake(self):
        self.assert_conformant(self.run_case(["--groups", "X25519MLKEM768"], "X25519MLKEM768:secp256r1"),
                               Expectation(group=4588, signature_scheme=0x0403, literal_ip_host=False))

    def test_hello_retry_for_group(self):
        self.assert_conformant(self.run_case(["--groups", "secp384r1"], "X25519MLKEM768:secp256r1:secp384r1"),
                               Expectation(group=24, hello_retry="group", literal_ip_host=False))

    def test_hello_retry_with_cookie(self):
        self.assert_conformant(self.run_case(["--stateless"], "X25519MLKEM768:secp256r1"),
                               Expectation(group=4588, hello_retry="cookie", literal_ip_host=False))


if __name__ == "__main__":
    unittest.main()
