## @file
# Ensure server controls differ only in the intended failure condition.
#
# Copyright (c) Microsoft Corporation.
# SPDX-License-Identifier: BSD-2-Clause-Patent
##

import pathlib
import socket
import ssl
import subprocess
import tempfile
import time
import unittest

from fixtures import PAYLOAD, responses


class FixtureTests(unittest.TestCase):
    def test_positive_response_and_negative_controls(self):
        cases = responses()
        header, body = cases["complete.http"].split(b"\r\n\r\n", 1)
        self.assertIn(b"Content-Length: 65536\r\n", header)
        self.assertEqual(body, PAYLOAD)
        self.assertEqual(cases["truncated.http"], cases["complete.http"][:-1])
        corrupt_header, corrupt_body = cases["corrupt.http"].split(b"\r\n\r\n", 1)
        self.assertEqual(corrupt_header, header)
        self.assertEqual(len(corrupt_body), len(body))
        self.assertEqual(corrupt_body[:-1], body[:-1])
        self.assertNotEqual(corrupt_body[-1], body[-1])
        wrong_header, wrong_body = cases["wrong-length.http"].split(b"\r\n\r\n", 1)
        self.assertIn(b"Content-Length: 65537\r\n", wrong_header)
        self.assertEqual(wrong_body, body)

    def test_empty_and_http_error_are_distinct(self):
        cases = responses()
        self.assertTrue(cases["empty.http"].startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertTrue(cases["empty.http"].endswith(b"Content-Length: 0\r\nConnection: close\r\n\r\n"))
        self.assertTrue(cases["not-found.http"].startswith(b"HTTP/1.1 404 Not Found\r\n"))


class ServerTests(unittest.TestCase):
    def test_openssl_serves_exact_fixtures_over_tls12_and_tls13(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            certificate = root / "server.pem"
            key = root / "server.key"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(certificate), "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                ],
                check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            fixtures = root / "responses"
            fixtures.mkdir()
            for name, response in responses().items():
                (fixtures / name).write_bytes(response)

            for option, version in (
                ("-tls1_2", ssl.TLSVersion.TLSv1_2),
                ("-tls1_3", ssl.TLSVersion.TLSv1_3),
            ):
                context = ssl.create_default_context(cafile=str(certificate))
                context.minimum_version = version
                context.maximum_version = version
                for name, expected in responses().items():
                    with self.subTest(version=option, fixture=name):
                        with socket.socket() as reservation:
                            reservation.bind(("127.0.0.1", 0))
                            port = reservation.getsockname()[1]
                        with tempfile.TemporaryFile() as log:
                            server = subprocess.Popen(
                                [
                                    "openssl", "s_server", "-accept", f"127.0.0.1:{port}",
                                    "-cert", str(certificate), "-key", str(key), option,
                                    "-HTTP", "-http_server_binmode", "-naccept", "1",
                                ],
                                cwd=fixtures, stdin=subprocess.DEVNULL,
                                stdout=log, stderr=subprocess.STDOUT,
                            )
                            try:
                                deadline = time.monotonic() + 5
                                while True:
                                    try:
                                        connection = socket.create_connection(
                                            ("127.0.0.1", port), timeout=1
                                        )
                                        break
                                    except ConnectionRefusedError:
                                        if server.poll() is not None or time.monotonic() >= deadline:
                                            log.seek(0)
                                            self.fail(log.read().decode(errors="replace"))
                                        time.sleep(0.01)
                                with context.wrap_socket(connection, server_hostname="localhost") as tls:
                                    tls.settimeout(5)
                                    self.assertEqual(tls.version(), version.name.replace("_", "."))
                                    tls.sendall(
                                        f"GET /{name} HTTP/1.1\r\nHost: localhost:{port}\r\n"
                                        "Connection: close\r\n\r\n".encode("ascii")
                                    )
                                    result = bytearray()
                                    while True:
                                        data = tls.recv(16384)
                                        if not data:
                                            break
                                        result.extend(data)
                                self.assertEqual(bytes(result), expected)
                                self.assertEqual(server.wait(timeout=5), 0)
                            finally:
                                if server.poll() is None:
                                    server.terminate()
                                    try:
                                        server.wait(timeout=5)
                                    except subprocess.TimeoutExpired:
                                        server.kill()
                                        server.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
