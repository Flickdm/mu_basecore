## @file
# Fixed HTTP responses for OpenSSL s_server -HTTP.
#
# Copyright (c) Microsoft Corporation.
# SPDX-License-Identifier: BSD-2-Clause-Patent
##

import argparse
import hashlib
import pathlib


PAYLOAD = bytes(range(256)) * 256


def responses():
    def response(body, length, status=b"200 OK"):
        return (
            b"HTTP/1.1 " + status + b"\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Length: " + str(length).encode("ascii") + b"\r\n"
            b"Connection: close\r\n\r\n" + body
        )

    return {
        "complete.http": response(PAYLOAD, len(PAYLOAD)),
        "empty.http": response(b"", 0),
        "truncated.http": response(PAYLOAD[:-1], len(PAYLOAD)),
        "corrupt.http": response(PAYLOAD[:-1] + bytes([PAYLOAD[-1] ^ 1]), len(PAYLOAD)),
        "wrong-length.http": response(PAYLOAD, len(PAYLOAD) + 1),
        "not-found.http": response(b"", 0, b"404 Not Found"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=pathlib.Path, help="New directory for public test data")
    args = parser.parse_args()
    args.directory.mkdir(parents=True, exist_ok=False)
    for name, response in responses().items():
        (args.directory / name).write_bytes(response)
    print(f"payload bytes={len(PAYLOAD)} sha256={hashlib.sha256(PAYLOAD).hexdigest()}")
    print(f"empty bytes=0 sha256={hashlib.sha256(b'').hexdigest()}")


if __name__ == "__main__":
    main()
