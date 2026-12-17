## @file
# Generate a private CA/server certificate matrix for the TLS firmware tests.
#
# Requires an OpenSSL 3.5+ command-line tool (ML-DSA support). Keys are test
# material only; never use them outside a private lab.
#
# Copyright (c) Microsoft Corporation.
# SPDX-License-Identifier: BSD-2-Clause-Patent
##

import argparse
import os
import pathlib
import subprocess

# profile: (CA key algorithm, server key algorithm)
PROFILES = {
    "rsa": ("RSA:3072", "RSA:2048"),
    "ecdsa": ("EC:P-384", "EC:P-256"),
    "mldsa44": ("ML-DSA-65", "ML-DSA-44"),
    "mldsa65": ("ML-DSA-65", "ML-DSA-65"),
    "mldsa87": ("ML-DSA-87", "ML-DSA-87"),
    "mldsa-ca-ecdsa-leaf": ("ML-DSA-65", "EC:P-256"),
}


def generate(openssl, directory, profile, server_ip):
    env = dict(os.environ, OPENSSL_CONF=os.devnull)

    def run(*args):
        subprocess.run([openssl, *map(str, args)], check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def key(path, algorithm):
        kind, _, parameter = algorithm.partition(":")
        options = {"RSA": ["-pkeyopt", f"rsa_keygen_bits:{parameter}"], "EC": ["-pkeyopt", f"ec_paramgen_curve:{parameter}"]}
        run("genpkey", "-algorithm", kind, *options.get(kind, []), "-out", path)

    ca_algorithm, leaf_algorithm = PROFILES[profile]
    directory.mkdir(mode=0o700)
    key(directory / "ca.key", ca_algorithm)
    run("req", "-x509", "-new", "-key", directory / "ca.key", "-out", directory / "ca.pem", "-days", "30",
        "-subj", f"/CN=HttpTest {profile} CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    key(directory / "server.key", leaf_algorithm)
    run("req", "-new", "-key", directory / "server.key", "-out", directory / "server.csr", "-subj", f"/CN={server_ip}")
    (directory / "ext.cnf").write_text(
        f"subjectAltName=IP:{server_ip}\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    run("x509", "-req", "-in", directory / "server.csr", "-CA", directory / "ca.pem", "-CAkey", directory / "ca.key",
        "-CAcreateserial", "-out", directory / "server.pem", "-days", "30", "-extfile", directory / "ext.cnf")
    run("x509", "-in", directory / "ca.pem", "-outform", "DER", "-out", directory / "ca.der")
    run("verify", "-CAfile", directory / "ca.pem", directory / "server.pem")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=pathlib.Path, help="new directory to create")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5+ command-line tool")
    parser.add_argument("--server-ip", default="10.0.2.2", help="IP SAN; QEMU user networking's host address")
    options = parser.parse_args()
    options.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    for profile in PROFILES:
        generate(options.openssl, options.output / profile, profile, options.server_ip)
        print(f"{profile}: CA={PROFILES[profile][0]} server={PROFILES[profile][1]}")


if __name__ == "__main__":
    main()
