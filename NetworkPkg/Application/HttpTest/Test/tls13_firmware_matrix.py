## @file
# Run HttpTest.efi against the TLS oracle server in disposable QEMU Q35 VMs and
# evaluate each connection with the RFC-cited TLS 1.3 checks.
#
# Requirements (Linux): qemu-system-x86_64, mkfs.vfat and mtools, a built
# tls_oracle_server, HttpTest.efi, QemuQ35 firmware, and a certificate
# directory produced by make_certs.py.
#
# Copyright (c) Microsoft Corporation.
# SPDX-License-Identifier: BSD-2-Clause-Patent
##

import argparse
import concurrent.futures
import dataclasses
import hashlib
import json
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import sys
import time
import uuid
import zlib

from fixtures import PAYLOAD, responses
from tls13_checks import GROUPS, SCHEMES, SUITES, TLS12, Expectation, evaluate

CA_LIST_GUID = "fd2340d0-3dab-4349-a6c7-3b4f12b48eae"      # TlsCaCertificate (NetworkPkg)
CIPHER_LIST_GUID = "46ddb415-5244-49c7-9374-f0e298e7d386"  # HttpTlsCipherList (NetworkPkg)
CERT_X509_GUID = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"   # EFI_CERT_X509_GUID
OWNER_GUID = "11835238-7b7c-4d05-97f2-30b797a959e9"


@dataclasses.dataclass
class Case:
    name: str
    certs: str
    policy: str
    server: list
    expect: Expectation
    fixture: str = "complete.http"
    http_pass: bool = True
    trust: str | None = None  # certificate profile whose CA is trusted; defaults to certs
    should: bool = False      # a SHOULD-level requirement: failures are reported as WARN


def tls13(name, certs="rsa", policy="1301", server=(), fixture="complete.http", http_pass=True, trust=None, should=False, **expect):
    expect.setdefault("mti_cipher_profile_allows", "1301" in policy)
    return Case(name, certs, policy, ["--tls13", *server], Expectation(**expect), fixture, http_pass, trust, should)


CASES = [
    # RFC 9846 9.1 cipher suites (MUST / SHOULD).
    tls13("aes128-gcm", server=["--ciphersuites", "TLS_AES_128_GCM_SHA256", "--groups", "X25519MLKEM768"],
          cipher_suite=SUITES["TLS_AES_128_GCM_SHA256"], group=GROUPS["X25519MLKEM768"], signature_scheme=SCHEMES["rsa_pss_rsae_sha256"]),
    tls13("aes256-gcm", policy="1302", should=True, server=["--ciphersuites", "TLS_AES_256_GCM_SHA384", "--groups", "X25519MLKEM768"],
          cipher_suite=SUITES["TLS_AES_256_GCM_SHA384"]),
    tls13("chacha20-poly1305", policy="1303", should=True,
          server=["--ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", "--groups", "X25519MLKEM768"],
          cipher_suite=SUITES["TLS_CHACHA20_POLY1305_SHA256"]),
    # RFC 10024 hybrid key agreement; RFC 9846 9.1 secp256r1 (MUST) and X25519 (SHOULD).
    tls13("x25519mlkem768", server=["--groups", "X25519MLKEM768"], group=GROUPS["X25519MLKEM768"]),
    tls13("secp256r1mlkem768", server=["--groups", "SecP256r1MLKEM768"], group=GROUPS["SecP256r1MLKEM768"], hello_retry="group"),
    tls13("secp384r1mlkem1024", server=["--groups", "SecP384r1MLKEM1024"], handshake=False, http_pass=False),
    tls13("x25519", server=["--groups", "x25519"], group=GROUPS["x25519"]),
    # RFC 9846 4.2.4, 4.3.2, 4.3.8: HelloRetryRequest for a group, and with a cookie.
    tls13("hrr-secp256r1", server=["--groups", "secp256r1"], group=GROUPS["secp256r1"], hello_retry="group"),
    tls13("hrr-secp384r1", server=["--groups", "secp384r1"], group=GROUPS["secp384r1"], hello_retry="group"),
    tls13("hrr-cookie", server=["--stateless", "--groups", "X25519MLKEM768"], group=GROUPS["X25519MLKEM768"], hello_retry="cookie"),
    # RFC 9846 4.5.2 CertificateVerify, incl. ML-DSA (draft-ietf-tls-mldsa code points).
    tls13("ecdsa-p256", certs="ecdsa", server=["--groups", "X25519MLKEM768"], signature_scheme=SCHEMES["ecdsa_secp256r1_sha256"]),
    tls13("mldsa44", certs="mldsa44", server=["--groups", "X25519MLKEM768"], signature_scheme=SCHEMES["mldsa44"]),
    tls13("mldsa65", certs="mldsa65", server=["--groups", "X25519MLKEM768"], signature_scheme=SCHEMES["mldsa65"]),
    tls13("mldsa87", certs="mldsa87", server=["--groups", "X25519MLKEM768"], signature_scheme=SCHEMES["mldsa87"]),
    tls13("mldsa-ca-ecdsa-leaf", certs="mldsa-ca-ecdsa-leaf", server=["--groups", "X25519MLKEM768"],
          signature_scheme=SCHEMES["ecdsa_secp256r1_sha256"]),
    # RFC 9846 4.7.1 / 4.7.3 post-handshake messages during the response body.
    tls13("new-session-ticket", server=["--groups", "X25519MLKEM768", "--control", "ticket"]),
    tls13("key-update", server=["--groups", "X25519MLKEM768", "--control", "keyupdate"]),
    tls13("close-notify-mid-body", server=["--groups", "X25519MLKEM768", "--control", "close"], http_pass=False),
    # HTTP framing over TLS 1.3.
    tls13("empty-body", server=["--groups", "X25519MLKEM768"], fixture="empty.http"),
    # Negative: no fallback below the platform policy, and certificate trust.
    Case("tls13-policy-vs-tls12-server", "rsa", "1301", ["--tls12", "--cipher", "ECDHE-RSA-AES128-GCM-SHA256"],
         Expectation(handshake=False), http_pass=False),
    tls13("untrusted-ca", trust="ecdsa", server=["--groups", "X25519MLKEM768"], handshake=False, http_pass=False),
    # TLS 1.2 interoperability reference.
    Case("tls12-reference", "rsa", "c02f", ["--tls12", "--cipher", "ECDHE-RSA-AES128-GCM-SHA256"],
         Expectation(version=TLS12, mti_cipher_profile_allows=False)),
]


def dmpstore_record(name, guid, data):
    encoded = (name + "\0").encode("utf-16-le")
    # EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS
    record = struct.pack("<II", len(encoded), len(data)) + encoded + uuid.UUID(guid).bytes_le + struct.pack("<I", 0x6) + data
    return record + struct.pack("<I", zlib.crc32(record) & 0xFFFFFFFF)


def x509_signature_list(der):
    header_and_owner = 28 + 16
    return (uuid.UUID(CERT_X509_GUID).bytes_le + struct.pack("<III", header_and_owner + len(der), 0, 16 + len(der))
            + uuid.UUID(OWNER_GUID).bytes_le + der)


def run_case(case, options):
    directory = options.lab / case.name
    directory.mkdir(parents=True)
    certs = options.certs / case.certs
    trust = options.certs / (case.trust or case.certs)
    body = b"" if case.fixture in ("empty.http", "not-found.http") else PAYLOAD
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]

    # Shell command lines are too short for ML-DSA certificates, so load variables with dmpstore.
    files = {
        "HttpTest.efi": options.httptest.read_bytes(),
        "tls.var": dmpstore_record("TlsCaCertificate", CA_LIST_GUID, x509_signature_list((trust / "ca.der").read_bytes()))
        + dmpstore_record("HttpTlsCipherList", CIPHER_LIST_GUID, bytes.fromhex(case.policy)),
        "startup.nsh": "\r\n".join([
            "@echo -off", "connect -r", "map -r", "fs0:", "dmpstore -all -l tls.var > trust.txt",
            "ifconfig -s eth0 static 10.0.2.15 255.255.255.0 10.0.2.2", "stall 3000000",
            f"HttpTest.efi 0 https://10.0.2.2:{port}/{case.fixture} {len(body)} {hashlib.sha256(body).hexdigest()} > result.txt",
            "reset -s", ""]).encode("ascii"),
    }
    # A real FAT image: QEMU's vvfat (fat:rw:) asserts when the guest creates files.
    disk = directory / "disk.img"
    subprocess.run(["truncate", "-s", "64M", disk], check=True)
    subprocess.run(["mkfs.vfat", "-F", "32", disk], check=True, stdout=subprocess.DEVNULL)
    for name, data in files.items():
        (directory / name).write_bytes(data)
        subprocess.run(["mcopy", "-i", disk, directory / name, "::/"], check=True)
    shutil.copyfile(options.fv / "QEMUQ35_CODE.fd", directory / "code.fd")
    shutil.copyfile(options.fv / "QEMUQ35_VARS.fd", directory / "vars.fd")

    accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
    qemu = ["qemu-system-x86_64", "-machine", f"q35,smm=on,accel={accel}", "-cpu", "host" if accel == "kvm" else "max",
            "-smp", "2", "-m", "2048", "-global", "ICH9-LPC.disable_s3=1", "-global", "mch.extended-tseg-mbytes=32",
            "-global", "driver=cfi.pflash01,property=secure,value=on",
            "-drive", f"if=pflash,format=raw,unit=0,file={directory}/code.fd,readonly=on",
            "-drive", f"if=pflash,format=raw,unit=1,file={directory}/vars.fd",
            "-drive", f"file={disk},format=raw", "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0,romfile=", "-display", "none", "-monitor", "none",
            "-serial", f"file:{directory}/serial.log", "-debugcon", f"file:{directory}/debug.log",
            "-global", "isa-debugcon.iobase=0x402", "-no-reboot"]
    server_cmd = [str(options.oracle), "--port", str(port), "--cert", str(certs / "server.pem"), "--key", str(certs / "server.key"),
                  "--root", str(options.fixtures), "--json", str(directory / "evidence.json"), *case.server]

    with (directory / "server.log").open("w") as server_log, (directory / "qemu.log").open("w") as qemu_log:
        server = subprocess.Popen(server_cmd, stdout=subprocess.PIPE, stderr=server_log, text=True)
        vm = None
        try:
            if server.stdout.readline().strip() != "SERVER_READY":
                raise RuntimeError(f"{case.name}: oracle server did not start; see {directory}/server.log")
            vm = subprocess.Popen(qemu, stdout=qemu_log, stderr=subprocess.STDOUT)
            vm.wait(timeout=options.watchdog)
            server.wait(timeout=60)
        except subprocess.TimeoutExpired:
            pass
        finally:
            for process in (vm, server):
                if process is not None and process.poll() is None:
                    process.kill()
                    process.wait()
            server_log.write(server.stdout.read())
            server.stdout.close()

    subprocess.run(["mcopy", "-n", "-o", "-i", disk, "::/result.txt", directory / "result.txt"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    result_text = (directory / "result.txt").read_bytes().decode("utf-16", errors="replace") if (directory / "result.txt").exists() else ""
    http_line = next((line.strip() for line in result_text.splitlines() if "result=" in line), "")
    evidence_path = directory / "evidence.json"
    evidence = json.loads(evidence_path.read_text()) if evidence_path.exists() else {}

    report = evaluate(evidence, case.expect)
    report.add("HTTP-RESULT", "HttpTest", f"firmware HTTP result is {'PASS' if case.http_pass else 'a failure'}",
               bool(http_line) and (("result=PASS" in http_line) == case.http_pass), http_line or "no guest result")
    status = "PASS" if report.passed else "FAIL"
    # A SHOULD-level feature the platform rejects before any ClientHello is a gap, not a defect.
    if case.should and not evidence.get("client_hellos") and "status=Unsupported" in http_line:
        status = "WARN"
    summary = {
        "case": case.name, "status": status, "accel": accel, "http": http_line,
        "failed": [f"{c.ident} [{c.reference}] {c.detail}" for c in report.checks if c.status == "FAIL"],
        "warnings": [f"{c.ident} [{c.reference}] {c.detail}" for c in report.checks if c.status == "WARN"],
        "checks": [dataclasses.asdict(c) for c in report.checks],
        "firmware_sha256": hashlib.sha256((directory / "code.fd").read_bytes()).hexdigest(),
    }
    (directory / "conformance.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fv", type=pathlib.Path, required=True, help="directory with QEMUQ35_CODE.fd and QEMUQ35_VARS.fd")
    parser.add_argument("--httptest", type=pathlib.Path, required=True)
    parser.add_argument("--oracle", type=pathlib.Path, required=True, help="built tls_oracle_server")
    parser.add_argument("--certs", type=pathlib.Path, required=True, help="output directory of make_certs.py")
    parser.add_argument("--lab", type=pathlib.Path, required=True, help="new directory for per-case evidence")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--watchdog", type=int, default=600)
    parser.add_argument("cases", nargs="*", help="case names (default: all)")
    options = parser.parse_args()

    selected = [case for case in CASES if not options.cases or case.name in options.cases]
    if options.cases and len(selected) != len(options.cases):
        parser.error(f"unknown case; available: {', '.join(case.name for case in CASES)}")
    options.lab.mkdir(parents=True, exist_ok=False)
    options.fixtures = options.lab / "fixtures"
    options.fixtures.mkdir()
    for name, data in responses().items():
        (options.fixtures / name).write_bytes(data)

    with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
        results = list(pool.map(lambda case: run_case(case, options), selected))

    for result in results:
        print(f"{result['status']:<4}  {result['case']:<30} {result['http']}")
        if result["status"] == "WARN":
            print("      WARN SHOULD-level feature rejected by platform configuration")
            continue
        for line in result["failed"]:
            print(f"      FAIL {line}")
        for line in result["warnings"]:
            print(f"      WARN {line}")
    (options.lab / "summary.json").write_text(json.dumps(results, indent=2) + "\n")
    return 0 if all(result["status"] != "FAIL" for result in results) else 1


if __name__ == "__main__":
    sys.exit(main())
