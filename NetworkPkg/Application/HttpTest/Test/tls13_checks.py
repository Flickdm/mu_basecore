## @file
# TLS 1.3 conformance checks over wire-level handshake evidence.
#
# The evidence is the JSON written by tls_oracle_server.c. Each check cites the
# normative text it enforces. RFC 9846 (July 2026) obsoletes RFC 8446; the
# section numbers below are RFC 9846's.
#
# Copyright (c) Microsoft Corporation.
# SPDX-License-Identifier: BSD-2-Clause-Patent
##

from dataclasses import dataclass, field

TLS12 = 0x0303
TLS13 = 0x0304

# IANA "TLS Supported Groups" registry values.
GROUPS = {
    "secp256r1": 23, "secp384r1": 24, "secp521r1": 25, "x25519": 29, "x448": 30,
    "ffdhe2048": 256, "ffdhe3072": 257, "MLKEM512": 512, "MLKEM768": 513, "MLKEM1024": 514,
    "SecP256r1MLKEM768": 4587, "X25519MLKEM768": 4588, "SecP384r1MLKEM1024": 4589,
}

# Client key_share sizes. RFC 10024 section 4.1 for the hybrids; RFC 9846
# section 4.3.8.2 (uncompressed ECDHE points, 32/56-byte X25519/X448) otherwise.
CLIENT_SHARE_LENGTH = {23: 65, 24: 97, 25: 133, 29: 32, 30: 56, 4587: 1249, 4588: 1216, 4589: 1665}

# IANA "TLS SignatureScheme" registry values.
SCHEMES = {
    "rsa_pkcs1_sha256": 0x0401, "ecdsa_secp256r1_sha256": 0x0403, "rsa_pss_rsae_sha256": 0x0804,
    "ecdsa_secp384r1_sha384": 0x0503, "mldsa44": 0x0904, "mldsa65": 0x0905, "mldsa87": 0x0906,
}

# IANA "TLS Cipher Suites" registry values.
SUITES = {"TLS_AES_128_GCM_SHA256": 0x1301, "TLS_AES_256_GCM_SHA384": 0x1302, "TLS_CHACHA20_POLY1305_SHA256": 0x1303}

EXT_SERVER_NAME, EXT_PRE_SHARED_KEY = 0, 41
ALERT_CLOSE_NOTIFY = 0
HS_KEY_UPDATE = 24


@dataclass
class Check:
    ident: str
    reference: str
    requirement: str
    status: str = "PASS"  # PASS, FAIL, WARN or N/A
    detail: str = ""


@dataclass
class Expectation:
    handshake: bool = True
    version: int = TLS13
    cipher_suite: int | None = None
    group: int | None = None
    signature_scheme: int | None = None
    hello_retry: str | None = None  # None, "group" or "cookie"
    literal_ip_host: bool = True
    # Ciphers excluded by the platform's HttpTlsCipherList are an application
    # profile choice (RFC 9846 section 9.1 "in the absence of an application profile").
    mti_cipher_profile_allows: bool = True


@dataclass
class Report:
    checks: list = field(default_factory=list)

    def add(self, ident, reference, requirement, ok, detail="", failure="FAIL"):
        status = "PASS" if ok is True else ("N/A" if ok is None else failure)
        self.checks.append(Check(ident, reference, requirement, status, detail))

    @property
    def passed(self):
        return all(check.status in ("PASS", "N/A", "WARN") for check in self.checks)


def _hello_checks(report, index, hello, expect):
    tag = f"ClientHello[{index}]"
    versions = hello.get("supported_versions") or []
    groups = hello.get("supported_groups")
    shares = hello.get("key_shares")
    extensions = hello.get("extensions") or []

    report.add("CH-LEGACY-VERSION", "RFC 9846 4.2.2",
               "legacy_version MUST be set to 0x0303",
               hello.get("legacy_version") == TLS12, f"{tag} legacy_version={hello.get('legacy_version', 0):#06x}")
    report.add("CH-COMPRESSION", "RFC 9846 4.2.2",
               "legacy_compression_methods MUST contain exactly one byte, set to zero",
               hello.get("compression_methods") == [0], f"{tag} {hello.get('compression_methods')}")
    report.add("CH-SESSION-ID", "RFC 9846 4.2.2, E.4",
               "legacy_session_id is empty, or a 32-byte value in compatibility mode",
               hello.get("session_id_length") in (0, 32), f"{tag} length={hello.get('session_id_length')}")
    report.add("CH-SUPPORTED-VERSIONS", "RFC 9846 4.3.1, 9.2",
               "supported_versions is REQUIRED and offers 0x0304 when negotiating TLS 1.3",
               (TLS13 in versions) if expect.version == TLS13 else None, f"{tag} {[hex(v) for v in versions]}")
    if index == 0 and expect.literal_ip_host:
        report.add("SNI-LITERAL-IP", "RFC 6066 3 (via RFC 9846 9.2)",
                   "literal IP addresses are not permitted in server_name",
                   EXT_SERVER_NAME not in extensions, f"server_name_length={hello.get('server_name_length')}")

    if TLS13 not in versions:
        return

    if EXT_PRE_SHARED_KEY not in extensions:
        report.add("CH-MTI-EXTENSIONS", "RFC 9846 9.2",
                   "without pre_shared_key, a TLS 1.3 ClientHello MUST contain signature_algorithms and supported_groups",
                   bool(hello.get("signature_algorithms")) and groups is not None, tag)
    report.add("CH-GROUPS-KEYSHARE-PAIR", "RFC 9846 9.2",
               "supported_groups and key_share MUST appear together",
               (groups is None) == (shares is None), tag)

    if groups is not None and shares is not None:
        share_groups = [share["group"] for share in shares]
        positions = [groups.index(group) for group in share_groups if group in groups]
        report.add("CH-KEYSHARE-SUBSET", "RFC 9846 4.3.8",
                   "each KeyShareEntry MUST correspond to an offered supported_group, in the same order",
                   len(positions) == len(share_groups) and positions == sorted(positions), f"{tag} shares={share_groups}")
        report.add("CH-KEYSHARE-UNIQUE", "RFC 9846 4.3.8",
                   "clients MUST NOT offer multiple KeyShareEntry values for the same group",
                   len(share_groups) == len(set(share_groups)), f"{tag} shares={share_groups}")
        for share in shares:
            expected = CLIENT_SHARE_LENGTH.get(share["group"])
            reference = "RFC 10024 4.1" if share["group"] >= 4587 else "RFC 9846 4.3.8.2"
            report.add("CH-KEYSHARE-LENGTH", reference,
                       "client key_exchange has the length defined for its group",
                       None if expected is None else share["length"] == expected,
                       f"{tag} group={share['group']} length={share['length']} expected={expected}")

    if index == 0:
        suites = hello.get("cipher_suites") or []
        schemes = set(hello.get("signature_algorithms") or []) | set(hello.get("signature_algorithms_cert") or [])
        report.add("MTI-CIPHER", "RFC 9846 9.1",
                   "TLS_AES_128_GCM_SHA256 MUST be implemented (offered unless an application profile excludes it)",
                   (SUITES["TLS_AES_128_GCM_SHA256"] in suites) if expect.mti_cipher_profile_allows else None,
                   f"offered={[hex(s) for s in suites if s >> 8 == 0x13]}")
        for name in ("rsa_pss_rsae_sha256", "ecdsa_secp256r1_sha256", "rsa_pkcs1_sha256"):
            report.add("MTI-SIGNATURE", "RFC 9846 9.1", f"MUST support {name}",
                       SCHEMES[name] in schemes, f"{name}={SCHEMES[name]:#06x}")
        report.add("MTI-GROUP", "RFC 9846 9.1", "MUST support key exchange with secp256r1",
                   groups is not None and GROUPS["secp256r1"] in groups, str(groups))
        report.add("SHOULD-X25519", "RFC 9846 9.1", "SHOULD support key exchange with X25519",
                   groups is not None and GROUPS["x25519"] in groups, str(groups), failure="WARN")


def _retry_checks(report, evidence, expect):
    hellos = evidence.get("client_hellos") or []
    servers = evidence.get("server_hellos") or []
    retries = [hello for hello in servers if hello.get("hello_retry_request")]

    if expect.hello_retry is None:
        report.add("HRR-NONE", "RFC 9846 4.2.4", "no HelloRetryRequest expected for this case",
                   not retries, f"hrr={len(retries)}")
        return

    report.add("HRR-SENT", "RFC 9846 4.2.4", f"server sent a HelloRetryRequest ({expect.hello_retry})",
               len(retries) == 1 and len(hellos) == 2, f"hrr={len(retries)} client_hellos={len(hellos)}")
    if len(retries) != 1 or len(hellos) != 2:
        return

    first, second, retry = hellos[0], hellos[1], retries[0]
    for name in ("legacy_version", "session_id_length", "cipher_suites", "compression_methods",
                 "supported_versions", "supported_groups", "signature_algorithms"):
        report.add("HRR-SAME-HELLO", "RFC 9846 4.2.4",
                   "the second ClientHello MUST be the same except for permitted changes",
                   first.get(name) == second.get(name), name)

    selected = retry.get("key_share_group")
    if selected is not None:
        offered = [share["group"] for share in first.get("key_shares") or []]
        report.add("HRR-GROUP-VALID", "RFC 9846 4.3.8",
                   "selected_group was offered in supported_groups but not in key_share",
                   selected in (first.get("supported_groups") or []) and selected not in offered,
                   f"selected={selected} first_shares={offered}")
        report.add("HRR-KEYSHARE-REPLACED", "RFC 9846 4.3.8",
                   "the new key_share MUST contain only a KeyShareEntry for selected_group",
                   [share["group"] for share in second.get("key_shares") or []] == [selected],
                   f"second_shares={second.get('key_shares')}")
    else:
        report.add("HRR-KEYSHARE-UNCHANGED", "RFC 9846 4.2.4",
                   "without a key_share in the HelloRetryRequest the client keeps its key_share groups",
                   [s["group"] for s in first.get("key_shares") or []] == [s["group"] for s in second.get("key_shares") or []],
                   "")

    if retry.get("cookie_length") is not None:
        report.add("HRR-COOKIE-ECHO", "RFC 9846 4.3.2",
                   "the client MUST copy the HelloRetryRequest cookie into the new ClientHello",
                   second.get("cookie_length") == retry["cookie_length"],
                   f"sent={retry['cookie_length']} echoed={second.get('cookie_length')}")


def _post_handshake_checks(report, evidence):
    events = evidence.get("events") or []
    requested = None
    responded = False
    for index, event in enumerate(events):
        if event.get("dir") == "sent" and event.get("handshake") == HS_KEY_UPDATE and event.get("request_update") == 1:
            requested = index
        elif requested is not None and event.get("dir") == "received":
            if event.get("handshake") == HS_KEY_UPDATE:
                report.add("KU-RESPONSE-VALUE", "RFC 9846 4.7.3",
                           "a KeyUpdate sent in response MUST set request_update to update_not_requested",
                           event.get("request_update") == 0, f"request_update={event.get('request_update')}")
                responded = True
            elif event.get("application_data"):
                report.add("KU-RESPONSE-BEFORE-DATA", "RFC 9846 4.7.3",
                           "after update_requested, the receiver MUST send a KeyUpdate before its next Application Data",
                           responded, "")
                return

    if requested is not None:
        report.add("KU-RESPONSE-BEFORE-DATA", "RFC 9846 4.7.3",
                   "after update_requested, the receiver MUST send a KeyUpdate before its next Application Data",
                   None, "client sent no Application Data after the request")


def evaluate(evidence, expect):
    """Return a Report for one connection's wire evidence and expectation."""
    report = Report()
    hellos = evidence.get("client_hellos") or []
    report.add("EVIDENCE", "harness", "server observed at least one ClientHello", bool(hellos), "")
    for index, hello in enumerate(hellos):
        _hello_checks(report, index, hello, expect)

    final = next((hello for hello in reversed(evidence.get("server_hellos") or [])
                  if not hello.get("hello_retry_request")), {})
    if not expect.handshake:
        report.add("NEGATIVE-HANDSHAKE", "case expectation", "the handshake MUST NOT complete",
                   not evidence.get("handshake_complete"), evidence.get("failure", ""))
        return report

    report.add("HANDSHAKE", "case expectation", "the handshake completed",
               bool(evidence.get("handshake_complete")), evidence.get("error", ""))
    report.add("SH-VERSION", "RFC 9846 4.3.1", "ServerHello selected_version is the expected version",
               (final.get("selected_version") or final.get("legacy_version")) == expect.version,
               f"{final.get('selected_version')}")
    for name, actual, wanted in (("cipher_suite", final.get("cipher_suite"), expect.cipher_suite),
                                 ("group", final.get("key_share_group"), expect.group),
                                 ("signature_scheme", evidence.get("certificate_verify_scheme"), expect.signature_scheme)):
        if wanted is not None:
            report.add("NEGOTIATED", "case expectation", f"negotiated {name} is {wanted:#06x}",
                       actual == wanted, f"actual={actual if actual is None else hex(actual)}")

    if expect.version == TLS13:
        _retry_checks(report, evidence, expect)
        _post_handshake_checks(report, evidence)

    closure = evidence.get("client_closure")
    report.add("CLOSE-NOTIFY", "RFC 9846 6.1",
               "each party MUST send close_notify before closing its write side, unless it sent an error alert",
               None if closure == "not_observed" else closure == "close_notify", f"observed={closure}")
    return report
