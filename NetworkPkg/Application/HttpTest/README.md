# HttpTest: strict HTTPS integration checks

This application investigates [mu_basecore #2032](https://github.com/microsoft/mu_basecore/issues/2032).
It exercises `EFI_HTTP_PROTOCOL -> HttpDxe -> TlsDxe -> TlsLib/provider`
without using HttpLib's body parser to decide whether a test passed.
HttpLib is used only to release response headers.
The production drivers and the existing Shell downloader are unchanged.

## Initial scope

- IPv4 HTTPS GET with explicit controller selection; no automatic NIC fallback.
- HTTP 200 with exactly one valid Content-Length matching the expected size.
- Incremental SHA-256 and exact body-size validation, including empty responses.
- Header-only first completion is allowed. A later successful zero-byte
  completion before the expected body is complete fails rather than silently
  terminating the download.
- Explicit EFI return status and a final `HTTP_TEST result=...` line.
  `http_enum` is the EFI HTTP status enumeration, **not** a numeric HTTP status.
- One 30-second transaction deadline, plus the driver's configured timeout.
  Synchronous protocol calls (including Poll/reset) cannot be preempted by this
  application. Use an external VM watchdog as well.

Transfer-Encoding/chunked and close-delimited responses are explicitly
unsupported in this first increment, not diagnosed as stack defects.
The test checks the HTTP message body, not bytes beyond its declared framing.
It does not prove correct close_notify handling after the body completes.

The application does not configure CA trust, change cipher policy, bypass
certificate verification, or claim a negotiated TLS group from an HTTP success.
A missing Hash2/SHA-256 service is a harness setup failure.

## Build and assertion tests

Use the repository's normal EDK2 build environment:

```sh
build -p NetworkPkg/NetworkPkg.dsc \
  -m NetworkPkg/Application/HttpTest/HttpTest.inf \
  -a X64 -b DEBUG -t GCC5
python3 -m unittest discover \
  -s NetworkPkg/Application/HttpTest/Test -p 'test_*.py' -v
```

The tests require Linux x64, GCC, Python 3, and the OpenSSL command-line tool.
The native assertion tests compile the actual
Validation.c against MdePkg headers, without replacing the assertions with Python
implementations. Server tests create an ephemeral lab certificate and verify all
six fixtures byte-for-byte through real TLS 1.2 and TLS 1.3 connections, with
certificate/hostname verification enabled. They do not exercise firmware
networking, token lifetimes, or PQC negotiation.

The application is built, not automatically inserted into a firmware volume.
Copy `Build/NetworkPkg/DEBUG_GCC5/X64/HttpTest.efi` onto the disposable VM's
Shell-accessible filesystem. The platform needs working HttpDxe/TlsDxe, a real
crypto provider, and Hash2DxeCrypto. NetworkPkg's standalone DSC is a build
vehicle; it does not supply or validate the running platform's TLS provider.

## TLS 1.3 conformance harness

HttpTest proves HTTP framing and body integrity, but the EFI HTTP protocol does
not expose TLS negotiation. TLS behavior is therefore judged on the wire by a
private test server, `Test/tls_oracle_server.c`. It records every handshake
message, alert, and record type it exchanges with the firmware (OpenSSL message
callback) and writes them as JSON. `Test/tls13_checks.py` evaluates that evidence
against the normative text cited below; the firmware result alone is never
treated as TLS evidence.

[RFC 9846](https://www.rfc-editor.org/rfc/rfc9846) (July 2026) obsoletes RFC 8446
and is cited throughout. Hybrid key agreement is
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024); ML-DSA signature schemes use
the IANA code points assigned for draft-ietf-tls-mldsa.

| Check | Requirement | Reference |
| --- | --- | --- |
| CH-LEGACY-VERSION | ClientHello legacy_version MUST be 0x0303 | RFC 9846 4.2.2 |
| CH-COMPRESSION | legacy_compression_methods MUST be exactly one zero byte | RFC 9846 4.2.2 |
| CH-SESSION-ID | legacy_session_id is empty or 32 bytes (compatibility mode) | RFC 9846 4.2.2, E.4 |
| CH-SUPPORTED-VERSIONS | supported_versions is REQUIRED and offers 0x0304 | RFC 9846 4.3.1, 9.2 |
| CH-MTI-EXTENSIONS | without PSK: signature_algorithms and supported_groups | RFC 9846 9.2 |
| CH-GROUPS-KEYSHARE-PAIR | supported_groups and key_share appear together | RFC 9846 9.2 |
| CH-KEYSHARE-SUBSET / -UNIQUE | shares match offered groups, in order, one per group | RFC 9846 4.3.8 |
| CH-KEYSHARE-LENGTH | share size for the group (e.g. X25519MLKEM768 = 1216) | RFC 10024 4.1; RFC 9846 4.3.8.2 |
| MTI-CIPHER / -SIGNATURE / -GROUP | TLS_AES_128_GCM_SHA256; rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256, rsa_pkcs1_sha256; secp256r1 | RFC 9846 9.1 |
| SHOULD-X25519 | X25519 key exchange (WARN) | RFC 9846 9.1 |
| SNI-LITERAL-IP | literal IP addresses are not permitted in server_name | RFC 6066 3 |
| SH-VERSION / NEGOTIATED | selected version, cipher, group and CertificateVerify scheme | RFC 9846 4.3.1, 4.5.2 |
| HRR-SAME-HELLO | the retried ClientHello is otherwise unchanged | RFC 9846 4.2.4 |
| HRR-GROUP-VALID / -KEYSHARE-REPLACED | retry carries only the selected group's share | RFC 9846 4.3.8 |
| HRR-COOKIE-ECHO | the HelloRetryRequest cookie is copied back | RFC 9846 4.3.2 |
| KU-RESPONSE-* | update_requested is answered with update_not_requested before further data | RFC 9846 4.7.3 |
| CLOSE-NOTIFY | close_notify before closing the write side | RFC 9846 6.1 |

The checks are themselves tested: synthetic evidence covers every pass and fail
branch, and an OpenSSL 3.5+ client, used as a reference TLS 1.3 implementation,
must pass all checks for hybrid, HelloRetryRequest and cookie handshakes.

### Running

Build the oracle against OpenSSL 3.5 or later (ML-KEM, ML-DSA, hybrid groups):

```sh
cc -std=c11 -D_DEFAULT_SOURCE -O2 -I "$OPENSSL/include" \
  NetworkPkg/Application/HttpTest/Test/tls_oracle_server.c \
  "$OPENSSL/libssl.a" "$OPENSSL/libcrypto.a" -ldl -pthread -o tls_oracle_server
cd NetworkPkg/Application/HttpTest/Test
TLS_ORACLE_SERVER=$PWD/../../../../tls_oracle_server TLS_REFERENCE_OPENSSL="$OPENSSL/apps/openssl" \
  python3 -m unittest discover -p 'test_*.py' -v
python3 make_certs.py /private/lab/certs --openssl "$OPENSSL/apps/openssl"
python3 tls13_firmware_matrix.py --fv <QemuQ35 FV dir> --httptest <HttpTest.efi> \
  --oracle <tls_oracle_server> --certs /private/lab/certs --lab /private/lab/run-1
```

Each case boots a disposable QemuQ35 VM (copies of the firmware and variable
store, a fresh FAT disk) with QEMU user networking; the oracle listens on host
loopback, reached by the guest as 10.0.2.2. The CA (`TlsCaCertificate`) and
cipher policy (`HttpTlsCipherList`) are loaded with `dmpstore -all -l`, because
ML-DSA certificates exceed the Shell command-line length. Per-case directories
keep the evidence, logs, firmware hash and a `conformance.json` verdict.

The matrix covers the TLS 1.3 cipher suites, hybrid and traditional groups,
HelloRetryRequest for a group and with a cookie, ECDSA, RSA-PSS and ML-DSA
CertificateVerify, NewSessionTicket/KeyUpdate/close_notify during the body,
an empty body, and negative cases (policy versus a TLS 1.2-only server, an
untrusted CA, and a group the client does not offer).

### Current results (QemuQ35, OneCrypto from mu_crypto_release main)

All protocol checks pass except two non-conformances that occur on every
connection:

- **SNI-LITERAL-IP:** the client sends the URL's IP literal as `server_name`.
  `TlsSetVerifyHost()` in the provider's TlsLib calls
  `SSL_set_tlsext_host_name()` before testing for an IP literal.
- **CLOSE-NOTIFY:** HttpDxe never sends close_notify; every close path ends in
  `HttpCloseConnection()`, which aborts the TCP connection.

Other observations: TLS_CHACHA20_POLY1305_SHA256 (SHOULD) is rejected because
the provider is built with `no-chacha`/`no-poly1305`; SecP384r1MLKEM1024 and
pure ML-KEM groups are not offered and there is no platform group policy; a
close_notify mid-body ends in the response timeout rather than an immediate
error, because TlsLib does not report why a read returned no data.

## Expected HttpTest outcomes

| Fixture | Expected result |
| --- | --- |
| complete.http | PASS with 65536 bytes and the payload digest |
| empty.http | PASS with zero bytes and the empty digest |
| corrupt.http | FAIL at sha256, EFI_CRC_ERROR |
| wrong-length.http | FAIL at headers, EFI_PROTOCOL_ERROR |
| truncated.http | FAIL during body reception (timeout or connection error) |
| not-found.http | FAIL, EFI_HTTP_ERROR |

Clean teardown brutally resets the HTTP child and releases its resources. If
reset itself fails, the app prints a failure and fail-stops rather than unloading
while the driver might still hold pointers to its code or stack. The external
watchdog must stop the disposable VM in this case.

## Not yet covered

- TLS 1.3 downgrade sentinel (RFC 9846 4.2.3) and encrypted fatal alerts.
- Deterministic record fragmentation, chunked framing, large certificate chains.
- Hostname (DNS SAN) verification and SNI with a DNS name.
- Composite ML-DSA certificates: no TLS signature scheme is assigned.
