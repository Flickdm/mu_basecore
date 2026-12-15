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

## Controlled server

Use only a private lab network. Start with a new directory:

```sh
python3 NetworkPkg/Application/HttpTest/Test/fixtures.py /tmp/http-test-fixtures
cd /tmp/http-test-fixtures
```

The script prints the expected size and SHA-256. It creates complete, empty,
truncated, corrupted, wrong-length, and HTTP-error responses. Only public,
deterministic bytes are generated; it refuses to overwrite an existing directory.

Supply a lab server certificate and key. Its SAN must match the test URL, and
its CA must be enrolled in the disposable firmware's `TlsCaCertificate` trust
store. Keep keys outside the response directory: `-HTTP` serves files from its
working directory. Do not use production credentials or modify host trust.

Example TLS 1.3 baseline (substitute certificate paths and a private bind address):

```sh
openssl s_server -accept 127.0.0.1:8443 \
  -cert /private/lab/server.pem -key /private/lab/server.key \
  -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 \
  -HTTP -http_server_binmode -trace > /private/lab/tls13.log 2>&1
```

For QEMU user networking, a guest can normally reach the host through 10.0.2.2;
verify the chosen network backend and server binding rather than assuming this.
Use a URL hostname/IP covered by the certificate SAN.

After configuring the guest NIC and trust, run in the UEFI Shell:

```text
HttpTest.efi 0 https://10.0.2.2:8443/complete.http 65536 <printed-payload-sha256>
```

Argument zero selects the first handle exposing HTTP service binding; it is not
necessarily Shell `eth0`. The selected handle is printed. Do not silently retry
a failing case on another controller.

For hybrid key-establishment testing, use OpenSSL with support for the required
group (for example OpenSSL 3.5+ with X25519MLKEM768) and add:

```text
-groups X25519MLKEM768
```

Keep the server TLS-1.3-only and restricted to that one group. Unsupported
configuration must fail server startup, not fall back to another group.
Verify server readiness before running the guest. Retain the successful
handshake trace showing the selected version, cipher, and key share, together
with the matching client result. Run one case at a time; the request path in
the trace identifies the fixture. A TLS-1.3-only run without this evidence is
**not** a PQC result.

For the TLS 1.2 control, restart with `-tls1_2` instead of `-tls1_3`, omit
`-ciphersuites`/the hybrid group, and explicitly select the intended TLS 1.2
cipher with `-cipher`. Record firmware `HttpTlsCipherList` policy separately.

## Expected initial outcomes

| Fixture | Expected result |
| --- | --- |
| complete.http | PASS with 65536 bytes and the payload digest |
| empty.http | PASS with zero bytes and the printed empty digest |
| corrupt.http | FAIL at sha256, EFI_CRC_ERROR |
| wrong-length.http | FAIL at headers, EFI_PROTOCOL_ERROR |
| truncated.http | FAIL during body reception; preserve the observed driver error/timeout |
| not-found.http | FAIL, EFI_HTTP_ERROR; preserve the observed stage |

Use the original payload size/digest for every non-empty negative control;
use zero size/empty digest for not-found.http. A random failure does not validate
a negative test. Establish the positive baseline first and inspect the failure
stage, return status, byte count, and server trace for each control.

Clean teardown brutally resets the HTTP child and releases its resources. If
reset itself fails, the app prints a failure and fail-stops rather than unloading
while the driver might still hold pointers to its code or stack. The external
watchdog must stop the disposable VM in this case.

## Remaining investigation

These are not implemented or proven by the initial client:

- Forced NewSessionTicket and KeyUpdate before headers and during body transfer.
- Deterministic TLS/HTTP fragmentation, chunked framing, and alert/closure tests.
- Certificate-chain size stress, negative trust/hostname tests, and policy matrix.
- PQC certificate-chain signatures and TLS CertificateVerify negotiation:
  inventory actual provider support before choosing fixtures.
- Automated firmware/server provenance capture and correlated matrix execution.

Do not treat any initial PASS as full PQC authentication or complete TLS 1.3
stack validation. Reproduce failures against the unchanged stack before adding
driver fixes, then keep each reproducer as regression coverage.
