# tlssunset

[![CI](https://github.com/SlateGitOrg/tlssunset/actions/workflows/ci.yml/badge.svg)](https://github.com/SlateGitOrg/tlssunset/actions/workflows/ci.yml)

![tlssunset](assets/hero.png)

tlssunset replays logged TLS ClientHello bytes against a proposed server configuration and reports which client cohorts would fail the handshake, with which alert and reason, how much traffic they represent, and the smallest single configuration addition that would rescue each one. It contains a ClientHello parser and encoder, a server-side negotiation model that follows OpenSSL's order of decisions, JA3 fingerprinting to group clients into cohorts, and a seeded generator for a week of synthetic handshake logs. The log in `examples/` is synthetic.

## The problem

A card-payments gateway has to turn off TLS 1.0 and 1.1 and CBC suites, but its client base includes old POS terminals, a Java 7 batch integration, embedded PIN pads that offer a single cipher and IoT devices that support one curve. Disabling a protocol blindly causes merchant outages; leaving it on fails the audit. Before the change the team needs to know which clients fail under the new configuration, how much traffic that is, which alert those clients would see, and what single addition would rescue each cohort.

## How it works

```mermaid
flowchart LR
    A[Handshake log<br/>base64 ClientHello + count] --> B[wire.parse<br/>record + ClientHello]
    B --> C[fingerprint<br/>JA3 per hello]
    C --> D[Cohorts<br/>grouped by JA3 and negotiation extensions]
    D --> E[negotiate<br/>current config]
    D --> F[negotiate<br/>proposed config]
    E --> G[Impact table]
    F --> G
    G --> H[Restore suggestions<br/>smallest single addition]
```

1. `tlssunset.wire` parses a TLS record and ClientHello with strict bounds checks. Every malformed input raises `ClientHelloError`. The encoder reproduces the original bytes, including GREASE values and unknown extensions.
2. `tlssunset.fingerprint` computes the JA3 string and MD5 with GREASE removed, so clients that randomise GREASE per connection still land in one cohort.
3. `tlssunset.negotiate` models the server: highest common version first (a server does not fall back to an older version because a cipher failed), then the cipher suite, certificate and group. TLS 1.3 uses a client key share when the server supports its group, otherwise sends a HelloRetryRequest for the server's most preferred group in the client's `supported_groups`, otherwise fails.
4. `tlssunset.impact` negotiates each cohort against both profiles. For every cohort that succeeds today and fails under the proposal it tries each single addition (a version, a suite, a group or a certificate), in that order and in the client's own offer order, and reports the first one that makes the handshake succeed.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

tlssunset compare --current configs/current.toml --proposed configs/proposed.toml \
    --log examples/handshakes.jsonl --fail-above 1%
tlssunset simulate --config configs/proposed.toml --log examples/handshakes.jsonl
tlssunset parse 160301002f0100002b0301ca4b6b104e92759b4bc04e2c704a363e90ca3822b13e94c6d24f63a5698e8d6e000004000a002f0100   # hex string, or a file holding hex or raw bytes

python -m tlssunset.synth --seed 2026 --out examples/handshakes.jsonl   # regenerate the log
pytest -q
```

`compare --fail-above 1%` exits 1 when more than 1% of handshakes succeed under the current profile and fail under the proposed one. Server profiles are TOML; see `configs/` and the docstring of `tlssunset/config.py`. Log rows are JSON lines with `hello` (base64), `count` and an optional `segment`; other keys such as `day` are ignored.

## Example output

Output of the `compare` command on the seeded log (`COLUMNS=80`; trailing padding trimmed, the blank line under the first header is the table's own padded row).

```text
current -> proposed: 14 cohorts, 20312 handshakes

 Cohort             JA3         Share   Current   Proposed
 ───────────────────────────────────────────────────────────────────────
 mobile-os          a402c44e   27.56%   ok        ok
 browser-chrome     fc2c7908   24.33%   ok        ok
 partner-sdk        16888348    7.76%   ok        ok
 browser-firefox    ba9ea9d7    6.24%   ok        ok
 pos-terminal       3058f050    5.52%   ok        FAIL no_shared_version
 monitoring-probe   54a672f4    5.12%   ok        ok
 python-openssl3    6aac678e    5.12%   ok        ok
 java7              2b51706e    4.11%   ok        FAIL no_shared_version
 go-client          847f33c0    3.75%   ok        ok
 curl               814a99cf    3.04%   ok        ok
 iot-secp384        f233646c    2.40%   ok        FAIL no_shared_group
 windows7           6700894c    2.06%   ok        FAIL no_shared_version
 pin-pad            cd73a6e6    1.61%   ok        FAIL no_shared_cipher
 hrr-client         26efa90b    1.38%   ok        ok (HRR)
pos-terminal: no_shared_version (protocol_version alert), 5.52% of handshakes.
No single addition restores it.
java7: no_shared_version (protocol_version alert), 4.11% of handshakes. No
single addition restores it.
iot-secp384: no_shared_group (handshake_failure alert), 2.40% of handshakes.
Restore: add group secp384r1.
windows7: no_shared_version (protocol_version alert), 2.06% of handshakes. No
single addition restores it.
pin-pad: no_shared_cipher (handshake_failure alert), 1.61% of handshakes.
Restore: add TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8.
Newly failing: 15.71% of handshakes
```

POS terminals, Java 7 and Windows 7 are not rescued by a single addition: each needs an old protocol version and a CBC suite together, and the report says so rather than guessing.

## Design decisions

- **Negotiation is simulated, not reasoned about.** Removing cipher suites or groups can only turn successes into failures, and the property tests check that. Changing the version range is not monotone: a client offering TLS 1.3 with only `TLS_AES_128_CCM_8_SHA256` fails against a 1.2 plus 1.3 server and succeeds once 1.3 is removed, because the version is chosen before the cipher. A test documents this counter-example, which is why every restore suggestion is verified by re-running the negotiation.
- **Cohorts are JA3 groups split by negotiation-relevant extensions.** JA3 omits the contents of `supported_versions`, `signature_algorithms`, `key_share` and ALPN, which decide the version, certificate, HelloRetryRequest and protocol outcome. Each cohort is keyed by JA3 plus a digest of those four (GREASE removed, key bytes ignored), so clients that share a JA3 but negotiate differently get separate rows, and the share `--fail-above` gates on is exact. A name shared by several variants gets a `[variant]` suffix. Within a cohort the hellos differ only in randomness, session ids, GREASE and extensions negotiation ignores, so negotiating the first one is exact.
- **Restore suggestions are single additions with a fixed order.** Version, then suite, then group, then certificate, each in the client's offer order. A multi-step fix is reported as "no single addition", which is honest but leaves the combined fix to the reader.
- **Absent extensions are lenient.** A hello without `signature_algorithms` is treated as unrestricted for certificate choice (RFC 5246 section 7.4.1.4.1), and one without `supported_groups` accepts any server group. ALPN with no overlap leaves the protocol unset instead of failing, which differs from servers that send `no_application_protocol`.
- **A suite's version range is derived from its name.** AEAD and SHA-256/384 suites are TLS 1.2 and later; SHA-1 CBC suites are valid from TLS 1.0. The registry is code points only, so it stays easy to audit.
- **JA3 is a coarse cohort key on modern traffic.** Current Chrome and other browsers randomise the order of TLS extensions on every connection, and JA3 hashes that order, so real logs from them fragment into many JA3 values. The simulator would still negotiate each correctly, but cohort rows would multiply; sorting the extension list before hashing, or switching to JA4, which sorts extensions and ciphers, is the usual remedy. This tool implements JA3 only, and the synthetic log does not randomise extension order.
- **Known limitations.** `ciphers.tls12` is one ordered list for TLS 1.2 and older, so a different order for TLS 1.0 and 1.1 cannot be expressed. The ALPN outcome is computed (`Result.alpn`) and covered by tests, but `simulate` and `compare` do not print it.
- **Seeded synthetic traffic with declared ground truth.** The generator declares which profiles must fail under the proposed profile and why, and derives each profile's share from the counts it wrote, so the tests compare the simulator against numbers it did not compute.

## Testing

111 tests, all offline: `pytest -q`. They cover byte-for-byte round trips of every generated hello, truncation at every offset, 500 seeded mutations and Hypothesis fuzzing (only `ClientHelloError` may escape), hand-computed JA3 and negotiation cases (one hello per logged client profile in the property tests) including HelloRetryRequest, Hypothesis properties on suite and group removal and on server versus client preference, the TLS 1.3 removal counter-example, the generator's ground truth, restore suggestions, same-JA3 cohorts that negotiate differently, long hex arguments and the CLI exit codes. The lint gate is `ruff check .` and `ruff format --check .`.

## Project layout

```text
pyproject.toml              package metadata, dev extra and ruff settings
uv.lock                     locked dependency versions
.github/workflows/ci.yml    lint, format check and tests on Python 3.12 and 3.13
configs/current.toml        legacy-friendly server profile
configs/proposed.toml       TLS 1.2+, AEAD-only profile
examples/handshakes.jsonl   synthetic week of aggregated ClientHellos
src/tlssunset/wire.py       record and ClientHello parser and encoder
src/tlssunset/registry.py   cipher suites, groups, signature schemes, versions
src/tlssunset/config.py     TOML server profiles
src/tlssunset/negotiate.py  server-side negotiation
src/tlssunset/fingerprint.py  JA3
src/tlssunset/impact.py     cohorts, comparison, restore suggestions
src/tlssunset/synth.py      seeded log generator
src/tlssunset/cli.py        parse, simulate, compare
tests/                      unit, property and CLI tests
```

## License

MIT
