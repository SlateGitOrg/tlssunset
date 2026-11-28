"""Server-side handshake negotiation, modelled on OpenSSL's order of decisions.

1. Version: the highest version both sides support, chosen before anything else. A server never
   falls back to an older version because a cipher or group failed at the chosen one.
2. TLS 1.2 and older (RFC 5246 section 7.4.1): the first suite in preference order that the
   client offers, that is defined at the chosen version, for which a configured certificate fits
   the suite's authentication and the client's signature_algorithms, and (ECDHE) for which a
   named group is shared. A suite whose authentication type has no configured certificate at all
   is dropped, as OpenSSL does, so it counts towards no_shared_cipher; no_cert_for_sigalgs means
   a certificate of that type exists but none of its schemes is in the client's list.
3. TLS 1.3 (RFC 8446 section 4.1.1): a common suite; then a group the client already sent a key
   share for, else HelloRetryRequest for the most preferred group in the client's
   supported_groups, else failure; then a certificate that fits signature_algorithms.

ALPN is advisory: no overlap leaves `alpn` empty and does not fail the handshake.
"""

from __future__ import annotations

from dataclasses import dataclass

from tlssunset import registry
from tlssunset.config import ServerConfig
from tlssunset.registry import TLS10, TLS11, TLS12, TLS13, Suite
from tlssunset.wire import ClientHello

NO_SHARED_VERSION = "no_shared_version"
NO_SHARED_CIPHER = "no_shared_cipher"
NO_SHARED_GROUP = "no_shared_group"
NO_CERT_FOR_SIGALGS = "no_cert_for_sigalgs"


@dataclass(frozen=True)
class Result:
    ok: bool
    version: int | None = None
    suite: str | None = None
    group: str | None = None
    certificate: str | None = None
    hrr: bool = False
    alpn: str | None = None
    alert: str | None = None
    reason: str | None = None

    def describe(self) -> str:
        if not self.ok:
            return f"FAIL {self.reason}"
        return "ok (HRR)" if self.hrr else "ok"


def _fail(alert: str, reason: str) -> Result:
    return Result(ok=False, alert=alert, reason=reason)


def _client_versions(hello: ClientHello) -> set[int]:
    offered = hello.supported_versions()
    if offered is not None:
        return {v for v in offered if not registry.is_grease(v)}
    return {v for v in (TLS10, TLS11, TLS12) if v <= hello.legacy_version}


def _order(server_order: list[int], client_order: list[int], config: ServerConfig) -> list[int]:
    """Candidates both sides know, in the order the preference mode dictates."""
    primary, other = (
        (server_order, client_order)
        if config.preference == "server"
        else (client_order, server_order)
    )
    allowed = set(other)
    seen: set[int] = set()
    ordered = []
    for item in primary:
        if item in allowed and item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def _alpn(hello: ClientHello, config: ServerConfig) -> str | None:
    client = hello.alpn()
    if not client or not config.alpn:
        return None
    primary, other = (
        (config.alpn, client) if config.preference == "server" else (client, config.alpn)
    )
    return next((p for p in primary if p in other), None)


def _cert_kind(cert: str) -> str:
    return "RSA" if cert == "rsa-2048" else "ECDSA"


def _scheme_fits(kind: str, sigalgs: tuple[int, ...], version: int) -> bool:
    schemes = set(sigalgs)
    if kind == "RSA":
        allowed = registry.RSA_PSS if version == TLS13 else registry.RSA_PKCS1 | registry.RSA_PSS
    elif version == TLS13:
        allowed = frozenset({0x0403})  # a P-256 key signs with ecdsa_secp256r1_sha256 only
    else:
        allowed = registry.ECDSA_ANY
    return bool(schemes & allowed)


def _pick_cert(
    config: ServerConfig, auth: str, sigalgs: tuple[int, ...] | None, version: int, signs: bool
) -> str | None:
    """First configured certificate that matches `auth` and, when it signs, the client's schemes.

    A missing signature_algorithms extension means no restriction (RFC 5246 section 7.4.1.4.1
    defaults to SHA-1 with the certificate's own algorithm).
    """
    for cert in config.certificates:
        kind = _cert_kind(cert)
        if auth != "any" and kind != auth:
            continue
        if not signs or sigalgs is None or _scheme_fits(kind, sigalgs, version):
            return cert
    return None


def _shared_group(client_groups: tuple[int, ...] | None, config: ServerConfig) -> int | None:
    if client_groups is None:  # no supported_groups extension: any group the server has
        return config.groups[0] if config.groups else None
    order = _order(list(config.groups), list(client_groups), config)
    return order[0] if order else None


def _negotiate_12(
    hello: ClientHello, config: ServerConfig, version: int, alpn: str | None
) -> Result:
    kinds = {_cert_kind(cert) for cert in config.certificates}
    candidates = [
        registry.SUITES[code]
        for code in _order(list(config.tls12), list(hello.cipher_suites), config)
        if registry.SUITES[code].min_version <= version <= registry.SUITES[code].max_version
        and registry.SUITES[code].auth in kinds  # OpenSSL drops a suite no certificate can serve
    ]
    if not candidates:
        return _fail("handshake_failure", NO_SHARED_CIPHER)
    sigalgs = hello.signature_algorithms()
    first_reason = ""
    for suite in candidates:
        cert = _pick_cert(config, suite.auth, sigalgs, version, signs=suite.kx != "RSA")
        if cert is None:
            first_reason = first_reason or NO_CERT_FOR_SIGALGS
            continue
        group = None
        if suite.kx == "ECDHE":
            group = _shared_group(hello.supported_groups(), config)
            if group is None:
                first_reason = first_reason or NO_SHARED_GROUP
                continue
        return Result(
            ok=True,
            version=version,
            suite=suite.name,
            group=registry.group_name(group) if group is not None else None,
            certificate=cert,
            alpn=alpn,
        )
    return _fail("handshake_failure", first_reason)


def _negotiate_13(hello: ClientHello, config: ServerConfig, alpn: str | None) -> Result:
    offered = [
        c for c in hello.cipher_suites if c in registry.SUITES and registry.SUITES[c].is_tls13
    ]
    common = _order(list(config.tls13), offered, config)
    if not common:
        return _fail("handshake_failure", NO_SHARED_CIPHER)
    suite: Suite = registry.SUITES[common[0]]
    shares = [g for g, _ in hello.key_shares() or () if not registry.is_grease(g)]
    direct = _order(list(config.groups), shares, config)
    hrr = False
    if direct:
        group = direct[0]
    else:
        listed = [g for g in hello.supported_groups() or () if not registry.is_grease(g)]
        retry = _order(list(config.groups), listed, config)
        if not retry:
            return _fail("handshake_failure", NO_SHARED_GROUP)
        group, hrr = retry[0], True
    cert = _pick_cert(config, "any", hello.signature_algorithms(), TLS13, signs=True)
    if cert is None:
        return _fail("handshake_failure", NO_CERT_FOR_SIGALGS)
    return Result(
        ok=True,
        version=TLS13,
        suite=suite.name,
        group=registry.group_name(group),
        certificate=cert,
        hrr=hrr,
        alpn=alpn,
    )


def negotiate(hello: ClientHello, config: ServerConfig) -> Result:
    common = [v for v in _client_versions(hello) if config.min_version <= v <= config.max_version]
    if not common:
        return _fail("protocol_version", NO_SHARED_VERSION)
    version = max(common)
    alpn = _alpn(hello, config)
    if version == TLS13:
        return _negotiate_13(hello, config, alpn)
    return _negotiate_12(hello, config, version, alpn)
