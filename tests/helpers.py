"""Hand-built ClientHellos and server profiles shared by the tests."""

from __future__ import annotations

import re

from tlssunset import wire
from tlssunset.config import ServerConfig, loads
from tlssunset.wire import ClientHello

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def squash(text: str) -> str:
    """Strip ANSI codes and collapse whitespace so CLI assertions survive any terminal width."""
    return " ".join(ANSI.sub("", text).split())


def make_hello(
    suites: list[int],
    *,
    version: int = 0x0303,
    groups: list[int] | None = None,
    sigalgs: list[int] | None = None,
    versions: list[int] | None = None,
    shares: list[int] | None = None,
    alpn: list[str] | None = None,
    bare: bool = False,
) -> ClientHello:
    exts = [wire.server_name_ext("host.test")]
    if groups is not None:
        exts.append(wire.supported_groups_ext(groups))
        exts.append(wire.ec_point_formats_ext([0]))
    if sigalgs is not None:
        exts.append(wire.signature_algorithms_ext(sigalgs))
    if alpn is not None:
        exts.append(wire.alpn_ext(alpn))
    if versions is not None:
        exts.append(wire.supported_versions_ext(versions))
    if shares is not None:
        exts.append(wire.key_share_ext([(g, bytes(32)) for g in shares]))
    return ClientHello(
        legacy_version=version,
        random=bytes(range(32)),
        session_id=b"",
        cipher_suites=tuple(suites),
        compression=(0,),
        extensions=tuple(exts),
        record_version=None if bare else 0x0301,
    )


def make_config(**overrides) -> ServerConfig:
    """A TLS 1.2 + 1.3 server with ECDHE-RSA/ECDSA GCM suites, built from TOML."""
    text = """
min_version = "1.2"
max_version = "1.3"
groups = ["x25519", "secp256r1"]
certificates = ["rsa-2048", "ecdsa-p256"]
[ciphers]
tls13 = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"]
tls12 = [
  "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
  "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
  "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
]
"""
    cfg = loads(text, "test")
    from dataclasses import replace

    return replace(cfg, **overrides)
