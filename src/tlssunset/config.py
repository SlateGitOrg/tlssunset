"""TOML server profiles.

```toml
name = "proposed"
preference = "server"            # or "client"
min_version = "1.2"
max_version = "1.3"
groups = ["x25519", "secp256r1"] # ordered
certificates = ["rsa-2048", "ecdsa-p256"]
alpn = ["h2", "http/1.1"]

[ciphers]
tls13 = ["TLS_AES_128_GCM_SHA256"]
tls12 = ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
```

`tls12` is the single list for TLS 1.2 and older; a suite is skipped at a version it is not
defined for (for example a SHA-256 CBC suite at TLS 1.0).
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from tlssunset import registry


class ConfigError(ValueError):
    """The server profile is invalid."""


@dataclass(frozen=True)
class ServerConfig:
    name: str
    preference: str  # "server" or "client"
    min_version: int
    max_version: int
    tls13: tuple[int, ...]
    tls12: tuple[int, ...]
    groups: tuple[int, ...]
    certificates: tuple[str, ...]
    alpn: tuple[str, ...] = ()


_KNOWN_KEYS = {
    "name", "preference", "min_version", "max_version", "groups", "certificates", "alpn", "ciphers",
}  # fmt: skip


def _string_list(table: dict, key: str) -> list[str]:
    value = table.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{key} must be a list of strings")
    if len(set(value)) != len(value):
        raise ConfigError(f"{key} contains duplicates")
    return value


def _suites(names: list[str], key: str, *, tls13: bool) -> tuple[int, ...]:
    codes = []
    for name in names:
        suite = registry.SUITES_BY_NAME.get(name)
        if suite is None:
            raise ConfigError(f"ciphers.{key}: unknown cipher suite {name!r}")
        if suite.is_tls13 != tls13:
            raise ConfigError(f"ciphers.{key}: {name} does not belong in this list")
        codes.append(suite.code)
    return tuple(codes)


def from_dict(table: dict, default_name: str = "config") -> ServerConfig:
    unknown = set(table) - _KNOWN_KEYS
    if unknown:
        raise ConfigError(f"unknown keys: {', '.join(sorted(unknown))}")
    try:
        lo = registry.parse_version(str(table.get("min_version", "1.2")))
        hi = registry.parse_version(str(table.get("max_version", "1.3")))
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    if lo > hi:
        raise ConfigError("min_version is above max_version")
    preference = table.get("preference", "server")
    if preference not in ("server", "client"):
        raise ConfigError("preference must be 'server' or 'client'")
    groups = []
    for name in _string_list(table, "groups"):
        if name not in registry.GROUPS_BY_NAME:
            raise ConfigError(f"unknown group {name!r}")
        groups.append(registry.GROUPS_BY_NAME[name])
    certs = _string_list(table, "certificates")
    for cert in certs:
        if cert not in registry.CERTIFICATES:
            raise ConfigError(f"unknown certificate {cert!r}; use one of {registry.CERTIFICATES}")
    ciphers = table.get("ciphers", {})
    if not isinstance(ciphers, dict) or set(ciphers) - {"tls13", "tls12"}:
        raise ConfigError("[ciphers] accepts only tls13 and tls12")
    return ServerConfig(
        name=str(table.get("name", default_name)),
        preference=preference,
        min_version=lo,
        max_version=hi,
        tls13=_suites(_string_list(ciphers, "tls13"), "tls13", tls13=True),
        tls12=_suites(_string_list(ciphers, "tls12"), "tls12", tls13=False),
        groups=tuple(groups),
        certificates=tuple(certs),
        alpn=tuple(_string_list(table, "alpn")),
    )


def loads(text: str, name: str = "config") -> ServerConfig:
    try:
        return from_dict(tomllib.loads(text), name)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML: {exc}") from exc


def load(path: str | Path) -> ServerConfig:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror}") from exc
    try:
        return loads(text, path.stem)
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
