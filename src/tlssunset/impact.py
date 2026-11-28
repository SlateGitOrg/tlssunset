"""Replay a handshake log against a current and a proposed config.

Log format, one JSON object per line: `hello` (base64 ClientHello, required), `count`
(handshakes, required), `segment` (optional label). Other keys are ignored.

Clients are grouped into cohorts by JA3 hash plus a digest of the extension contents that decide
negotiation but that JA3 leaves out: supported_versions, signature_algorithms, the groups of the
key_share (not the key bytes) and ALPN, with GREASE values removed. Hellos in one cohort therefore
differ only in random bytes, session ids, GREASE and extensions negotiation ignores, so negotiating
the first hello seen for the cohort is exact for all of them. Cohorts that share a JA3 keep it and
differ in `variant`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path

from tlssunset import registry
from tlssunset.config import ServerConfig
from tlssunset.fingerprint import ja3_hash
from tlssunset.negotiate import Result, negotiate
from tlssunset.wire import ClientHello, ClientHelloError, parse


class LogError(ValueError):
    """The handshake log is malformed."""


@dataclass(frozen=True)
class LogRow:
    hello: ClientHello
    count: int
    segment: str | None


@dataclass(frozen=True)
class Cohort:
    ja3: str
    name: str
    handshakes: int
    hello: ClientHello
    variant: str = ""


@dataclass(frozen=True)
class Restore:
    kind: str  # version, suite, group or certificate
    description: str


@dataclass(frozen=True)
class CohortImpact:
    cohort: Cohort
    share: float
    current: Result
    proposed: Result
    restore: Restore | None
    newly_failing: bool


@dataclass(frozen=True)
class Report:
    total: int
    cohorts: tuple[CohortImpact, ...]

    @property
    def newly_failing_share(self) -> float:
        return sum(c.share for c in self.cohorts if c.newly_failing)


def parse_log(lines: Iterable[str]) -> list[LogRow]:
    rows = []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            raw = base64.b64decode(obj["hello"], validate=True)
            count = obj["count"]
            segment = obj.get("segment")
            hello = parse(raw)
        except (json.JSONDecodeError, KeyError, TypeError, binascii.Error) as exc:
            raise LogError(f"line {number}: invalid row ({exc})") from exc
        except ClientHelloError as exc:
            raise LogError(f"line {number}: bad ClientHello ({exc})") from exc
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise LogError(f"line {number}: count must be a non-negative integer")
        if segment is not None and not isinstance(segment, str):
            raise LogError(f"line {number}: segment must be a string")
        rows.append(LogRow(hello, count, segment))
    return rows


def load_log(path: str | Path) -> list[LogRow]:
    try:
        with open(path, encoding="utf-8") as handle:
            return parse_log(handle)
    except OSError as exc:
        raise LogError(f"cannot read {path}: {exc.strerror}") from exc


def _negotiation_variant(hello: ClientHello) -> str:
    """Digest of the extension contents JA3 omits but negotiation reads, GREASE removed."""

    def plain(values):
        return None if values is None else tuple(v for v in values if not registry.is_grease(v))

    shares = hello.key_shares()
    parts = (
        plain(hello.supported_versions()),
        plain(hello.signature_algorithms()),
        plain(None if shares is None else [g for g, _ in shares]),
        hello.alpn(),
    )
    return hashlib.sha256(repr(parts).encode()).hexdigest()[:8]


def build_cohorts(rows: Iterable[LogRow]) -> list[Cohort]:
    """Group rows by JA3 and negotiation variant. The name is the most frequent segment label,
    else `ja3:<prefix>`; names shared by several variants get a `[variant]` suffix."""
    groups: dict[tuple[str, str], dict] = {}
    for row in rows:
        key = (ja3_hash(row.hello), _negotiation_variant(row.hello))
        group = groups.setdefault(key, {"hello": row.hello, "count": 0, "segments": Counter()})
        group["count"] += row.count
        if row.segment:
            group["segments"][row.segment] += row.count
    names = {}
    for (ja3, variant), group in groups.items():
        segments = group["segments"]
        names[(ja3, variant)] = (
            min(segments, key=lambda s: (-segments[s], s)) if segments else f"ja3:{ja3[:8]}"
        )
    taken = Counter(names.values())
    cohorts = []
    for (ja3, variant), group in groups.items():
        name = names[(ja3, variant)]
        if taken[name] > 1:
            name = f"{name} [{variant}]"
        cohorts.append(Cohort(ja3, name, group["count"], group["hello"], variant))
    return sorted(cohorts, key=lambda c: (-c.handshakes, c.ja3, c.variant))


def _with_version(config: ServerConfig, version: int) -> ServerConfig:
    return replace(
        config,
        min_version=min(config.min_version, version),
        max_version=max(config.max_version, version),
    )


def suggest_restore(hello: ClientHello, config: ServerConfig) -> Restore | None:
    """The first single addition, in the order version, suite, group, certificate, after which
    this client negotiates successfully. Candidates are taken in the client's own order, so the
    result is deterministic. None when no single addition is enough."""
    offered = hello.supported_versions()
    if offered is not None:
        versions = sorted({v for v in offered if v in registry.VERSION_NAMES}, reverse=True)
    else:
        versions = [v for v in (registry.TLS12, registry.TLS11, registry.TLS10)
                    if v <= hello.legacy_version]  # fmt: skip
    for version in versions:
        if config.min_version <= version <= config.max_version:
            continue
        if negotiate(hello, _with_version(config, version)).ok:
            return Restore("version", f"add {registry.version_name(version)}")
    for code in hello.cipher_suites:
        suite = registry.SUITES.get(code)
        if suite is None:
            continue
        current = config.tls13 if suite.is_tls13 else config.tls12
        if code in current:
            continue
        field = "tls13" if suite.is_tls13 else "tls12"
        if negotiate(hello, replace(config, **{field: (*current, code)})).ok:
            return Restore("suite", f"add {suite.name}")
    for code in hello.supported_groups() or ():
        if code not in registry.GROUPS or code in config.groups:
            continue
        if negotiate(hello, replace(config, groups=(*config.groups, code))).ok:
            return Restore("group", f"add group {registry.group_name(code)}")
    for cert in registry.CERTIFICATES:
        if (
            cert not in config.certificates
            and negotiate(hello, replace(config, certificates=(*config.certificates, cert))).ok
        ):
            return Restore("certificate", f"add certificate {cert}")
    return None


def simulate(rows: Iterable[LogRow], config: ServerConfig) -> list[tuple[Cohort, float, Result]]:
    cohorts = build_cohorts(rows)
    total = sum(c.handshakes for c in cohorts)
    return [
        (c, c.handshakes / total if total else 0.0, negotiate(c.hello, config)) for c in cohorts
    ]


def compare(rows: Iterable[LogRow], current: ServerConfig, proposed: ServerConfig) -> Report:
    cohorts = build_cohorts(rows)
    total = sum(c.handshakes for c in cohorts)
    impacts = []
    for cohort in cohorts:
        before = negotiate(cohort.hello, current)
        after = negotiate(cohort.hello, proposed)
        newly = before.ok and not after.ok
        impacts.append(
            CohortImpact(
                cohort=cohort,
                share=cohort.handshakes / total if total else 0.0,
                current=before,
                proposed=after,
                restore=suggest_restore(cohort.hello, proposed) if newly else None,
                newly_failing=newly,
            )
        )
    return Report(total=total, cohorts=tuple(impacts))
