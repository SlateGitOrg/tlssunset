"""Seeded generator for a week of aggregated ClientHello logs.

`generate(seed)` builds 14 client profiles with realistic ClientHellos and emits one row per
profile, day and six-hour window (14 x 7 x 4 = 392 rows, about 20,000 handshakes). Every row gets
a fresh random, session id and, for GREASE clients, fresh GREASE values, so rows of one profile
differ on the wire but share one JA3.

Ground truth for `configs/proposed.toml` is declared in `PROPOSED_FAILURES`; the share of each
profile is computed from the generated counts, independently of the simulator.
"""

from __future__ import annotations

import base64
import datetime
import json
import random
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from tlssunset import wire
from tlssunset.wire import ClientHello, Extension

DAYS = 7
START_DATE = datetime.date(2026, 3, 2)
WINDOWS = ("00-06", "06-12", "12-18", "18-24")
WINDOW_SHARE = (0.15, 0.35, 0.35, 0.15)

PROPOSED_FAILURES = {
    "pos-terminal": "no_shared_version",
    "windows7": "no_shared_version",
    "java7": "no_shared_version",
    "pin-pad": "no_shared_cipher",
    "iot-secp384": "no_shared_group",
}
HRR_SEGMENT = "hrr-client"

X25519, P256, P384, P521, FFDHE2048, FFDHE3072 = 29, 23, 24, 25, 256, 257
RSA_SIGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
KEY_SIZES = {X25519: 32, P256: 65, P384: 97, 30: 56}
GREASE_VALUES = [(i << 4 | 0xA) * 0x0101 for i in range(16)]

Ext = Extension


def _key_share(rng: random.Random, group: int) -> tuple[int, bytes]:
    size = KEY_SIZES[group]
    key = rng.randbytes(size)
    return group, (b"\x04" + key[1:] if group in (P256, P384) else key)


def _empty(ext_type: int) -> Extension:
    return Ext(ext_type, b"")


def _hello(
    rng: random.Random,
    suites: list[int],
    exts: list[Extension] | None,
    *,
    version: int = 0x0303,
    record: int = 0x0301,
    session: int = 32,
) -> ClientHello:
    return ClientHello(
        legacy_version=version,
        random=rng.randbytes(32),
        session_id=rng.randbytes(session),
        cipher_suites=tuple(suites),
        compression=(0,),
        extensions=tuple(exts) if exts is not None else None,
        record_version=record,
    )


def _chrome(rng: random.Random) -> ClientHello:
    g = rng.sample(GREASE_VALUES, 4)
    suites = [g[0], 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8]
    suites += [0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
    exts = [
        Ext(g[1], b"\x00"),
        wire.server_name_ext("pay.example.test"),
        _empty(23),
        Ext(0xFF01, b"\x00"),
        wire.supported_groups_ext([g[2], X25519, P256, P384]),
        wire.ec_point_formats_ext([0]),
        _empty(35),
        wire.alpn_ext(["h2", "http/1.1"]),
        Ext(5, bytes.fromhex("010000000000")),
        wire.signature_algorithms_ext(RSA_SIGS),
        _empty(18),
        wire.key_share_ext([(g[2], b"\x00"), _key_share(rng, X25519)]),
        wire.psk_modes_ext([1]),
        wire.supported_versions_ext([g[3], 0x0304, 0x0303]),
        Ext(g[3], b"\x00"),
    ]
    return _hello(rng, suites, exts)


def _firefox(rng: random.Random) -> ClientHello:
    suites = [0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030]
    suites += [0xC00A, 0xC009, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
    exts = [
        wire.server_name_ext("pay.example.test"),
        _empty(23),
        Ext(0xFF01, b"\x00"),
        wire.supported_groups_ext([X25519, P256, P384, P521, FFDHE2048, FFDHE3072]),
        wire.ec_point_formats_ext([0]),
        _empty(35),
        wire.alpn_ext(["h2", "http/1.1"]),
        Ext(5, bytes.fromhex("010000000000")),
        wire.key_share_ext([_key_share(rng, X25519), _key_share(rng, P256)]),
        wire.supported_versions_ext([0x0304, 0x0303]),
        wire.signature_algorithms_ext(
            [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201]
        ),
        wire.psk_modes_ext([1]),
    ]
    return _hello(rng, suites, exts)


def _mobile(rng: random.Random) -> ClientHello:
    suites = [0x1301, 0x1302, 0x1303, 0xC02C, 0xC02B, 0xCCA9, 0xC030, 0xC02F, 0xCCA8]
    suites += [0xC024, 0xC023, 0xC00A, 0xC009, 0xC028, 0xC027, 0xC014, 0xC013]
    suites += [0x009D, 0x009C, 0x003D, 0x003C, 0x0035, 0x002F]
    exts = [
        wire.server_name_ext("pay.example.test"),
        Ext(5, bytes.fromhex("010000000000")),
        wire.supported_groups_ext([X25519, P256, P384, P521]),
        wire.ec_point_formats_ext([0]),
        wire.signature_algorithms_ext(RSA_SIGS + [0x0201, 0x0203]),
        wire.alpn_ext(["h2", "http/1.1"]),
        _empty(18),
        _empty(23),
        wire.supported_versions_ext([0x0304, 0x0303, 0x0302, 0x0301]),
        wire.psk_modes_ext([1]),
        wire.key_share_ext([_key_share(rng, X25519)]),
        Ext(0xFF01, b"\x00"),
    ]
    return _hello(rng, suites, exts)


def _python(rng: random.Random) -> ClientHello:
    suites = [0x1302, 0x1303, 0x1301, 0xC02C, 0xC030, 0x009F, 0xCCA9, 0xCCA8, 0xC02B, 0xC02F]
    suites += [0x009E, 0xC024, 0xC028, 0x006B, 0xC023, 0xC027, 0x0067, 0xC00A, 0xC014, 0x0039]
    suites += [0xC009, 0xC013, 0x0033, 0x009D, 0x009C, 0x003D, 0x003C, 0x0035, 0x002F, 0x00FF]
    exts = [
        wire.server_name_ext("pay.example.test"),
        wire.ec_point_formats_ext([0, 1, 2]),
        wire.supported_groups_ext([X25519, P256, 30, P521, P384, FFDHE2048, FFDHE3072]),
        _empty(35),
        _empty(22),
        _empty(23),
        wire.signature_algorithms_ext(
            [0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601]
        ),
        wire.supported_versions_ext([0x0304, 0x0303]),
        wire.psk_modes_ext([1]),
        wire.key_share_ext([_key_share(rng, X25519)]),
    ]
    return _hello(rng, suites, exts)


def _curl(rng: random.Random) -> ClientHello:
    suites = [0x1302, 0x1303, 0x1301, 0xC02C, 0xC030, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8]
    suites += [0xC024, 0xC028, 0xC023, 0xC027, 0x009D, 0x009C, 0x003D, 0x003C, 0x00FF]
    exts = [
        wire.server_name_ext("pay.example.test"),
        wire.ec_point_formats_ext([0, 1, 2]),
        wire.supported_groups_ext([X25519, P256, 30, P521, P384]),
        _empty(35),
        wire.alpn_ext(["h2", "http/1.1"]),
        _empty(22),
        _empty(23),
        wire.signature_algorithms_ext([0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0401, 0x0501]),
        wire.supported_versions_ext([0x0304, 0x0303]),
        wire.psk_modes_ext([1]),
        wire.key_share_ext([_key_share(rng, X25519)]),
    ]
    return _hello(rng, suites, exts)


def _go(rng: random.Random) -> ClientHello:
    suites = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014]
    suites += [0x009C, 0x009D, 0x002F, 0x0035, 0xC012, 0x000A, 0x1301, 0x1302, 0x1303]
    exts = [
        wire.server_name_ext("pay.example.test"),
        Ext(5, bytes.fromhex("010000000000")),
        wire.supported_groups_ext([X25519, P256, P384, P521]),
        wire.ec_point_formats_ext([0]),
        wire.signature_algorithms_ext([0x0804, 0x0403, 0x0805, 0x0503, 0x0806, 0x0401, 0x0201]),
        _empty(18),
        _empty(23),
        wire.supported_versions_ext([0x0304, 0x0303]),
        wire.psk_modes_ext([1]),
        wire.key_share_ext([_key_share(rng, X25519)]),
        Ext(0xFF01, b"\x00"),
    ]
    return _hello(rng, suites, exts)


def _java7(rng: random.Random) -> ClientHello:
    suites = [0xC009, 0xC013, 0x002F, 0xC00A, 0xC014, 0x0035, 0x0033, 0x0039, 0x0005, 0x000A]
    exts = [
        wire.server_name_ext("pay.example.test"),
        wire.supported_groups_ext([P256, P384, P521]),
        wire.ec_point_formats_ext([0]),
    ]
    return _hello(rng, suites, exts, version=0x0301, session=0)


def _windows7(rng: random.Random) -> ClientHello:
    suites = [0xC00A, 0xC009, 0xC014, 0xC013, 0x0035, 0x002F, 0x0005, 0x000A]
    exts = [
        wire.server_name_ext("pay.example.test"),
        Ext(5, bytes.fromhex("010000000000")),
        wire.supported_groups_ext([P256, P384]),
        wire.ec_point_formats_ext([0]),
        Ext(0xFF01, b"\x00"),
        _empty(35),
    ]
    return _hello(rng, suites, exts, version=0x0302, session=0)


def _pos_terminal(rng: random.Random) -> ClientHello:
    return _hello(rng, [0x000A, 0x002F], None, version=0x0301, session=0)


def _pin_pad(rng: random.Random) -> ClientHello:
    exts = [
        wire.supported_groups_ext([P256]),
        wire.ec_point_formats_ext([0]),
        wire.signature_algorithms_ext([0x0403]),
    ]
    return _hello(rng, [0xC0AE], exts, record=0x0303, session=0)


def _iot(rng: random.Random) -> ClientHello:
    exts = [
        wire.supported_groups_ext([P384]),
        wire.ec_point_formats_ext([0]),
        wire.signature_algorithms_ext([0x0403, 0x0503, 0x0401]),
    ]
    return _hello(rng, [0xC02B, 0xC02F], exts, record=0x0303, session=0)


def _hrr_client(rng: random.Random) -> ClientHello:
    exts = [
        wire.server_name_ext("pay.example.test"),
        wire.supported_groups_ext([P384, P256]),
        wire.signature_algorithms_ext([0x0403, 0x0804]),
        wire.alpn_ext(["h2"]),
        wire.supported_versions_ext([0x0304, 0x0303]),
        wire.psk_modes_ext([1]),
        wire.key_share_ext([_key_share(rng, P384)]),
    ]
    return _hello(rng, [0x1301, 0x1302], exts)


def _probe(rng: random.Random) -> ClientHello:
    exts = [
        wire.server_name_ext("pay.example.test"),
        wire.supported_groups_ext([P256, P384]),
        wire.ec_point_formats_ext([0]),
        wire.signature_algorithms_ext([0x0401, 0x0501, 0x0601, 0x0201]),
    ]
    return _hello(rng, [0xC02F, 0xC030, 0x009C], exts, record=0x0303)


def _partner_sdk(rng: random.Random) -> ClientHello:
    suites = [0xC030, 0xC02F, 0x009F, 0x009E, 0xC028, 0xC027, 0x009D, 0x009C, 0x003D, 0x003C]
    exts = [
        wire.server_name_ext("pay.example.test"),
        wire.supported_groups_ext([X25519, P256]),
        wire.ec_point_formats_ext([0]),
        wire.signature_algorithms_ext([0x0804, 0x0401, 0x0501]),
        _empty(23),
    ]
    return _hello(rng, suites, exts)


@dataclass(frozen=True)
class Profile:
    segment: str
    daily: int  # mean handshakes per day
    build: Callable[[random.Random], ClientHello]


PROFILES = (
    Profile("browser-chrome", 700, _chrome),
    Profile("browser-firefox", 180, _firefox),
    Profile("mobile-os", 800, _mobile),
    Profile("python-openssl3", 150, _python),
    Profile("curl", 90, _curl),
    Profile("go-client", 110, _go),
    Profile("java7", 120, _java7),
    Profile("windows7", 60, _windows7),
    Profile("pos-terminal", 160, _pos_terminal),
    Profile("pin-pad", 45, _pin_pad),
    Profile("iot-secp384", 70, _iot),
    Profile(HRR_SEGMENT, 40, _hrr_client),
    Profile("monitoring-probe", 150, _probe),
    Profile("partner-sdk", 225, _partner_sdk),
)


@dataclass(frozen=True)
class Dataset:
    rows: tuple[dict, ...]
    segment_counts: dict[str, int]

    @property
    def total(self) -> int:
        return sum(self.segment_counts.values())

    def share(self, segment: str) -> float:
        return self.segment_counts[segment] / self.total

    def failing_share(self) -> float:
        return sum(self.share(s) for s in PROPOSED_FAILURES)


def generate(seed: int = 2026) -> Dataset:
    rows: list[dict] = []
    totals = {p.segment: 0 for p in PROFILES}
    for day in range(DAYS):
        date = (START_DATE + datetime.timedelta(days=day)).isoformat()
        for window, window_share in zip(WINDOWS, WINDOW_SHARE, strict=True):
            for profile in PROFILES:
                rng = random.Random(f"{seed}:{profile.segment}:{date}:{window}")
                count = max(1, round(profile.daily * window_share * (1 + rng.gauss(0, 0.08))))
                hello = profile.build(rng)
                totals[profile.segment] += count
                rows.append(
                    {
                        "hello": base64.b64encode(wire.encode(hello)).decode("ascii"),
                        "count": count,
                        "segment": profile.segment,
                        "day": date,
                        "window": window,
                    }
                )
    return Dataset(tuple(rows), totals)


def write_jsonl(dataset: Dataset, path: str | Path) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for row in dataset.rows:
            handle.write(json.dumps(row, separators=(",", ":")) + "\n")


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Write the synthetic handshake log.")
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--out", default="examples/handshakes.jsonl")
    args = parser.parse_args()
    dataset = generate(args.seed)
    write_jsonl(dataset, args.out)
    print(f"wrote {len(dataset.rows)} rows, {dataset.total} handshakes to {args.out}")


if __name__ == "__main__":
    main()
