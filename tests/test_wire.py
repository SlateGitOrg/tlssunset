import base64
import random

import pytest
from helpers import make_hello

from tlssunset import synth, wire
from tlssunset.registry import is_grease
from tlssunset.wire import ClientHelloError

DATASET = synth.generate(7)
SAMPLES = {}
for _row in DATASET.rows:
    SAMPLES.setdefault(_row["segment"], base64.b64decode(_row["hello"]))


def test_round_trip_for_every_generated_hello():
    assert len(SAMPLES) == 14
    for row in DATASET.rows:
        raw = base64.b64decode(row["hello"])
        assert wire.encode(wire.parse(raw)) == raw


def test_grease_values_survive_parsing():
    hello = wire.parse(SAMPLES["browser-chrome"])
    assert hello.has_grease
    assert any(is_grease(s) for s in hello.cipher_suites)
    assert any(is_grease(g) for g in hello.supported_groups())
    assert any(is_grease(v) for v in hello.supported_versions())
    assert not wire.parse(SAMPLES["browser-firefox"]).has_grease


def test_fields_of_a_known_hello():
    hello = wire.parse(SAMPLES["browser-firefox"])
    assert hello.legacy_version == 0x0303
    assert hello.server_name() == "pay.example.test"
    assert hello.alpn() == ("h2", "http/1.1")
    assert hello.supported_versions() == (0x0304, 0x0303)
    assert [g for g, _ in hello.key_shares()] == [29, 23]
    assert hello.psk_modes() == (1,)
    assert hello.ec_point_formats() == (0,)
    assert len(hello.random) == 32


def test_hello_without_extensions_block_round_trips():
    raw = SAMPLES["pos-terminal"]
    hello = wire.parse(raw)
    assert hello.extensions is None
    assert hello.cipher_suites == (0x000A, 0x002F)
    assert wire.encode(hello) == raw


def test_bare_handshake_and_record_forms_both_parse():
    hello = make_hello([0xC02F], groups=[23])
    record = wire.encode(hello)
    bare = wire.encode_handshake(hello)
    assert record[0] == 0x16 and bare[0] == 0x01
    assert wire.parse(record).cipher_suites == wire.parse(bare).cipher_suites
    assert wire.parse(bare).record_version is None
    assert wire.encode(wire.parse(bare)) == bare


@pytest.mark.parametrize("segment", sorted(SAMPLES))
def test_every_truncation_raises_client_hello_error(segment):
    raw = SAMPLES[segment]
    for cut in range(len(raw)):
        with pytest.raises(ClientHelloError):
            wire.parse(raw[:cut])


def test_truncated_bare_handshake_raises_only_client_hello_error():
    raw = wire.encode_handshake(wire.parse(SAMPLES["browser-chrome"]))
    for cut in range(len(raw)):
        with pytest.raises(ClientHelloError):
            wire.parse(raw[:cut])


def test_500_random_mutations_parse_cleanly_or_raise_client_hello_error():
    rng = random.Random(1234)
    samples = [SAMPLES[k] for k in sorted(SAMPLES)]
    outcomes = {"ok": 0, "error": 0}
    for _ in range(500):
        data = bytearray(rng.choice(samples))
        for _ in range(rng.randint(1, 4)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            hello = wire.parse(bytes(data))
        except ClientHelloError:
            outcomes["error"] += 1
        else:
            outcomes["ok"] += 1
            assert wire.encode(hello) == bytes(data)
    assert outcomes["error"] > 50 and outcomes["ok"] > 50


@pytest.mark.parametrize(
    "mutate,message",
    [
        (lambda b: b"", "empty"),
        (lambda b: b[:3] + b"\xff\xff" + b[5:], "exceeds"),
        (lambda b: b + b"\x00", "after the first record"),
        (lambda b: b[:5] + b"\x02" + b[6:], "not a ClientHello"),
    ],
)
def test_specific_malformations_are_named(mutate, message):
    raw = wire.encode(make_hello([0xC02F], groups=[23]))
    with pytest.raises(ClientHelloError, match=message):
        wire.parse(mutate(raw))


def test_duplicate_extension_and_bad_extension_body_are_rejected():
    dup = make_hello([0xC02F])
    dup = type(dup)(
        **{**dup.__dict__, "extensions": (wire.server_name_ext("a"), wire.server_name_ext("b"))}
    )
    with pytest.raises(ClientHelloError, match="duplicate"):
        wire.parse(wire.encode(dup))
    bad = type(dup)(**{**dup.__dict__, "extensions": (wire.Extension(10, b"\x00\x03abc"),)})
    with pytest.raises(ClientHelloError):
        wire.parse(wire.encode(bad))
    non_ascii = type(dup)(
        **{**dup.__dict__, "extensions": (wire.Extension(0, b"\x00\x06\x00\x00\x03\xc3\xa9x"),)}
    )
    with pytest.raises(ClientHelloError, match="ASCII"):
        wire.parse(wire.encode(non_ascii))


def test_session_id_longer_than_32_bytes_is_rejected():
    hello = make_hello([0xC02F])
    long_id = type(hello)(**{**hello.__dict__, "session_id": bytes(33)})
    with pytest.raises(ClientHelloError, match="session_id"):
        wire.parse(wire.encode(long_id))
