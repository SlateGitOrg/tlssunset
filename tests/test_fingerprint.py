import base64
import hashlib

from tlssunset import synth, wire
from tlssunset.fingerprint import ja3_hash, ja3_string
from tlssunset.wire import ClientHello, Extension


def _hand_built() -> ClientHello:
    exts = (
        Extension(0x1A1A, b""),
        wire.server_name_ext("host.test"),
        wire.supported_groups_ext([0x2A2A, 29, 23]),
        wire.ec_point_formats_ext([0]),
        wire.signature_algorithms_ext([0x0403, 0x0804]),
    )
    return ClientHello(0x0303, bytes(32), b"", (0x0A0A, 0x1301, 0x1302, 0xC02B), (0,), exts)


def test_ja3_string_drops_grease_and_keeps_wire_order():
    assert ja3_string(_hand_built()) == "771,4865-4866-49195,0-10-11-13,29-23,0"


def test_ja3_hash_is_md5_of_the_string():
    expected = hashlib.md5(b"771,4865-4866-49195,0-10-11-13,29-23,0").hexdigest()
    assert ja3_hash(_hand_built()) == expected


def test_ja3_of_hello_without_extensions():
    hello = wire.parse(wire.encode(ClientHello(0x0301, bytes(32), b"", (10, 47), (0,), None)))
    assert ja3_string(hello) == "769,10-47,,,"


def test_grease_randomisation_does_not_change_the_fingerprint():
    hashes = set()
    for row in synth.generate(3).rows:
        if row["segment"] == "browser-chrome":
            hashes.add(ja3_hash(wire.parse(base64.b64decode(row["hello"]))))
    assert len(hashes) == 1


def test_the_fourteen_generated_profiles_have_distinct_fingerprints():
    seen = {}
    for row in synth.generate(3).rows:
        seen.setdefault(row["segment"], ja3_hash(wire.parse(base64.b64decode(row["hello"]))))
    assert len(set(seen.values())) == 14
