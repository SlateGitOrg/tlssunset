"""TLS record and ClientHello parser and encoder.

`parse` accepts either a record-wrapped handshake (content type 0x16) or a bare handshake
message. Every malformed input raises `ClientHelloError`; no other exception escapes.
`encode(parse(data)) == data` holds byte for byte because unknown extensions keep their raw
bytes and the presence of the extensions block is recorded.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from tlssunset.registry import is_grease

RECORD_HANDSHAKE = 0x16
HANDSHAKE_CLIENT_HELLO = 0x01
MAX_RECORD_LENGTH = 1 << 14

EXT_SERVER_NAME = 0
EXT_SUPPORTED_GROUPS = 10
EXT_EC_POINT_FORMATS = 11
EXT_SIGNATURE_ALGORITHMS = 13
EXT_ALPN = 16
EXT_SUPPORTED_VERSIONS = 43
EXT_PSK_KEY_EXCHANGE_MODES = 45
EXT_KEY_SHARE = 51

EXTENSION_NAMES = {
    0: "server_name",
    5: "status_request",
    10: "supported_groups",
    11: "ec_point_formats",
    13: "signature_algorithms",
    16: "alpn",
    18: "signed_certificate_timestamp",
    21: "padding",
    22: "encrypt_then_mac",
    23: "extended_master_secret",
    35: "session_ticket",
    43: "supported_versions",
    45: "psk_key_exchange_modes",
    51: "key_share",
    0xFF01: "renegotiation_info",
}


class ClientHelloError(ValueError):
    """The bytes are not a well-formed ClientHello."""


class _Reader:
    def __init__(self, data: bytes, what: str) -> None:
        self.data = data
        self.pos = 0
        self.what = what

    def take(self, n: int) -> bytes:
        end = self.pos + n
        if n < 0 or end > len(self.data):
            raise ClientHelloError(
                f"{self.what}: need {n} bytes at offset {self.pos}, "
                f"only {len(self.data) - self.pos} left"
            )
        chunk = self.data[self.pos : end]
        self.pos = end
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")

    def vec8(self) -> bytes:
        return self.take(self.u8())

    def vec16(self) -> bytes:
        return self.take(self.u16())

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def done(self) -> None:
        if self.remaining():
            raise ClientHelloError(f"{self.what}: {self.remaining()} unexpected trailing bytes")


@dataclass(frozen=True)
class Extension:
    type: int
    data: bytes


def _u16s(data: bytes, what: str) -> tuple[int, ...]:
    if len(data) % 2:
        raise ClientHelloError(f"{what}: odd length {len(data)}")
    return struct.unpack(f">{len(data) // 2}H", data)


def _decode_vec16_of_u16(data: bytes, what: str) -> tuple[int, ...]:
    r = _Reader(data, what)
    values = _u16s(r.vec16(), what)
    r.done()
    return values


def _decode_server_name(data: bytes) -> str | None:
    r = _Reader(data, "server_name")
    inner = _Reader(r.vec16(), "server_name list")
    r.done()
    host = None
    while inner.remaining():
        name_type = inner.u8()
        raw = inner.vec16()
        if name_type == 0 and host is None:
            try:
                host = raw.decode("ascii")
            except UnicodeDecodeError as exc:
                raise ClientHelloError("server_name: host name is not ASCII") from exc
    return host


def _decode_key_share(data: bytes) -> tuple[tuple[int, bytes], ...]:
    r = _Reader(data, "key_share")
    inner = _Reader(r.vec16(), "key_share entries")
    r.done()
    shares = []
    while inner.remaining():
        group = inner.u16()
        shares.append((group, inner.vec16()))
    return tuple(shares)


def _decode_alpn(data: bytes) -> tuple[str, ...]:
    r = _Reader(data, "alpn")
    inner = _Reader(r.vec16(), "alpn list")
    r.done()
    names = []
    while inner.remaining():
        raw = inner.vec8()
        if not raw:
            raise ClientHelloError("alpn: empty protocol name")
        names.append(raw.decode("latin-1"))
    return tuple(names)


def _decode_u8_vec(data: bytes, what: str) -> tuple[int, ...]:
    r = _Reader(data, what)
    values = tuple(r.vec8())
    r.done()
    return values


def _decode_supported_versions(data: bytes) -> tuple[int, ...]:
    r = _Reader(data, "supported_versions")
    values = _u16s(r.vec8(), "supported_versions")
    r.done()
    return values


@dataclass(frozen=True)
class ClientHello:
    legacy_version: int
    random: bytes
    session_id: bytes
    cipher_suites: tuple[int, ...]
    compression: tuple[int, ...]
    # None: the hello has no extensions block at all (SSL 3 / early TLS clients).
    extensions: tuple[Extension, ...] | None
    # None: parsed from a bare handshake message with no record header.
    record_version: int | None = 0x0301

    def extension(self, ext_type: int) -> Extension | None:
        for ext in self.extensions or ():
            if ext.type == ext_type:
                return ext
        return None

    @property
    def extension_types(self) -> tuple[int, ...]:
        return tuple(e.type for e in self.extensions or ())

    def server_name(self) -> str | None:
        ext = self.extension(EXT_SERVER_NAME)
        return _decode_server_name(ext.data) if ext else None

    def supported_groups(self) -> tuple[int, ...] | None:
        ext = self.extension(EXT_SUPPORTED_GROUPS)
        return _decode_vec16_of_u16(ext.data, "supported_groups") if ext else None

    def ec_point_formats(self) -> tuple[int, ...] | None:
        ext = self.extension(EXT_EC_POINT_FORMATS)
        return _decode_u8_vec(ext.data, "ec_point_formats") if ext else None

    def signature_algorithms(self) -> tuple[int, ...] | None:
        ext = self.extension(EXT_SIGNATURE_ALGORITHMS)
        return _decode_vec16_of_u16(ext.data, "signature_algorithms") if ext else None

    def alpn(self) -> tuple[str, ...] | None:
        ext = self.extension(EXT_ALPN)
        return _decode_alpn(ext.data) if ext else None

    def supported_versions(self) -> tuple[int, ...] | None:
        ext = self.extension(EXT_SUPPORTED_VERSIONS)
        return _decode_supported_versions(ext.data) if ext else None

    def key_shares(self) -> tuple[tuple[int, bytes], ...] | None:
        ext = self.extension(EXT_KEY_SHARE)
        return _decode_key_share(ext.data) if ext else None

    def psk_modes(self) -> tuple[int, ...] | None:
        ext = self.extension(EXT_PSK_KEY_EXCHANGE_MODES)
        return _decode_u8_vec(ext.data, "psk_key_exchange_modes") if ext else None

    def validate(self) -> None:
        """Decode every known extension so malformed ones fail at parse time."""
        self.server_name()
        self.supported_groups()
        self.ec_point_formats()
        self.signature_algorithms()
        self.alpn()
        self.supported_versions()
        self.key_shares()
        self.psk_modes()

    @property
    def has_grease(self) -> bool:
        values = [*self.cipher_suites, *self.extension_types]
        for getter in (self.supported_groups, self.signature_algorithms, self.supported_versions):
            values.extend(getter() or ())
        values.extend(g for g, _ in self.key_shares() or ())
        return any(is_grease(v) for v in values)


def parse(data: bytes) -> ClientHello:
    """Parse a record-wrapped or bare ClientHello."""
    if not data:
        raise ClientHelloError("empty input")
    record_version: int | None = None
    if data[0] == RECORD_HANDSHAKE:
        r = _Reader(data, "record")
        r.u8()
        record_version = r.u16()
        length = r.u16()
        if length > MAX_RECORD_LENGTH:
            raise ClientHelloError(f"record: length {length} exceeds {MAX_RECORD_LENGTH}")
        handshake = r.take(length)
        if r.remaining():
            raise ClientHelloError(
                "record: data after the first record (fragmentation unsupported)"
            )
    else:
        handshake = data
    return _parse_handshake(handshake, record_version)


def _parse_handshake(handshake: bytes, record_version: int | None) -> ClientHello:
    r = _Reader(handshake, "handshake")
    msg_type = r.u8()
    if msg_type != HANDSHAKE_CLIENT_HELLO:
        raise ClientHelloError(f"handshake: type {msg_type} is not a ClientHello")
    body = _Reader(r.take(r.u24()), "client_hello")
    r.done()
    legacy_version = body.u16()
    random = body.take(32)
    session_id = body.vec8()
    if len(session_id) > 32:
        raise ClientHelloError("client_hello: session_id longer than 32 bytes")
    suites_raw = body.vec16()
    if len(suites_raw) < 2:
        raise ClientHelloError("client_hello: empty cipher_suites")
    suites = _u16s(suites_raw, "cipher_suites")
    compression = tuple(body.vec8())
    if not compression:
        raise ClientHelloError("client_hello: empty compression_methods")
    extensions: tuple[Extension, ...] | None = None
    if body.remaining():
        block = _Reader(body.vec16(), "extensions")
        body.done()
        found: list[Extension] = []
        seen: set[int] = set()
        while block.remaining():
            ext_type = block.u16()
            if ext_type in seen:
                raise ClientHelloError(f"extensions: duplicate extension {ext_type}")
            seen.add(ext_type)
            found.append(Extension(ext_type, block.vec16()))
        extensions = tuple(found)
    hello = ClientHello(
        legacy_version, random, session_id, suites, compression, extensions, record_version
    )
    hello.validate()
    return hello


def encode_handshake(hello: ClientHello) -> bytes:
    body = struct.pack(">H", hello.legacy_version) + hello.random
    body += bytes([len(hello.session_id)]) + hello.session_id
    body += struct.pack(
        f">H{len(hello.cipher_suites)}H", 2 * len(hello.cipher_suites), *hello.cipher_suites
    )
    body += bytes([len(hello.compression), *hello.compression])
    if hello.extensions is not None:
        block = b"".join(struct.pack(">HH", e.type, len(e.data)) + e.data for e in hello.extensions)
        body += struct.pack(">H", len(block)) + block
    return bytes([HANDSHAKE_CLIENT_HELLO]) + len(body).to_bytes(3, "big") + body


def encode(hello: ClientHello) -> bytes:
    handshake = encode_handshake(hello)
    if hello.record_version is None:
        return handshake
    return struct.pack(">BHH", RECORD_HANDSHAKE, hello.record_version, len(handshake)) + handshake


# Extension builders, used by the generator and by tests.


def _vec16(data: bytes) -> bytes:
    return struct.pack(">H", len(data)) + data


def _pack_u16s(values: list[int] | tuple[int, ...]) -> bytes:
    return struct.pack(f">{len(values)}H", *values)


def server_name_ext(host: str) -> Extension:
    entry = b"\x00" + _vec16(host.encode("ascii"))
    return Extension(EXT_SERVER_NAME, _vec16(entry))


def supported_groups_ext(groups: list[int]) -> Extension:
    return Extension(EXT_SUPPORTED_GROUPS, _vec16(_pack_u16s(groups)))


def ec_point_formats_ext(formats: list[int]) -> Extension:
    return Extension(EXT_EC_POINT_FORMATS, bytes([len(formats), *formats]))


def signature_algorithms_ext(schemes: list[int]) -> Extension:
    return Extension(EXT_SIGNATURE_ALGORITHMS, _vec16(_pack_u16s(schemes)))


def alpn_ext(protocols: list[str]) -> Extension:
    raw = b"".join(bytes([len(p)]) + p.encode("latin-1") for p in protocols)
    return Extension(EXT_ALPN, _vec16(raw))


def supported_versions_ext(versions: list[int]) -> Extension:
    return Extension(EXT_SUPPORTED_VERSIONS, bytes([2 * len(versions)]) + _pack_u16s(versions))


def key_share_ext(shares: list[tuple[int, bytes]]) -> Extension:
    raw = b"".join(struct.pack(">H", g) + _vec16(k) for g, k in shares)
    return Extension(EXT_KEY_SHARE, _vec16(raw))


def psk_modes_ext(modes: list[int]) -> Extension:
    return Extension(EXT_PSK_KEY_EXCHANGE_MODES, bytes([len(modes), *modes]))
