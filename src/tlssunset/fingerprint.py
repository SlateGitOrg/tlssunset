"""JA3 client fingerprints (GREASE values removed)."""

from __future__ import annotations

import hashlib

from tlssunset.registry import is_grease
from tlssunset.wire import ClientHello


def _join(values) -> str:
    return "-".join(str(v) for v in values if not is_grease(v))


def ja3_string(hello: ClientHello) -> str:
    """`version,ciphers,extensions,groups,point_formats`, all decimal, in wire order."""
    fields = [
        str(hello.legacy_version),
        _join(hello.cipher_suites),
        _join(hello.extension_types),
        _join(hello.supported_groups() or ()),
        _join(hello.ec_point_formats() or ()),
    ]
    return ",".join(fields)


def ja3_hash(hello: ClientHello) -> str:
    # MD5 is the JA3 definition; it is a label here, not a security control.
    return hashlib.md5(ja3_string(hello).encode("ascii"), usedforsecurity=False).hexdigest()
