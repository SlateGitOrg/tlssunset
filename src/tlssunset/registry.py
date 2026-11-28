"""Code-point tables: protocol versions, cipher suites, named groups, signature schemes."""

from __future__ import annotations

from dataclasses import dataclass

TLS10, TLS11, TLS12, TLS13 = 0x0301, 0x0302, 0x0303, 0x0304

VERSION_NAMES = {TLS10: "TLS 1.0", TLS11: "TLS 1.1", TLS12: "TLS 1.2", TLS13: "TLS 1.3"}
_VERSION_BY_TEXT = {"1.0": TLS10, "1.1": TLS11, "1.2": TLS12, "1.3": TLS13}


def version_name(code: int) -> str:
    return VERSION_NAMES.get(code, f"0x{code:04x}")


def parse_version(text: str) -> int:
    """Accept '1.2' or 'TLS 1.2'."""
    key = text.strip().removeprefix("TLS").strip()
    if key not in _VERSION_BY_TEXT:
        raise ValueError(f"unknown TLS version {text!r}; expected one of 1.0, 1.1, 1.2, 1.3")
    return _VERSION_BY_TEXT[key]


def is_grease(value: int) -> bool:
    """RFC 8701 GREASE values: 0x0a0a, 0x1a1a, ... 0xfafa."""
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


@dataclass(frozen=True)
class Suite:
    code: int
    name: str
    kx: str  # TLS13, ECDHE, DHE or RSA
    auth: str  # RSA, ECDSA or any (TLS 1.3 decouples auth from the suite)
    cipher: str
    mode: str  # AEAD, CBC or STREAM
    min_version: int
    max_version: int

    @property
    def is_tls13(self) -> bool:
        return self.kx == "TLS13"

    @property
    def is_cbc(self) -> bool:
        return self.mode == "CBC"


_TLS13_SUITES = [
    (0x1301, "TLS_AES_128_GCM_SHA256", "AES_128_GCM"),
    (0x1302, "TLS_AES_256_GCM_SHA384", "AES_256_GCM"),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256", "CHACHA20_POLY1305"),
    (0x1304, "TLS_AES_128_CCM_SHA256", "AES_128_CCM"),
    (0x1305, "TLS_AES_128_CCM_8_SHA256", "AES_128_CCM_8"),
]

# Key exchange, authentication, cipher, mode and minimum version are all derived from the
# IANA name, so the table below is just code points.
_LEGACY_SUITES = [
    (0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
    (0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"),
    (0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM"),
    (0xC0AE, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"),
    (0xC0AF, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8"),
    (0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
    (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
]

_HASHES = {"SHA", "SHA256", "SHA384", "MD5"}


def _legacy_suite(code: int, name: str) -> Suite:
    kx_auth, _, rest = name.removeprefix("TLS_").partition("_WITH_")
    kx, _, auth = kx_auth.partition("_")
    auth = auth or kx  # "RSA" key exchange authenticates with the RSA certificate
    head, _, tail = rest.rpartition("_")
    hash_name = tail if tail in _HASHES else ""
    cipher = head if hash_name else rest
    if "_GCM" in cipher or "POLY1305" in cipher or "_CCM" in cipher:
        mode = "AEAD"
    elif cipher.endswith("_CBC"):
        mode = "CBC"
    else:
        mode = "STREAM"
    needs_12 = mode == "AEAD" or hash_name in {"SHA256", "SHA384"}
    return Suite(code, name, kx, auth, cipher, mode, TLS12 if needs_12 else TLS10, TLS12)


SUITES: dict[int, Suite] = {
    code: Suite(code, name, "TLS13", "any", cipher, "AEAD", TLS13, TLS13)
    for code, name, cipher in _TLS13_SUITES
}
SUITES.update({code: _legacy_suite(code, name) for code, name in _LEGACY_SUITES})
SUITES_BY_NAME: dict[str, Suite] = {s.name: s for s in SUITES.values()}


def suite_name(code: int) -> str:
    suite = SUITES.get(code)
    return suite.name if suite else f"0x{code:04x}"


GROUPS = {
    29: "x25519",
    23: "secp256r1",
    24: "secp384r1",
    25: "secp521r1",
    30: "x448",
    256: "ffdhe2048",
    257: "ffdhe3072",
}
GROUPS_BY_NAME = {name: code for code, name in GROUPS.items()}


def group_name(code: int) -> str:
    return GROUPS.get(code, f"0x{code:04x}")


SIGNATURE_SCHEMES = {
    0x0201: "rsa_pkcs1_sha1",
    0x0203: "ecdsa_sha1",
    0x0401: "rsa_pkcs1_sha256",
    0x0403: "ecdsa_secp256r1_sha256",
    0x0501: "rsa_pkcs1_sha384",
    0x0503: "ecdsa_secp384r1_sha384",
    0x0601: "rsa_pkcs1_sha512",
    0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256",
    0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512",
    0x0807: "ed25519",
}


def sigalg_name(code: int) -> str:
    return SIGNATURE_SCHEMES.get(code, f"0x{code:04x}")


RSA_PKCS1 = frozenset({0x0201, 0x0401, 0x0501, 0x0601})
RSA_PSS = frozenset({0x0804, 0x0805, 0x0806})
ECDSA_ANY = frozenset({0x0203, 0x0403, 0x0503, 0x0603})

CERTIFICATES = ("rsa-2048", "ecdsa-p256")
