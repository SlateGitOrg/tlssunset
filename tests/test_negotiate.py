from dataclasses import replace

from helpers import make_config, make_hello

from tlssunset import registry
from tlssunset.negotiate import negotiate

AES128 = 0x1301
ECDHE_RSA_128 = 0xC02F
ECDHE_RSA_256 = 0xC030
ECDHE_ECDSA_128 = 0xC02B
X25519, P256, P384 = 29, 23, 24
SIGS = [0x0403, 0x0804, 0x0401]


def test_tls13_client_and_server_agree_aes128_with_x25519():
    hello = make_hello(
        [AES128, ECDHE_RSA_128],
        groups=[X25519, P256],
        sigalgs=SIGS,
        versions=[0x0304, 0x0303],
        shares=[X25519],
    )
    result = negotiate(hello, make_config())
    assert result.ok
    assert (result.version, result.suite, result.group, result.hrr) == (
        registry.TLS13,
        "TLS_AES_128_GCM_SHA256",
        "x25519",
        False,
    )


def test_hello_retry_request_when_only_the_wrong_key_share_was_sent():
    hello = make_hello(
        [AES128], groups=[X25519, P256], sigalgs=SIGS, versions=[0x0304], shares=[X25519]
    )
    server = make_config(groups=(P256,))
    result = negotiate(hello, server)
    assert result.ok and result.hrr
    assert (result.group, result.version) == ("secp256r1", registry.TLS13)


def test_hrr_picks_the_servers_most_preferred_listed_group():
    hello = make_hello(
        [AES128], groups=[P384, P256, X25519], sigalgs=SIGS, versions=[0x0304], shares=[P384]
    )
    server = make_config(groups=(P256, X25519))
    result = negotiate(hello, server)
    assert result.hrr and result.group == "secp256r1"
    assert negotiate(hello, replace(server, preference="client")).group == "secp256r1"


def test_tls13_without_a_shared_group_fails_with_handshake_failure():
    hello = make_hello([AES128], groups=[P384], sigalgs=SIGS, versions=[0x0304], shares=[P384])
    result = negotiate(hello, make_config())
    assert (result.ok, result.alert, result.reason) == (
        False,
        "handshake_failure",
        "no_shared_group",
    )


def test_tls10_only_client_against_tls12_server_fails_with_protocol_version():
    hello = make_hello([0x002F], version=0x0301, groups=[P256])
    result = negotiate(hello, make_config())
    assert (result.ok, result.alert, result.reason) == (
        False,
        "protocol_version",
        "no_shared_version",
    )


def test_legacy_version_bounds_the_offered_versions_without_supported_versions():
    hello = make_hello([ECDHE_RSA_128], version=0x0303, groups=[P256], sigalgs=SIGS)
    assert negotiate(hello, make_config()).version == registry.TLS12
    assert negotiate(hello, make_config(min_version=registry.TLS13)).reason == "no_shared_version"


def test_ecdsa_only_server_and_client_without_ecdsa_schemes():
    server = make_config(certificates=("ecdsa-p256",), tls12=(ECDHE_ECDSA_128,))
    no_ecdsa = make_hello([ECDHE_ECDSA_128], groups=[P256], sigalgs=[0x0401, 0x0804])
    result = negotiate(no_ecdsa, server)
    assert (result.alert, result.reason) == ("handshake_failure", "no_cert_for_sigalgs")
    with_ecdsa = make_hello([ECDHE_ECDSA_128], groups=[P256], sigalgs=[0x0403])
    ok = negotiate(with_ecdsa, server)
    assert (
        ok.ok
        and ok.certificate == "ecdsa-p256"
        and ok.suite.endswith("ECDSA_WITH_AES_128_GCM_SHA256")
    )


def test_missing_signature_algorithms_extension_does_not_restrict_certificates():
    hello = make_hello([ECDHE_ECDSA_128], groups=[P256])
    assert negotiate(hello, make_config(certificates=("ecdsa-p256",))).ok


def test_tls13_rsa_certificate_needs_a_pss_scheme():
    hello = make_hello(
        [AES128], groups=[X25519], sigalgs=[0x0401], versions=[0x0304], shares=[X25519]
    )
    server = make_config(certificates=("rsa-2048",))
    assert negotiate(hello, server).reason == "no_cert_for_sigalgs"
    pss = make_hello(
        [AES128], groups=[X25519], sigalgs=[0x0804], versions=[0x0304], shares=[X25519]
    )
    assert negotiate(pss, server).certificate == "rsa-2048"


def test_server_and_client_preference_choose_different_suites():
    hello = make_hello([ECDHE_RSA_256, ECDHE_RSA_128], groups=[P256], sigalgs=SIGS)
    server = make_config(tls12=(ECDHE_RSA_128, ECDHE_RSA_256))
    assert negotiate(hello, server).suite == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    client = negotiate(hello, replace(server, preference="client"))
    assert client.suite == "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"


def test_first_selectable_suite_wins_when_the_preferred_one_has_no_certificate():
    server = make_config(certificates=("rsa-2048",), tls12=(ECDHE_ECDSA_128, ECDHE_RSA_128))
    hello = make_hello([ECDHE_ECDSA_128, ECDHE_RSA_128], groups=[P256], sigalgs=SIGS)
    assert negotiate(hello, server).suite == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"


def test_ecdhe_needs_a_shared_group_but_static_rsa_and_dhe_do_not():
    rsa_kx, dhe = 0x009C, 0x009E
    server = make_config(tls12=(ECDHE_RSA_128, dhe, rsa_kx), groups=(X25519,))
    only_p384 = make_hello([ECDHE_RSA_128], groups=[P384], sigalgs=SIGS)
    assert negotiate(only_p384, server).reason == "no_shared_group"
    for suite in (rsa_kx, dhe):
        result = negotiate(make_hello([ECDHE_RSA_128, suite], groups=[P384], sigalgs=SIGS), server)
        assert result.ok and result.group is None


def test_static_rsa_ignores_signature_algorithms_but_needs_an_rsa_certificate():
    rsa_kx = 0x009C
    hello = make_hello([rsa_kx], sigalgs=[0x0403])
    assert negotiate(hello, make_config(tls12=(rsa_kx,))).ok
    ecdsa_only = make_config(tls12=(rsa_kx,), certificates=("ecdsa-p256",))
    # no RSA certificate at all: OpenSSL drops the suite, so no cipher is shared
    assert negotiate(hello, ecdsa_only).reason == "no_shared_cipher"


def test_certificate_of_the_right_type_but_wrong_schemes_is_no_cert_for_sigalgs():
    hello = make_hello([ECDHE_RSA_128], groups=[P256], sigalgs=[0x0403])
    assert negotiate(hello, make_config(tls12=(ECDHE_RSA_128,))).reason == "no_cert_for_sigalgs"


def test_suite_without_any_certificate_of_its_type_is_no_shared_cipher():
    hello = make_hello([ECDHE_ECDSA_128], groups=[P256], sigalgs=SIGS)
    server = make_config(certificates=("rsa-2048",), tls12=(ECDHE_ECDSA_128,))
    assert negotiate(hello, server).reason == "no_shared_cipher"


def test_no_common_suite_is_no_shared_cipher():
    hello = make_hello([0x0035], groups=[P256], sigalgs=SIGS)
    assert negotiate(hello, make_config()).reason == "no_shared_cipher"


def test_suites_are_only_valid_at_the_versions_they_are_defined_for():
    cbc_sha256 = 0x003C  # TLS_RSA_WITH_AES_128_CBC_SHA256: TLS 1.2 only
    cbc_sha = 0x002F
    server = make_config(min_version=registry.TLS10, tls12=(cbc_sha256, cbc_sha))
    tls11 = make_hello([cbc_sha256, cbc_sha], version=0x0302)
    assert negotiate(tls11, server).suite == "TLS_RSA_WITH_AES_128_CBC_SHA"
    tls12 = make_hello([cbc_sha256, cbc_sha], version=0x0303)
    assert negotiate(tls12, server).suite == "TLS_RSA_WITH_AES_128_CBC_SHA256"


def test_version_is_chosen_before_cipher_so_no_fallback_happens():
    hello = make_hello(
        [0x1305, ECDHE_RSA_128],  # TLS_AES_128_CCM_8_SHA256 plus a common 1.2 suite
        groups=[X25519, P256],
        sigalgs=SIGS,
        versions=[0x0304, 0x0303],
        shares=[X25519],
    )
    both = make_config()
    failed = negotiate(hello, both)
    assert (failed.ok, failed.reason) == (False, "no_shared_cipher")
    only_12 = negotiate(hello, make_config(max_version=registry.TLS12))
    assert only_12.ok and only_12.version == registry.TLS12


def test_alpn_follows_preference_and_never_fails_the_handshake():
    hello = make_hello([ECDHE_RSA_128], groups=[P256], sigalgs=SIGS, alpn=["http/1.1", "h2"])
    server = make_config(alpn=("h2", "http/1.1"))
    assert negotiate(hello, server).alpn == "h2"
    assert negotiate(hello, replace(server, preference="client")).alpn == "http/1.1"
    unmatched = negotiate(hello, replace(server, alpn=("spdy/3",)))
    assert unmatched.ok and unmatched.alpn is None


def test_grease_in_the_offer_is_ignored():
    hello = make_hello(
        [0x0A0A, AES128],
        groups=[0x1A1A, X25519],
        sigalgs=SIGS,
        versions=[0x2A2A, 0x0304],
        shares=[0x1A1A, X25519],
    )
    result = negotiate(hello, make_config())
    assert result.ok and result.group == "x25519"
