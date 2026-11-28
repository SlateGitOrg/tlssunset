from pathlib import Path

import pytest

from tlssunset import registry
from tlssunset.config import ConfigError, load, loads

ROOT = Path(__file__).resolve().parent.parent


def test_committed_profiles_load():
    current = load(ROOT / "configs" / "current.toml")
    proposed = load(ROOT / "configs" / "proposed.toml")
    assert (current.min_version, proposed.min_version) == (registry.TLS10, registry.TLS12)
    assert proposed.groups == (29, 23)
    assert current.tls12[0] == 0xC02B and proposed.preference == "server"
    assert len(current.tls12) > len(proposed.tls12)


def test_registry_has_about_forty_suites_with_derived_properties():
    assert len(registry.SUITES) == 40
    gcm = registry.SUITES_BY_NAME["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
    assert (gcm.kx, gcm.auth, gcm.mode, gcm.min_version) == ("ECDHE", "RSA", "AEAD", registry.TLS12)
    cbc = registry.SUITES_BY_NAME["TLS_RSA_WITH_AES_128_CBC_SHA"]
    assert (cbc.kx, cbc.auth, cbc.is_cbc, cbc.min_version) == ("RSA", "RSA", True, registry.TLS10)
    ccm8 = registry.SUITES_BY_NAME["TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"]
    assert (ccm8.auth, ccm8.mode, ccm8.code) == ("ECDSA", "AEAD", 0xC0AE)
    sha256_cbc = registry.SUITES_BY_NAME["TLS_RSA_WITH_AES_128_CBC_SHA256"]
    assert sha256_cbc.min_version == registry.TLS12
    assert registry.SUITES_BY_NAME["TLS_AES_128_GCM_SHA256"].is_tls13


@pytest.mark.parametrize(
    "text,message",
    [
        ('min_version = "1.4"', "unknown TLS version"),
        ('min_version = "1.3"\nmax_version = "1.2"', "above max_version"),
        ('preference = "random"', "preference"),
        ('groups = ["x25519", "nope"]', "unknown group"),
        ('certificates = ["dsa-1024"]', "unknown certificate"),
        ('[ciphers]\ntls12 = ["TLS_NOPE"]', "unknown cipher suite"),
        ('[ciphers]\ntls13 = ["TLS_RSA_WITH_AES_128_CBC_SHA"]', "does not belong"),
        ('[ciphers]\ntls12 = ["TLS_AES_128_GCM_SHA256"]', "does not belong"),
        ("[ciphers]\ntls11 = []", "accepts only"),
        ('groups = ["x25519", "x25519"]', "duplicates"),
        ("bogus = 1", "unknown keys"),
        ("this is not toml", "invalid TOML"),
    ],
)
def test_invalid_profiles_are_rejected_with_a_clear_message(text, message):
    with pytest.raises(ConfigError, match=message):
        loads(text)


def test_missing_file_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load(tmp_path / "absent.toml")


def test_name_defaults_to_the_file_stem(tmp_path):
    path = tmp_path / "edge.toml"
    path.write_text('min_version = "1.2"\n')
    assert load(path).name == "edge"
