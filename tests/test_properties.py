import base64
from dataclasses import replace
from pathlib import Path

from helpers import make_hello
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tlssunset import registry, synth, wire
from tlssunset.config import load
from tlssunset.negotiate import negotiate
from tlssunset.wire import ClientHelloError

ROOT = Path(__file__).resolve().parent.parent
CONFIGS = [load(ROOT / "configs" / "current.toml"), load(ROOT / "configs" / "proposed.toml")]
_seen = {}
for _row in synth.generate(2026).rows:
    _seen.setdefault(_row["segment"], wire.parse(base64.b64decode(_row["hello"])))
HELLOS = list(_seen.values())  # one ClientHello per logged client profile

PROFILE = settings(
    max_examples=150, deadline=None, derandomize=True, suppress_health_check=[HealthCheck.too_slow]
)


def _mask(values, flags):
    return tuple(v for v, keep in zip(values, flags, strict=False) if keep)


@PROFILE
@given(
    st.sampled_from(CONFIGS),
    st.sampled_from(HELLOS),
    st.lists(st.booleans(), min_size=30, max_size=30),
    st.lists(st.booleans(), min_size=5, max_size=5),
    st.lists(st.booleans(), min_size=5, max_size=5),
)
def test_removing_suites_or_groups_never_turns_failure_into_success(
    base, hello, flags12, flags13, flags_groups
):
    reduced = replace(
        base,
        tls12=_mask(base.tls12, flags12),
        tls13=_mask(base.tls13, flags13),
        groups=_mask(base.groups, flags_groups),
    )
    if not negotiate(hello, base).ok:
        assert not negotiate(hello, reduced).ok


@PROFILE
@given(
    st.sampled_from(CONFIGS),
    st.sampled_from(HELLOS),
    st.lists(st.booleans(), min_size=30, max_size=30),
    st.lists(st.booleans(), min_size=5, max_size=5),
)
def test_preference_mode_never_changes_success(base, hello, flags12, flags_groups):
    cfg = replace(base, tls12=_mask(base.tls12, flags12), groups=_mask(base.groups, flags_groups))
    server = negotiate(hello, replace(cfg, preference="server"))
    client = negotiate(hello, replace(cfg, preference="client"))
    assert server.ok == client.ok
    assert server.version == client.version and server.hrr == client.hrr
    if not server.ok:
        assert server.alert == client.alert


def test_exhaustive_single_removals_over_one_hello_per_logged_client_profile():
    for base in CONFIGS:
        for hello in HELLOS:
            if negotiate(hello, base).ok:
                continue
            for code in (*base.tls12, *base.tls13):
                cfg = replace(
                    base,
                    tls12=tuple(c for c in base.tls12 if c != code),
                    tls13=tuple(c for c in base.tls13 if c != code),
                )
                assert not negotiate(hello, cfg).ok
            for group in base.groups:
                assert not negotiate(
                    hello, replace(base, groups=tuple(g for g in base.groups if g != group))
                ).ok


def test_preference_changes_the_chosen_suite_on_the_logged_traffic():
    current = CONFIGS[0]
    flipped = replace(current, preference="client")
    changed = [h for h in HELLOS if negotiate(h, current).suite != negotiate(h, flipped).suite]
    assert changed, "the committed profiles should disagree with client order for some client"


def test_counter_example_removing_tls13_can_rescue_a_client():
    """Version is chosen first, so a version change is not monotone and must be simulated."""
    hello = make_hello(
        [0x1305, 0xC02F],  # TLS_AES_128_CCM_8_SHA256, then a common TLS 1.2 suite
        groups=[29, 23],
        sigalgs=[0x0403, 0x0804, 0x0401],
        versions=[0x0304, 0x0303],
        shares=[29],
    )
    both = replace(CONFIGS[1], min_version=registry.TLS12, max_version=registry.TLS13)
    assert negotiate(hello, both).reason == "no_shared_cipher"
    without_13 = replace(both, max_version=registry.TLS12)
    rescued = negotiate(hello, without_13)
    assert rescued.ok and rescued.version == registry.TLS12


@PROFILE
@given(st.binary(max_size=200))
def test_parser_only_ever_raises_client_hello_error_on_arbitrary_bytes(data):
    for candidate in (
        data,
        b"\x16\x03\x01" + len(data).to_bytes(2, "big") + data,
        b"\x01\x00\x00" + bytes([len(data) % 256]) + data,
    ):
        try:
            wire.parse(candidate)
        except ClientHelloError:
            pass
