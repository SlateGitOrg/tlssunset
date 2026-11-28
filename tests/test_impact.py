import base64
import json
from dataclasses import replace
from pathlib import Path

import pytest
from helpers import make_config, make_hello

from tlssunset import impact, synth, wire
from tlssunset.config import load
from tlssunset.fingerprint import ja3_hash
from tlssunset.impact import LogError

ROOT = Path(__file__).resolve().parent.parent
CURRENT = load(ROOT / "configs" / "current.toml")
PROPOSED = load(ROOT / "configs" / "proposed.toml")


def _rows(seed=2026):
    ds = synth.generate(seed)
    lines = [json.dumps(r) for r in ds.rows]
    return ds, impact.parse_log(lines)


def test_failing_cohorts_and_reasons_equal_the_generator_truth():
    ds, rows = _rows()
    report = impact.compare(rows, CURRENT, PROPOSED)
    failing = {c.cohort.name: c for c in report.cohorts if not c.proposed.ok}
    assert {n: c.proposed.reason for n, c in failing.items()} == synth.PROPOSED_FAILURES
    for name, item in failing.items():
        assert round(item.share, 4) == round(ds.share(name), 4)
    assert round(report.newly_failing_share, 4) == round(ds.failing_share(), 4)
    assert all(c.current.ok for c in report.cohorts)


def test_alerts_match_the_reasons():
    _, rows = _rows()
    report = impact.compare(rows, CURRENT, PROPOSED)
    alerts = {c.cohort.name: c.proposed.alert for c in report.cohorts if not c.proposed.ok}
    assert alerts["java7"] == "protocol_version"
    assert alerts["pin-pad"] == "handshake_failure"
    assert alerts["iot-secp384"] == "handshake_failure"


def test_hrr_client_succeeds_through_hello_retry_request():
    _, rows = _rows()
    by_name = {c.cohort.name: c for c in impact.compare(rows, CURRENT, PROPOSED).cohorts}
    hrr = by_name[synth.HRR_SEGMENT]
    assert hrr.proposed.ok and hrr.proposed.hrr and hrr.proposed.group == "secp256r1"
    assert hrr.current.ok and not hrr.current.hrr and hrr.current.group == "secp384r1"


def test_restore_suggestions_for_pin_pad_and_iot():
    _, rows = _rows()
    by_name = {c.cohort.name: c for c in impact.compare(rows, CURRENT, PROPOSED).cohorts}
    assert by_name["pin-pad"].restore.description == "add TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"
    assert by_name["iot-secp384"].restore.description == "add group secp384r1"
    assert by_name["pin-pad"].restore.kind == "suite"
    for legacy in ("java7", "pos-terminal", "windows7"):
        assert by_name[legacy].restore is None  # needs an old version and a CBC suite together


def test_restore_suggestions_really_restore():
    from dataclasses import replace

    from tlssunset.negotiate import negotiate

    _, rows = _rows()
    by_name = {c.cohort.name: c for c in impact.compare(rows, CURRENT, PROPOSED).cohorts}
    iot = by_name["iot-secp384"].cohort.hello
    assert negotiate(iot, replace(PROPOSED, groups=(*PROPOSED.groups, 24))).ok
    assert not negotiate(iot, PROPOSED).ok


def test_no_version_restore_when_the_suite_is_not_defined_at_that_version():
    hello = make_hello([0xC02F], version=0x0301, groups=[23])  # AEAD suite: TLS 1.2 and later
    server = make_config(min_version=0x0303)
    assert impact.suggest_restore(hello, server) is None  # TLS 1.0 alone is not enough


def test_version_restore_is_suggested_when_one_version_is_enough():
    cbc = make_hello([0x002F], version=0x0301)
    legacy = make_config(min_version=0x0303, tls12=(0x002F,))
    assert impact.suggest_restore(cbc, legacy).description == "add TLS 1.0"


def test_certificate_restore():
    hello = make_hello([0xC02B], groups=[23], sigalgs=[0x0403])
    server = make_config(certificates=("rsa-2048",), tls12=(0xC02B,))
    assert impact.suggest_restore(hello, server).description == "add certificate ecdsa-p256"


def test_cohorts_sorted_by_share_then_ja3():
    _, rows = _rows()
    report = impact.compare(rows, CURRENT, PROPOSED)
    keys = [(-c.cohort.handshakes, c.cohort.ja3) for c in report.cohorts]
    assert keys == sorted(keys)
    assert [c.cohort.name for c in report.cohorts][:2] == ["mobile-os", "browser-chrome"]
    assert abs(sum(c.share for c in report.cohorts) - 1) < 1e-9


def test_rows_with_the_same_ja3_form_one_cohort_named_by_its_top_segment():
    hello = make_hello([0xC02F], groups=[23])
    rows = [
        impact.LogRow(hello, 5, "a-minor"),
        impact.LogRow(hello, 9, "b-major"),
        impact.LogRow(hello, 1, None),
    ]
    (cohort,) = impact.build_cohorts(rows)
    assert (cohort.handshakes, cohort.name, cohort.ja3) == (15, "b-major", ja3_hash(hello))
    (unnamed,) = impact.build_cohorts([impact.LogRow(hello, 3, None)])
    assert unnamed.name == f"ja3:{ja3_hash(hello)[:8]}"


def test_simulate_reports_one_result_per_cohort():
    _, rows = _rows()
    results = impact.simulate(rows, PROPOSED)
    assert len(results) == 14
    assert sum(1 for _, _, r in results if not r.ok) == 5


def _line(hello_bytes, **extra):
    return json.dumps({"hello": base64.b64encode(hello_bytes).decode(), **extra})


@pytest.mark.parametrize(
    "line,message",
    [
        ("not json", "line 1: invalid row"),
        (json.dumps({"count": 3}), "invalid row"),
        (_line(b"\x16\x03\x01", count=1), "bad ClientHello"),
        (_line(wire.encode(make_hello([0xC02F])), count=-1), "non-negative"),
        (_line(wire.encode(make_hello([0xC02F])), count="3"), "non-negative"),
        (_line(wire.encode(make_hello([0xC02F])), count=1, segment=4), "segment"),
        (json.dumps({"hello": "***", "count": 1}), "invalid row"),
    ],
)
def test_malformed_log_lines_are_reported_with_their_line_number(line, message):
    with pytest.raises(LogError, match=message):
        impact.parse_log([line])


def test_blank_lines_are_skipped_and_missing_files_reported(tmp_path):
    good = _line(wire.encode(make_hello([0xC02F])), count=2)
    assert len(impact.parse_log(["", good, "  "])) == 1
    with pytest.raises(LogError, match="cannot read"):
        impact.load_log(tmp_path / "nope.jsonl")


def _same_ja3_pair():
    kw = dict(groups=[29, 23], sigalgs=[0x0804, 0x0401], shares=[29])
    tls13 = make_hello([0x1301, 0xC02F], versions=[0x0304, 0x0303], **kw)
    tls12 = make_hello([0x1301, 0xC02F], versions=[0x0303], **kw)
    assert ja3_hash(tls13) == ja3_hash(tls12)
    return tls13, tls12


def test_same_ja3_with_different_negotiation_extensions_are_separate_cohorts():
    tls13, tls12 = _same_ja3_pair()
    rows = [impact.LogRow(tls13, 90, "web"), impact.LogRow(tls12, 10, "web")]
    cohorts = impact.build_cohorts(rows)
    assert [c.handshakes for c in cohorts] == [90, 10]
    assert cohorts[0].ja3 == cohorts[1].ja3 and cohorts[0].variant != cohorts[1].variant
    assert len({c.name for c in cohorts}) == 2 and all(c.name.startswith("web [") for c in cohorts)
    current = make_config()
    only13 = make_config(min_version=0x0304)
    report = impact.compare(rows, current, only13)
    assert [c.newly_failing for c in report.cohorts] == [False, True]
    assert report.newly_failing_share == pytest.approx(0.10)
    assert report.cohorts[1].proposed.reason == "no_shared_version"


def test_grease_and_key_bytes_do_not_split_a_cohort():
    kw = dict(groups=[29], sigalgs=[0x0804], versions=[0x0304, 0x0303])
    a = make_hello([0x1301], shares=[29], **kw)
    b = make_hello([0x1301], shares=[29], **kw)
    swap = {
        wire.EXT_KEY_SHARE: wire.key_share_ext([(29, bytes(range(32)))]),
        wire.EXT_SUPPORTED_VERSIONS: wire.supported_versions_ext([0x0A0A, 0x0304, 0x0303]),
    }
    ext = [swap.get(e.type, e) for e in b.extensions]
    b = replace(b, extensions=tuple(ext))
    (cohort,) = impact.build_cohorts([impact.LogRow(a, 1, None), impact.LogRow(b, 1, None)])
    assert cohort.handshakes == 2 and cohort.name.startswith("ja3:")
