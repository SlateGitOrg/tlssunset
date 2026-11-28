import base64
from pathlib import Path

import pytest
from helpers import squash
from typer.testing import CliRunner

from tlssunset import synth, wire
from tlssunset.cli import app

ROOT = Path(__file__).resolve().parent.parent
CURRENT = str(ROOT / "configs" / "current.toml")
PROPOSED = str(ROOT / "configs" / "proposed.toml")
LOG = str(ROOT / "examples" / "handshakes.jsonl")


@pytest.fixture(autouse=True)
def narrow_terminal(monkeypatch):
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setenv("NO_COLOR", "1")


def run(*args):
    return CliRunner().invoke(app, list(args))


def test_compare_fails_above_threshold_against_the_proposed_config():
    result = run(
        "compare", "--current", CURRENT, "--proposed", PROPOSED, "--log", LOG, "--fail-above", "1%"
    )
    out = squash(result.output)
    assert result.exit_code == 1
    assert "pin-pad: no_shared_cipher (handshake_failure alert)" in out
    assert "Restore: add TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8." in out
    assert (
        "iot-secp384: no_shared_group (handshake_failure alert), 2.40% of handshakes. "
        "Restore: add group secp384r1." in out
    )
    assert "java7: no_shared_version (protocol_version alert)" in out
    assert "No single addition restores it." in out
    assert "Newly failing: 15.71% of handshakes" in out
    assert "FAIL: above the 1.00% limit" in out
    assert "hrr-client" in out and "ok (HRR)" in out


def test_compare_passes_when_nothing_newly_fails():
    result = run(
        "compare", "--current", CURRENT, "--proposed", CURRENT, "--log", LOG, "--fail-above", "1%"
    )
    assert result.exit_code == 0
    assert "Newly failing: 0.00% of handshakes" in squash(result.output)


def test_compare_without_threshold_reports_but_exits_zero():
    result = run("compare", "--current", CURRENT, "--proposed", PROPOSED, "--log", LOG)
    assert result.exit_code == 0 and "Newly failing: 15.71%" in squash(result.output)


def test_fail_above_accepts_a_bare_number_and_rejects_nonsense():
    ok = run(
        "compare", "--current", CURRENT, "--proposed", PROPOSED, "--log", LOG, "--fail-above", "20"
    )
    assert ok.exit_code == 0
    bad = run(
        "compare",
        "--current",
        CURRENT,
        "--proposed",
        PROPOSED,
        "--log",
        LOG,
        "--fail-above",
        "lots",
    )
    assert bad.exit_code == 2


def test_compare_output_is_stable_across_runs():
    args = ("compare", "--current", CURRENT, "--proposed", PROPOSED, "--log", LOG)
    assert run(*args).output == run(*args).output


def test_simulate_lists_every_cohort_and_the_failure_reasons():
    out = squash(run("simulate", "--config", PROPOSED, "--log", LOG).output)
    assert "proposed: 14 cohorts, 20312 handshakes" in out
    assert "pos-terminal" in out and "FAIL no_shared_version" in out
    assert "windows7: no_shared_version (protocol_version alert)" in out


def test_parse_prints_ja3_for_hex_input():
    row = next(r for r in synth.generate().rows if r["segment"] == "pos-terminal")
    raw = base64.b64decode(row["hello"])
    out = squash(run("parse", raw.hex()).output)
    assert "legacy_version TLS 1.0" in out
    assert "TLS_RSA_WITH_3DES_EDE_CBC_SHA" in out
    assert "extensions none (no extensions block)" in out
    assert "ja3 769,10-47,,," in out


def test_parse_reads_a_hex_file_and_a_raw_file(tmp_path):
    row = next(r for r in synth.generate().rows if r["segment"] == "browser-chrome")
    raw = base64.b64decode(row["hello"])
    hex_file = tmp_path / "hello.hex"
    hex_file.write_text(raw.hex() + "\n")
    raw_file = tmp_path / "hello.bin"
    raw_file.write_bytes(raw)
    a, b = run("parse", str(hex_file)), run("parse", str(raw_file))
    assert a.exit_code == b.exit_code == 0 and a.output == b.output
    out = squash(a.output)
    assert "grease yes (marked *)" in out and "x25519" in out and "alpn h2, http/1.1" in out
    assert wire.parse(raw).server_name() == "pay.example.test"


def test_errors_exit_two_with_a_message():
    garbage = run("parse", "zz")
    assert garbage.exit_code == 2 and "error:" in squash(garbage.output)
    truncated = run("parse", "160301000a")
    assert truncated.exit_code == 2
    missing = run("simulate", "--config", "nope.toml", "--log", LOG)
    assert missing.exit_code == 2 and "cannot read" in squash(missing.output)
    bad_log = run("simulate", "--config", CURRENT, "--log", CURRENT)
    assert bad_log.exit_code == 2 and "line 1" in squash(bad_log.output)


def _chrome_hex():
    row = next(r for r in synth.generate().rows if r["segment"] == "browser-chrome")
    return base64.b64decode(row["hello"]).hex()


def test_parse_accepts_a_realistic_long_hex_argument():
    text = _chrome_hex()
    assert len(text) > 255
    result = run("parse", text)
    assert result.exit_code == 0 and "ja3_md5" in squash(result.output)


def test_parse_survives_a_path_probe_that_raises_oserror(monkeypatch):
    # Python 3.12 re-raises ENAMETOOLONG from Path.is_file; 3.13+ swallows it.
    def too_long(self, *args, **kwargs):
        raise OSError(63, "File name too long")

    monkeypatch.setattr(Path, "is_file", too_long)
    result = run("parse", _chrome_hex())
    assert result.exit_code == 0 and "ja3_md5" in squash(result.output)
