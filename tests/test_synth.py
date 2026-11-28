import json

from tlssunset import synth


def test_generation_is_deterministic_and_seed_dependent():
    a, b = synth.generate(5), synth.generate(5)
    assert a.rows == b.rows
    assert synth.generate(6).rows != a.rows


def test_size_matches_the_documented_shape():
    ds = synth.generate(2026)
    assert len(ds.rows) == 14 * 7 * 4
    assert 19_000 <= ds.total <= 21_500
    assert len(ds.segment_counts) == 14
    assert {r["day"] for r in ds.rows} == {f"2026-03-0{d}" for d in range(2, 9)}


def test_shares_are_realistic():
    ds = synth.generate(2026)
    assert ds.share("mobile-os") > ds.share("browser-chrome") > ds.share("partner-sdk")
    assert 0.10 < ds.failing_share() < 0.20
    assert ds.share(synth.HRR_SEGMENT) < 0.02


def test_written_jsonl_round_trips(tmp_path):
    ds = synth.generate(9)
    path = tmp_path / "h.jsonl"
    synth.write_jsonl(ds, path)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    assert rows == list(ds.rows)


def test_committed_example_log_is_the_default_seed_output():
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    committed = [
        json.loads(x) for x in (root / "examples" / "handshakes.jsonl").read_text().splitlines()
    ]
    assert committed == list(synth.generate().rows)
