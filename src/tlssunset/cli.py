"""Command line interface: parse, simulate, compare."""

from __future__ import annotations

import binascii
from pathlib import Path
from typing import Annotated

import typer
from rich import box
from rich.console import Console
from rich.table import Table

from tlssunset import config as config_mod
from tlssunset import impact, registry, wire
from tlssunset.config import ConfigError
from tlssunset.fingerprint import ja3_hash, ja3_string
from tlssunset.impact import LogError
from tlssunset.wire import ClientHelloError

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Replay logged TLS ClientHellos against a proposed server config.",
)

_EXPECTED_ERRORS = (ClientHelloError, ConfigError, LogError)


def _die(exc: Exception) -> typer.Exit:
    Console(stderr=True, highlight=False).print(f"error: {exc}", markup=False)
    return typer.Exit(2)


def _read_hello_bytes(source: str) -> bytes:
    try:
        is_file = Path(source).is_file()
    except OSError:  # a long hex string is not a valid file name (ENAMETOOLONG on Python 3.12)
        is_file = False
    if is_file:
        raw = Path(source).read_bytes()
        try:
            return binascii.unhexlify("".join(raw.decode("ascii").split()))
        except (UnicodeDecodeError, binascii.Error):
            return raw
    text = source.replace(":", "").replace(" ", "")
    try:
        return binascii.unhexlify(text)
    except binascii.Error as exc:
        raise ClientHelloError(f"{source!r} is neither a file nor a hex string") from exc


def _names(values, namer) -> str:
    return ", ".join(namer(v) + ("*" if registry.is_grease(v) else "") for v in values)


@app.command()
def parse(source: Annotated[str, typer.Argument(help="Hex string or file with hex or raw bytes")]):
    """Decode a ClientHello and print its JA3 fingerprint."""
    console = Console(highlight=False)
    try:
        hello = wire.parse(_read_hello_bytes(source))
    except _EXPECTED_ERRORS as exc:
        raise _die(exc) from exc

    def p(label: str, value: object) -> None:
        console.print(f"{label:<22}{value}", markup=False)

    p("legacy_version", registry.version_name(hello.legacy_version))
    p("session_id bytes", len(hello.session_id))
    suites = [
        registry.suite_name(c) + ("*" if registry.is_grease(c) else "") for c in hello.cipher_suites
    ]
    p("cipher_suites", f"{len(suites)}")
    for name in suites:
        console.print(f"  {name}", markup=False)
    p("compression", list(hello.compression))
    if hello.extensions is None:
        p("extensions", "none (no extensions block)")
    else:
        p(
            "extensions",
            ", ".join(wire.EXTENSION_NAMES.get(t, str(t)) for t in hello.extension_types),
        )
    if (sni := hello.server_name()) is not None:
        p("server_name", sni)
    if (groups := hello.supported_groups()) is not None:
        p("supported_groups", _names(groups, registry.group_name))
    if (sigs := hello.signature_algorithms()) is not None:
        p("signature_algorithms", _names(sigs, registry.sigalg_name))
    if (versions := hello.supported_versions()) is not None:
        p("supported_versions", _names(versions, registry.version_name))
    if (shares := hello.key_shares()) is not None:
        p("key_share", _names([g for g, _ in shares], registry.group_name))
    if (alpn := hello.alpn()) is not None:
        p("alpn", ", ".join(alpn))
    p("grease", "yes (marked *)" if hello.has_grease else "no")
    p("ja3", ja3_string(hello))
    p("ja3_md5", ja3_hash(hello))


def _pct(share: float) -> str:
    return f"{share * 100:.2f}%"


def _table(*columns: str) -> Table:
    table = Table(box=box.SIMPLE_HEAD, pad_edge=False, header_style="bold")
    for name in columns:
        table.add_column(
            name, no_wrap=True, justify="right" if name in {"Count", "Share"} else "left"
        )
    return table


@app.command()
def simulate(
    config: Annotated[Path, typer.Option(help="Server profile (TOML)")],
    log: Annotated[Path, typer.Option(help="Handshake log (JSONL)")],
):
    """Negotiate every logged client cohort against one server profile."""
    try:
        server = config_mod.load(config)
        rows = impact.load_log(log)
    except _EXPECTED_ERRORS as exc:
        raise _die(exc) from exc
    results = impact.simulate(rows, server)
    total = sum(c.handshakes for c, _, _ in results)
    console = Console(highlight=False)
    console.print(f"{server.name}: {len(results)} cohorts, {total} handshakes", markup=False)
    table = _table("Cohort", "JA3", "Count", "Share", "Result")
    for cohort, share, result in results:
        table.add_row(
            cohort.name, cohort.ja3[:8], str(cohort.handshakes), _pct(share), result.describe()
        )
    console.print(table)
    for cohort, _, result in results:
        if result.ok:
            continue
        console.print(f"{cohort.name}: {result.reason} ({result.alert} alert)", markup=False)


def _parse_threshold(text: str) -> float:
    try:
        return float(text.strip().removesuffix("%")) / 100
    except ValueError as exc:
        raise typer.BadParameter(f"{text!r} is not a percentage such as 1%") from exc


@app.command()
def compare(
    current: Annotated[Path, typer.Option(help="Current server profile (TOML)")],
    proposed: Annotated[Path, typer.Option(help="Proposed server profile (TOML)")],
    log: Annotated[Path, typer.Option(help="Handshake log (JSONL)")],
    fail_above: Annotated[
        str | None,
        typer.Option(help="Exit 1 if newly failing handshakes exceed this share, e.g. 1%"),
    ] = None,
):
    """Report which cohorts fail under the proposed config and how to rescue them."""
    threshold = _parse_threshold(fail_above) if fail_above is not None else None
    try:
        before = config_mod.load(current)
        after = config_mod.load(proposed)
        rows = impact.load_log(log)
    except _EXPECTED_ERRORS as exc:
        raise _die(exc) from exc
    report = impact.compare(rows, before, after)
    console = Console(highlight=False)
    console.print(
        f"{before.name} -> {after.name}: {len(report.cohorts)} cohorts, {report.total} handshakes",
        markup=False,
    )
    table = _table("Cohort", "JA3", "Share", "Current", "Proposed")
    for item in report.cohorts:
        table.add_row(
            item.cohort.name,
            item.cohort.ja3[:8],
            _pct(item.share),
            item.current.describe(),
            item.proposed.describe(),
        )
    console.print(table)
    failing = [c for c in report.cohorts if c.newly_failing]
    for item in failing:
        console.print(
            f"{item.cohort.name}: {item.proposed.reason} ({item.proposed.alert} alert), "
            f"{_pct(item.share)} of handshakes. "
            + (
                f"Restore: {item.restore.description}."
                if item.restore
                else "No single addition restores it."
            ),
            markup=False,
        )
    share = report.newly_failing_share
    console.print(f"Newly failing: {_pct(share)} of handshakes", markup=False)
    if threshold is not None and share > threshold:
        console.print(f"FAIL: above the {_pct(threshold)} limit", markup=False)
        raise typer.Exit(1)
