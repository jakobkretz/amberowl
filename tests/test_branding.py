"""People read amberowl everywhere; packages and variables keep their old name."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

from strix.interface.branding import command
from strix.interface.cli_args import parse_arguments
from strix.interface.completions import completion_candidates
from strix.telemetry import posthog, report_error, scarf


ROOT = Path(__file__).resolve().parents[1]
# Names that cannot change without breaking installs, settings and saved scans.
KEPT = re.compile(r"STRIX_\w+|\.strix\b|strix_runs|usestrix/strix")


@pytest.mark.parametrize(
    ("started_as", "shown"),
    [
        ("/usr/local/bin/amberowl", "amberowl"),
        ("/usr/local/bin/strix", "amberowl"),
        ("/home/me/.local/bin/strix-dev", "amberowl-dev"),
        ("/home/me/.local/bin/amberowl-dev", "amberowl-dev"),
        ("amberowl.exe", "amberowl"),
        ("/repo/strix/interface/main.py", "amberowl"),
        ("", "amberowl"),
    ],
)
def test_hints_name_the_installed_command(
    started_as: str, shown: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "argv", [started_as])
    assert command() == shown


def test_the_help_does_not_say_strix(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "argv", ["strix", "--help"])
    with pytest.raises(SystemExit):
        parse_arguments(["--help"])
    text = KEPT.sub("", capsys.readouterr().out)
    assert "amberowl" in text
    assert re.findall(r".*strix.*", text, re.IGNORECASE) == []


def test_the_built_viewer_does_not_say_strix() -> None:
    static = ROOT / "strix" / "interface" / "viewer" / "static"
    pages = [static / "index.html", *static.glob("assets/*.js")]
    assert len(pages) > 1
    for page in pages:
        text = page.read_text(encoding="utf-8")
        assert not re.findall(r"\bS(?:trix|TRIX)\b|strix\.ai", text), page.name


def test_nothing_connects_to_a_strix_server() -> None:
    """A merge from upstream must not bring one of these addresses back."""
    server = re.compile(r"[\w.-]*(?:strix\.ai|scarf\.sh|posthog\.com)")
    # The upstream self-update is never called here, it only prints this address.
    known = {"strix/interface/update_check.py": {"strix.ai"}}
    found = {
        path.relative_to(ROOT).as_posix(): hosts
        for path in (ROOT / "strix").rglob("*.py")
        if (hosts := set(server.findall(path.read_text(encoding="utf-8"))))
    }
    assert found == known


def test_usage_statistics_are_never_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("something was sent")

    monkeypatch.setenv("STRIX_TELEMETRY", "1")
    monkeypatch.setattr("requests.sessions.Session.request", refuse)
    report_error("scan_failed", RuntimeError("x"))
    for backend in (posthog, scarf):
        assert backend._send("scan_started", {}) is False


def test_completion_offers_the_subcommands() -> None:
    assert completion_candidates(["re"]) == ["report"]
    assert "cloud" not in completion_candidates([])
    assert completion_candidates(["view", ""]) == []
