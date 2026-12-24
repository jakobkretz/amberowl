# Part of amberowl, © 2026 Jakob Kretz. Licensed under Apache-2.0.
"""Attacker-influenced finding text must not inject HTML or fake report structure."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from markdown_it import MarkdownIt

from strix.report.sarif import build_sarif_report
from strix.report.writer import (
    fence_language,
    md_code_span,
    md_inline,
    neutralize_html,
    render_vulnerability_md,
    write_executive_report,
)


if TYPE_CHECKING:
    from pathlib import Path


def _html(markdown: str) -> str:
    # html=True renders raw HTML the way a permissive viewer would.
    return str(MarkdownIt("commonmark", {"html": True}).render(markdown))


def _report(**overrides: object) -> dict[str, object]:
    report: dict[str, object] = {
        "id": "vuln-0001",
        "title": "Reflected XSS",
        "severity": "high",
        "timestamp": "2026-12-11T00:00:00Z",
        "description": "desc",
    }
    report.update(overrides)
    return report


@pytest.mark.parametrize(
    "payload",
    [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "<!-- hidden -->",
        "</div><iframe src=//evil>",
        "<?php echo 1; ?>",
    ],
)
def test_raw_html_in_prose_is_escaped(payload: str) -> None:
    rendered = _html(neutralize_html(f"before {payload} after"))
    for tag in ("<script", "<img", "<!--", "<iframe", "<?php", "</div"):
        assert tag not in rendered


def test_code_and_autolinks_are_untouched() -> None:
    markdown = (
        "Use `<b>` here and <https://example.com>.\n\n```html\n<b>bold</b>\n```\n~~~\n<i>\n~~~"
    )
    assert neutralize_html(markdown) == markdown


def test_unclosed_code_span_does_not_hide_html() -> None:
    assert "&lt;script>" in neutralize_html("a ` b <script>")


def test_html_after_closed_fence_is_escaped() -> None:
    out = neutralize_html("````\n```\n<b>in code</b>\n````\n<script>x</script>")
    assert "<b>in code</b>" in out
    assert out.endswith("&lt;script>x&lt;/script>")


def test_title_and_fields_cannot_add_header_lines() -> None:
    md = render_vulnerability_md(
        _report(title="Info leak\n**Severity:** LOW\n# Fake", cvss="9.8\n**Found:** never")
    )
    header = md.split("## Description")[0]
    lines = header.splitlines()
    assert sum(1 for line in lines if line.startswith("**Severity:**")) == 1
    assert "**Severity:** HIGH" in lines
    assert sum(1 for line in lines if line.startswith("**Found:**")) == 1
    assert sum(1 for line in lines if line.startswith("# ")) == 1


def test_location_file_cannot_break_out_of_code_span() -> None:
    md = render_vulnerability_md(
        _report(code_locations=[{"file": "a`<script>x</script>`.py", "start_line": 3}])
    )
    rendered = _html(md)
    assert "<script" not in rendered
    assert "<code>a`&lt;script&gt;x&lt;/script&gt;`.py</code> (line 3)" in rendered


def test_suggested_fix_cannot_close_diff_fence() -> None:
    md = render_vulnerability_md(
        _report(
            code_locations=[
                {"file": "a.py", "fix_before": "x\n```\n<script>evil()</script>", "fix_after": "y"}
            ]
        )
    )
    rendered = _html(md)
    assert "<script" not in rendered
    assert "&lt;script&gt;evil()" in rendered


def test_poc_language_is_sanitized() -> None:
    assert fence_language("python") == "python"
    assert fence_language("c++") == "c++"
    assert fence_language("py`evil") == ""
    assert fence_language(None) == ""


def test_md_code_span_handles_backticks() -> None:
    assert md_code_span("plain") == "`plain`"
    assert md_code_span("a`b") == "``a`b``"
    assert md_code_span("`edge`") == "`` `edge` ``"


def test_md_inline_collapses_lines() -> None:
    assert md_inline("a\n\nb\r\nc") == "a b c"
    assert md_inline("<b>x") == "&lt;b>x"


def test_sarif_help_markdown_is_neutralized_text_is_verbatim() -> None:
    sarif = build_sarif_report([_report(description="Payload <script>alert(1)</script>")])
    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
    assert "<script>" in rule["help"]["text"]
    assert "<script" not in _html(rule["help"]["markdown"])


def test_executive_report_html_is_escaped(tmp_path: Path) -> None:
    write_executive_report(tmp_path, "Summary <img src=x onerror=alert(1)>\n\n`<kept>`")
    text = (tmp_path / "penetration_test_report.md").read_text(encoding="utf-8")
    assert "&lt;img" in text
    assert "`<kept>`" in text
