# Part of amberowl, © 2026 Jakob Kretz. Licensed under Apache-2.0.
"""Tests for mapping findings to OWASP Top 10 (2021) and CWE Top 25 (2024)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.report.compliance import (
    CWE_TOP25_2024,
    OWASP_TOP10_2021,
    build_compliance_document,
    cwe_number,
    map_finding,
    render_compliance_markdown,
)
from strix.report.state import ReportState
from strix.report.writer import render_vulnerability_md


if TYPE_CHECKING:
    from pathlib import Path


_TS = "2026-12-11 10:00:00 UTC"
_REPORTS: list[dict[str, Any]] = [
    {"id": "vuln-0001", "title": "SQLi", "severity": "critical", "cwe": "CWE-89", "timestamp": _TS},
    {"id": "vuln-0002", "title": "SSRF", "severity": "high", "cwe": "cwe: 918", "timestamp": _TS},
    {"id": "vuln-0003", "title": "IDOR", "severity": "high", "cwe": "639", "timestamp": _TS},
    {
        "id": "vuln-0004",
        "title": "lodash prototype pollution",
        "severity": "medium",
        "cwe": "CWE-1321",
        "finding_class": "dependency_cve",
        "timestamp": _TS,
    },
    {"id": "vuln-0005", "title": "Odd one", "severity": "low", "timestamp": _TS},
]


@pytest.mark.parametrize(
    ("value", "expected"),
    [("CWE-89", 89), ("cwe: 918", 918), ("639", 639), (79, 79), ("CWE-X", None), (None, None)],
)
def test_cwe_numbers_are_normalized(value: Any, expected: int | None) -> None:
    assert cwe_number(value) == expected


def test_tables_are_well_formed() -> None:
    assert list(OWASP_TOP10_2021) == [f"A{n:02d}" for n in range(1, 11)]
    assert len(CWE_TOP25_2024) == len(set(CWE_TOP25_2024)) == 25


def test_findings_map_to_categories_and_top25() -> None:
    sqli = map_finding(_REPORTS[0])
    assert sqli["owasp_top10_2021"] == ["A03"]
    assert sqli["cwe_top25_2024_rank"] == 3

    idor = map_finding(_REPORTS[2])
    assert idor["owasp_top10_2021"] == ["A01"]
    assert "cwe_top25_2024_rank" not in idor

    dependency = map_finding(_REPORTS[3])
    assert dependency["owasp_top10_2021"] == ["A06"]

    assert map_finding(_REPORTS[4])["owasp_top10_2021"] == []


def test_document_rolls_up_and_lists_unmapped() -> None:
    document = build_compliance_document(_REPORTS)
    categories = document["owasp_top10_2021"]
    assert categories["A03"]["finding_ids"] == ["vuln-0001"]
    assert categories["A10"]["finding_ids"] == ["vuln-0002"]
    assert categories["A06"]["finding_ids"] == ["vuln-0004"]
    assert categories["A09"]["finding_ids"] == []
    assert [item["id"] for item in document["cwe_top25_2024"]] == ["vuln-0001", "vuln-0002"]
    assert document["unmapped"] == ["vuln-0005"]

    markdown = render_compliance_markdown(document)
    assert "## Compliance Mapping" in markdown
    assert "| A03 Injection | vuln-0001 |" in markdown
    assert "| A09 Security Logging and Monitoring Failures | - |" in markdown
    assert "- #3 CWE-89: vuln-0001" in markdown
    assert "vuln-0005" in markdown.split("**Not mapped**")[1]
    assert render_compliance_markdown(build_compliance_document([])) == ""


def test_finding_markdown_names_its_owasp_category() -> None:
    assert "**OWASP Top 10 (2021):** A03 Injection" in render_vulnerability_md(_REPORTS[0])
    assert "OWASP Top 10" not in render_vulnerability_md(_REPORTS[4])


def test_report_state_writes_compliance_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="compliance-run")
    state.vulnerability_reports = [dict(r) for r in _REPORTS]
    state.final_scan_result = "# Executive Summary\n\nFive findings."
    state.save_run_data(mark_complete=True)

    run_dir = state.get_run_dir()
    document = json.loads((run_dir / "compliance.json").read_text())
    assert document["frameworks"] == {"owasp_top10": "2021", "cwe_top25": "2024"}
    report = (run_dir / "penetration_test_report.md").read_text()
    assert "Five findings." in report
    assert "## Compliance Mapping" in report


def test_clean_run_writes_no_compliance_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="clean-run")
    state.save_run_data(mark_complete=True)
    assert not (state.get_run_dir() / "compliance.json").exists()
