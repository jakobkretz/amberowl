# Part of amberowl, © 2026 Jakob Kretz. Licensed under Apache-2.0.
"""Everything a finished run left on disk, loaded once for report exporters.

Reads strictly: a missing optional file is fine, but a file that exists and
cannot be read raises :class:`ReportDataError`, because rendering it as empty
would make a run with findings look clean. Used by the DOCX export; the HTML
and PDF exporters still read the files themselves.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from strix.core.paths import run_record_path
from strix.core.retest import RETEST_FILENAME, as_list, as_mapping
from strix.report.attack_chains import ATTACK_CHAINS_FILENAME
from strix.report.compliance import COMPLIANCE_FILENAME
from strix.report.html_report import ReportDataError, load_json


if TYPE_CHECKING:
    from pathlib import Path

EXECUTIVE_REPORT_FILENAME = "penetration_test_report.md"
VULNERABILITIES_FILENAME = "vulnerabilities.json"


@dataclass(frozen=True)
class RunData:
    run_dir: Path
    record: dict[str, Any]
    vulnerabilities: list[dict[str, Any]]
    executive_markdown: str
    compliance: dict[str, Any] | None
    attack_chains: dict[str, Any] | None
    retest: dict[str, Any] | None
    artifact_errors: dict[str, str]


def _optional_document(path: Path) -> dict[str, Any] | None:
    return as_mapping(load_json(path, None))


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""
    except OSError as exc:
        raise ReportDataError(f"{path} could not be read: {exc}") from exc


def load_run(run_dir: Path) -> RunData:
    """Load the run under ``run_dir``; raises :class:`ReportDataError` on unreadable files."""
    record = as_mapping(load_json(run_record_path(run_dir), {})) or {}
    vulnerabilities = [
        entry
        for entry in (
            as_mapping(raw) for raw in as_list(load_json(run_dir / VULNERABILITIES_FILENAME, []))
        )
        if entry is not None
    ]
    errors = as_mapping(record.get("artifact_errors")) or {}
    return RunData(
        run_dir=run_dir,
        record=record,
        vulnerabilities=vulnerabilities,
        executive_markdown=_read_text(run_dir / EXECUTIVE_REPORT_FILENAME),
        compliance=_optional_document(run_dir / COMPLIANCE_FILENAME),
        attack_chains=_optional_document(run_dir / ATTACK_CHAINS_FILENAME),
        retest=_optional_document(run_dir / RETEST_FILENAME),
        artifact_errors={str(name): str(error) for name, error in errors.items()},
    )
