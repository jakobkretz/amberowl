# Part of amberowl, © 2026 Jakob Kretz. Licensed under Apache-2.0.
"""Map findings to compliance frameworks by their CWE.

Audit and compliance readers ask "which OWASP Top 10 categories did this
test hit?" rather than "which CWEs". Each finding is mapped through its CWE
to the OWASP Top 10 (2021) category lists and the CWE Top 25 (2024) ranking.
Known-CVE dependency findings always count as A06 (vulnerable and outdated
components). The mapping is mechanical: a finding without a CWE, or with a
CWE neither list names, is listed as unmapped instead of guessed.
"""

from __future__ import annotations

import re
from typing import Any

from strix.core.retest import as_list, as_mapping


COMPLIANCE_FILENAME = "compliance.json"

# fmt: off
OWASP_TOP10_2021: dict[str, tuple[str, frozenset[int]]] = {
    "A01": ("Broken Access Control", frozenset({
        22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402,
        425, 441, 497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863,
        913, 922, 1275,
    })),
    "A02": ("Cryptographic Failures", frozenset({
        259, 261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330,
        331, 335, 336, 337, 338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916,
    })),
    "A03": ("Injection", frozenset({
        20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98,
        99, 100, 113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917,
    })),
    "A04": ("Insecure Design", frozenset({
        73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419,
        430, 434, 444, 451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650,
        653, 656, 657, 799, 807, 840, 841, 927, 1021, 1173,
    })),
    "A05": ("Security Misconfiguration", frozenset({
        2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776,
        942, 1004, 1032, 1174,
    })),
    "A06": ("Vulnerable and Outdated Components", frozenset({937, 1035, 1104})),
    "A07": ("Identification and Authentication Failures", frozenset({
        255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384,
        521, 613, 620, 640, 798, 940, 1216,
    })),
    "A08": ("Software and Data Integrity Failures", frozenset({
        345, 353, 426, 494, 502, 565, 784, 829, 830, 915,
    })),
    "A09": ("Security Logging and Monitoring Failures", frozenset({117, 223, 532, 778})),
    "A10": ("Server-Side Request Forgery (SSRF)", frozenset({918})),
}

# Rank order of the 2024 CWE Top 25 Most Dangerous Software Weaknesses.
CWE_TOP25_2024: tuple[int, ...] = (
    79, 787, 89, 352, 22, 125, 78, 416, 862, 434, 94, 20, 77, 287, 269, 502, 200,
    863, 918, 119, 476, 798, 190, 400, 306,
)
# fmt: on

_TOP25_RANK = {cwe: rank for rank, cwe in enumerate(CWE_TOP25_2024, 1)}
_CWE_RE = re.compile(r"(?i)(?:cwe)?[\s:_-]*(\d{1,5})")


def cwe_number(value: Any) -> int | None:
    """``CWE-89`` / ``cwe: 89`` / ``89`` -> 89; anything else -> None."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if not isinstance(value, str):
        return None
    match = _CWE_RE.fullmatch(value.strip())
    return int(match.group(1)) if match else None


def map_finding(report: dict[str, Any]) -> dict[str, Any]:
    """The compliance categories one finding falls into."""
    cwe = cwe_number(report.get("cwe"))
    owasp = [
        code for code, (_title, cwes) in OWASP_TOP10_2021.items() if cwe is not None and cwe in cwes
    ]
    if report.get("finding_class") == "dependency_cve" and "A06" not in owasp:
        owasp.append("A06")
        owasp.sort()
    entry: dict[str, Any] = {
        "id": report.get("id"),
        "title": report.get("title", ""),
        "severity": str(report.get("severity") or "").lower(),
        "cwe": f"CWE-{cwe}" if cwe is not None else None,
        "owasp_top10_2021": owasp,
    }
    if cwe is not None and cwe in _TOP25_RANK:
        entry["cwe_top25_2024_rank"] = _TOP25_RANK[cwe]
    return entry


def build_compliance_document(reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Per-finding mapping plus per-category rollups for ``compliance.json``."""
    findings = [map_finding(r) for r in reports if r.get("id")]
    categories: dict[str, dict[str, Any]] = {
        code: {"title": title, "finding_ids": []}
        for code, (title, _cwes) in OWASP_TOP10_2021.items()
    }
    top25: list[dict[str, Any]] = []
    unmapped: list[str] = []
    for entry in findings:
        for code in entry["owasp_top10_2021"]:
            categories[code]["finding_ids"].append(entry["id"])
        if "cwe_top25_2024_rank" in entry:
            top25.append(
                {"id": entry["id"], "cwe": entry["cwe"], "rank": entry["cwe_top25_2024_rank"]}
            )
        if not entry["owasp_top10_2021"]:
            unmapped.append(entry["id"])
    top25.sort(key=lambda item: (item["rank"], str(item["id"])))
    return {
        "frameworks": {"owasp_top10": "2021", "cwe_top25": "2024"},
        "note": "Mapped mechanically from each finding's CWE; not a compliance audit.",
        "owasp_top10_2021": categories,
        "cwe_top25_2024": top25,
        "unmapped": unmapped,
        "findings": findings,
    }


def owasp_label(codes: list[str]) -> str:
    """``A03 Injection, A10 Server-Side Request Forgery (SSRF)`` for report text."""
    known = [code for code in codes if code in OWASP_TOP10_2021]
    return ", ".join(f"{code} {OWASP_TOP10_2021[code][0]}" for code in known)


def render_compliance_markdown(document: dict[str, Any]) -> str:
    if not as_list(document.get("findings")):
        return ""
    lines = [
        "## Compliance Mapping",
        "",
        "Mapped from each finding's CWE to the OWASP Top 10 (2021) and the CWE Top 25 "
        "(2024). This shows which categories the findings fall into; it is not a "
        "compliance audit, and a category without findings was not necessarily tested.",
        "",
        "| OWASP Top 10 (2021) | Findings |",
        "| --- | --- |",
    ]
    categories = as_mapping(document.get("owasp_top10_2021")) or {}
    for code, raw in categories.items():
        category = as_mapping(raw) or {}
        ids = ", ".join(str(i) for i in as_list(category.get("finding_ids"))) or "-"
        lines.append(f"| {code} {category.get('title', '')} | {ids} |")
    top25 = [as_mapping(raw) or {} for raw in as_list(document.get("cwe_top25_2024"))]
    if top25:
        lines.extend(["", "**CWE Top 25 (2024):**", ""])
        lines.extend(f"- #{item.get('rank')} {item.get('cwe')}: {item.get('id')}" for item in top25)
    unmapped = [str(i) for i in as_list(document.get("unmapped"))]
    if unmapped:
        lines.extend(
            ["", f"**Not mapped** (no CWE, or a CWE outside both lists): {', '.join(unmapped)}"]
        )
    return "\n".join(lines).rstrip() + "\n"
