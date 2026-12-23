"""What the answers of a web origin say about headers, cookies, CORS and exposed files.

Pure functions: the same answers always give the same results.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit


if TYPE_CHECKING:
    from collections.abc import Mapping

FOREIGN_ORIGIN = "https://amberowl-check.invalid"
_STANDARD_FILES = (
    "/robots.txt",
    "/.well-known/security.txt",
    "/.git/HEAD",
    "/.env",
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
)
_MAX_TEXT = 160
_LOCAL_NAMES = frozenset({"localhost", "host.docker.internal"})


@dataclass(frozen=True)
class CheckSpec:
    """A check that always runs; ``wstg`` is its number in the OWASP testing guide."""

    id: str
    wstg: str
    name: str


HEADERS = CheckSpec("AO-WEB-HEADERS", "WSTG-CONF-14", "security headers")
COOKIES = CheckSpec("AO-WEB-COOKIES", "WSTG-SESS-02", "cookie attributes")
CORS = CheckSpec("AO-WEB-CORS", "WSTG-CLNT-07", "cross-origin access")
FILES = CheckSpec("AO-WEB-FILES", "WSTG-CONF-04", "exposed standard files")
PLAIN_HTTP = CheckSpec("AO-WEB-PLAINHTTP", "WSTG-CRYP-03", "redirect to HTTPS")
WEB_CHECKS = (HEADERS, COOKIES, CORS, FILES, PLAIN_HTTP)


@dataclass
class CheckResult:
    """One check on one origin.

    ``status`` is ``done``, ``partial``, ``failed``, ``skipped`` or ``not_applicable``.
    ``leads`` are for an agent to confirm; ``findings`` name templates the output proves.
    """

    spec: CheckSpec
    asset: str
    status: str = "done"
    reason: str = ""
    observations: dict[str, str] = field(default_factory=dict[str, str])
    leads: list[str] = field(default_factory=list[str])
    findings: dict[str, list[str]] = field(default_factory=dict[str, list[str]])

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.spec.id,
            "wstg": self.spec.wstg,
            "name": self.spec.name,
            "asset": self.asset,
            "status": self.status,
            "reason": self.reason,
            "observations": dict(sorted(self.observations.items())),
            "leads": sorted(self.leads),
            "findings": {name: sorted(facts) for name, facts in sorted(self.findings.items())},
        }


def clean(text: Any, limit: int = _MAX_TEXT) -> str:
    """Text of the target as one short printable line, without markup of ours."""
    line = "".join(ch if ch.isprintable() else " " for ch in str(text))
    line = " ".join(line.replace("<", "(").replace(">", ")").replace("`", "'").split())
    return line if len(line) <= limit else f"{line[: limit - 3]}..."


def is_local(host: str) -> bool:
    """Whether ``host`` is this computer or a private address."""
    name = host.lower().strip("[]")
    if name in _LOCAL_NAMES or name.endswith((".localhost", ".test", ".local")):
        return True
    try:
        return not ipaddress.ip_address(name).is_global
    except ValueError:
        return False


def requests_for(url: str, *, plain_http: bool) -> list[dict[str, Any]]:
    """The requests of all web checks for one start URL, in a fixed order."""
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    requests: list[dict[str, Any]] = [
        {"url": url, "follow": True},
        {"url": url, "headers": {"Origin": FOREIGN_ORIGIN}},
        {"url": url, "headers": {"Origin": "null"}},
        *({"url": f"{origin}{path}"} for path in _STANDARD_FILES),
    ]
    if plain_http:
        requests.append({"url": f"http://{parts.hostname}/"})
    return requests


def _header(answer: Mapping[str, Any], name: str) -> str:
    values = [str(v) for k, v in answer.get("headers") or [] if str(k).lower() == name]
    return ", ".join(values)


def _failure(answer: Mapping[str, Any]) -> str:
    if "error" in answer:
        return clean(answer["error"])
    return ""


def _headers(asset: str, page: Mapping[str, Any]) -> CheckResult:
    result = CheckResult(HEADERS, asset)
    if reason := _failure(page):
        result.status, result.reason = "failed", reason
        return result
    if 300 <= page["status"] < 400:
        result.status = "not_applicable"
        result.reason = f"redirects to another site: {clean(_header(page, 'location'))}"
        return result
    policy = _header(page, "content-security-policy")
    found = {
        "x-content-type-options": _header(page, "x-content-type-options"),
    }
    if "html" in _header(page, "content-type").lower():
        frame = _header(page, "x-frame-options")
        found |= {
            "content-security-policy": policy,
            "referrer-policy": _header(page, "referrer-policy"),
            "x-frame-options": frame or ("frame-ancestors" in policy.lower() and "by CSP") or "",
        }
    host = urlsplit(asset).hostname or ""
    if asset.startswith("https:") and not is_local(host):
        found["strict-transport-security"] = _header(page, "strict-transport-security")
    result.observations = {
        # A nonce is new in every answer.
        name: re.sub(r"'nonce-[^']*'", "'nonce-*'", clean(value, 400)) if value else "missing"
        for name, value in found.items()
    }
    if missing := [name for name, value in found.items() if not value]:
        result.findings["headers"] = [f"{asset}: {name}" for name in missing]
    return result


def _cookies(asset: str, page: Mapping[str, Any]) -> CheckResult:
    result = CheckResult(COOKIES, asset)
    if reason := _failure(page):
        result.status, result.reason = "failed", reason
        return result
    sets = [
        str(value)
        for headers in [*(page.get("hops") or []), page.get("headers") or []]
        for key, value in headers
        if str(key).lower() == "set-cookie"
    ]
    for cookie in sets:
        head, *attributes = cookie.split(";")
        # The name only: the value can be a session.
        name = clean(head.partition("=")[0], 80)
        flags = {part.partition("=")[0].strip().lower() for part in attributes}
        wanted = ["httponly", "samesite", *(["secure"] if asset.startswith("https:") else [])]
        missing = [flag for flag in wanted if flag not in flags]
        result.observations[name] = f"without {', '.join(missing)}" if missing else "all set"
        if missing:
            result.leads.append(f"cookie {name} is set without {', '.join(missing)}")
    if not sets:
        result.observations["cookies"] = "none on the start page"
    return result


def _cors(asset: str, foreign: Mapping[str, Any], null: Mapping[str, Any]) -> CheckResult:
    result = CheckResult(CORS, asset)
    if reason := _failure(foreign) or _failure(null):
        result.status, result.reason = "failed", reason
        return result
    for label, sent, answer in (
        ("a foreign origin", FOREIGN_ORIGIN, foreign),
        ("the origin null", "null", null),
    ):
        allowed = _header(answer, "access-control-allow-origin").strip()
        credentials = _header(answer, "access-control-allow-credentials").lower() == "true"
        if allowed == sent:
            how = "with credentials" if credentials else "without credentials"
            result.observations[label] = f"allowed {how}"
            result.leads.append(f"{label} is allowed {how} on the start page")
        else:
            result.observations[label] = "any origin, no credentials" if allowed == "*" else "no"
    return result


def _is_api_description(body: str) -> bool:
    try:
        document = json.loads(body)
    except ValueError:
        # A long description is cut off by the read limit.
        return re.match(r'\s*\{\s*"(?:openapi|swagger)"\s*:', body) is not None
    return isinstance(document, dict) and ("openapi" in document or "swagger" in document)


def _exposed(path: str, body: str) -> str:
    """What the content proves, or "" - many sites answer 200 to every path."""
    if path == "/.git/HEAD" and re.match(r"(ref: refs/|[0-9a-f]{40}\s*$)", body):
        return "Git repository is readable"
    if path == "/.env" and re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=", body) and "<html" not in body:
        return "environment file is readable (values not shown here)"
    if path in {"/openapi.json", "/swagger.json", "/v3/api-docs"} and _is_api_description(body):
        return "API description is readable"
    return ""


def _files(asset: str, answers: list[Mapping[str, Any]]) -> CheckResult:
    result = CheckResult(FILES, asset)
    failed = [reason for answer in answers if (reason := _failure(answer))]
    if failed:
        result.status = "failed" if len(failed) == len(answers) else "partial"
        result.reason = failed[0]
    for path, answer in zip(_STANDARD_FILES, answers, strict=True):
        if _failure(answer):
            continue
        body = str(answer["body"]) if answer["status"] == 200 else ""
        if what := _exposed(path, body):
            result.observations[path] = what
            result.leads.append(f"{path}: {what}")
        elif path == "/robots.txt" and re.search(r"(?im)^\s*(user-agent|disallow)\s*:", body):
            paths = sorted(set(re.findall(r"(?im)^\s*disallow\s*:\s*(\S+)", body)))
            listed = clean(", ".join(paths[:20]), 400) or "nothing"
            result.observations[path] = f"names {listed}"
        elif path.endswith("security.txt"):
            present = re.search(r"(?im)^\s*contact\s*:", body) is not None
            result.observations[path] = "present" if present else "missing"
        else:
            result.observations[path] = "not found"
    return result


def _plain_http(asset: str, answer: Mapping[str, Any] | None, reason: str) -> CheckResult:
    result = CheckResult(PLAIN_HTTP, asset)
    if answer is None:
        result.status, result.reason = "not_applicable", reason
        return result
    if failure := _failure(answer):
        if failure.startswith("the target answered"):
            result.status, result.reason = "failed", failure
        else:
            result.observations["http"] = "not reachable"
        return result
    location = _header(answer, "location")
    if 200 <= answer["status"] < 300:
        result.observations["http"] = "serves content"
        host = urlsplit(asset).hostname
        result.findings["plain_http"] = [f"http://{host}/ answers {answer['status']}"]
    elif 300 <= answer["status"] < 400 and location.lower().startswith("https:"):
        result.observations["http"] = "redirects to HTTPS"
    else:
        result.observations["http"] = f"answers {answer['status']} without a redirect to HTTPS"
    return result


def evaluate(
    asset: str, answers: list[dict[str, Any]], *, plain_http_reason: str = ""
) -> list[CheckResult]:
    """Results of all web checks for the answers to :func:`requests_for`."""
    page, foreign, null, *rest = answers
    files = rest[: len(_STANDARD_FILES)]
    plain = rest[len(_STANDARD_FILES) :]
    return [
        _headers(asset, page),
        _cookies(asset, page),
        _cors(asset, foreign, null),
        _files(asset, list(files)),
        _plain_http(asset, plain[0] if plain else None, plain_http_reason),
    ]
