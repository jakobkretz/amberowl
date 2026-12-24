# Part of amberowl, © 2026 Jakob Kretz. Licensed under Apache-2.0.
"""App model tools: record business-logic invariants and turn them into tests.

``record_invariant`` stores a typed rule of the application (see
``invariants.py``) and adds one ``needs_follow_up`` coverage row per test
hypothesis it implies. ``list_invariants`` shows every rule with the state of
its hypotheses, so the agent sees which angles are still open.

Mirrored to ``{state_dir}/app_model.json`` for resume, like the other ledgers.
The threat model stays the place for the narrative (actors, trust boundaries);
this is the structured part that drives testing.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast

from agents import RunContextWrapper, function_tool

from strix.core.retest import as_list, as_mapping
from strix.tools.app_model.invariants import KINDS, MIN_FLOW_STEPS, expand, kinds_help
from strix.tools.coverage.tools import (
    caller_identity,
    get_coverage_entries,
    record_coverage_entry,
    update_coverage_entry,
)


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

APP_MODEL_FILENAME = "app_model.json"
MAX_INVARIANTS = 100
MAX_ENDPOINTS = 20
_MAX_SUBJECT = 200
_MAX_TEXT = 300
_MAX_DETAIL = 2000
_MAX_EVIDENCE = 800
_EVIDENCE_ENDPOINTS = 3

_lock = threading.RLock()
_invariants: dict[str, dict[str, Any]] = {}
_path: Path | None = None


def hydrate_app_model(state_dir: Path | None) -> None:
    """Reset the model and reload what a resumed run already recorded."""
    global _path  # noqa: PLW0603
    with _lock:
        _invariants.clear()
        _path = state_dir / APP_MODEL_FILENAME if state_dir is not None else None
        if _path is None or not _path.exists():
            return
        try:
            data: Any = json.loads(_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            aside = _path.with_name(_path.name + ".corrupt")
            try:
                _path.replace(aside)
            except OSError:
                aside = _path
            logger.exception("app model at %s is unreadable; kept as %s", _path, aside)
            return
        for raw in as_list(data):
            entry = _valid_entry(raw)
            if entry is not None:
                _invariants[entry["id"]] = entry


def _valid_entry(raw: object) -> dict[str, Any] | None:
    entry = as_mapping(raw)
    if entry is None:
        return None
    rows = as_mapping(entry.get("coverage_rows", {}))
    if not (
        isinstance(entry.get("id"), str)
        and entry.get("kind") in KINDS
        and isinstance(entry.get("subject"), str)
        and isinstance(entry.get("endpoints"), list)
        and rows is not None
    ):
        return None
    return {**entry, "coverage_rows": {str(k): str(v) for k, v in rows.items()}}


def _next_id_locked() -> str:
    numbers = [int(key[4:]) for key in _invariants if key.startswith("inv-") and key[4:].isdigit()]
    return f"inv-{max(numbers, default=0) + 1:03d}"


def get_invariants() -> list[dict[str, Any]]:
    with _lock:
        return [dict(entry) for entry in _invariants.values()]


def _persist_locked() -> None:
    if _path is None:
        return
    try:
        _path.parent.mkdir(parents=True, exist_ok=True)
        tmp = _path.with_name(f".{_path.name}.tmp")
        tmp.write_text(json.dumps(list(_invariants.values()), default=str), encoding="utf-8")
        tmp.replace(_path)
    except OSError:
        logger.exception("could not persist the app model to %s", _path)


def _clean(value: str, limit: int) -> str:
    return " ".join(str(value).split())[:limit]


def _validate(kind: str, subject: str, endpoints: list[str]) -> str | None:
    if kind not in KINDS:
        return f"Unknown kind {kind!r}. Use one of: {kinds_help()}"
    if not subject:
        return "subject is required: name the object, value, flow or identifier the rule is about"
    if not endpoints:
        return "endpoints is required: the requests the rule applies to (for step_order, in order)"
    if kind == "step_order" and len(endpoints) < MIN_FLOW_STEPS:
        return "step_order needs at least two steps, in the order the flow runs them."
    if len(endpoints) > MAX_ENDPOINTS:
        return f"At most {MAX_ENDPOINTS} endpoints per invariant."
    return None


def record_invariant_impl(
    *,
    kind: str,
    subject: str,
    endpoints: list[str],
    detail: str,
    agent_id: str | None,
    agent_name: str | None,
    with_coverage: bool,
) -> dict[str, Any]:
    kind = kind.strip().lower()
    subject = _clean(subject, _MAX_SUBJECT)
    endpoints = [e for e in (_clean(e, _MAX_TEXT) for e in endpoints) if e]
    detail = " ".join(str(detail).split())[:_MAX_DETAIL]
    error = _validate(kind, subject, endpoints)
    if error is not None:
        return {"success": False, "error": error}

    hypotheses, trimmed = expand(kind, endpoints)
    shown = ", ".join(endpoints[:_EVIDENCE_ENDPOINTS])
    if len(endpoints) > _EVIDENCE_ENDPOINTS:
        shown += f" (+{len(endpoints) - _EVIDENCE_ENDPOINTS} more)"
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    with _lock:
        existing = next(
            (
                inv
                for inv in _invariants.values()
                if inv["kind"] == kind and inv["subject"].lower() == subject.lower()
            ),
            None,
        )
        if existing is None and len(_invariants) >= MAX_INVARIANTS:
            return {"success": False, "error": f"At most {MAX_INVARIANTS} invariants per scan."}
        invariant_id = existing["id"] if existing else _next_id_locked()
        old_rows: dict[str, str] = dict(existing["coverage_rows"]) if existing else {}
        live = {e["entry_id"]: e for e in get_coverage_entries()} if with_coverage else {}

        rows: dict[str, str] = {}
        items: list[dict[str, Any]] = []
        for hypothesis in hypotheses:
            item: dict[str, Any] = {"title": hypothesis.title, "how": hypothesis.how}
            entry_id = old_rows.get(hypothesis.key)
            if with_coverage and (entry_id is None or entry_id not in live):
                evidence = (
                    f"Invariant {invariant_id}: {detail or KINDS[kind].meaning} "
                    f"Test: {hypothesis.how}. Endpoints: {shown}"
                )[:_MAX_EVIDENCE]
                recorded = record_coverage_entry(
                    surface=subject,
                    risk_area=f"business logic ({kind}): {hypothesis.title}"[:_MAX_TEXT],
                    outcome="needs_follow_up",
                    evidence=evidence,
                    agent_id=agent_id,
                    agent_name=agent_name,
                )
                entry_id = recorded.get("entry_id") or recorded.get("existing_entry_id")
            if entry_id:
                rows[hypothesis.key] = str(entry_id)
                item["coverage_entry_id"] = str(entry_id)
            items.append(item)

        superseded: list[str] = []
        in_use = set(rows.values())
        for key, entry_id in old_rows.items():
            # Same test under a new key (identical title) adopted the old row: keep it.
            if key in rows or entry_id in in_use:
                continue
            if str(live.get(entry_id, {}).get("outcome", "")) == "needs_follow_up":
                update_coverage_entry(
                    entry_id=entry_id,
                    outcome="not_applicable",
                    evidence=f"Superseded: invariant {invariant_id} was recorded again with "
                    "other steps; this test no longer describes the flow.",
                    agent_id=agent_id,
                    agent_name=agent_name,
                )
                superseded.append(entry_id)

        _invariants[invariant_id] = {
            "id": invariant_id,
            "kind": kind,
            "subject": subject,
            "endpoints": endpoints,
            "detail": detail,
            "coverage_rows": rows,
            "recorded_by": (existing or {}).get("recorded_by") or agent_name or agent_id or "",
            "updated_by": agent_name or agent_id or "",
            "created_at": (existing or {}).get("created_at") or now,
            "updated_at": now,
        }
        _persist_locked()

    message = (
        "Each hypothesis is now an open coverage row: test it, then close the row with "
        "update_coverage (reported / ruled_out with the evidence / not_applicable with the reason)."
        if with_coverage
        else "Coverage tools are off: use the hypotheses as a checklist."
    )
    result: dict[str, Any] = {
        "success": True,
        "invariant_id": invariant_id,
        "updated": existing is not None,
        "hypotheses": items,
        "message": message,
    }
    if trimmed:
        result["note"] = (
            f"{trimmed} more test(s) were left out (at most {len(hypotheses)} per rule); "
            "split a long flow into shorter ones to get them."
        )
    if superseded:
        result["superseded_rows"] = superseded
    return result


def list_invariants_impl() -> dict[str, Any]:
    outcomes = {e["entry_id"]: str(e.get("outcome", "")) for e in get_coverage_entries()}
    out: list[dict[str, Any]] = []
    open_total = 0
    for invariant in get_invariants():
        rows = cast("dict[str, str]", invariant.get("coverage_rows") or {})
        states = {key: outcomes.get(entry_id, "missing") for key, entry_id in rows.items()}
        # A missing row was lost (e.g. a corrupt ledger); recording the rule again reopens it.
        still_open = sorted(
            key for key, state in states.items() if state in {"needs_follow_up", "missing"}
        )
        open_total += len(still_open)
        out.append(
            {
                "id": invariant["id"],
                "kind": invariant["kind"],
                "subject": invariant["subject"],
                "endpoints": invariant["endpoints"],
                "hypotheses": states,
                "open": still_open,
            }
        )
    return {"success": True, "invariants": out, "open_hypotheses": open_total}


def _coverage_enabled(ctx: RunContextWrapper[Any]) -> bool:
    raw: object = ctx.context
    inner = cast("dict[str, Any]", raw) if isinstance(raw, dict) else {}
    return bool(inner.get("coverage_tools", True))


@function_tool(timeout=30)
async def record_invariant(
    ctx: RunContextWrapper[Any],
    kind: str,
    subject: str,
    endpoints: list[str],
    detail: str = "",
) -> str:
    """Record a business rule of the target and get the tests that try to break it.

    Use it as soon as you understand what must hold in the application:
    while mapping flows, and whenever a response teaches you a rule. Each
    rule expands into the ways such rules usually break, and each of those
    becomes an open coverage row to test and close.

    Args:
        kind: One of
            ``ownership`` (objects only for their owner),
            ``role_gate`` (action reserved for a role),
            ``server_side_value`` (price/total/role/owner decided by the server),
            ``step_order`` (flow steps must happen in order),
            ``single_use`` (coupon/invite/code works once),
            ``conservation`` (balance/stock/points never created from nothing),
            ``unique_identity`` (username/email names exactly one account),
            ``token_binding`` (reset/invite token bound to one user, used once, never exposed),
            ``session_lifecycle`` (sessions end on logout/password change, claims from server),
            ``rate_limit`` (guessable secrets protected by attempt limits).
        subject: What the rule is about, e.g. "order total", "checkout flow",
            "WELCOME coupons", "username". Recording the same kind and subject
            again updates it.
        endpoints: The requests it applies to, e.g. ``["POST /api/cart/checkout"]``.
            For ``step_order`` list the steps in order (at least two); recording
            it again with other steps closes the tests that no longer apply.
        detail: The rule in one or two sentences, and how you learned it.
    """
    agent_id, agent_name = caller_identity(ctx)
    result = await asyncio.to_thread(
        lambda: record_invariant_impl(
            kind=kind,
            subject=subject,
            endpoints=list(endpoints),
            detail=detail,
            agent_id=agent_id,
            agent_name=agent_name,
            with_coverage=_coverage_enabled(ctx),
        )
    )
    return json.dumps(result, ensure_ascii=False, default=str)


@function_tool(timeout=30)
async def list_invariants(ctx: RunContextWrapper[Any]) -> str:
    """List the recorded business rules and which of their tests are still open."""
    return json.dumps(await asyncio.to_thread(list_invariants_impl), ensure_ascii=False)
