# Part of amberowl, © 2026 Jakob Kretz. Licensed under Apache-2.0.
"""App model: invariants expand into hypotheses, which become open coverage rows."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents.tool_context import ToolContext

from strix.agents import factory
from strix.report.state import ReportState
from strix.tools.app_model import tools as model
from strix.tools.app_model.invariants import KINDS, MAX_HYPOTHESES, expand
from strix.tools.coverage.tools import (
    _update_impl,
    get_coverage_entries,
    hydrate_coverage_from_disk,
    record_coverage_entry,
)


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture(autouse=True)
def stores(tmp_path: Path) -> Iterator[Path]:
    hydrate_coverage_from_disk(tmp_path)
    model.hydrate_app_model(tmp_path)
    yield tmp_path
    model.hydrate_app_model(None)


def _record(**overrides: Any) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "kind": "server_side_value",
        "subject": "order total",
        "endpoints": ["POST /api/cart/checkout"],
        "detail": "The total must come from catalogue prices.",
        "agent_id": "agent-1",
        "agent_name": "logic-tester",
        "with_coverage": True,
    }
    kwargs.update(overrides)
    return model.record_invariant_impl(**kwargs)


def test_every_kind_expands_into_capped_hypotheses() -> None:
    for name in KINDS:
        hypotheses, trimmed = expand(name, ["POST /a", "POST /b", "POST /c"])
        assert trimmed == 0, name
        assert 1 <= len(hypotheses) <= MAX_HYPOTHESES, name
        assert len({h.key for h in hypotheses}) == len(hypotheses), name
        assert all(h.title and h.how for h in hypotheses), name


def test_step_order_hypotheses_follow_the_steps() -> None:
    steps = ["POST /checkout/start", "POST /checkout/pay", "POST /checkout/confirm"]
    titles = [h.title for h in expand("step_order", steps)[0]]
    assert "'POST /checkout/confirm' works without 'POST /checkout/pay'" in titles
    assert "'POST /checkout/pay' works without 'POST /checkout/start'" in titles
    assert "'POST /checkout/confirm' can be repeated" in titles
    assert any("different order" in t for t in titles)
    two = [h.key for h in expand("step_order", steps[:2])[0]]
    assert not any(key.startswith("reorder") for key in two)
    assert expand("step_order", steps[:1]) == ([], 0)


def test_long_flows_keep_the_fixed_tests_and_the_last_skips() -> None:
    steps = [f"POST /step/{i}" for i in range(15)]
    hypotheses, trimmed = expand("step_order", steps)
    assert len(hypotheses) == MAX_HYPOTHESES
    assert trimmed == 14 + 3 - MAX_HYPOTHESES
    keys = [h.key.split(":")[0] for h in hypotheses]
    assert keys[:3] == ["replay_last", "swap_between_steps", "reorder"]
    assert hypotheses[3].title == "'POST /step/14' works without 'POST /step/13'"
    result = _record(kind="step_order", subject="wizard", endpoints=steps)
    assert "split a long flow" in result["note"]


def test_bench_shop_logic_bugs_each_get_a_matching_hypothesis() -> None:
    """The seeded logic bugs of bench_shop are each one hypothesis of a natural rule."""
    expected = {
        ("server_side_value", "the client sets the value"),  # BS-03 client price
        ("server_side_value", "the value is checked in one copy and used from another"),  # BS-06
        ("single_use", "parallel use beats the check"),  # BS-05 coupon race
        ("unique_identity", "Unicode variants collide after normalization"),  # BS-07
        ("token_binding", "the token appears in an API response"),  # BS-09
    }
    for kind, title in expected:
        assert title in {h.title for h in expand(kind, ["POST /x"])[0]}, (kind, title)
    confirm = expand("step_order", ["POST /checkout/start", "POST /pay", "POST /confirm"])
    assert "'POST /confirm' works without 'POST /pay'" in {h.title for h in confirm[0]}  # BS-04


def test_record_adds_one_open_coverage_row_per_hypothesis() -> None:
    result = _record()
    assert result["success"] is True
    assert result["invariant_id"] == "inv-001"
    rows = get_coverage_entries()
    assert len(rows) == len(result["hypotheses"]) == len(expand("server_side_value", [])[0])
    assert {r["outcome"] for r in rows} == {"needs_follow_up"}
    assert all(r["surface"] == "order total" for r in rows)
    assert all(r["risk_area"].startswith("business logic (server_side_value): ") for r in rows)
    assert "POST /api/cart/checkout" in rows[0]["evidence"]
    assert all("coverage_entry_id" in h for h in result["hypotheses"])


def test_recording_again_updates_without_duplicate_rows() -> None:
    first = _record()
    second = _record(subject="Order Total", endpoints=["POST /api/cart/checkout", "PUT /cart"])
    assert second["invariant_id"] == first["invariant_id"]
    assert second["updated"] is True
    assert len(get_coverage_entries()) == len(first["hypotheses"])
    assert model.get_invariants()[0]["endpoints"] == ["POST /api/cart/checkout", "PUT /cart"]


def test_list_shows_which_hypotheses_are_still_open() -> None:
    result = _record(kind="single_use", subject="WELCOME10", endpoints=["POST /coupons/redeem"])
    race = next(h for h in result["hypotheses"] if h["title"] == "parallel use beats the check")
    closed = _update_impl(
        entry_id=race["coverage_entry_id"],
        outcome="reported",
        evidence="vuln-0003: five parallel redeems all succeeded",
        agent_id="agent-1",
        agent_name="logic-tester",
    )
    assert closed["success"] is True

    listed = model.list_invariants_impl()
    invariant = listed["invariants"][0]
    assert invariant["hypotheses"]["race"] == "reported"
    assert "race" not in invariant["open"]
    assert listed["open_hypotheses"] == len(expand("single_use", [])[0]) - 1


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"kind": "magic"}, "Unknown kind"),
        ({"subject": "  "}, "subject is required"),
        ({"endpoints": []}, "endpoints is required"),
        ({"endpoints": [f"GET /{i}" for i in range(21)]}, "At most 20"),
        ({"kind": "step_order", "endpoints": ["POST /only"]}, "at least two steps"),
    ],
)
def test_invalid_invariants_are_refused(overrides: dict[str, Any], error: str) -> None:
    result = _record(**overrides)
    assert result["success"] is False
    assert error in result["error"]
    assert get_coverage_entries() == []


def test_without_coverage_the_hypotheses_are_a_checklist() -> None:
    result = _record(with_coverage=False)
    assert result["success"] is True
    assert get_coverage_entries() == []
    assert "checklist" in result["message"]


def test_model_persists_and_survives_a_corrupt_file(stores: Path) -> None:
    _record()
    model.hydrate_app_model(stores)
    assert [inv["id"] for inv in model.get_invariants()] == ["inv-001"]
    (stores / "app_model.json").write_text("[{", encoding="utf-8")
    model.hydrate_app_model(stores)
    assert model.get_invariants() == []
    assert (stores / "app_model.json.corrupt").exists()


async def test_tools_round_trip() -> None:
    ctx: ToolContext[Any] = ToolContext(
        context={"agent_id": "agent-1"},
        tool_name="record_invariant",
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    args = {
        "kind": "step_order",
        "subject": "checkout",
        "endpoints": ["POST /checkout/start", "POST /checkout/pay", "POST /checkout/confirm"],
    }
    recorded = json.loads(
        cast("str", await model.record_invariant.on_invoke_tool(ctx, json.dumps(args)))
    )
    assert recorded["success"] is True
    listed = json.loads(cast("str", await model.list_invariants.on_invoke_tool(ctx, "{}")))
    assert listed["invariants"][0]["kind"] == "step_order"
    assert listed["open_hypotheses"] == len(recorded["hypotheses"])


def test_app_model_tools_follow_the_coverage_switch() -> None:
    names = {"record_invariant", "list_invariants"}
    for is_root in (True, False):
        on = {t.name for t in factory.build_strix_agent(is_root=is_root).tools}
        off = {
            t.name for t in factory.build_strix_agent(is_root=is_root, coverage_tools=False).tools
        }
        assert names <= on
        assert not names & off


def test_report_state_writes_the_app_model(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    _record()
    state = ReportState(run_name="logic-run")
    state.save_run_data(mark_complete=True)
    saved = json.loads((state.get_run_dir() / "app_model.json").read_text())
    assert saved[0]["kind"] == "server_side_value"


def _outcome(entry_id: str) -> str:
    return next(e["outcome"] for e in get_coverage_entries() if e["entry_id"] == entry_id)


def test_re_recording_a_flow_with_other_steps_retires_stale_rows() -> None:
    first = _record(kind="step_order", subject="checkout", endpoints=["POST /cart", "POST /pay"])
    rows = {h["title"]: h["coverage_entry_id"] for h in first["hypotheses"]}
    skip_pay = rows["'POST /pay' works without 'POST /cart'"]
    replay_pay = rows["'POST /pay' can be repeated"]
    _update_impl(
        entry_id=replay_pay,
        outcome="ruled_out",
        evidence="second pay returned 409",
        agent_id="a",
        agent_name="a",
    )

    second = _record(
        kind="step_order",
        subject="checkout",
        endpoints=["POST /cart", "POST /pay", "POST /confirm"],
    )
    titles = {h["title"]: h.get("coverage_entry_id") for h in second["hypotheses"]}
    # Unchanged step pair keeps its row; the new steps get new rows.
    assert titles["'POST /pay' works without 'POST /cart'"] == skip_pay
    assert "'POST /confirm' works without 'POST /pay'" in titles
    # The old "repeat pay" test no longer describes the flow: closed result is left alone,
    # open stale rows are retired.
    assert _outcome(replay_pay) == "ruled_out"
    assert "superseded_rows" not in second
    assert model.list_invariants_impl()["open_hypotheses"] == len(second["hypotheses"])

    # Dropping "pay" from the flow: its open tests no longer apply.
    third = _record(
        kind="step_order", subject="checkout", endpoints=["POST /cart", "POST /confirm"]
    )
    assert skip_pay in third["superseded_rows"]
    assert all(_outcome(row) == "not_applicable" for row in third["superseded_rows"])
    assert _outcome(replay_pay) == "ruled_out"
    assert model.list_invariants_impl()["open_hypotheses"] == len(third["hypotheses"])


def test_closed_rows_are_not_reopened_or_duplicated() -> None:
    first = _record()
    entry = first["hypotheses"][0]["coverage_entry_id"]
    _update_impl(entry_id=entry, outcome="ruled_out", evidence="ok", agent_id="a", agent_name="a")
    _record()
    assert _outcome(entry) == "ruled_out"
    assert len(get_coverage_entries()) == len(first["hypotheses"])


def test_lost_coverage_rows_count_as_open_and_are_reopened(stores: Path) -> None:
    first = _record()
    hydrate_coverage_from_disk(stores / "elsewhere")  # the ledger is gone
    listed = model.list_invariants_impl()
    assert listed["open_hypotheses"] == len(first["hypotheses"])
    again = _record()
    assert len(get_coverage_entries()) == len(first["hypotheses"])
    assert {h["coverage_entry_id"] for h in again["hypotheses"]}.isdisjoint(
        {h["coverage_entry_id"] for h in first["hypotheses"]}
    )


def test_ids_stay_unique_after_gaps_and_bad_entries(stores: Path) -> None:
    good = {"kind": "ownership", "subject": "orders", "endpoints": ["GET /o"], "coverage_rows": {}}
    data = [
        {**good, "id": "inv-001"},
        {"id": "inv-002"},  # wrong shape: skipped
        "noise",
        {**good, "id": "inv-007", "subject": "files"},
    ]
    (stores / "app_model.json").write_text(json.dumps(data), encoding="utf-8")
    model.hydrate_app_model(stores)
    assert sorted(inv["id"] for inv in model.get_invariants()) == ["inv-001", "inv-007"]
    assert _record()["invariant_id"] == "inv-008"
    assert model.list_invariants_impl()["success"] is True


def test_evidence_and_inputs_are_clamped() -> None:
    result = _record(
        subject="s" * 500,
        endpoints=[f"POST /{'x' * 400}/{i}" for i in range(20)],
        detail="d " * 3000,
    )
    rows = get_coverage_entries()
    assert all(len(r["evidence"]) <= 800 for r in rows)
    assert "(+17 more)" in rows[0]["evidence"] or len(rows[0]["evidence"]) == 800
    invariant = model.get_invariants()[0]
    assert len(invariant["subject"]) == 200
    assert all(len(e) <= 300 for e in invariant["endpoints"])
    assert result["success"] is True


def test_record_adopts_an_existing_coverage_row() -> None:
    title = expand("server_side_value", [])[0][0].title
    pre = record_coverage_entry(
        surface="order total",
        risk_area=f"business logic (server_side_value): {title}",
        outcome="needs_follow_up",
        evidence="noticed earlier",
        agent_id="a",
        agent_name="a",
    )
    result = _record()
    assert result["hypotheses"][0]["coverage_entry_id"] == pre["entry_id"]


def test_invariant_limit_and_provenance(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(model, "MAX_INVARIANTS", 1)
    _record(agent_name="first")
    assert "At most 1" in _record(subject="other")["error"]
    _record(subject="ORDER  total", agent_name="second")
    invariant = model.get_invariants()[0]
    assert invariant["recorded_by"] == "first"
    assert invariant["updated_by"] == "second"
    assert invariant["created_at"]


def test_concurrent_records_get_unique_ids() -> None:
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda i: _record(subject=f"value {i}"), range(16)))
    assert len({r["invariant_id"] for r in results}) == 16
    per_rule = len(expand("server_side_value", [])[0])
    assert len(get_coverage_entries()) == 16 * per_rule
