"""An interactive scan waits for a lost sign-in to the model provider and carries on after it."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
from typing import TYPE_CHECKING, Any

import httpx
import litellm
import pytest
from agents import Agent, RunConfig, function_tool
from agents.models.interface import Model
from botocore.exceptions import (
    SSOTokenLoadError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)
from openai import APIConnectionError, AuthenticationError, PermissionDeniedError
from openai.types.responses import (
    Response,
    ResponseCompletedEvent,
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputText,
)

from strix.config import codex
from strix.config.models import sign_in_pause, waits_for_sign_in
from strix.config.settings import ActionApprovalSettings
from strix.core import execution
from strix.core.action_approvals import ActionApprovalGuard
from strix.core.agents import AgentCoordinator
from strix.core.execution import run_agent_loop
from strix.core.hooks import ReportUsageHooks
from strix.core.sessions import open_agent_session
from strix.interface.tui.runtime import ScanSession
from strix.llm.provider_errors import SIGN_IN_LOST, classify_sign_in_loss


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Iterator
    from pathlib import Path


START_URL = "https://example.awsapps.com/start"
CHATGPT = "https://chatgpt.com/backend-api/codex/responses"


@pytest.fixture(autouse=True)
def _own_sign_in_mode() -> Iterator[None]:
    token = waits_for_sign_in.set(False)
    yield
    waits_for_sign_in.reset(token)


def _wrapped(cause: Exception) -> Exception:
    """How the SDKs hand it over: a connection error on top, the reason underneath."""
    error = APIConnectionError(message="boom", request=httpx.Request("POST", CHATGPT))
    error.__cause__ = cause
    return error


def _lost() -> Exception:
    return _wrapped(UnauthorizedSSOTokenError())


def _rejected(cls: Any, status: int, url: str, message: str = "x") -> Exception:
    response = httpx.Response(status, request=httpx.Request("POST", url))
    error: Exception = cls(message, response=response, body=None)
    return error


# --- which errors count ------------------------------------------------------------


@pytest.mark.parametrize(
    "error",
    [
        SSOTokenLoadError(error_msg="gone"),
        TokenRetrievalError(provider="sso", error_msg="expired and refresh failed"),
        UnauthorizedSSOTokenError(),
    ],
)
def test_a_lost_aws_sign_in_is_recognised(error: Exception) -> None:
    assert classify_sign_in_loss(_wrapped(error)) == "aws_signed_out"


@pytest.mark.parametrize(
    "error",
    [
        _wrapped(codex.CodexAuthError("not_authenticated")),
        _wrapped(codex.CodexAuthError("token_http_error", "HTTP 400", status=400)),
        _rejected(AuthenticationError, 401, CHATGPT),
    ],
)
def test_a_lost_chatgpt_sign_in_is_recognised(error: Exception) -> None:
    assert classify_sign_in_loss(error) == "chatgpt_signed_out"


@pytest.mark.parametrize(
    "error",
    [
        _wrapped(codex.CodexAuthError("unavailable", "no network")),
        _wrapped(codex.CodexAuthError("token_http_error", "HTTP 503", status=503)),
        _wrapped(codex.CodexAuthError("token_http_error", "HTTP 429", status=429)),
        _wrapped(ConnectionResetError("reset")),
        # A wrong API key is no sign-in that this page could renew.
        _rejected(AuthenticationError, 401, "https://api.openai.com/v1/responses"),
        _rejected(PermissionDeniedError, 403, CHATGPT, "not authorized to perform this"),
        TimeoutError("timed out"),
    ],
)
def test_other_failures_are_not_a_lost_sign_in(error: Exception) -> None:
    assert classify_sign_in_loss(error) is None


@pytest.mark.parametrize("kind", ["sso-session", "legacy"])
async def test_litellm_reports_an_expired_sso_session_recognisably(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sso = f"sso_start_url = {START_URL}\nsso_region = eu-central-1\n"
    role = "sso_account_id = 111122223333\nsso_role_name = R\nregion = eu-central-1\n"
    config = f"[profile p]\n{role}" + (
        f"sso_session = s\n[sso-session s]\n{sso}" if kind == "sso-session" else sso
    )
    cache = tmp_path / ".aws" / "sso" / "cache"
    cache.mkdir(parents=True)
    (tmp_path / ".aws" / "config").write_text(config)
    name = hashlib.sha1((START_URL if kind == "legacy" else "s").encode()).hexdigest()  # noqa: S324
    token = {"startUrl": START_URL, "region": "eu-central-1", "accessToken": "x"}
    (cache / f"{name}.json").write_text(json.dumps({**token, "expiresAt": "2020-01-01T00:00:00Z"}))
    for variable in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / ".aws" / "config"))
    monkeypatch.setenv("AWS_PROFILE_NAME", "p")

    with pytest.raises(Exception) as caught:
        await litellm.acompletion(
            model="bedrock/anthropic.claude-3-haiku-20240307-v1:0",
            messages=[{"role": "user", "content": "hi"}],
            aws_bedrock_runtime_endpoint="http://127.0.0.1:9",
            num_retries=0,
        )
    assert classify_sign_in_loss(caught.value) == "aws_signed_out"


def test_only_a_scan_somebody_watches_waits() -> None:
    assert sign_in_pause(_lost()) is None
    waits_for_sign_in.set(True)
    assert sign_in_pause(_lost()) == "aws_signed_out"


# --- the pause ---------------------------------------------------------------------


async def test_a_failure_from_before_the_sign_in_does_not_pause_again() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("slow", "slow", "root")
    seen = coordinator.resume_epoch
    await coordinator.pause_for_provider("root", "aws_signed_out", "gone", seen_epoch=seen)
    await coordinator.lift_provider_pause()

    epoch = await coordinator.pause_for_provider("slow", "aws_signed_out", "gone", seen_epoch=seen)

    assert coordinator.pause_reason is None
    assert coordinator.statuses["slow"] == "running"
    await asyncio.wait_for(coordinator.wait_for_budget_resume("slow", parked_epoch=epoch), 1)


class _Model(Model):
    """Calls a tool, loses the sign-in on the second call, then answers."""

    def __init__(self) -> None:
        self.signed_out = False
        self.failures = 0
        self.inputs: list[list[Any]] = []
        self.answered = asyncio.Event()

    async def get_response(self, *_args: Any, **_kwargs: Any) -> Any:
        raise NotImplementedError

    async def stream_response(
        self, _system: Any, model_input: Any, *_args: Any, **_kwargs: Any
    ) -> AsyncIterator[Any]:
        if self.answered.is_set():
            await asyncio.Event().wait()
        if self.signed_out:
            self.failures += 1
            raise _lost()
        self.inputs.append(json.loads(json.dumps(model_input, default=str)))
        item: Any
        if len(self.inputs) == 1:
            self.signed_out = True
            item = ResponseFunctionToolCall(
                arguments="{}", call_id="call-1", name="look", type="function_call", id="f1"
            )
        else:
            self.answered.set()
            text = ResponseOutputText(annotations=[], text="done", type="output_text")
            item = ResponseOutputMessage(
                id="m1", content=[text], role="assistant", status="completed", type="message"
            )
        yield ResponseCompletedEvent(
            type="response.completed",
            sequence_number=0,
            response=Response(
                id="r",
                created_at=0,
                model="m",
                object="response",
                output=[item],
                parallel_tool_calls=False,
                tool_choice="auto",
                tools=[],
            ),
        )


async def _until(predicate: Callable[[], bool]) -> None:
    async with asyncio.timeout(5):
        while not predicate():
            await asyncio.sleep(0.005)


async def _no_compaction(*_args: Any, **_kwargs: Any) -> bool:
    return False


@pytest.fixture
def quiet(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(execution, "_compact_session", _no_compaction)
    monkeypatch.setattr(execution, "_transient_model_retry_delay", lambda _attempt: 0.0)
    monkeypatch.setattr("strix.core.hooks.get_global_report_state", lambda: None)


@contextlib.asynccontextmanager
async def _scan(
    model: _Model, tmp_path: Path, *, interactive: bool = True
) -> AsyncIterator[tuple[AgentCoordinator, asyncio.Task[Any], list[int]]]:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    runs: list[int] = []

    @function_tool
    def look() -> str:
        runs.append(1)
        return "seen"

    task = asyncio.create_task(
        run_agent_loop(
            agent=Agent(name="root", model=model, tools=[look]),
            initial_input="Test the shop",
            run_config=RunConfig(tracing_disabled=True),
            context={"agent_id": "root", "parent_id": None, "coordinator": coordinator},
            max_turns=50,
            coordinator=coordinator,
            agent_id="root",
            interactive=interactive,
            session=open_agent_session("root", tmp_path / "agents.sqlite"),
            hooks=ReportUsageHooks(model="m", max_budget_usd=None),
        )
    )
    try:
        yield coordinator, task, runs
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task


@pytest.mark.usefixtures("quiet")
async def test_the_scan_goes_on_at_the_same_call_without_losing_or_repeating_work(
    tmp_path: Path,
) -> None:
    model = _Model()
    async with _scan(model, tmp_path) as (coordinator, _task, runs):
        await _until(lambda: coordinator.statuses["root"] == "budget_paused")
        assert coordinator.pause_reason == "aws_signed_out"
        assert coordinator.pause_detail == SIGN_IN_LOST["aws_signed_out"]
        assert model.failures == 1  # no pointless retries

        model.signed_out = False
        await coordinator.lift_provider_pause()
        await _until(model.answered.is_set)

        assert len(runs) == 1
        assert coordinator.pause_reason is None
        first, second = model.inputs
        assert second[: len(first)] == first
        assert [item.get("type") for item in second[len(first) :]] == [
            "function_call",
            "function_call_output",
        ]


@pytest.mark.usefixtures("quiet")
async def test_a_headless_scan_still_fails(tmp_path: Path) -> None:
    model = _Model()
    async with _scan(model, tmp_path, interactive=False) as (coordinator, task, _runs):
        with pytest.raises(APIConnectionError):
            await asyncio.wait_for(asyncio.shield(task), 5)
        assert coordinator.pause_reason is None
        assert model.failures > 1


async def test_the_terminal_names_the_cause_and_what_to_do() -> None:
    session = ScanSession.__new__(ScanSession)
    session.coordinator = AgentCoordinator()
    await session.coordinator.register("root", "root", None)
    await session.coordinator.pause_for_provider(
        "root", "aws_signed_out", SIGN_IN_LOST["aws_signed_out"]
    )
    label = session._with_provider_pause({"root": "budget_paused"}, {})["root"]
    assert label == (
        "The AWS sign-in is missing or has expired. "
        "Sign in again, then send any message to continue."
    )


# --- the approval judge -------------------------------------------------------------


class _Judge:
    def __init__(self) -> None:
        self.signed_out = True
        self.calls = 0

    async def evaluate(self, _state: dict[str, Any]) -> tuple[bool, str, str | None]:
        self.calls += 1
        if self.signed_out:
            raise _lost()
        return False, "safe", None


async def _guarded() -> tuple[ActionApprovalGuard, _Judge, AgentCoordinator, asyncio.Task[Any]]:
    waits_for_sign_in.set(True)
    judge = _Judge()
    guard = ActionApprovalGuard(ActionApprovalSettings(enabled=True))
    guard.judge = judge  # type: ignore[assignment]
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    context = {"agent_id": "root", "coordinator": coordinator}
    check = asyncio.create_task(guard.check(context, "write_stdin", {"chars": "ls\n"}))
    await _until(lambda: coordinator.pause_reason is not None)
    return guard, judge, coordinator, check


async def test_an_action_waits_for_the_sign_in_instead_of_being_blocked() -> None:
    _guard, judge, coordinator, check = await _guarded()
    assert not check.done()
    judge.signed_out = False
    await coordinator.lift_provider_pause()
    assert await asyncio.wait_for(check, 5) is None
    assert judge.calls == 2
    assert coordinator.statuses["root"] == "running"


@pytest.mark.parametrize("how", ["agent", "budget"])
async def test_a_waiting_action_never_runs_once_its_agent_is_stopped(how: str) -> None:
    _guard, judge, coordinator, check = await _guarded()
    if how == "agent":
        await coordinator.set_status("root", "stopped")
        await coordinator.resume_budget()
    else:
        await coordinator.trigger_budget_stop()
    assert "Blocked" in (await asyncio.wait_for(check, 5) or "")
    assert judge.calls == 1
