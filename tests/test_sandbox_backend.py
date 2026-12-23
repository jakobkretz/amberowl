"""How the host asks the sandbox about its traffic, and what it does with odd answers."""

from __future__ import annotations

import asyncio
import base64
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest

from strix.tools.proxy.backend import ProxyError, Target
from strix.tools.proxy.sandbox_backend import SandboxBackend


if TYPE_CHECKING:
    from collections.abc import Callable


class _Session:
    """Answers each call with what ``answer`` gives for the method."""

    def __init__(self, answer: Callable[[str], Any]) -> None:
        self.answer = answer
        self.asked: list[tuple[str, dict[str, Any], float]] = []
        self.commands: list[tuple[str, ...]] = []

    async def exec(self, *command: str, shell: bool, timeout: float) -> Any:
        assert shell is False
        self.commands.append(command)
        call = json.loads(base64.b64decode("".join(command[3:])))
        self.asked.append((call["method"], call["arguments"], timeout))
        await asyncio.sleep(0)
        answer = self.answer(call["method"])
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, dict | list) or answer is None:
            answer = json.dumps(answer).encode()
        if isinstance(answer, bytes):
            return SimpleNamespace(stdout=answer, stderr=b"", exit_code=0)
        return answer


def _backend(answer: Any) -> tuple[SandboxBackend, _Session]:
    session = _Session(answer if callable(answer) else lambda _method: answer)
    return SandboxBackend(cast("Any", session)), session


async def test_the_first_calls_wait_for_the_proxy_once() -> None:
    backend, session = _backend({"result": []})
    await asyncio.gather(*(backend.list_scopes() for _ in range(5)))
    assert [method for method, *_ in session.asked] == ["wait", *["list_scopes"] * 5]


async def test_a_proxy_that_did_not_start_is_asked_again_next_time() -> None:
    answers = iter([{"error": "The proxy in the sandbox did not start"}, {}, {"result": []}])
    backend, session = _backend(lambda _method: next(answers))
    with pytest.raises(ProxyError, match="did not start"):
        await backend.list_scopes()
    assert await backend.list_scopes() == []
    assert [method for method, *_ in session.asked] == ["wait", "wait", "list_scopes"]


async def test_a_large_request_is_split_for_the_command_line() -> None:
    outcome = {"ok": True, "request_id": "2", "error": None, "elapsed_ms": 1}
    backend, session = _backend({"result": {**outcome, "response_raw": "b2s=", "note": None}})
    raw = bytes(range(256)) * 1500
    done = await backend.replay(raw, Target("t", 80, is_tls=False))

    assert (done.request_id, done.response_raw) == ("2", b"ok")
    method, arguments, seconds = session.asked[-1]
    assert method == "replay"
    assert base64.b64decode(arguments["raw"]) == raw
    assert seconds > 60  # the program itself waits 30 seconds for an answer, after connecting
    assert max(map(len, session.commands[-1])) < 128 * 1024  # the limit of Linux
    with pytest.raises(ProxyError, match=r"proxy_api\.send_request"):
        await backend.replay(raw * 10, Target("t", 80, is_tls=False))


class ExecTimeoutError(Exception):
    """Named like the one of the SDK."""


@pytest.mark.parametrize(
    "answer",
    [
        ExecTimeoutError(),
        TimeoutError(),
        SimpleNamespace(stdout=b"", stderr=b"", exit_code=124),
        SimpleNamespace(stdout=b"", stderr=b"", exit_code=137),
    ],
)
async def test_what_takes_too_long_says_what_to_do(answer: Any) -> None:
    backend, _ = _backend(lambda method: {} if method == "wait" else answer)
    with pytest.raises(ProxyError, match=r"Narrow it with host="):
        await backend.list_requests(filter_="request:x")
    with pytest.raises(ProxyError, match="may have reached the target"):
        await backend.replay(b"", Target("t", 80, is_tls=False))
    backend, _ = _backend(answer)
    with pytest.raises(ProxyError, match="did not start"):
        await backend.list_requests()


async def test_a_crash_in_the_sandbox_shows_its_last_line() -> None:
    crash = SimpleNamespace(
        stdout=b"", stderr=b"Traceback\n  File x\nsqlite3.DatabaseError: malformed\n", exit_code=1
    )
    backend, _ = _backend(lambda method: {} if method == "wait" else crash)
    with pytest.raises(ProxyError, match=r"failed at get_exchange: sqlite3\.DatabaseError"):
        await backend.get_exchange("1")


async def test_other_problems_come_through() -> None:
    backend, _ = _backend(RuntimeError("the container is gone"))
    with pytest.raises(RuntimeError, match="container is gone"):
        await backend.existing_ids(["1"])


@pytest.mark.parametrize("answer", [[], "text", 5])
async def test_an_answer_of_the_wrong_shape_is_an_error(answer: Any) -> None:
    """The sandbox may be taken over by a target, so its answers are not trusted."""
    said = json.dumps(answer).encode()
    backend, _ = _backend(lambda method: {} if method == "wait" else said)
    with pytest.raises(ProxyError):
        await backend.list_requests()
