"""``ProxyBackend`` on the proxy and the history in the sandbox.

Each call runs ``proxy_api.py`` in the sandbox once. So the proxy needs no port and no
password that a hostile page in the sandbox's browser could try, and a call that hangs
is ended with its process.

What comes back is data of the sandbox: it is read as JSON and put into the types here,
nothing in it is run.
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import logging
import uuid
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

from strix.tools.proxy.backend import (
    Exchange,
    HistoryPage,
    HistoryRow,
    HistoryScope,
    ProxyError,
    RawRequest,
    ReplayOutcome,
    RequestInfo,
    ResponseInfo,
    Target,
)


if TYPE_CHECKING:
    from agents.sandbox.session import BaseSandboxSession

    from strix.tools.proxy.backend import SitemapDepth, SortBy, SortOrder


logger = logging.getLogger(__name__)

_COMMAND = ("/usr/bin/python3", "/opt/strix-python/proxy_api.py", "call")
# Linux takes up to 128 KiB for one argument and about 2 MiB for all of them.
_ARGUMENT_CHARS = 100_000
_MAX_CALL_CHARS = 1_500_000
_SEARCH_SECONDS = 60
_START_SECONDS = 50
_REPLAY_SECONDS = 75  # connecting, TLS and 30 seconds for the answer


class SandboxBackend:
    def __init__(self, session: BaseSandboxSession) -> None:
        self._session = session
        self._ready = False
        self._starting = asyncio.Lock()

    async def _call(self, method: str, *, seconds: int = _SEARCH_SECONDS, **arguments: Any) -> Any:
        if not self._ready:
            async with self._starting:
                if not self._ready:
                    await self._run("wait", {}, _START_SECONDS)
                    self._ready = True
        return await self._run(method, arguments, seconds)

    async def _run(self, method: str, arguments: dict[str, Any], seconds: int) -> Any:
        text = json.dumps({"method": method, "arguments": arguments}).encode()
        call = base64.b64encode(text).decode()
        parts = [call[i : i + _ARGUMENT_CHARS] for i in range(0, len(call), _ARGUMENT_CHARS)]
        if len(call) > _MAX_CALL_CHARS:  # proxy_api.py deletes the file once it has read it
            file = PurePosixPath(f"/workspace/.proxy-call-{uuid.uuid4().hex}")
            await self._session.write(Path(file), io.BytesIO(text))
            parts = [f"@{file}"]
        try:
            done = await self._session.exec(*_COMMAND, *parts, shell=False, timeout=seconds)
        except Exception as exc:
            if "timeout" in type(exc).__name__.lower():
                raise _too_slow(method, seconds) from exc
            raise
        if done.exit_code in {124, 137}:
            raise _too_slow(method, seconds)
        try:
            answer: dict[str, Any] = dict(**json.loads(done.stdout))
        except (TypeError, ValueError) as exc:
            said = done.stderr.decode("utf-8", "replace").strip().rpartition("\n")[2][:300]
            raise ProxyError(f"The proxy in the sandbox failed at {method}: {said}") from exc
        if "error" in answer:
            raise ProxyError(str(answer["error"]))
        return answer.get("result")

    async def list_requests(
        self,
        *,
        filter_: str | None = None,
        first: int = 50,
        after: str | None = None,
        sort_by: SortBy = "timestamp",
        sort_order: SortOrder = "desc",
        scope_id: str | None = None,
    ) -> HistoryPage:
        found = await self._call(
            "list_requests",
            filter_=filter_,
            first=first,
            after=after,
            sort_by=sort_by,
            sort_order=sort_order,
            scope_id=scope_id,
        )
        rows = [
            HistoryRow(row["cursor"], _request(row["request"]), _response(row["response"]))
            for row in found.pop("rows")
        ]
        return HistoryPage(rows=rows, **found)

    async def list_raw_requests(self, filter_: str, *, first: int) -> list[RawRequest]:
        found = await self._call("list_raw_requests", filter_=filter_, first=first)
        return [RawRequest(**{**row, "raw": base64.b64decode(row["raw"])}) for row in found]

    async def get_exchange(self, request_id: str) -> Exchange | None:
        found = await self._call("get_exchange", request_id=request_id)
        if found is None:
            return None
        return Exchange(
            _request(found["request"]),
            _bytes(found["request_raw"]),
            _bytes(found["response_raw"]),
            found["note"],
        )

    async def existing_ids(self, request_ids: list[str]) -> set[str]:
        return set(await self._call("existing_ids", request_ids=request_ids))

    async def replay(self, raw: bytes, target: Target) -> ReplayOutcome:
        found = await self._call(
            "replay",
            seconds=_REPLAY_SECONDS,
            raw=base64.b64encode(raw).decode(),
            target={"host": target.host, "port": target.port, "is_tls": target.is_tls},
        )
        return ReplayOutcome(**{**found, "response_raw": _bytes(found["response_raw"])})

    async def sitemap(
        self,
        *,
        scope_id: str | None = None,
        parent_id: str | None = None,
        depth: SitemapDepth = "DIRECT",
        page: int = 1,
    ) -> dict[str, Any]:
        found: dict[str, Any] = await self._call(
            "sitemap", scope_id=scope_id, parent_id=parent_id, depth=depth, page=page
        )
        return found

    async def sitemap_entry(self, entry_id: str) -> dict[str, Any]:
        found: dict[str, Any] = await self._call("sitemap_entry", entry_id=entry_id)
        return found

    async def list_scopes(self) -> list[HistoryScope]:
        return [HistoryScope(**scope) for scope in await self._call("list_scopes")]

    async def get_scope(self, scope_id: str) -> HistoryScope | None:
        found = await self._call("get_scope", scope_id=scope_id)
        return None if found is None else HistoryScope(**found)

    async def create_scope(
        self, name: str, *, allowlist: list[str] | None = None, denylist: list[str] | None = None
    ) -> HistoryScope:
        return HistoryScope(
            **await self._call("create_scope", name=name, allowlist=allowlist, denylist=denylist)
        )

    async def update_scope(
        self,
        scope_id: str,
        name: str,
        *,
        allowlist: list[str] | None = None,
        denylist: list[str] | None = None,
    ) -> HistoryScope:
        return HistoryScope(
            **await self._call(
                "update_scope",
                scope_id=scope_id,
                name=name,
                allowlist=allowlist,
                denylist=denylist,
            )
        )

    async def delete_scope(self, scope_id: str) -> None:
        await self._call("delete_scope", scope_id=scope_id)


def _too_slow(method: str, seconds: int) -> ProxyError:
    if method == "wait":
        return ProxyError("The proxy in the sandbox did not start")
    if method == "replay":
        return ProxyError(
            f"No answer within {seconds} seconds. The request may have reached the target"
        )
    return ProxyError(
        f"The search took longer than {seconds} seconds. Narrow it with host=, time>=-1h or "
        "path:, and search in request: or response: only together with one of them"
    )


def _bytes(text: str | None) -> bytes | None:
    return None if text is None else base64.b64decode(text)


def _request(found: dict[str, Any]) -> RequestInfo:
    return RequestInfo(**{**found, "created_at": datetime.fromisoformat(found["created_at"])})


def _response(found: dict[str, Any] | None) -> ResponseInfo | None:
    if found is None:
        return None
    return ResponseInfo(**{**found, "created_at": datetime.fromisoformat(found["created_at"])})
