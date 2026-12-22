"""One reminder, when an agent closes a row as safe, of a replay tool that fits it.

The hint names requests already captured for that surface. It never blocks or
changes the row, comes once per agent and tool, and any problem means no hint.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import re
from typing import TYPE_CHECKING, Any, NamedTuple, cast
from urllib.parse import urlsplit

from strix.core.replay import CapturedRequest
from strix.tools.diff_replay.engine import credential_headers, names_an_object
from strix.tools.diff_replay.tools import get_authz_matrix
from strix.tools.probe_anomalies.tools import get_anomalies
from strix.tools.proxy import caido_api
from strix.tools.proxy import tools as proxy_tools


if TYPE_CHECKING:
    from agents import RunContextWrapper
    from caido_sdk_client import Client


logger = logging.getLogger(__name__)

_CLOSED_AS_SAFE = frozenset({"no_issue_found", "ruled_out"})
_AUTHORIZATION = re.compile(
    r"\b(?:idor|bola|bfla|authori[sz]ation|access control|privilege|tenant)", re.I
)
_INJECTION = re.compile(r"(?<!prompt )\binjection|\bsqli\b|\bssti\b", re.I)
_SURFACE = re.compile(r"(?:https?://([A-Za-z0-9.-]+)(?::\d+)?)?(/[A-Za-z0-9/_.~-]*)")
_ROWS = 50
# Not the SDK's listing: that one only works with every response body included.
_REQUESTS_QUERY = """
query ReplayHintRequests($first: Int, $filter: HTTPQLInput) {
  requests(first: $first, filter: $filter, order: {by: CREATED_AT, ordering: DESC}) {
    edges { node { id host port isTls raw } }
  }
}
"""
_WAIT_SECONDS = 8.0

_hinted: set[tuple[str, str]] = set()
_running: set[asyncio.Task[str | None]] = set()


class _Row(NamedTuple):
    host: str
    request: CapturedRequest

    @property
    def identity(self) -> frozenset[tuple[str, str]]:
        return frozenset(credential_headers(self.request.headers).items())


async def replay_hint(
    ctx: RunContextWrapper[Any], *, surface: str, risk_area: str, outcome: str
) -> str | None:
    """A sentence naming the tool and the request ids to pass, or None."""
    if outcome not in _CLOSED_AS_SAFE:
        return None
    if _AUTHORIZATION.search(risk_area):
        tool = "diff_replay"
    elif _INJECTION.search(risk_area):
        tool = "probe_anomalies"
    else:
        return None
    match = _SURFACE.search(surface)
    raw_context: object = ctx.context
    inner = cast("dict[str, Any]", raw_context) if isinstance(raw_context, dict) else {}
    agent_id = str(inner.get("agent_id") or "")
    agent = getattr(ctx, "agent", None)
    offered = {str(item.name) for item in agent.tools} if agent is not None else set[str]()
    if match is None or len(match[2]) < 2 or tool not in offered or (agent_id, tool) in _hinted:
        return None

    # The lookup is left to finish when it is too slow: a Caido call cut off halfway
    # can break the client that all agents share.
    task = asyncio.create_task(_find(ctx, tool, host=match[1], path=match[2]))
    _running.add(task)
    task.add_done_callback(_running.discard)
    done, _ = await asyncio.wait({task}, timeout=_WAIT_SECONDS)
    hint = task.result() if done else None
    if hint is not None:
        _hinted.add((agent_id, tool))
    return hint


async def _find(
    ctx: RunContextWrapper[Any], tool: str, *, host: str | None, path: str
) -> str | None:
    try:
        client = await proxy_tools.ctx_client(ctx)
        if client is None:
            return None
        on_host = f' AND req.host.eq:"{host}"' if host else ""
        rows = await _successful_gets(client, f'req.path.cont:"{path}"{on_host}')
        if tool == "probe_anomalies":
            return _probe_hint(rows)
        return await _authorization_hint(client, rows)
    except Exception:  # noqa: BLE001
        logger.info("No replay hint: the captured requests could not be read", exc_info=True)
        return None


async def _successful_gets(client: Client, condition: str) -> list[_Row]:
    code = f'req.method.eq:"GET" AND resp.code.gte:200 AND resp.code.lt:300 AND {condition}'
    data = await proxy_tools.call_caido(
        client,
        lambda connected: connected.graphql.query(
            _REQUESTS_QUERY, variables={"first": _ROWS, "filter": {"code": code}}
        ),
    )
    rows: list[_Row] = []
    for edge in data["requests"]["edges"]:
        node: dict[str, Any] = edge["node"]
        raw = base64.b64decode(node["raw"]).decode("utf-8", errors="replace")
        parts = caido_api.parse_raw_request(raw)
        scheme = "https" if node["isTls"] else "http"
        url = f"{scheme}://{node['host']}:{node['port']}{parts['url_path']}"
        captured = CapturedRequest(
            str(node["id"]), parts["method"], url, parts["headers"], parts["body"]
        )
        rows.append(_Row(str(node["host"]), captured))
    return rows


def _tested_paths(results: list[dict[str, Any]]) -> set[str]:
    return {urlsplit(str(entry.get("url") or "")).path for entry in results}


async def _authorization_hint(client: Client, rows: list[_Row]) -> str | None:
    tested = _tested_paths(get_authz_matrix())
    if any(urlsplit(row.request.url).path in tested for row in rows):
        return None
    owner = next((row for row in rows if row.identity and names_an_object(row.request)), None)
    if owner is None:
        return None
    # The other user need not have opened this object: any of their requests will do.
    everywhere = await _successful_gets(client, f'req.host.eq:"{owner.host}"')
    other = next(
        (row for row in [*rows, *everywhere] if row.identity and row.identity != owner.identity),
        None,
    )
    if other is None:
        return None
    return (
        f"diff_replay has not run on this surface. Request {owner.request.id} reads an object "
        f"here and request {other.request.id} carries different credentials. If they belong to "
        f"different users, diff_replay(request_ids=['{owner.request.id}'], "
        f"identities=['{other.request.id}', 'anonymous']) compares what each one receives. "
        "If it finds a leak, move this row with update_coverage."
    )


def _probe_hint(rows: list[_Row]) -> str | None:
    tested = _tested_paths(get_anomalies())
    if any(urlsplit(row.request.url).path in tested for row in rows):
        return None
    row = next((row for row in rows if urlsplit(row.request.url).query), None)
    if row is None:
        return None
    return (
        f"probe_anomalies has not run on this surface. probe_anomalies("
        f"request_id='{row.request.id}') tries fixed mutations on its parameters. If it "
        "confirms an anomaly, move this row with update_coverage."
    )
