# Part of amberowl, © 2026 Jakob Kretz. Licensed under Apache-2.0.
"""A system prompt that fails to render must stop the scan, not run it unscoped."""

from __future__ import annotations

from typing import Any

import pytest
from jinja2 import UndefinedError

from strix.agents import factory
from strix.agents import prompt as prompt_module
from strix.agents.prompt import SystemPromptError, render_system_prompt


def _broken_skills(*_args: Any, **_kwargs: Any) -> dict[str, str]:
    raise UndefinedError("'target_url' is undefined")


def test_render_failure_raises_instead_of_returning_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(prompt_module, "load_skills", _broken_skills)
    with pytest.raises(SystemPromptError, match="target_url") as excinfo:
        render_system_prompt(is_root=True)
    assert "scope rules" in str(excinfo.value)
    assert isinstance(excinfo.value.__cause__, UndefinedError)


def test_agent_is_not_built_without_a_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(prompt_module, "load_skills", _broken_skills)
    with pytest.raises(SystemPromptError):
        factory.build_strix_agent(is_root=False)


def test_working_prompt_still_renders() -> None:
    prompt = render_system_prompt(is_root=True, system_prompt_context={})
    assert prompt.strip()
