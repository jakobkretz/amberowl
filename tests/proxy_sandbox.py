"""The proxy side of the sandbox on this computer: the real programs, no container."""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest


if TYPE_CHECKING:
    import io
    from collections.abc import Iterator


ROOT = Path(__file__).resolve().parent.parent
_COPY = re.compile(r"^COPY ((?:strix/\S+ )+)/opt/strix-python/(\S*)$", re.MULTILINE)


def build_proxy(folder: Path) -> Path:
    if sys.platform == "win32":
        pytest.skip("the proxy only runs in the sandbox, which is Linux")
    go = shutil.which("go")
    if go is None:
        if os.environ.get("CI"):
            pytest.fail("Go is missing, so nothing here tests the proxy")
        pytest.skip("needs Go")
    program = folder / "amberowl-proxy"
    subprocess.run(  # noqa: S603
        [go, "build", "-o", str(program), "."],
        cwd=ROOT / "containers" / "proxy",
        env={**os.environ, "CGO_ENABLED": "0"},
        check=True,
    )
    return program


def copy_sandbox_modules(folder: Path) -> None:
    """The files that Dockerfile.fork puts into /opt/strix-python, and no others."""
    dockerfile = (ROOT / "containers" / "Dockerfile.fork").read_text(encoding="utf-8")
    copies = _COPY.findall(dockerfile)
    assert copies
    for sources, target in copies:
        for source in sources.split():
            name = target if target.endswith(".py") else target + Path(source).name
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / source, folder / name)


class LocalSandbox:
    """What the backend runs in the sandbox runs here, with the modules of the image."""

    def __init__(self, folder: Path, program: Path, port: int) -> None:
        self.modules, self.program, self.port = folder / "modules", program, port
        self.history = folder / "history.db"
        self.ca = folder / "ca"
        self.calls: list[tuple[str, ...]] = []

    def python(self, code: str, *arguments: str) -> tuple[list[str], dict[str, str]]:
        """A command that runs ``code`` as the sandbox would, and its environment."""
        # -I -S: neither the repository nor an installed package can be imported.
        start = (
            f"import sys; sys.path.insert(0, {str(self.modules)!r}); import proxy_api; "
            f"proxy_api.PROXY = ('127.0.0.1', {self.port}); "
        )
        environment = {
            **os.environ,
            "AMBEROWL_HISTORY": str(self.history),
            "AMBEROWL_PROXY": str(self.program),
        }
        return [sys.executable, "-I", "-S", "-c", start + code, *arguments], environment

    def run(self, code: str) -> str:
        command, environment = self.python(f"from proxy_api import *\n{code}")
        done = subprocess.run(  # noqa: S603
            command, env=environment, capture_output=True, text=True, check=False, timeout=60
        )
        assert done.returncode == 0, done.stderr
        return done.stdout

    async def write(self, path: Path, data: io.BytesIO) -> None:
        (self.modules.parent / path.relative_to("/workspace")).write_bytes(data.read())

    async def exec(
        self, *command: str, shell: bool = True, timeout: float | None = None, **_: Any
    ) -> Any:
        assert command[:2] == ("/usr/bin/python3", "/opt/strix-python/proxy_api.py")
        assert shell is False
        self.calls.append(command)
        parts = [part.replace("@/workspace", f"@{self.modules.parent}") for part in command[2:]]
        started, environment = self.python("sys.exit(proxy_api.main(sys.argv[1:]))", *parts)
        process = await asyncio.create_subprocess_exec(
            *started, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout)
        return SimpleNamespace(stdout=stdout, stderr=stderr, exit_code=process.returncode)


def _free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        return int(listener.getsockname()[1])


@contextmanager
def running_proxy(folder: Path, program: Path) -> Iterator[LocalSandbox]:
    sandbox = LocalSandbox(folder, program, _free_port())
    copy_sandbox_modules(sandbox.modules)
    sandbox.ca.mkdir()
    with (folder / "proxy.log").open("wb") as log:
        process = subprocess.Popen(  # noqa: S603
            [
                *(str(program), "-listen", f"127.0.0.1:{sandbox.port}"),
                *("-history", str(sandbox.history), "-ca", str(sandbox.ca)),
            ],
            stdout=log,
            stderr=log,
        )
    try:
        deadline = time.monotonic() + 20
        while True:
            try:
                socket.create_connection(("127.0.0.1", sandbox.port), timeout=1).close()
                break
            except OSError:
                assert process.poll() is None, (folder / "proxy.log").read_text()
                assert time.monotonic() < deadline
                time.sleep(0.05)
        yield sandbox
    finally:
        process.terminate()
        process.wait(timeout=20)
