"""The native window itself. Needs Qt, which only the ``app`` extra installs."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from typing import TYPE_CHECKING, Any

import pytest


pytest.importorskip("PySide6", reason="the app extra is not installed")
os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ["QT_QUICK_BACKEND"] = "software"

from PySide6.QtCore import QObject, QPoint, Qt, QUrl
from PySide6.QtNetwork import QNetworkReply, QNetworkRequest
from PySide6.QtTest import QTest

from strix.app import window as window_module
from strix.app.link import Link
from strix.app.view import snapshot


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


ALLOW = (True, "")
STATE: dict[str, Any] = {
    "scan_state": "running",
    "run": "web-test",
    "model": "openai/some-model",
    "targets": ["https://shop.example"],
    "target_count": 3,
    "usage": {"cost": 1.5},
    "pending_approvals": [],
    "pending_approval_count": 0,
}


def _approval(name: str = "a1", **fields: Any) -> dict[str, Any]:
    return {
        "approval_id": name,
        "agent_name": "Order tester",
        "category": "deletes_data",
        "reason": "Deletes an order",
        "summary": "DELETE /orders/1 <img src='http://127.0.0.1:1/x.png'>",
        "truncated": False,
        **fields,
    }


class _Desk:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.bridge = window_module.Bridge(1, "token")
        self.link = Link(1, "token", lambda: None)
        self.link.connection = "open"
        self.exits: list[int] = []
        self.decisions: list[tuple[bool, str]] = []
        self.warnings: list[str] = []
        monkeypatch.setattr(window_module.QGuiApplication, "exit", self.exits.append)

        async def nothing() -> None:
            return

        def decide(_approval_id: str, *, approved: bool, note: str) -> Any:
            self.decisions.append((approved, note))
            return nothing()

        def run(_approval_id: str, command: Any) -> None:
            command.close()

        monkeypatch.setattr(self.bridge._link, "decide", decide)
        monkeypatch.setattr(self.bridge, "_command", run)
        self.engine = window_module._engine(self.bridge)
        self.engine.warnings.connect(
            lambda warnings: self.warnings.extend(warning.toString() for warning in warnings)
        )
        self.window: Any = self.engine.rootObjects()[0]
        self.window.show()

    def show(self, *approvals: dict[str, Any], **state: Any) -> None:
        self.link.state = {
            **STATE,
            "pending_approvals": list(approvals),
            "pending_approval_count": len(approvals),
            **state,
        }
        self.bridge._show(snapshot(self.link))
        QTest.qWait(50)

    def wait_for_buttons(self) -> None:
        self.until(lambda: self.bridge.mayDecide)
        QTest.qWait(50)

    def until(self, condition: Callable[[], object]) -> None:
        end = time.monotonic() + 5
        while not condition():
            assert time.monotonic() < end, "nothing happened"
            QTest.qWait(10)

    def find(self, name: str) -> Any:
        found = self.window.findChild(QObject, name)
        assert found is not None, name
        return found

    def click(self, name: str) -> None:
        item = self.find(name)
        center = item.mapToScene(item.boundingRect().center())
        QTest.mouseClick(
            self.window, Qt.MouseButton.LeftButton, pos=QPoint(int(center.x()), int(center.y()))
        )
        QTest.qWait(20)


@pytest.fixture(scope="module")
def application() -> Any:
    return window_module._application()


@pytest.fixture
def desk(application: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[_Desk]:
    del application
    desk = _Desk(monkeypatch)
    desk.show()
    yield desk
    desk.window.hide()
    del desk.window
    desk.engine.deleteLater()
    QTest.qWait(10)
    assert desk.warnings == []


def test_every_state_is_drawn_without_a_warning(desk: _Desk) -> None:
    desk.link.items["vulnerabilities"] = {
        str(place): {"id": str(place), "severity": severity}
        for place, severity in enumerate(("critical", "high", "medium", "low", "info", "info"))
    }
    desk.show()
    assert desk.find("status").property("text") == "Scan running"
    desk.show(_approval(), _approval("a2", category="unknown"), error="The provider is down")
    assert desk.window.title().startswith("Approval needed")
    desk.show(sign_in={"provider": "aws"})
    assert desk.window.title().startswith("Sign-in needed")
    desk.show(scan_state="setup", setup={"verified": None})
    desk.show(scan_state="completed")
    assert desk.bridge.view["mood"] == "asleep"
    desk.window.setWidth(640)
    QTest.qWait(50)


def test_a_click_is_only_taken_after_a_moment(desk: _Desk) -> None:
    desk.show(_approval())
    desk.click("allow")
    desk.bridge.decide(*ALLOW)
    assert desk.decisions == []
    desk.wait_for_buttons()
    desk.click("allow")
    assert desk.decisions == [ALLOW]


def test_a_click_meant_for_one_card_does_not_answer_the_next(desk: _Desk) -> None:
    desk.show(_approval())
    desk.wait_for_buttons()
    desk.show(_approval("a2"))
    desk.click("allow")
    desk.click("block")
    assert desk.decisions == []


def test_no_key_answers_a_card_that_just_appeared(desk: _Desk) -> None:
    desk.show(_approval())
    desk.wait_for_buttons()
    for key in (Qt.Key.Key_Return, Qt.Key.Key_Space, Qt.Key.Key_Enter):
        QTest.keyClick(desk.window, key)
    QTest.qWait(20)
    assert desk.decisions == []


def test_a_long_action_has_to_be_read_to_the_end(desk: _Desk) -> None:
    desk.show(_approval(summary="GET /\n" * 200))
    desk.wait_for_buttons()
    desk.click("allow")
    desk.bridge.decide(*ALLOW)
    assert desk.decisions == []
    scroll = desk.find("action")
    scroll.setProperty("contentY", scroll.property("contentHeight") - scroll.property("height"))
    QTest.qWait(50)
    desk.click("allow")
    assert desk.decisions == [ALLOW]


def test_a_shortened_action_can_only_be_blocked(desk: _Desk) -> None:
    desk.show(_approval(truncated=True))
    desk.wait_for_buttons()
    assert not desk.find("allow").property("visible")
    desk.bridge.decide(*ALLOW)
    assert desk.decisions == []
    desk.click("block")
    assert desk.decisions == [(False, "")]


def test_another_card_can_be_answered_first(desk: _Desk) -> None:
    desk.show(_approval(), _approval("a2"))
    desk.bridge.choose("a2")
    assert desk.bridge.card["id"] == "a2"
    assert [card["id"] for card in desk.bridge.queue] == ["a1"]
    assert not desk.bridge.mayDecide


def test_closing_asks_first_while_a_scan_runs(desk: _Desk) -> None:
    desk.click("quit")
    QTest.qWait(300)
    assert desk.exits == []
    desk.click("agree")
    assert desk.exits == [0]


def test_closing_after_the_scan_does_not_ask(desk: _Desk) -> None:
    desk.show(scan_state="completed")
    desk.window.close()
    assert desk.exits == [0]


def test_the_window_can_load_nothing_from_the_network(desk: _Desk) -> None:
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(0.2)
        port = server.getsockname()[1]
        manager = window_module._NoNetworkFactory().create(desk.bridge)
        reply = manager.get(QNetworkRequest(QUrl(f"http://127.0.0.1:{port}/")))
        QTest.qWait(200)
        assert reply.error() != QNetworkReply.NetworkError.NoError
        with pytest.raises(TimeoutError):
            server.accept()


def test_a_missing_browser_is_shown(desk: _Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []
    monkeypatch.setattr(window_module.webbrowser, "open", lambda url: bool(opened.append(url)))
    desk.bridge.openInBrowser()
    desk.until(lambda: desk.bridge.browserMissing)
    assert opened == ["http://127.0.0.1:1/#token=token"]


def test_a_window_that_no_longer_hears_of_the_scan_ends(
    desk: _Desk, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fail() -> None:
        raise KeyError("a message nobody expected")

    monkeypatch.setattr(desk.bridge._link, "run", fail)
    monkeypatch.setattr("threading.excepthook", lambda _args: None)
    desk.bridge.connect_to_scan()
    desk.until(lambda: desk.exits)
    assert desk.exits == [window_module.EXIT_LEFT_ALONE]


# --- as a process ------------------------------------------------------------------

COMMAND = [sys.executable, "-P", "-m", "strix.app"]


@pytest.fixture
def _this_checkout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(filter(None, sys.path)))


@pytest.mark.usefixtures("_this_checkout")
def test_the_check_loads_the_window() -> None:
    done = subprocess.run([*COMMAND, "--check"], capture_output=True, text=True, check=False)  # noqa: S603
    assert done.returncode == 0, done.stderr


@pytest.mark.usefixtures("_this_checkout")
def test_the_window_says_when_it_is_there_and_goes_with_the_scan() -> None:
    with subprocess.Popen(  # noqa: S603
        COMMAND,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        assert process.stdin is not None
        assert process.stdout is not None
        process.stdin.write(json.dumps({"port": 1, "token": "t"}).encode() + b"\n")
        process.stdin.flush()
        assert process.stdout.readline() == b"ready\n"
        process.stdin.close()
        assert process.wait(10) == window_module.EXIT_LEFT_ALONE


@pytest.mark.usefixtures("_this_checkout")
def test_started_by_hand_it_says_what_to_do() -> None:
    done = subprocess.run(  # noqa: S603
        COMMAND, input="", capture_output=True, text=True, check=False
    )
    assert done.returncode == 2
    assert "amberowl app" in done.stderr
