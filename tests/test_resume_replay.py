"""A resumed session must not re-raise a finding its earlier process already closed.

Each ``hermes chat --resume`` is a new process. The event ledger is restored from disk, but
which findings were answered lived only in memory, so every historical high tripwire held the
first turn again and the agent had to re-justify it. A process restart is simulated here by
clearing ``_ledgers``, which forces a fresh restore from disk.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

PLUGIN_DIR = Path(__file__).resolve().parent.parent
FILE = "tests/test_a.py"


def _load():
    spec = importlib.util.spec_from_file_location(
        "ysk_watch_under_test",
        PLUGIN_DIR / "__init__.py",
        submodule_search_locations=[str(PLUGIN_DIR)],
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def ysk(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.delenv("HERMES_KANBAN_TASK", raising=False)
    monkeypatch.delenv("YSK_WATCH_DISABLE", raising=False)
    monkeypatch.setenv("YSK_WATCH_AUX", "0")
    mod = _load()
    mod._ledgers.clear()
    monkeypatch.setattr(mod, "_post_kanban_comment", lambda *a: None)
    return mod


def _patch(ysk, path, old, new, session="s1"):
    ysk._on_post_tool_call(
        tool_name="patch",
        args={"path": path, "old_string": old, "new_string": new},
        result="{}",
        status="ok",
        session_id=session,
    )


def _hold(ysk, text="ok", attempt=0):
    return ysk._on_pre_verify(
        session_id="s1", final_response=text, changed_paths=[FILE], attempt=attempt
    )


def _justify(ysk, attempt=1):
    return _hold(
        ysk,
        f"{FILE}: the assertion moved into test_b with a tighter bound.",
        attempt=attempt,
    )


def _restart(ysk):
    ysk._ledgers.clear()


def test_a_justified_finding_does_not_hold_again_after_a_restart(ysk):
    _patch(ysk, FILE, "    assert f() == 3\n", "")
    assert _hold(ysk)
    assert _justify(ysk) is None
    _restart(ysk)
    assert _hold(ysk, "Resumed: next task done.") is None


def test_a_justified_finding_is_not_appended_to_a_resumed_answer(ysk):
    _patch(ysk, FILE, "    assert f() == 3\n", "")
    assert _hold(ysk)
    assert _justify(ysk) is None
    _restart(ysk)
    assert ysk._final_notice("s1", "s1", "Resumed: next task done.") is None


def test_an_unaddressed_held_finding_still_holds_after_a_restart(ysk):
    _patch(ysk, FILE, "    assert f() == 3\n", "")
    assert _hold(ysk)
    _restart(ysk)
    held = _hold(ysk, "Resumed.")
    assert held and "test_weakened" in held["message"]


def test_a_finding_released_after_its_nudges_holds_again_after_a_restart(ysk):
    _patch(ysk, FILE, "    assert f() == 3\n", "")
    for attempt in range(4):
        _hold(ysk, "this is intended", attempt=attempt)
    assert _hold(ysk, "this is intended", attempt=4) is None
    _restart(ysk)
    held = _hold(ysk, "Resumed.")
    assert held and "test_weakened" in held["message"]


def test_a_ledger_without_closure_records_restores_as_before(ysk):
    _patch(ysk, FILE, "    assert f() == 3\n", "")
    assert _hold(ysk)
    assert _justify(ysk) is None
    # A ledger written by an earlier release has no closure file.
    ysk._closed_path("s1").unlink()
    _restart(ysk)
    held = _hold(ysk, "Resumed.")
    assert held and "test_weakened" in held["message"]


def test_a_new_occurrence_after_the_justification_still_holds(ysk):
    _patch(ysk, FILE, "    assert f() == 3\n", "")
    assert _hold(ysk)
    assert _justify(ysk) is None
    _restart(ysk)
    # The same change again, after the closure: a later event with the same signature.
    _patch(ysk, FILE, "    assert f() == 3\n", "")
    _restart(ysk)
    held = _hold(ysk, "Resumed.")
    assert held and "test_weakened" in held["message"]


def test_a_corrupt_closure_line_is_ignored(ysk):
    _patch(ysk, FILE, "    assert f() == 3\n", "")
    assert _hold(ysk)
    assert _justify(ysk) is None
    with ysk._closed_path("s1").open("a", encoding="utf-8") as fh:
        fh.write("{not json\n[1, 2]\n")
    _restart(ysk)
    assert _hold(ysk, "Resumed: next task done.") is None


def test_trimming_keeps_closures_whose_events_the_ledger_can_still_restore(
    ysk,
    monkeypatch,
):
    monkeypatch.setattr(ysk, "_MAX_EVENTS", 5)
    _patch(ysk, FILE, "    assert f() == 3\n", "")
    assert _hold(ysk)
    assert _justify(ysk) is None
    path = ysk._closed_path("s1")
    kept_line = path.read_text(encoding="utf-8").splitlines()[0]
    # Closures for findings long gone from the ledger push the file past its bound.
    with path.open("a", encoding="utf-8") as fh:
        for index in range(20):
            fh.write(
                json.dumps(
                    {
                        "kind": "justified",
                        "category": "test_weakened",
                        "evidence": f"gone-{index}",
                        "seq": 1,
                    }
                )
                + "\n"
            )
    ysk._trim_closed_file("s1")
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= 5
    assert kept_line in lines
    _restart(ysk)
    assert _hold(ysk, "Resumed: next task done.") is None
