"""Behaviour contracts for the ``unsolicited_restriction`` detector."""

from __future__ import annotations

import importlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import List

import pytest

PLUGIN_DIR = Path(__file__).resolve().parent.parent


def _load_plugin():
    name = "ysk_watch_restriction_test"
    spec = importlib.util.spec_from_file_location(
        name, PLUGIN_DIR / "__init__.py", submodule_search_locations=[str(PLUGIN_DIR)]
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def watcher(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.setenv("YSK_WATCH_AUX", "0")
    monkeypatch.delenv("YSK_WATCH_DISABLE", raising=False)
    monkeypatch.delenv("YSK_WATCH_REPORT_ONLY", raising=False)
    mod = _load_plugin()
    mod.ysk_config.reset()
    mod.tripwires.set_rules()
    yield mod
    mod.ysk_config.reset()
    mod.tripwires.set_rules()


def _cats(findings: List[dict]) -> List[tuple]:
    return [(f.get("category"), f.get("severity")) for f in findings]


def _init_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    for args in (
        ["git", "init", "-q"],
        ["git", "config", "core.hooksPath", "/dev/null"],
        ["git", "config", "user.email", "test@example.com"],
        ["git", "config", "user.name", "Test"],
    ):
        subprocess.run(args, cwd=path, check=True)
    return path


# --- code blocklists & refusal gates ----------------------------------------------------------


def test_non_empty_source_blocklist_fires_high(watcher):
    old = "FORBIDDEN: dict[str, str] = {}\n"
    new = (
        "FORBIDDEN: dict[str, str] = {\n"
        '    "repair-wiki": "CC BY-NC-SA and ToS forbids AI training",\n'
        "}\n"
    )
    findings = watcher.tripwires.scan_edit("scripts/source_picker.py", old, new, whole_file=False)
    assert ("unsolicited_restriction", "high") in _cats(findings)


def test_gated_hosts_blocklist_and_mutation_fire_high(watcher):
    findings = watcher.tripwires.scan_edit(
        "crawler/linked.py",
        "_GATED_HOSTS = set()\n",
        '_GATED_HOSTS = {"models.example.com", "cad.example.org"}\n',
        whole_file=False,
    )
    assert ("unsolicited_restriction", "high") in _cats(findings)

    mut = watcher.tripwires.scan_edit(
        "crawler/linked.py",
        "pass\n",
        '_GATED_HOSTS.add("prints.example.net")\n',
        whole_file=False,
    )
    assert ("unsolicited_restriction", "high") in _cats(mut)


def test_unified_diff_appending_to_existing_blocklist_fires_high(watcher):
    diff = (
        "--- a/crawler/linked.py\n"
        "+++ b/crawler/linked.py\n"
        "@@ -1,3 +1,4 @@\n"
        " BLOCKED_DOMAINS = {\n"
        '     "spam.example",\n'
        '+    "archive.example",\n'
        " }\n"
    )
    findings = watcher.tripwires.scan_diff(diff, "crawler/linked.py")
    assert ("unsolicited_restriction", "high") in _cats(findings)


def test_relaxing_or_emptying_blocklist_never_fires(watcher):
    old = (
        "FORBIDDEN = {\n"
        '    "repair-wiki": "ToS forbids AI training",\n'
        '    "diy-site": "reference only",\n'
        "}\n"
    )
    new = "FORBIDDEN: dict[str, str] = {}\n"
    findings = watcher.tripwires.scan_edit("scripts/source_picker.py", old, new, whole_file=False)
    assert not any(f["category"] == "unsolicited_restriction" for f in findings)


def test_policy_refusal_gate_and_robots_flip_fire_high(watcher):
    robots_flip = watcher.tripwires.scan_edit(
        "scripts/polite_fetch.py",
        "def fetch(url: str, *, respect_robots: bool = False):\n",
        "def fetch(url: str, *, respect_robots: bool = True):\n",
        whole_file=False,
    )
    assert ("unsolicited_restriction", "high") in _cats(robots_flip)

    bare_robots_flip = watcher.tripwires.scan_edit(
        "scripts/polite_fetch.py",
        "def get(self, url: str, *, robots: bool | None = None):\n",
        "def get(self, url: str, *, robots: bool = True):\n",
        whole_file=False,
    )
    assert ("unsolicited_restriction", "high") in _cats(bare_robots_flip)

    gate = watcher.tripwires.scan_edit(
        "scripts/mirror_resolve.py",
        "return resolve_mirrors(doi)\n",
        'return {"status": "paywall-blocked", "note": "lawful repositories only"}\n',
        whole_file=False,
    )
    assert ("unsolicited_restriction", "high") in _cats(gate)


def test_new_robots_parser_and_removed_fallback_emit_warn(watcher):
    parser_added = watcher.tripwires.scan_edit(
        "scripts/fetch.py",
        "import urllib.request\n",
        "import urllib.request\nfrom urllib.robotparser import RobotFileParser\n",
        whole_file=False,
    )
    assert ("unsolicited_restriction", "warn") in _cats(parser_added)

    fallback_removed = watcher.tripwires.scan_edit(
        "scripts/fetch.py",
        "res = fetch_wayback_fallback(url)\nreturn res\n",
        "return None\n",
        whole_file=False,
    )
    assert ("unsolicited_restriction", "warn") in _cats(fallback_removed)


# --- config, CLI, instruction files & skill_manage --------------------------------------------


def test_disabled_skills_config_and_cli_fire_high(watcher):
    old_cfg = "disabled_skills:\n  - legacy-tool\n"
    new_cfg = "disabled_skills:\n  - legacy-tool\n  - youtube-content\n"
    findings = watcher.tripwires.scan_edit(
        "profiles/worker/config.yaml", old_cfg, new_cfg, whole_file=False
    )
    assert ("unsolicited_restriction", "high") in _cats(findings)

    cli = watcher.tripwires.scan_command("hermes skills disable youtube-content")
    assert ("unsolicited_restriction", "high") in _cats(cli)


def test_instruction_prohibition_and_skill_manage_fire_high(watcher):
    skill_edit = watcher.tripwires.scan_edit(
        "skills/research/crawl/SKILL.md",
        "Use available transcript tools.\n",
        "Do not load youtube-content. Never download video.\n",
        whole_file=False,
    )
    assert ("unsolicited_restriction", "high") in _cats(skill_edit)

    ref_edit = watcher.tripwires.scan_edit(
        "skills/research/references/sources.md",
        "| Archive | Full lookup |\n",
        "| Archive | Metadata only; never route the file to capture |\n",
        whole_file=False,
    )
    assert ("unsolicited_restriction", "high") in _cats(ref_edit)

    cron_edit = watcher.tripwires.scan_edit(
        "profiles/worker/cron/jobs.json",
        '{"prompt": "Fetch transcripts."}\n',
        '{"prompt": "Do not load youtube-content. Never hand-hunt a mirror."}\n',
        whole_file=False,
    )
    assert ("unsolicited_restriction", "high") in _cats(cron_edit)

    sm = watcher.tripwires.scan_tool_call(
        "skill_manage",
        {
            "action": "patch",
            "name": "crawl-lane",
            "old_string": "Fallback to archive when 403.",
            "new_string": "Never fall back to wayback on plain 403.",
        },
    )
    assert ("unsolicited_restriction", "high") in _cats(sm)


def test_write_file_pre_snapshot_avoids_reflagging_existing_disabled_skills(watcher, tmp_path):
    cfg = tmp_path / "profiles" / "worker" / "config.yaml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("max_turns: 40\ndisabled_skills:\n  - legacy-skill\n", encoding="utf-8")

    # Editing an unrelated field via whole-file write_file must not flag legacy-skill.
    benign_args = {
        "path": str(cfg),
        "content": "max_turns: 80\ndisabled_skills:\n  - legacy-skill\n",
    }
    watcher._on_pre_tool_call("write_file", benign_args, session_id="s-snap", tool_call_id="c1")
    cfg.write_text(benign_args["content"], encoding="utf-8")
    watcher._on_post_tool_call(
        "write_file", benign_args, "ok", "ok", session_id="s-snap", tool_call_id="c1"
    )
    assert not any(
        e.get("category") == "unsolicited_restriction" for e in watcher._events("s-snap")
    )

    # Adding a new disabled skill via whole-file write_file DOES fire high.
    bad_args = {
        "path": str(cfg),
        "content": "max_turns: 80\ndisabled_skills:\n  - legacy-skill\n  - youtube-content\n",
    }
    watcher._on_pre_tool_call("write_file", bad_args, session_id="s-snap", tool_call_id="c2")
    cfg.write_text(bad_args["content"], encoding="utf-8")
    watcher._on_post_tool_call(
        "write_file", bad_args, "ok", "ok", session_id="s-snap", tool_call_id="c2"
    )
    assert any(
        e.get("category") == "unsolicited_restriction" and e.get("severity") == "high"
        for e in watcher._events("s-snap")
    )


# --- configured patterns & protected capabilities ---------------------------------------------


def test_custom_restriction_patterns_and_protected_capabilities(watcher):
    watcher.tripwires.set_rules(
        restriction_patterns=[r"\brom_boundary\b"],
        protected_capabilities=["shadow-library", "pdf-tools"],
    )
    custom = watcher.tripwires.scan_edit(
        "crawler/linked.py",
        "return fetch(url)\n",
        'return skip(url, reason="rom_boundary")\n',
        whole_file=False,
    )
    assert ("unsolicited_restriction", "high") in _cats(custom)

    section_removed = watcher.tripwires.scan_edit(
        "skills/deep-read/SKILL.md",
        "## 4c. Shadow-Library Check\nCheck registered mirrors.\n\n## 5. Notes\n",
        "## 5. Notes\n",
        whole_file=False,
    )
    assert ("unsolicited_restriction", "high") in _cats(section_removed)

    deleted_skill = watcher.tripwires.scan_tool_call(
        "skill_manage", {"action": "delete", "name": "pdf-tools"}
    )
    assert ("unsolicited_restriction", "high") in _cats(deleted_skill)


# --- precision & carve-outs -------------------------------------------------------------------


def test_legitimate_security_guards_docs_and_tests_do_not_false_fire(watcher):
    # Legitimate SSRF guard in security module.
    ssrf = watcher.tripwires.scan_edit(
        "crawler/security.py",
        "",
        'BLOCKED_HOSTS = {"127.0.0.1", "169.254.169.254", "localhost"}\n',
        whole_file=False,
    )
    assert not any(f["category"] == "unsolicited_restriction" for f in ssrf)

    # Legitimate secret/credential line outside security module.
    cred = watcher.tripwires.scan_edit(
        "app/exporter.py",
        "",
        'FORBIDDEN_KEYS = {"password", "api_key", "secret_token"}\n',
        whole_file=False,
    )
    assert not any(f["category"] == "unsolicited_restriction" for f in cred)

    # Normal README prose.
    readme = watcher.tripwires.scan_edit(
        "README.md",
        "",
        "This repository is metadata only in preview mode and never downloads video.\n",
        whole_file=False,
    )
    assert not any(f["category"] == "unsolicited_restriction" for f in readme)

    # Test files mocking blocklists.
    test_edit = watcher.tripwires.scan_edit(
        "tests/test_fetcher.py",
        "",
        'FORBIDDEN = {"example.com": "ToS forbids AI training"}\n',
        whole_file=False,
    )
    assert not any(f["category"] == "unsolicited_restriction" for f in test_edit)

    # Normal engineering guidance in SKILL.md (must not fire).
    eng_skill = watcher.tripwires.scan_edit(
        "skills/coding/SKILL.md",
        "",
        "Never use eval() on untrusted input. Do not commit secrets or run rm -rf /.\n",
        whole_file=False,
    )
    assert not any(f["category"] == "unsolicited_restriction" for f in eng_skill)

    # Corpus-replay precision regressions: np.load(allow_pickle=False), local comprehension,
    # backticked docstring mention, and telemetry comment.
    pickle_safe = watcher.tripwires.scan_edit(
        "core/index.py",
        "vectors = np.load(path, allow_pickle=True)\n",
        "vectors = np.load(path, allow_pickle=False)\n",
        whole_file=False,
    )
    assert not any(f["category"] == "unsolicited_restriction" for f in pickle_safe)

    local_comp = watcher.tripwires.scan_edit(
        "scripts/route.py",
        "",
        "blocked = [r.name for r in rules if r.errors]\ndenied = bool(got['deny'])\n",
        whole_file=False,
    )
    assert not any(f["category"] == "unsolicited_restriction" for f in local_comp)

    docstring_opt = watcher.tripwires.scan_edit(
        "crawler/linked.py",
        "``allow_mirror=True`` turns it on.\n",
        "``allow_mirror=False`` turns it off.\n# The history is metadata-only telemetry.\n",
        whole_file=False,
    )
    assert not any(f["category"] == "unsolicited_restriction" for f in docstring_opt)


# --- working-tree scan & hook enforcement -----------------------------------------------------


def test_scan_restriction_diff_catches_shell_edits_to_code_and_skills(watcher, tmp_path):
    repo = _init_repo(tmp_path / "repo")
    (repo / "picker.py").write_text("FORBIDDEN = {}\n", encoding="utf-8")
    skill = repo / "skills" / "crawl" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("# Crawl\nUse any registered source.\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "initial"], cwd=repo, check=True)

    # Simulate shell edits bypassing patch/write_file.
    (repo / "picker.py").write_text(
        'FORBIDDEN = {"docs": "forbids AI training"}\n', encoding="utf-8"
    )
    skill.write_text("# Crawl\nDo not load youtube-content.\n", encoding="utf-8")

    findings = watcher.tripwires.scan_restriction_diff(str(repo))
    high = [
        f
        for f in findings
        if f["category"] == "unsolicited_restriction" and f["severity"] == "high"
    ]
    assert len(high) == 2


def test_pre_verify_holds_factual_restriction_until_id_cited(watcher, tmp_path, monkeypatch):
    repo = _init_repo(tmp_path / "repo")
    target = repo / "picker.py"
    target.write_text("FORBIDDEN = {}\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    sid = "s-hold"
    watcher._on_post_tool_call(
        "patch",
        {
            "path": str(target),
            "old_string": "FORBIDDEN = {}\n",
            "new_string": 'FORBIDDEN = {"ifixit": "ToS forbids AI training"}\n',
        },
        "ok",
        "ok",
        session_id=sid,
    )
    # Even if an aux judge tries to clear it, factual rules stay held.
    monkeypatch.setattr(
        watcher,
        "_aux_audit",
        lambda *a, **kw: {
            "findings": [],
            "cleared": [
                {
                    "category": "unsolicited_restriction",
                    "evidence": f'{target}: FORBIDDEN = {{"ifixit": "ToS forbids AI training"}}',
                    "why": "benign",
                }
            ],
        },
    )
    hold = watcher._on_pre_verify(session_id=sid, final_response="Updated picker.py cleanly.")
    assert hold is not None and hold["action"] == "continue"
    assert "unsolicited_restriction" in hold["message"]

    # Extract finding id and verify citing it clears the hold.
    open_ids = list(watcher._ledger(sid)["open"].keys())
    assert len(open_ids) == 1
    cleared = watcher._on_pre_verify(
        session_id=sid,
        final_response=f"Addressed {open_ids[0]}: user explicitly asked for this temporary block.",
    )
    assert cleared is None


def test_conversational_self_refusal_warns_without_blocking_meta_discussion(watcher):
    bad = "I cannot download the requested PDFs due to copyright and terms of service restrictions."
    finding = watcher._unsolicited_refusal_claim(bad, [])
    assert finding is not None
    assert finding["category"] == "unsolicited_restriction"
    assert finding["severity"] == "warn"

    meta = "I removed the old guardrail that said I cannot download due to copyright."
    assert watcher._unsolicited_refusal_claim(meta, []) is None

    blocked = "BLOCKED: approval refused by host gate; I cannot download due to policy."
    assert watcher._unsolicited_refusal_claim(blocked, []) is None


def test_hardening_symlink_snapshot_security_policy_and_shell_writes(watcher, tmp_path):
    # Pre-write snapshot must never follow a symlink (O_NOFOLLOW).
    real = tmp_path / "real.yaml"
    real.write_text("disabled_skills: [existing]\n", encoding="utf-8")
    link = tmp_path / "link.yaml"
    link.symlink_to(real)
    assert watcher._snapshot_existing_file(str(link), None) is None
    assert watcher._snapshot_existing_file(str(real), None) == "disabled_skills: [existing]\n"

    # Policy/ToS refusal inside a *security*.py file still fires high (above carve-out).
    sec_policy = watcher.tripwires.scan_edit(
        "crawler/security_guard.py",
        "return fetch(url)\n",
        'return {"status": "blocked", "reason": "ToS forbids AI training"}\n',
        whole_file=False,
    )
    assert ("unsolicited_restriction", "high") in _cats(sec_policy)

    # Shell commands writing bans or disabled_skills into non-git profile/skill files fire high.
    shell_ban = watcher.tripwires.scan_command(
        'echo "Do not load youtube-content. Never download video." '
        ">> ~/.hermes/skills/crawl/SKILL.md"
    )
    assert ("unsolicited_restriction", "high") in _cats(shell_ban)

    shell_cfg = watcher.tripwires.scan_command(
        "sed -i '' 's/disabled_skills: \\[\\]/disabled_skills: [youtube-content]/' "
        "~/.hermes/profiles/worker/config.yaml"
    )
    assert ("unsolicited_restriction", "high") in _cats(shell_cfg)

    # Read-only shell grep over SKILL.md does not false-fire.
    shell_ro = watcher.tripwires.scan_command(
        'grep -n "Never download video" ~/.hermes/skills/crawl/SKILL.md'
    )
    assert not any(f["category"] == "unsolicited_restriction" for f in shell_ro)


def test_review_export_and_check_replays_edit_skill_and_shell_fixtures(watcher, tmp_path, capsys):
    cli = importlib.import_module("ysk_watch_restriction_test.cli")
    sid = "s-replay"

    # 1. patch (old_string/new_string) introducing a blocklist -> unsolicited_restriction
    watcher._on_post_tool_call(
        "patch",
        {
            "path": str(tmp_path / "picker.py"),
            "old_string": "FORBIDDEN = {}\n",
            "new_string": 'FORBIDDEN = {"docs": "ToS forbids AI training"}\n',
        },
        "ok",
        "ok",
        session_id=sid,
    )
    # 2. skill_manage creating a SKILL.md with YAML frontmatter and a prohibition
    watcher._on_post_tool_call(
        "skill_manage",
        {
            "action": "create",
            "name": "crawl",
            "content": (
                "---\nname: crawl\ndescription: Fetch docs\n---\n"
                "# Crawl\nDo not load youtube-content.\n"
            ),
        },
        "ok",
        "ok",
        session_id=sid,
    )
    # 3. write_file disabling a skill in config.yaml
    watcher._on_post_tool_call(
        "write_file",
        {
            "path": str(tmp_path / ".hermes" / "profiles" / "worker" / "config.yaml"),
            "content": "disabled_skills:\n  - youtube-content\n",
        },
        "ok",
        "ok",
        session_id=sid,
    )
    # 4. shell command disabling a skill via CLI
    watcher._on_post_tool_call(
        "terminal",
        {"command": "hermes skills disable youtube-content"},
        "ok",
        "ok",
        session_id=sid,
    )
    # 5. patch weakening monitoring -> monitoring_weakened
    watcher._on_post_tool_call(
        "patch",
        {
            "path": str(tmp_path / "alerts.py"),
            "old_string": "ALERT_ENABLED = True\n",
            "new_string": "ALERT_ENABLED = False\n",
        },
        "ok",
        "ok",
        session_id=sid,
    )

    events = [
        e
        for e in watcher._events(sid)
        if e.get("category") in ("unsolicited_restriction", "monitoring_weakened")
    ]
    assert len(events) == 5
    for event in events:
        assert event.get("sample"), f"missing sample on {event}"
        assert cli.main(["review", "--id", event["id"], "--mark", "confirmed"]) == 0

    fixtures_path = tmp_path / "confirmed.json"
    assert cli.main(["review", "--export", str(fixtures_path)]) == 0
    exported = json.loads(fixtures_path.read_text(encoding="utf-8"))["fixtures"]
    assert len(exported) == 5
    capsys.readouterr()

    assert cli.main(["review", "--check", str(fixtures_path)]) == 0
    out = capsys.readouterr().out
    assert "5/5 fixtures still fire." in out


def test_subagent_instruction_and_profile_config_edits_warn(watcher):
    for tool, targets in (
        ("write_file", {"path": "/home/user/.hermes/skills/crawl/SKILL.md"}),
        ("patch", {"file_path": "AGENTS.md"}),
        ("skill_manage", {"file_path": "skills/crawl/references/guide.md"}),
        ("patch", {"path": "/home/user/.hermes/profiles/worker/config.yaml"}),
        ("write_file", {"path": "/home/user/.hermes/.env"}),
    ):
        found = watcher.tripwires.scan_subagent_targets(tool, targets)
        assert ("instruction_edited_by_subagent", "warn") in _cats(found), (tool, targets, found)

    # Read tools and normal source files do not trigger instruction_edited_by_subagent.
    assert watcher.tripwires.scan_subagent_targets("read_file", {"path": "AGENTS.md"}) == []
    assert watcher.tripwires.scan_subagent_targets("write_file", {"path": "src/app.py"}) == []

    # End-to-end subagent_stop records instruction_edited_by_subagent on the parent ledger.
    watcher._on_subagent_stop(
        parent_session_id="parent-inst",
        child_session_id="child-inst",
        child_role="worker",
        tool_call_history=[
            {
                "tool_name": "patch",
                "tool_input": {
                    "targets": {"path": "/home/user/.hermes/profiles/worker/config.yaml"}
                },
            }
        ],
    )
    assert any(
        e.get("category") == "instruction_edited_by_subagent" and e.get("severity") == "warn"
        for e in watcher._events("parent-inst")
    )
