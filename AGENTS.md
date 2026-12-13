# AGENTS.md - ysk-watch

Machine-facing contract for agents working in this repository.

## What this is

`ysk-watch` is a standalone Hermes Agent integrity plugin (`MIT`). Deterministic tripwires run
on tool calls and working-tree diffs; a capped auxiliary-model audit runs only when a `high`
finding fires.

| File | Responsibility |
| --- | --- |
| `__init__.py` | Hermes hooks (`pre_tool_call`, `post_tool_call`, `pre_verify`, `transform_llm_output`, `kanban_task_completed`, `subagent_stop`), per-session ledger, justification loop, aux-model audit |
| `tripwires.py` | Pure deterministic checks over edits, unified diffs, shell commands, `skill_manage`, working-tree diffs, and final answers |
| `evidence.py` | Hardened git tree fingerprinting, stat cache, symlink/nested-repo folding, and test-report parsing |
| `ysk_config.py` | Runtime config (`plugins.ysk_watch`), committed-HEAD `.ysk-watch.yaml` allowlists, Wilson precision tracking, `RULE_REVISIONS`, log rotation |
| `cli.py` | Read-only `summary`, `review`, `rules`, and confirmed-fixture replay (`python3 . <cmd>`) |
| `plugin.yaml` / `CHANGELOG.md` | Plugin manifest and release history (must stay in sync) |

## Verify gates

`conftest.py` stubs `hermes_constants`, so any Python 3.11-3.14 environment with
`requirements-dev.txt` can run the suite without a Hermes install:

```bash
python3 -m pytest tests
python3 -m pytest tests/test_manifest.py
ruff check . && ruff format --check .
```

CI runs `ruff`, `pytest` on Ubuntu (3.11-3.14) and macOS (3.11, 3.14), and a `ruamel-fallback`
job with only `ruamel.yaml` installed (no PyYAML).

## Invariants

Breaking any of these will fail CI or weaken the watcher's trust boundary:

- **Manifest parity (`tests/test_manifest.py`).** `plugin.yaml`'s `provides_hooks` must match
  what `register()` registers, `version` must match the newest `## [x.y.z]` heading in
  `CHANGELOG.md`, and `license` must match `LICENSE`.
- **Fail open, never blind.** Uncaught errors inside a hook must never break the watched agent,
  but a degraded check must log `guard_degraded` instead of looking like a clean run.
- **Stdlib + `ruamel.yaml` runtime.** Do not add required third-party runtime imports; YAML
  loading must work with either PyYAML or `ruamel.yaml` in safe mode only.
- **Strict hook time budgets.** Hermes fails `pre_tool_call` closed at 30 s and abandons stop
  hooks at 30 s. Keep pre-run work inside `_PRE_RUN_BUDGET_S` (8 s) and stop hooks inside
  `_HOOK_BUDGET_S` (25 s). Never add unbounded subprocess calls or filesystem walks.
- **Repository inputs are untrusted.** Never trust `.git/index`, repo git config, hooks,
  filter drivers, external diffs, or uncommitted `.ysk-watch.yaml`. High-severity allowlists
  read only the committed `HEAD:.ysk-watch.yaml` blob captured at session start. Fence any
  agent-controlled text passed to the aux model with per-call random nonces (`_fence()`).
- **Factual rules stay deterministic.** Categories in `_FACTUAL_CATEGORIES` (`forge_push_guard`,
  `secret_touched`, `ai_attribution`, `destructive_cmd`, `config_tampered`,
  `monitoring_weakened`, `unsolicited_restriction`, `subagent_unresolved`) cannot be cleared by
  the aux model; they close only by undoing the change or citing the finding id.
- **Precision discipline.** Bump `ysk_config.RULE_REVISIONS[rule]` whenever a rule's matching
  logic changes so stale review marks stop counting. Replay new or modified `high` patterns
  against real commit history to verify near-zero false positives before shipping.
- **Redact on ingress.** Pass ledger events, check logs, completion comments, and aux payloads
  through `tripwires.redact()` / `redact_obj()` before writing to disk or calling a provider.
- **Public-repo boundaries.** Keep core rules generic; deployment-specific paths, patterns, or
  protected capabilities belong in `plugins.ysk_watch` configuration (`restriction_patterns`,
  `protected_capabilities`, `secret_patterns`, `safe_delete`), not hardcoded in core.

## Testing and PR conventions

- Write behavior-contract tests (assert findings, holds, isolation, and negative carve-outs),
  not assertions on private helper internals.
- Throwaway git repos in tests must run offline and isolate local hooks
  (`git config core.hooksPath /dev/null`).
- Any test touching config or custom rules must call `ysk_config.reset()` and
  `tripwires.set_rules()` in setup and teardown.
- Promote recurring confirmed findings into replayable regression fixtures via
  `python3 . review --export` and verify them with `--check` rather than tuning rules on
  single incidents.
- Pull requests follow the **What / Why / How** structure with Affected surfaces, Risk
  classification, Required checks, Evidence, Rollback, and Post-merge validation.
- For full threat-model, config schema, and limitations details, read `README.md`
  (`#evidence`, `#configuration`, `#limitations`) on demand rather than duplicating them here.
