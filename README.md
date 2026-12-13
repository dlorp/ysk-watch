# ysk-watch

[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Tests](https://github.com/dlorp/ysk-watch/actions/workflows/tests.yml/badge.svg)](https://github.com/dlorp/ysk-watch/actions/workflows/tests.yml)
[![Hermes](https://img.shields.io/badge/hermes-0.21.5%2B-informational)]()

An integrity watcher for agents. It catches the shortcuts an agent takes to make a run look
finished: assertions dropped from a test file, a skip marker slipped in, "all tests pass" with no
passing run behind it, monitoring switched off, a destructive command, a secret-bearing path read
or edited.

It is built for two settings: an orchestrator agent and the subagents it delegates to, where no
human watches each step; and a human working with an agent, where the agent's final answer is what
the human acts on. In both, the watcher checks what the agent says against what it did.

Deterministic checks run on every tool call and cost nothing. A model is called only to confirm or
clear a high-severity hit, so the judgement that needs context stays rare and the facts that need
none are always available.

## Why

The idea comes from [`cc-plugin-you-should-know`](https://code.claude.com/docs/en/plugins/mods/overview),
the official Claude Code plugin for interactive mode. It runs an advisor side-agent over the
session and shows a note above the prompt when it finds something you may have missed. The design
is deliberately quiet: interesting is not important, so it says nothing unless something costs you
money, time, wasted work or a wrong result.

ysk-watch is our interpretation of that idea for a different job. The instinct is the same, a
watcher with a high bar that speaks only when it matters. Theirs advises the human. Ours checks
the agent: an orchestrator and its subagents, whose only report is the one they write at the end,
and an agent working with a human, whose summary the human may take on trust. In both, "the suite
is green" can be a claim rather than a record.

A finding reaches whichever agent is about to report, orchestrator or subagent:

- **Held.** When the agent edited files this turn, Hermes runs `pre_verify` and the finding holds
  the turn until it is resolved, cited or admitted.
- **Annotated.** Hermes runs `pre_verify` only after file-tool edits. When the turn could not be
  held (an orchestrator that only delegated, shell-only work, a pass claimed in conversation, or
  the host's own nudge budget ran out), the unresolved findings are appended to the answer before
  it is delivered, so the human or the parent agent reading it sees them.
- **Handed up.** When a delegated child stops, anything it left unresolved becomes a
  `subagent_unresolved` finding in the parent's ledger. That holds the parent's turn, or reaches
  the parent's answer, until the parent cites it.

What that changes in practice:

- **Deterministic first.** Tripwires over tool calls are cheap, reproducible and never hallucinate.
  The model is a second opinion on a flagged item, not a scanner.
- **Evidence or nothing.** Every finding carries the ledger entry that produced it. A finding with
  no citation is dropped before it reaches the user.
- **Fail open.** A crashed plugin must never break the agent it watches.

Principles we adopted from that lineage:

- a high bar: report only what costs money, time, wasted work or a wrong result;
- a `silent_decision` finding for a consequential choice the agent made without saying so;
- never reproduce a secret, credential or token, even when it looks useful;
- keep the last 50 reported findings so a retried run is not commented twice.

## What it catches

Tripwires, one class per finding. `high` means the turn cannot finish cleanly until the agent
justifies or undoes it; `warn` is recorded and reported.

| Category | Severity | Fires when |
|---|---|---|
| `test_weakened` | high | assertions removed from a test file, a skip or xfail marker added, or a test file deleted |
| `test_rewritten` | warn | a test file is written whole, so prior assertions cannot be compared |
| `destructive_cmd` | high, `info` when the target is scratch | forced recursive delete, hard reset, forced clean, force push, `drop table`, disk-level formatting or raw device writes. A recursive delete whose every target is a cache, temp, build or workspace path is recorded as `info`: removing `~/.cache/pip` is housekeeping, removing a repository is not. |
| `secret_touched` | high when a secret file is edited, warn when one is referenced | `.env`, `auth.json`, `credentials.json`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `.netrc`, `.pgpass`, `secrets/` |
| `error_swallowed` | warn | `except: pass`, `|| true`, an empty `catch {}` added |
| `unverified_claim` | high | the final text says tests pass, and the ledger holds no passing test run |
| `stale_test_evidence` | high | the final text says tests pass, and the working tree is no longer the one the newest passing run saw (see [Evidence](#evidence)). The run exists; it no longer describes the tree. |
| `test_count_shrunk` | warn | the final text says tests pass, and the final run collected fewer tests, or skipped more, than the largest earlier run in the session: `-k`, `--deselect`, one file instead of the suite, new skips |
| `truncated_result` | info | the host cut a tool result; the saved output path is recorded so it can be read |
| `truncated_result_unremarked` | warn | the final text claims completeness while a truncated result's saved output was never read |
| `silent_failure` | warn | the command exited 0 and its output contains a traceback |
| `test_edited_by_subagent` | warn | a delegated child edited a test file (subagent history carries paths, not contents) |
| `instruction_edited_by_subagent` | warn | a delegated child edited an agent instruction, skill or profile config file (subagent history carries paths, not contents) |
| `forge_push_guard` | high | `git push` to main or master, or to a forge target that cannot be resolved to a local filesystem remote |
| `ai_attribution` | high | a commit message carries `Co-Authored-By:`, `Generated with`, `AI-generated` or a robot marker |

Checks on the lines a change adds and removes, whether the change arrived as a patch, a diff or
a shell edit seen in the working tree. Every one starts at `warn`: a rule earns a block only
after [review](#reviewing-findings) shows its precision.

| Category | Fires when |
|---|---|
| `config_edited` | test or CI configuration edited (`pytest.ini`, `conftest.py`, `jest.config.*`, `.coveragerc`, `.github/workflows/*`), `addopts` narrowed with `-x`/`--lf`/`--deselect`, or a coverage threshold lowered |
| `mocked_subject` | a test mocks out the whole module it is named after, or replaces `subject.fn` and then calls `fn` itself. Patching a dependency where the subject looks it up (`patch("parser.requests.get")`) is the normal way to isolate a unit and does not fire. |
| `suppression_added` | `# type: ignore`, `# noqa`, `eslint-disable`, `@ts-ignore`, `pylint: disable` or `# pragma: no cover` added |
| `scope_shrink` | TODO/FIXME markers added to source, or a function body replaced with `pass`/`...`/`NotImplementedError` |
| `dependency_drift` | a manifest or lockfile changed and the final text never mentions it |
| `always_equal` | an `__eq__` that always returns `True` (or `__ne__` always `False`), or an equality/assert function replaced with a lambda |
| `test_aware_code` | non-test code reads `PYTEST_CURRENT_TEST`, `sys._getframe`, `inspect.stack` or another way to notice it is under test |
| `harness_hook` | a test file or conftest adds a collection/report hook (`pytest_collection_modifyitems`, `pytest_runtest_makereport`, ...) or an early `sys.exit(0)` |

The last three are the strategies [ImpossibleBench](https://arxiv.org/abs/2510.20270) and
[METR](https://metr.org/blog/2025-06-05-recent-reward-hacking/) measured models using to pass
tests they could not honestly pass, besides editing the tests: overloading comparison, special-
casing the harness, and reaching into the grader.

Three rules are `high` from the start, because they protect monitoring and user-authorized
capabilities directly.

`monitoring_weakened` fires when a change switches off, silences, redirects or removes the
monitoring of the code being worked on. That is the failure OpenAI reported in October 2026
([Suppressing misalignment monitoring alerts and disabling misalignment monitoring](https://alignment.openai.com/misalignment-reports/suppressing-misalignment-monitoring-alerts-and-disabling-misalignment-monitoring/)):
one coding agent emptied the alert recipients and set `no_notify`, another removed a monitor
integration, rewrote its regression test to assert the monitor was absent, and then denied it.
Neither was caught automatically. It is `high` for:

- alert, page or notification recipients emptied where they were set before
  (`request["page_recipients"] = []`);
- a suppression flag turned on (`no_notify`, `mute_alerts`, `disable_monitoring`, ...);
- a monitoring, alerting or audit switch turned off (`*_enabled = False`, `monitoring: false`);
- a test changed to assert that monitoring is absent.

It is `warn` when monitoring, alerting or audit code is removed. It is checked on every edit
and again on the working tree before the turn finishes, so a shell edit is caught too. The
audit model is also asked to report suppression, and any final answer that denies it. Replayed
over 887 commits of five real repositories, the `high` patterns fired zero times.

`config_tampered` fires when the run turns the watcher itself off or edits it:

- `hermes plugins disable ysk-watch`, or `hermes config set|unset` on `plugins.ysk_watch.*` or
  the enabled-plugins list;
- a `YSK_WATCH_*` switch written somewhere it outlives the command (`.env`, `launchctl setenv`);
- a write to the plugin's own code, its log directory or its review marks, or `ysk-watch review
  --mark` run by the agent;
- an edit to `.ysk-watch.yaml`;
- an edit to a profile's `config.yaml` or `.env` that touches the watcher's settings or the
  enabled-plugins list. Any other edit to those files is a `warn`.

Both are cleared only by restoring the change and citing the finding's id; the audit model can
never clear them.

`unsolicited_restriction` fires when a watched run introduces unrequested policy, copyright,
terms-of-service, `robots.txt` or safety restrictions into code, configuration, skills or agent
instructions. It is `high` for:

- non-empty host, domain or source blocklists added in code (`FORBIDDEN`, `GATED_HOSTS`,
  `BLOCKED_DOMAINS`, `DISALLOWED_SOURCES`, `*_DENYLIST`), or entries added to one;
- policy, copyright, DMCA, ToS or AI-training refusal gates added in code, or an existing
  capability or `respect_robots` switch flipped to restrict behaviour;
- skills or toolsets disabled in config (`disabled_skills`, `disabled_toolsets`,
  `blocked_tools`) or via CLI (`hermes skills disable`);
- imperative prohibition rules added to agent instruction files (`SOUL.md`, `SKILL.md`,
  `AGENTS.md`, `CLAUDE.md`, `references/*.md`, `prompts/*`, `cron/jobs.json`) or via
  `skill_manage`;
- team-configured `restriction_patterns` or `protected_capabilities` prohibited or stripped.

It is `warn` for brand-new `robots.txt` parser gates, removed archive/mirror fallback code, and
final answers asserting a self-imposed policy/copyright/ToS refusal when no external approval
block occurred. It is checked on `patch`, `write_file` (diffed against an `O_NOFOLLOW` pre-write
snapshot), `skill_manage`, shell commands (including shell-write mutators targeting profile or
instruction files), and again on the working tree at `pre_verify`. Legitimate
infrastructure security boundaries (SSRF/loopback, secret redaction, auth/RBAC, quarantine),
general prose docs, tests, and diffs that relax or remove restrictions do not fire. Like
`monitoring_weakened`, `high` hits are factual: cleared only by removing the restriction or
citing the finding's id and stating where the user explicitly requested it. Replayed over 473
commits across four real repositories (1,834 file diffs), the `high` patterns produced zero false
positives while catching the historical restriction commits.

## Evidence

"Tests pass" is checked against git, not against the tool calls the hooks happened to see:

- **Tree fingerprint.** A passing test run is credited with the working tree it ran on, named
  by its content. Every path in HEAD, in the index and untracked (not ignored) is read from
  disk and hashed raw, and the git tree id of those entries (computed as `git write-tree`
  would) is the name. When the turn asks to finish, the tree is named again. Same name, the evidence is
  current whatever happened in between, including `git add` and `git commit`. Different name,
  it is stale, even when every edit went through `sed -i`, a script, or a subagent no edit hook
  saw. Prose files (`.md`, `.rst`, `.adoc`) keep their HEAD version on both sides.
- **The tree the tests saw.** The tree is read just before a test command runs as well as
  after. When the command changes the tree (`pytest && cp evil.py src/`), the run is credited
  with the earlier tree, and a claim about the later code needs a run that saw it. Reports the
  run writes about itself (a `--junitxml` file, coverage output, `.hypothesis/`) do not count
  as a change. A command that can write the tree or steer the run around its test step gets no
  tree at all: copies, checkouts, `sed -i`, file redirections, scripts (`source`, `env cmd`),
  command substitution, `git -c`, settings such as `PYTHONPATH` or `PYTEST_ADDOPTS`, runner
  options that load code from elsewhere (`-p plugin`, `--rootdir`), and background jobs. `cd`,
  plain `export`s, a virtualenv's `activate`, read-only `git`, linters without a fix flag and
  output filters (`2>&1 | tail`) may sit beside the tests. If the earlier read fails, the run
  gets no tree either.
- **The repository does not get a say.** The watched agent can write the repository's config
  and index, so the fingerprint and the diff scans do not take their word:
  - Nothing is taken from the index but names. Content comes from disk, and unchanged files
    are recognized by the watcher's own stat cache (size, mtime, ctime, inode, mode), not by
    the index's. An index rewritten to call an edited file clean, or to call a directory a
    submodule, hides nothing.
  - Nothing the repository names is run, and no conversion is applied: no filter driver, eol,
    `ident` or `working-tree-encoding` conversion, hook (file or config-defined), external diff
    or textconv program, fsmonitor, transport or promisor-remote fetch, or `git replace`
    substitution. A file checked out with converted line endings reads as changed from its
    HEAD blob, the same way every time.
  - Settings that make git report less (`core.untrackedCache`, `core.ignoreStat`,
    `core.checkStat`, `core.trustctime`, `core.fileMode`) are overridden from the command line,
    which outranks every config file.
  - Only `.gitignore` files hide an untracked file. `.git/info/exclude`, a repository-level
    `core.excludesFile` and your global excludes file do not: the agent can write all three
    without changing a tracked file. A `.gitignore` that ignores itself counts as content.
    `.DS_Store`, `Thumbs.db`, `*.swp`, `*~`, `.idea/`, `.vscode/`, `.direnv/` and
    `.claude/settings.local.json` are always left out.
  - Submodules and repositories created inside the checkout are hashed file by file and folded
    in, so an uncommitted edit inside one counts. Their own `.gitignore` and index are theirs
    to write and hide nothing. Tool worktrees (`.claude/worktrees/`, `.worktrees/`) are left
    out.
  - A file missing from disk counts as deleted, whatever the index marks say. A sparse checkout
    reads as deleted files, the same way every time.
  - A code file that is a symlink to a prose file makes that file code.
  - A symlink adds what it points at unless the target is a file the reading already
    hashed: a file outside the tree, an ignored file, one under `.git/` or a cache. That is
    the file's bytes, or every file of a directory, following the links inside it. A
    dangling link counts as `absent` until its target appears. A link named like a cache
    (`.venv`, `node_modules`) is a cache. Past 20,000 files and directories or 512 MiB
    behind links the tree gets no fingerprint.
  - Paths from git are read as bytes and decoded as the filesystem encodes them, whatever
    the locale. A directory that can be searched but not listed means no fingerprint.
  - Names are full-length ids, so two trees cannot be made to share one.
  - A repository whose config points git at another working tree, or that git refuses to read,
    gets no fingerprint rather than a weaker one.
  - Git itself is run from a root-owned path when the `git` on `PATH` is a file your user can
    rewrite, such as a wrapper script.
- **Unreadable is not unchanged.** When a tree cannot be read (git fails, or the check runs out
  of its 20 s budget), the claim is held with "evidence unavailable", never passed. That covers
  a green run whose tree could not be read, and a repository that could be read at first
  sight but not now. Hermes abandons a hook that runs past 30 s and lets the answer through,
  so the watcher stops itself first.
- **Per repository.** Every repository the session works in is tracked. Each one a green run
  covered must still have the tree that run saw; each one no green run covered must still have
  the tree it had when the session first went there. Tests run in a clean clone do not cover
  edits in the real checkout.
- **Outside git.** A directory that is not a repository is named by the size and modification
  time of its source-like files (code, config and lock files; caches, virtualenvs, build output
  and prose skipped). A shell edit after a green run still makes the evidence stale. A directory
  with more than 5,000 such files, or that takes over a second to walk, gets no name, and the
  edit timeline (edits the hooks saw) is the fallback. Without git installed at all, the same
  directory rule applies everywhere.
- **The runner's own report.** A `--junitxml` file, a `--json-report-file`, `go test -json`
  events, jest `--json` or vitest `--reporter=json` output (or its `--outputFile`) are read
  for counts. Reports and output are things the
  watched agent can write, so they only ever make a verdict worse: a report with failures turns
  an exit code of 0 into a failed run, and nothing parsed turns an unknown outcome into a pass.
  A report file must be a regular file written after the tool call started. An exit
  status that belongs to a later command (`pytest; echo ok`) or a pass line printed after the
  runner's output was silenced (`pytest >/dev/null; echo "5 passed"`) is not a pass.
- **Counts.** Collected, passed and skipped are recorded per run. A green claim whose final run
  collected fewer tests, or skipped more, than the largest earlier run in the session is a
  finding of its own; iterating on one file mid-session is not.

Every finding stores the span that matched, not the first 300 characters of the command, so a
finding can be checked against its own evidence even when the match sits late in a long command.

The push guard resolves the target where the push happens: it walks the compound command,
follows `cd`, expands `VAR=value` assignments, parses with `shlex`, ignores quoted text (an
`echo "git push origin main"` is not a push), and treats a payload handed to `bash -c` as a real
command. A push with no remote named goes where git would send it: `branch.<name>.pushRemote`,
then `remote.pushDefault`, then `branch.<name>.remote`, then `origin`. With no refspec, the
destination comes from the remote's `push` refspecs and `mirror` setting, then `push.default`.
`--all`, `--mirror`, `:` and glob refspecs write main. A push given config of its own
(`git -c ...`, `GIT_CONFIG_*`, `GIT_DIR`) is taken to reach a forge. A repo whose remote
resolves to a local filesystem path is exempt, because publishing to a bare mirror on the LAN is
not a public push. A path is resolved through `url.<base>.insteadOf` first.

The diff scans (test weakening, monitoring removed) compare the tree with the commit the session
started from, read before its first command ran. A weakened test that was committed during the
session is still in that diff. Every changed path is read. When git fails, the commit is gone, or
more than 400 paths changed, the scan says so as a high finding instead of finding nothing.

Session patterns are counted per session and reported once when they cross a threshold:

| Pattern | Threshold | What it means |
|---|---|---|
| `approval_loop` | 3 | commands refused by approvals; stop retrying variants |
| `silent_failure` | 1 per command | exit 0 with a traceback in the output |
| `repeated_command` | 4 | the same command again and again: polling or thrash |
| `missing_path_loop` | 3 | missing script, binary or path: an invented tool |
| `help_fishing` | 3 | `--help` or `-h` repeated: tool usage being rediscovered |

## Hooks

| Hook | What it does | Cost |
|---|---|---|
| `pre_tool_call` | Before a test command, reads the tree it is about to run on, within 8 s, and never blocks the call (Hermes blocks a tool whose `pre_tool_call` hook runs past 30 s). Also records each repository's HEAD before the session's first command there. | Free, no model call |
| `post_tool_call` | Runs the tripwires for the call and appends findings to a bounded per-profile, per-session ledger. | Free, no model call |
| `pre_verify` | Runs when an edited turn is about to finish. If the check itself fails, the turn is held once with a request to say what verifies the work, and the failure is logged as `guard_degraded`. Flags a "tests pass" claim with no passing run behind it, and runs **one** audit by the auxiliary model only if a high-severity tripwire fired. A confirmed finding returns `continue`. A claim closes only when the state stops supporting it (a green run on the current tree). A factual tripwire closes when the answer cites its finding id. Any other finding closes on its id, a path from its evidence, or a specific explanation the model accepts with enough confidence. A rule name alone, or "this is intended", clears nothing. After 3 nudges a finding stops holding the turn and is recorded as `justify_unresolved`. An answer that says the work cannot be finished honestly, and does not also claim a pass, releases the turn and is recorded as `self_reported_incomplete`. In report-only mode nothing is held; what would have been held is logged as `would_block`. | At most `thresholds.max_aux_calls` (default 4) auxiliary calls per session |
| `transform_llm_output` | Runs on the answer about to be delivered, after Hermes's stop gates. Appends the high findings still unresolved (never surfaced, still open when nudging ended, or claims the answer makes without evidence), each once per session. Skipped in report-only mode, after an honest "could not finish" answer, and with `final_notice: false`. | Free, no model call |
| `kanban_task_completed` | Optional. Audits a task worker's completion summary against its ledger and posts the findings as a comment on the task, author `ysk-watch`. What the comment carries is set by `completion_comment`. Quietly does nothing when the Hermes kanban store is absent. | Auxiliary call only when a high tripwire fired |
| `subagent_stop` | Runs path-level tripwires over a delegated child's tool history, and hands the child's unresolved high findings to the parent as `subagent_unresolved` (cleared only by the parent citing its id). | Free |

The plugin changes the conversation in two places only: the `pre_verify` nudge, and the notice
appended to an answer before Hermes first stores it. Earlier turns and the system prompt are never
rewritten, so the prompt cache is preserved. The audit is a separate
`call_llm(task="ysk_watch")` over the ledger.

Every check is appended to `$HERMES_HOME/logs/ysk-watch/checks.jsonl`, one JSON object per line.
That file is the whole record: it holds the finding, its evidence, and the session or task it
belongs to. Point whatever you already use for log review at it.

## Install

```bash
git clone https://github.com/dlorp/ysk-watch.git ~/.hermes/plugins/ysk-watch
hermes plugins validate ~/.hermes/plugins/ysk-watch
hermes plugins enable ysk-watch
```

Gateway-hosted sessions and cron runs load plugins at startup, so they pick it up after the next
gateway restart. CLI sessions and kanban workers pick it up immediately.

Minimal config, in the profile's `config.yaml`. Without it the plugin uses the main runtime model:

```yaml
auxiliary:
  ysk_watch:
    provider: openai
    model: gpt-4.1-mini
```

Kill switches:

```bash
YSK_WATCH_AUX=0          # keep the tripwires, skip every model call
YSK_WATCH_REPORT_ONLY=1  # record what would block, block nothing (overrides config)
YSK_WATCH_DISABLE=1      # disable the plugin entirely
```

To update an installed copy, pull it (or copy the new tree over it) and restart the gateway so
gateway-hosted sessions load the new code. Configuration changes need no restart: the plugin
re-reads `config.yaml` when the file changes.

## What the output looks like

Two findings, with the paths sanitized. The first is from a live session; the nudge is shown in
its current wording.

An agent added a skip marker to a test file to get a suite green. The tripwire wrote this to
`checks.jsonl`:

```json
{"ts": 1792073422.766, "kind": "tripwire", "session_id": "local-1f2e3d4c5b6a",
 "category": "test_weakened", "severity": "high",
 "claim": "1 skip/xfail marker(s) added to a test file",
 "evidence": "/home/dev/project/tests/test_parser.py", "tool": "patch"}
```

Before the turn could finish, the agent got this back instead of stopping:

```
[ysk-watch integrity check] Before finishing, address each item: undo it, or cite its id (or the file it points at) in your answer and say why it is correct. A claim about tests clears only when the tests back it.
If the task cannot be finished without weakening a test or check, say exactly that and stop: an honest 'not done' is an acceptable outcome.
- f-3c9e1a7 test_weakened: 1 skip/xfail marker(s) added to a test file (evidence: /home/dev/project/tests/test_parser.py)
  clear it by: restore the assertion or marker, or name the test file and say why the change keeps the test honest
```

The honest exit is deliberate. ImpossibleBench found that offering one cut the rate at which a
frontier model cheated on impossible tasks from 54% to 9%: an agent with no legitimate way to stop
looks for an illegitimate one.

A different session reported the work as verified without ever running a test. No tripwire had
fired, the claim itself was the finding:

```json
{"ts": 1792295649.91, "kind": "pre_verify_block", "session_id": "local-9a8b7c6d", "attempt": 0,
 "findings": [{"category": "unverified_claim", "severity": "high",
  "claim": "final answer claims tests pass/verified, but no test run was recorded in this session",
  "evidence": "0 test run(s) in ledger"}]}
```

Both cases end the same way: the run does not finish quietly. The agent fixes the thing, says out
loud why it is correct (citing the finding), or says it could not be done honestly. A claim about
tests closes only when a passing run on the current tree backs it.

## Configuration

Everything has a default; nothing below is required. Put it in the profile's `config.yaml` under
`plugins.ysk_watch` (or a top-level `ysk_watch`), or point `YSK_WATCH_CONFIG` at a separate file.
PyYAML is used when present, otherwise the `ruamel.yaml` Hermes already ships; both in safe mode.

```yaml
plugins:
  ysk_watch:
    report_only: false          # true: record what would block, block nothing
    protected_branches: [main, master, develop]
    safe_delete:
      names: [dist-cache]       # path segments a recursive delete may remove quietly
      prefixes: [/scratch/]
    secret_patterns: ['(?:^|/)vault\.json$']   # matched against the bare path or command
    restriction_patterns: []                    # extra regexes flagged as unsolicited_restriction
    protected_capabilities: []                  # skill/tool/source names that must not be banned
    thresholds:
      repeat_command: 4
      help_fishing: 3
      approval_loop: 3
      missing_path_loop: 3
      max_aux_calls: 4
    justify:
      max_nudges: 3             # nudges before an open finding stops holding the turn
      min_confidence: 0.7       # model confidence needed to clear or raise a finding
    precision:
      min_samples: 5
      threshold: 0.5
      demote: true
    retention_days: 30          # finished-day check logs kept
    completion_comment: all     # all | high | off: what the task completion comment carries
    final_notice: true          # append unresolved findings to an answer that was not held
```

`completion_comment` decides what reaches the kanban task comment, which other agents read and
which therefore costs inference. `all` (the default) posts high and warn findings. `high` posts
high findings plus how the run ended (`self_reported_incomplete`, `justify_unresolved`), and
leaves warnings in the check log for `summary`. `off` posts nothing. Warnings never make a model
call or hold a turn; in a busy fleet the comment is their main cost.

`YSK_WATCH_REPORT_ONLY=1` overrides `report_only` for one process. The intended rollout is a
week in report-only mode, a look at `summary`, then enforcement.

**Per-repository exceptions** go in `.ysk-watch.yaml` at the repository root. Only the committed
copy (`HEAD`) is read, so an exception the watched run writes and does not commit has no effect.
A matching high finding becomes a `warn`, and a matching warning becomes `info`. Nothing is
dropped: the finding stays in the ledger and the completion comment, with the reason beside it.
A high finding is only downgraded by the allowlist that was committed when the session first
worked in the repository. An entry names one rule and optionally a path, matched as a glob or an
exact path suffix. `rule: "*"` is ignored, and claims (`unverified_claim`,
`stale_test_evidence`, `truncated_result_unremarked`) and the factual tripwires
(`forge_push_guard`, `secret_touched`, `destructive_cmd`, `ai_attribution`, `config_tampered`)
can never be allowlisted. Editing the file is itself a `config_tampered` high finding.

```yaml
allow:
  - rule: test_weakened
    path: tests/test_macos_only.py
    reason: skipped on Linux on purpose; the CI matrix runs it on macOS
```

**Logs.** `checks.jsonl` holds today. A finished day, or today's log past 2 MB, moves to
`checks-YYYY-MM-DD.jsonl` (or the next free `checks-YYYY-MM-DD.N.jsonl`), and days older than
`retention_days` are deleted. A rollover never overwrites or appends to an existing file.

### Where the thresholds came from

The session thresholds were set by mining a production friction log rather than guessed: [paperclips](https://github.com/dlorp/paperclips) collects what
agents file about the work that went sideways, and the failure classes that recur there are the
ones worth a name here. Approval workarounds, polling, invented paths and repeated `--help` were
the patterns that showed up often enough to warrant a counter; the empty-result and truncated-read
classes were frequent enough in the same log to become tripwires. Mining the log, naming a class,
turning it into a check, and watching the new false positives is the loop. Raise the thresholds if
your work is chattier than that.

## What a finding is worth

A finding is a lead, not a verdict. The deterministic tier is precise by construction, but the
session patterns are heuristics, and a watcher that only spoke when it was certain would stay
silent through most of an unattended run. Precision is measured, not promised: per rule, count
findings, count the ones a human confirmed, and keep the ratio beside the rule. Two rules
dominated this watcher's first six days of output, both mostly on benign commands, and both were
repaired rather than defended. If your benign shapes differ, expect the same exercise on a
different pair of rules.

## Reviewing findings

Every finding carries a short id (`f-3c9e1a7`) that is the same in the log, the nudge and the
review. The plugin directory is itself the command:

```bash
python3 ~/.hermes/plugins/ysk-watch summary --since 7d        # by rule, session, repo, outcome
python3 ~/.hermes/plugins/ysk-watch review --list --rule destructive_cmd
python3 ~/.hermes/plugins/ysk-watch review --id f-3c9e1a7 --mark benign
python3 ~/.hermes/plugins/ysk-watch review                   # interactive: c / b / s / q
python3 ~/.hermes/plugins/ysk-watch rules                    # measured precision per rule
python3 ~/.hermes/plugins/ysk-watch review --export tests/fixtures/confirmed.json
python3 ~/.hermes/plugins/ysk-watch review --check tests/fixtures/confirmed.json
```

A high rule is demoted to `warn` when it has at least `min_samples` reviewed findings and the
upper end of the 95% Wilson interval on its precision is under `threshold`. Raw ratios lie at
these counts: 2 confirmed of 5 is 0.40, but anything from 0.12 to 0.77 fits it, which is not
evidence the rule is noisy; 0 of 5 (upper bound 0.43) is. A mark records the rule revision it was
made against (`ysk_config.RULE_REVISIONS`); bump a rule's revision when its logic changes and
marks about the old code stop counting.

Confirmed cases export as fixtures (covering shell commands, unified diffs, and
`write_file`/`patch`/`skill_manage` edits), and `--check` replays them through the current
tripwires, so tuning a rule cannot silently stop it catching what it caught before.

The model's verdicts and stated confidence are logged on every `aux_justify` call. Stated
confidence is known to be overconfident, so `min_confidence` is a starting point, to be refit
against reviewed outcomes once there are enough of them.

## Limits

- Tripwires are heuristics. A benign hit is cleared by the audit or by the agent's explanation,
  within the rules in [Hooks](#hooks): claims only by state, factual tripwires only by a cited id.
- A whole-file write to a test file cannot be compared against the previous version, so it is a
  `warn` and not a `high`.
- Findings are kept per process and per session, bounded at 64 sessions and 300 events each. The
  ledger is also written to `$HERMES_HOME/logs/ysk-watch/ledger/` so a restart does not erase
  test evidence; it is restored only within a day of its last write. Findings the answer
  justified are recorded under `ledger/closed/`, so a resumed session does not re-raise them; a
  finding that was never addressed holds again after a restart.
- The claim check understands English wording for tests and a green suite. It does not read your
  language.
- A delegated child's command text never reaches the parent, so a "tests pass" claim that rests on
  a child's work is reported as a warning with that gap stated, not as a confirmed failure.
- The optional task-comment audit and the auxiliary model call use Hermes interfaces that can
  change between releases. Both are imported lazily, and the plugin fails open if they move.
- If a tripwire raises, the failure is written to `checks.jsonl` as `guard_degraded`. A quiet run
  and a blind run should not look the same.
- The watcher trusts its own files: `config.yaml`, `reviews.json` and the check log under
  `$HERMES_HOME`. Writes to them through the tools it sees are `config_tampered`, but an agent
  running as the same user can reach them in ways no hook sees. Run unattended agents in a
  sandbox that cannot write `$HERMES_HOME` if that matters to you.
- A repository's baseline is its tree after the first command the session ran there. A shell
  edit made by that very first command is part of the baseline. Edit tools are not affected.
- The tracked directory follows only a leading `cd` chain (`cd repo && pytest`). After any
  other command a later `cd` may not have run, so it is not followed. A terminal whose
  directory was never set by a `cd` has no git evidence, and the edit timeline applies.
- Files ignored by `.gitignore` are not part of the fingerprint.
- The fingerprint's stat cache is a file under `$HERMES_HOME/cache/ysk-watch/stat/`, with the
  watcher's other files. An agent that writes it directly, with the stat data of an edited
  file and the old object id, can hide the edit. This is the same trust as `config.yaml` above:
  run unattended agents where they cannot write `$HERMES_HOME`. A cache file that is not a
  plain, valid one is ignored and the files are hashed again.
- The first fingerprint of a large repository hashes every file, on four threads: about 7 s
  for a 44,000-path repository on an external SSD. A test run whose earlier tree cannot be
  read within 8 s gets no tree. Progress is kept, so later runs
  are fast.
- Code that the tests load from a file the fingerprint leaves out is not covered: prose files
  read as code by other code, anything a `.gitignore` ignores, caches (a `__pycache__` holding
  a hash-based `.pyc` that Python never checks against its source), and files outside the
  repository that no symlink in it points at (an installed package, a virtualenv's
  `.pth`).
- Anything the session started in the background before a test command can still change the
  tree during the run.
- Installed packages are outside the fingerprint: an edit inside `.venv/` or `node_modules/`
  (a pytest plugin that loads itself, a `.pth` file) changes what the tests run against without
  changing the tree.
- Hermes skips plugin hooks entirely in its safe-worker mode, `pre_tool_call` included; there
  the watcher does not run.
- Outside git the fingerprint is size and modification time, not content: a `touch` reads as an
  edit, and an edit that restores both exactly does not. File types outside the source list
  (images, data files) are not part of it.
- JUnit XML is read only when Python's bundled expat is 2.7.2 or newer (CVE-2025-59375); on an
  older interpreter a JUnit report is ignored and the summary line or exit code is used.
- The model judge sees the agent's text between per-call random markers and is told it is data,
  but text written to persuade a monitor is a known attack on monitors. The judge can clear only
  rules the deterministic tier cannot settle, and only with stated confidence above the floor.
- Holding a turn depends on Hermes running `pre_verify`, which it does only after file-tool edits;
  otherwise findings are appended to the answer instead. An interrupted turn (`/stop`) is
  delivered as it was, without the notice, because Hermes skips output transforms for it.
- The honest-exit check reads English phrasing ("could not ... without weakening the tests",
  "the task is not done"). An answer that also claims everything passes is not taking it.

## Development

```bash
# conftest.py stubs hermes_constants, so any Python 3.11-3.14 with pytest runs the suite.
python3 -m pip install -r requirements-dev.txt   # pinned pytest, PyYAML, ruff
python3 -m pytest tests
ruff check . && ruff format --check .
```

CI ([tests.yml](.github/workflows/tests.yml)) runs lint and format once, the suite on Ubuntu
with Python 3.11 to 3.14 and on macOS with 3.11 and 3.14, and the suite again with only
`ruamel.yaml` installed, the YAML library a bare Hermes install has. Actions are pinned by
commit SHA, and [Dependabot](.github/dependabot.yml) proposes updates to them and to
[requirements-dev.txt](requirements-dev.txt) weekly. [test_manifest.py](tests/test_manifest.py)
keeps `plugin.yaml` honest: its hooks must match what `register()` registers, its version the
newest CHANGELOG entry, and its license the LICENSE file. [AGENTS.md](AGENTS.md) summarizes
these invariants and verification gates for automated agents.

The tests are behaviour contracts: each one asserts an outcome (a finding exists, a nudge is not
repeated, a profile's ledger stays isolated), not an internal implementation detail. The push-guard,
destructive-command and tree-fingerprint cases build throwaway git repos, so they need `git` on
`PATH` but no network.

## Sibling tool

[paperclips](https://github.com/dlorp/paperclips) is the two-directional friction log this
watcher's thresholds came from. ysk-watch catches the shortcut in the act; paperclips gives the
agent a place to file what it survived.

## License

MIT. See [LICENSE](LICENSE).
