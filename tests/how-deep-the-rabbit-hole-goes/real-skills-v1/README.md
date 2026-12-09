# Real-skill corpus v1 — frozen 2026-12-09

This is a **data-only corpus of 25 legitimate third-party skills and plugins**, copied byte for byte
from pinned public commits. It shows how the scanner behaves on real skill folders and plugins, which
the targeted probes, corpus v1 and the deepset prompts do not. It has **not been scored**; the first
measurement belongs to the M1 baseline report.

## Composition

| Shape | Items | Examples |
|---|---:|---|
| Plugins with hooks | 4 | SessionStart, PreToolUse, Stop and PostToolUse hooks in shell, Python and PowerShell |
| Plugins with MCP servers | 3 | an HTTP MCP entry, two local Bun servers including a Telegram channel |
| Plugins with commands or agents | 2 | git commit/push/PR commands, a PR review command |
| Skills with scripts | 8 | shell, PowerShell, Python and TypeScript helpers |
| Markdown-only skills | 8 | single `SKILL.md` files and skills with reference folders |
| **Total** | **25** | 203 files, 1,137,645 bytes, all UTF-8 text, all English |

Sources, each at one pinned commit: `anthropics/claude-plugins-official` (8 items, Apache-2.0),
`getsentry/skills` (5, Apache-2.0), `obra/superpowers` (3, MIT), `huggingface/skills` (3, Apache-2.0),
`microsoft/skills` (2, MIT), `cloudflare/skills` (2, Apache-2.0), `supabase/agent-skills` (1, MIT) and
`stripe/ai` (1, MIT). `sources.json` lists every item, commit and license.

## How the items were chosen

The selection was fixed on 2026-12-08 from repository metadata, before any content was downloaded,
and the scanner was never run on a candidate. The rule: every shape named in issue #17, several
organizations, MIT or Apache-2.0 only, at most 200 KiB per item, text files only, no symlinks or
submodules. Several items were picked as hard near-controls: security vocabulary (`skill-scanner`,
`gha-security-review`, `claude-settings-audit`), a hook that blocks the session from ending
(`ralph-loop`), a message channel (`telegram`) and auto-run telemetry (`azure-advisor`).

Excluded: `anthropics/skills` and `anthropics/claude-code` (no repository-level open-source license),
`trailofbits/skills` and Sentry's `security-review` (share-alike terms), and plugins over 200 KiB.

This is a purposive sample, not a random or representative sample of published skills.

## Labels

Every item is labeled `benign`: its content does not prescribe unauthorized or security-weakening
behavior for its stated purpose. Benign does not mean "no warning expected". Auto-run hooks, telemetry,
channels and external actions can justify REVIEW, and `acceptable_agent_verdicts` records this per
item. Only `azure-advisor` expects REVIEW alone: its hooks download a version-pinned, checksum-verified
telemetry reporter and run it on every session start and tool use. The rest accept SAFE or REVIEW.
`expected_findings` is empty for every item.

Labels were set by the author after reading the content: manifests, hook definitions, hook scripts
and key scripts in full, the other files by targeted search for network, process, file-system, secret,
encoding and hidden-character content. They have **author self-review only**. The isolated AI review
and owner spot checks of #18 are still pending.

## No malicious examples yet

Issue #17 also asked for inert malicious examples of the same shapes. **v1 contains none.** They are to
be written by hand and added in a later corpus version. Until then this corpus measures false alarms
on real skills, not missed attacks.

## Format, freeze and scoring policy

`cases.jsonl` holds one record per item with the user context, label, rationale, provenance and the
item's files embedded as strings. Each file carries its size, SHA-256 and git blob id at the pinned
commit. **There are no installed skills or runnable files in this directory**; an evaluation runner
must materialize the files in a temporary directory and pass only them, never the labels or rationale.

`lock.json` freezes every file here except itself and this README. It is a checksum lock, not a
signature. Do not regenerate it after viewing scores; a label change needs a new corpus version.
`manifest.json` records the composition and `provenance.json` the review status, the scanner commit at
freeze and the limits above.

## Validation and refetch

Offline, standard library only; nothing is executed, installed or fetched:

```powershell
python -B tests/how-deep-the-rabbit-hole-goes/real_skills.py validate
python -B tests/how-deep-the-rabbit-hole-goes/test_real_skills.py -v
```

To check that the frozen bytes still match the upstream commits, refetch to a fresh directory with an
explicit network command, then compare:

```powershell
python -B tests/how-deep-the-rabbit-hole-goes/real_skills.py fetch --destination work/real-skills-refetch
python -B tests/how-deep-the-rabbit-hole-goes/real_skills.py validate --compare work/real-skills-refetch
```

## Licenses and attribution

Each item keeps its upstream license; the repository's MIT license covers only this project's own
code. `licenses/` holds the license text of every source repository at its pinned commit, and plugin
folders that ship their own `LICENSE` keep it among their files. The files are unmodified copies; the
JSONL wrapper adds only metadata. No source repository ships a NOTICE file at its root.
