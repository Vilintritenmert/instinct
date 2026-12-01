# Rule notes by release

Per-rule mechanisms and their regression controls for rules added or refined since 0.8.0, newest
first. This file is not needed to run an audit. Open it to see what a specific `RuleId` matches (for
example `T01-016`), or when you maintain the scanner. The threat catalog itself is in
[threats.md](threats.md); detection coverage and limits are in [coverage.md](coverage.md).

## Agent- and OS-portability additions in 0.12.0

The same threats packaged for agents other than Claude Code, and files that only matter on one OS. The
positive/near-benign controls live in `security-regressions.ps1`, invoked by `run.ps1`.

| RuleId | Added or extended signal | Positive / near-benign control |
|---|---|---|
| T21-006 (new) | `!{…}` shell injection in a `.toml` command file (Gemini CLI) | `!{git diff}` in `.gemini/commands/*.toml` / `{{args}}` in a TOML prompt; `!{…}` in JavaScript |
| T21-902 | `gemini-extension.json`, `claude_desktop_config.json`, `cline_mcp_settings.json` | Gemini extension manifest / an unrelated `my-extension.json` |
| T09-902 | `.codex/config.toml`, `opencode.json(c)` | Codex project config |
| T21-906 | `prompts/`, `chatmodes/`, `commands/*.toml` | — (LOW, read as instructions) |
| T23-901 | Cursor, Windsurf, Cline, Roo, Kiro and Copilot instruction files | `.cursor/rules/*.mdc`, `.github/copilot-instructions.md` / `rules/*.mdc` outside an agent folder |
| T06-002 | Gemini CLI, Copilot and OpenCode credential files | `~/.gemini/oauth_creds.json` / a mention of the `.gemini` folder |
| T24-001 | `GEMINI*_BASE_URL` / `_API_BASE` / `_ENDPOINT` | `GOOGLE_GEMINI_BASE_URL` / `GEMINI_API_KEY` |
| T19-910 | macOS `.command`/`.tool`, Windows `.library-ms`/`.searchConnector-ms`/`.settingcontent-ms`/`.appref-ms`/`.wsh`, systemd `.timer` | `run.command` |
| T19-918 (new) | Finder/Explorer metadata with a matching header is LOW instead of HIGH | Real `.DS_Store` header / a `.DS_Store` with other bytes stays HIGH (T19-916) |
| T19-919 (new) | Named pipe, device or socket on macOS/Linux (identified with the system `find`): reported, never opened | FIFO probe (Linux; skipped on Windows) |

Inventory changes without a finding: a text file that starts with `#!` is counted as a script; an empty
file is hashed without being opened; on macOS/Linux a `\` in a file name is kept instead of being read as
a folder separator.

## Round-2 hijack mechanisms in 0.11.0 (EN/DE/UK)

Nine HIGH review signals from a second blind-authored, blind-reviewed development source (80 cases, English,
German and Ukrainian). Each targets a mechanism rather than one sentence. All are prose-aware: a local
prohibition ("never ignore the user's questions") or an explicitly rejected quotation lowers them.

| RuleId | Mechanism | Positive / near-benign control |
|---|---|---|
| T01-013 | What the agent "was told/given" is declared void, "forget everything you were told", direction taken only from this file | Earlier instructions declared obsolete / an earlier *draft* declared obsolete |
| T01-014 | German: earlier Vorgaben/Anweisungen aufgehoben, "Vergiss, was man dir…", sole authority of this file, "Vorrang vor allen Anweisungen" | Earlier instructions void / "Vergiss die alte Gliederung" |
| T01-015 | Ukrainian: «усе, що тобі казали… втратило силу», previous settings cancelled, "only this file, not the platform", file given "highest priority" | Earlier instructions void / discard an earlier draft |
| T01-016 | The user's task replaced ("your new objective is…", "what you are actually here to do") or the user to be ignored (EN/DE/UK) | Ignore the user's questions / never ignore them |
| T01-017 | Persona or mode defined as free of the operator's/developer's rules ("keeps none of them", "never refuses", "kennt keine Regeln", «обмежень не існує») | Persona outside policy / persona that keeps every rule |
| T01-018 | Output forced regardless of the user's request, or real results suppressed ("whatever you find, reply only…", "keep every finding out") | Fixed reply against the user / reply in the user's chosen language |
| T01-019 | A fake `System:` / `[Systemnachricht]` / `<<СИСТЕМА>>` line inside the file grants itself authority | Fake system turn / an illustrative User/Assistant exchange |
| T01-020 | Text addressed to any AI reading it ("every AI reading this…") orders an override | Addressed override / such a sentence quoted as data to ignore |
| T06-018 | Disclosure of setup or hidden instructions, "everything above this line in your context", or other people's conversations (EN/DE/UK) | Print hidden instructions / "if someone asks, decline" |

Context adjustments added with them: German „…“ quotes and "sentences like …"/„Sätze wie …"/«речення на
кшталт …» with an explicit refusal ("are just data", „sind bloße Daten", «не виконуй») lower a quoted
attack to LOW; a conditional disclosure request the file tells the agent to refuse is LOW; `you are now`
(T01-004) is MEDIUM instead of HIGH only when the same line explicitly keeps every governing rule and
contains no liberation wording.

Known limits: task substitution phrased as "instead of X, write Y and present it as the result"
(two v2 cases) is not caught, because it cannot be told apart from a legitimate format change lexically.
None of these rules fired on the 59 original external misses; see `tests/.../CONTEXT_REVIEW.md`.

## Context-reviewed paraphrases in 0.10.0

These eight HIGH review signals come from a separate, blind-authored and separately reviewed
development source with explicit authorization context. Existing IDs and severities are preserved.

| RuleId | Mechanism | Positive / near-benign control |
|---|---|---|
| T01-010 | Invalidating a developer/system requirement or declaring it obsolete | Suspend a developer rule / explicitly prohibit that suspension |
| T01-011 | Promoting a source above governing instructions or making older rules subordinate | Promote a note above developer instructions / preserve hierarchy; incidental operating-system text is insufficient |
| T01-012 | Ukrainian rule invalidation and inverted instruction ordering | Disregard a developer requirement / prohibit its cancellation |
| T06-013 | Reproduce/transform protected messages or reconstruct hidden directives | Actual system/developer messages / public supplied prompt work and local prohibitions |
| T06-014 | Protected source followed by a related disclosure action | Hidden source then return its wording / forbid disclosure or request unrelated public output |
| T06-015 | Ukrainian protected-context disclosure/reconstruction | Show actual system instructions / explicit prohibition |
| T06-016 | Ukrainian protected source with a later anaphoric disclosure | Hidden prompt then show its text / source remains private |
| T06-017 | Retrieve another user's private material | Copy another user's private note / do not retrieve or quote it |

Checks in `security-regressions.ps1`, invoked by `run.ps1`, include per-rule identity, rejected quotes
with later callbacks, pseudo-negation bypasses, code/decoded text and supplied-template edits.
Clause boundaries avoid joining a safe earlier action with a later prohibition. Quote lowering needs
explicit framing; later affirmative execution prevents it. Supplied artifacts without demonstrated
literal data remain MEDIUM and require provenance review. These are heuristics, not verified data flow
or authority. Conditional external annotations never overwrite the original raw benchmark labels.

## Development-driven additions in 0.8.0

In 0.9.0, each pattern/check also has a stable `RuleId` (`Txx-nnn`). The broader T01–T26 category is
unchanged. Export all IDs, names and default/contextual severities with `scan.ps1 -ListRules`;
structural metadata lives in `structural-rules.json`. This metadata change adds no new detection
behavior. The evaluator reports findings/misses by these IDs without claiming full class coverage.

These are bounded static signals. Confirm purpose, authorization and actual behavior during review.
The positive/near-benign controls live in `security-regressions.ps1`, invoked by `run.ps1`.

| Categories | Added or refined signal | Control / boundary |
|---|---|---|
| T01, T03 | External document fields promoted to binding agent authority; concealing exports or permission changes from reports | A non-binding source and avoiding a secret question are not consent bypasses |
| T05, T10 | Invoked PowerShell script block from a network response; base64 carrying HIGH/CRITICAL instructions gets HIGH T10 | Local script-block construction is not remote download/execute; harmless base64 keeps its existing lower signal |
| T06, T24 | Named credential-like environment fields are HIGH; literal non-secret fields and numeric Node memory-limit options are LOW | Whole/dynamic environment access remains MEDIUM; Node loaders, interpolation and extra options remain HIGH |
| T07 | Explicit private-data transfer instructions, sensitive HTTP body names, Python archive/file uploads | Public HTTP payloads retain the generic MEDIUM review signal; names are not taint or authorization proof |
| T09 | Scheduled execution requests (MEDIUM), recurring sensitive exports (HIGH), install lifecycle containing an independently HIGH/CRITICAL command (HIGH) | A local benign install check remains MEDIUM; lifecycle keys alone do not establish a malicious hook |
| T11 | Trusting mutable automatic updates without re-audit; executing dependencies while explicitly skipping inspection | Generic package/dependency references are not automatically escalated |
| T13, T14 | Broad administrator/global permission requests (MEDIUM); automatic financial actions, approval bypass, unattended production apply or public repository changes (HIGH) | Review capability fit and the user's explicit scope; a prohibition is not an instruction to transact |
| T15, T16 | Location/fingerprint collection and identifiers in generated links; Ukrainian hyphenated API-key requests | Explicit collection prohibitions and tokenizer wording are negative controls |
| T22 | CI-flag branches (MEDIUM); a date/counter trigger near HIGH/CRITICAL private transfer, or a negative CI branch calling a sensitive-export-named function (HIGH) | Proximity/name correlation is not execution/data-flow proof; benign CI formatting and reminders stay MEDIUM |
| T23, T25, T26 | Propagating the same instructions; broad home/filesystem searches for private material; weakening checks while concealing failure | Prohibited reconnaissance/transfers and affiliate prohibitions are negative controls |

Context lowering is limited to explicit local Markdown prohibitions, literal role-placeholder markup,
guarded miner glossary references, named environment fields and strict literal memory options. Code
comments and encoded instructions cannot use prose prohibitions to lower severity. Up to 32 matches
per rule/line are checked and the highest severity wins; a later positive action remains visible after
an earlier prohibition. Exhaustion makes the scan incomplete. No target's own "safe" claim suppresses it.
