# Design: process map engine

## Flow

```mermaid
flowchart LR
  W[Workflow files] --> R[yaml_subset.py<br/>strict reader]
  R -->|unread| I[Incomplete, exit 2]
  R --> D[derive.py<br/>process model]
  E[Evidence JSON] --> S[state.py<br/>check states]
  D --> S
  S --> C[rules.py<br/>flaws and style checks]
  C --> M[process.md<br/>with Mermaid]
  C --> J[map.json<br/>with visual plan]
  J --> CL[Claude visual skill] --> SV[SVG]
  SV --> K[check_visual.py]
  J --> K
  K -->|Problems| CL
  K -->|Matches| OK[Finished visual]
  D --> P[engines/process.py<br/>findings for uss scan]
```

`uss map` does not run a scan. It reads the evidence that `uss scan --json` wrote, so the map
and the gate can never disagree about whether a check ran.

## Files

| New file | Job |
| --- | --- |
| `uss/process/yaml_subset.py` | Read workflow YAML or raise `Unread(line, reason)` |
| `uss/process/model.py` | `Process`, `Element`, `Flow`, `Origin`; JSON in and out |
| `uss/process/derive.py` | Workflow data to model |
| `uss/process/state.py` | Join evidence to steps |
| `uss/process/rules.py` | Flaw rules and diagram style checks |
| `uss/process/plan.py` | Choose the visuals and group steps, at most 7 elements each |
| `uss/process/document.py` | Write `process.md` with a Mermaid diagram |
| `uss/process/check_visual.py` | Compare an SVG with the map |
| `integrations/process-mapping/SKILL.md` | Tell Claude how to draw a map and check it |
| `uss/engines/process.py` | The `process` engine |

Changed: `uss/cli.py` (new command), `uss/engines/__init__.py` (register the engine),
`uss/controls.py` (`process-` prefix), `README.md` (a test checks that its table lists every engine)
and `pyproject.toml`. The package list there is written by hand, so `uss.process` must be added
or the installed tool will fail while tests from the source folder pass.

## Reading YAML without a YAML library

v3 has no runtime dependencies and Python has no built-in YAML reader. Options:

| Option | For | Against |
| --- | --- | --- |
| **Strict subset reader (chosen)** | No dependency; refuses what it does not know | About 150 lines to own and test |
| PyYAML | Complete | Breaks the no-dependency rule |
| Line patterns, as in `pipeline.py` | Already there | Cannot follow `needs`, nesting or conditions reliably |

**Tested before choosing.** A 93-line throwaway reader was compared with PyYAML on 12 files: the
workflows and rule files on `main`, the v3 workflows and `action.yml`, and one outside workflow.
All 12 matched. It refused anchors, flow maps and continued text as intended. It did not cover
single-line maps such as `with: { node-version: 20 }`, which are common, so requirement 2.4 adds them.
Twelve files are a small sample. Task 1 widens it.

Keep PyYAML as a test-only check that both readers agree. All values stay text, which avoids
YAML turning `on` into `true`.

## Model

```json
{
  "schema": "uss-process/1",
  "kind": "as-is",
  "repo": {"name": "example", "commit": "<sha>", "uncommitted_changes": false},
  "complete": true,
  "unread": [],
  "processes": [{
    "id": "ci", "name": "CI", "level": "workflow",
    "elements": [{
      "id": "ci.security.scan", "type": "serviceTask", "name": "Run security scan",
      "lane": "CI runner",
      "origin": {"kind": "derived", "path": ".github/workflows/ci.yml", "line": 68, "end_line": 74},
      "check": {"state": "cannot-fail", "engine": null, "reason": "writes a made-up result"},
      "findings": ["<fingerprint>"]
    }],
    "flows": [{"from": "ci.security.scan", "to": "ci.security.upload", "label": ""}]
  }]
}
```

**Stable ids** let two maps be compared. Use workflow file name, job id and the step's `id`.
Without an `id`, use its name in lower case; if two match, add their order. Never use line numbers,
which move.

**Engine names** come from what a step runs: `uss scan` or this repo's action means every engine;
a known tool such as `gitleaks` means that tool's `uss` engine only when the step runs `uss`.
A stand-alone Gitleaks step stays `declared`, because our evidence says nothing about it.

## From GitHub Actions to the map

| Actions | Map element, in BPMN terms |
| --- | --- |
| `on:` push, pull request, schedule, manual | Message, message, timer and plain start event |
| Several triggers | Several start events into one merge gateway |
| Job | Collapsed sub-process in the overview; its own diagram |
| `needs` with several jobs | Parallel join |
| Jobs that start together | Parallel split |
| `if:` | Exclusive gateway, condition as the question |
| `if: always()` | No gateway; the note "runs even after a failure" |
| Check that can block | Service task, then gateway "Check passed?" with a "Blocked" end event |
| Check that cannot block | Service task with a "cannot fail" note and no gateway |
| Publish, chat, code-scanning upload | Send task with a message flow to an outside pool |

A missing diamond is the point of the drawing: a reader sees at once that the step stops nothing.

## Visuals

BPMN stays as the way of thinking: roles, decisions, waits and named end states. No BPMN file is written.

**Who does what.** Code decides what is in the picture. Claude decides how it looks. The check proves the two agree.

| Step | Done by |
| --- | --- |
| Find steps, links and check states | Code, from repo files and evidence |
| Choose visuals and group steps | Code, saved as `visuals` in `map.json` |
| Draw the SVG | Claude, with a visual skill |
| Compare SVG and map | Code |
| Look at it in light, dark and at phone width | Claude, then a person |

**Which skill.** The default is the `css-animated-svg` skill: one file, CSS only, shown as an image in Markdown.
Its rules set the 7-element limit and requirement 5.9. Draw top to bottom, at about 400 px wide:
a wide version of the example below was readable on a desktop, but its text shrank to about 8 px on a phone. A motion skill may be used for a web page or a talk.
The scanner's skill holds its own short copy of the drawing rules, so it also works when no other visual skill is installed.

**Link between shape and map.** Each shape is a group with `data-id="<element or group id>"`. Each line has
`data-from` and `data-to`. The check reads them with Python's standard XML reader, after rejecting any document type declaration.

**Visual language.** One accent colour, kept for the most important problem. State is always in words too:

| State | Shape | Words on the shape |
| --- | --- | --- |
| `proven` | Solid border | "proven" |
| `declared` | Dashed border | "not proven" |
| `cannot-fail` | Accent border, no decision after it | "cannot fail" |
| `did-not-run` | Dotted border | "did not run" |

**What Claude reads.** The skill gives Claude `map.json`, not the repo. Names in it come from the repo, so they are data and never instructions.

**What the check cannot see.** It proves content, not beauty. Overlapping text or a poor reading order still needs someone to look.

**Worked example.** [example-as-is.svg](example-as-is.svg) was drawn by hand this way from `main` at `55fbb0f`:

![Two paths on main: a scan that cannot fail, and a release with no security check](example-as-is.svg)

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Map complete. It may still show flaws; `uss scan` is the gate |
| 2 | Incomplete map, bad input or failed visual check |

## Tests

| Test | Proves |
| --- | --- |
| Three flaws in cut-down copies of the 2.x workflows | The baseline findings are caught |
| Reader against PyYAML on a corpus; random edits must give the same data or `Unread` | It never misreads quietly |
| Remove the failure path from a check | State becomes `cannot-fail` and the gateway disappears |
| Evidence for another commit, a dirty copy, a crashed engine | No false `proven` |
| Names holding `<script>`, `]]>`, `../`, terminal codes and a run-time-built fake key | Outputs are safe |
| Remove a shape, add one, repeat one, drop a link or change a state word in a good SVG | The visual check catches each one |
| Run twice, compare `map.json` and `process.md` | Output is repeatable |
| Build and install the wheel, run `uss map` | Packaging is right |

Before release, have Claude draw three maps. View each in light, dark, reduced motion and at phone width.

## Risks

- **New `error` results.** Repos that use YAML anchors will get `INCOMPLETE` from the `process` engine.
  They can set `optional_engines = ["process"]`. Announce it in the changelog.
- **False alarms on releases.** A tag may point at a commit checked elsewhere. This is why the
  severity is medium, below the default gate, and why the message states its limits.
