# Design: attack surface map

## Flow

```mermaid
flowchart TB
  A["Source, config, CI"] --> B["Entry points"]
  B --> C["Guards seen"]
  C --> D["Calls followed"]
  D --> E["What may be reached"]
  E --> F["Ordered list<br/>and visual"]
```

## What a trial showed (2026-12-31)

A small standard-library reader was run on two public Python packages. This tested the method, not their security.

| Measure | changedetection.io 0.71.5 | litellm 1.116.0 |
| --- | --- | --- |
| Python files read / failed to parse | 214 / 0 | 3,718 / 0 |
| Entry points found from decorators | 126 | 1,126 |
| Entry points with no guard name seen | 24 | 356 |
| Calls it could not follow | 5,966 of 7,233 (82%) | 110,130 of 199,686 (55%) |

What it got wrong shaped this spec:

- **It missed routes registered by a call**, such as `add_resource`. Requirement 1.3.
- **"No guard" was misleading.** The first app also has an application-wide guard that the trial did not see. Requirement 2.
- **Most calls could not be followed.** Reach is a lower bound, and the output must say so. Requirement 3.4.
- JavaScript was only counted with a text search. Reading it with Opengrep rules is untested. Task 5 starts with a trial.

## Files

- `uss/surface/entry.py`: entry points by framework, one table row for each pattern.
- `uss/surface/guards.py`: guards on the route, router and application.
- `uss/surface/reach.py`: call following with the standard library `ast` module, with depth and counts.
- `uss/surface/order.py`: the table below.

Start with Flask, FastAPI, MCP tools, `argparse` or `click`, and GitHub triggers. Django and queues come later. Until a reader
exists, the framework appears under known tooling gaps.

## Order

| Place | Reason |
| --- | --- |
| 1 | Outsider can start it, no guard seen, may reach shell, code evaluation or a secret |
| 2 | Outsider can start it, and two or more findings lie on the path |
| 3 | MCP tool argument may reach shell, file or an outside service |
| 4 | Outsider can start it, no guard seen, may reach a database, file or outside service |
| 5 | Guard seen, with a finding at or above the policy level on the path |
| 6 | Everything else, grouped by router |

## One path

```json
{
  "entry": {"kind": "web route", "name": "POST /import", "at": "app/api.py:41"},
  "guards": [{"type": "sign-in", "scope": "application", "at": "app/main.py:18"}],
  "reach": [{"type": "file", "at": "app/store.py:77", "steps": 3}],
  "calls_not_followed": 6,
  "state": "hypothesis",
  "confidence": "medium",
  "findings": ["code-path-traversal"],
  "check": ["ASVS v5.0.0-5.3.2"]
}
```

## Project file

`.uss-surface.toml` lets the owner name guards (`require_admin = "permission"`) and state what is public on purpose. Entries
need a role and date. A stated guard is shown as stated: the reader does not check that the function really protects anything.

## Other sources, optional

A code-graph tool or an AI model can suggest paths that this reader misses. Their paths come in through the import in
mcp-first-modules, as `reported, not verified`. If such a tool was asked for and did not run, the output says so.

## Tests

- Planted app with decorator, call-registered, prefixed and unguarded routes: all four are found.
- Application-wide guard: no route is shown as "no guard seen" without mention of it.
- A call through a variable raises the not-followed count and adds "at least".
- Two low findings on one path appear as one combination.
- An unsupported framework in the imports appears as a gap.
- Precision is hand-checked on 50 paths from two repos before release, and the result is published here.
