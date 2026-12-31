# Design: tiered scan reports

## One scan, five uses

```mermaid
flowchart LR
  SC[uss scan --json] --> EV[(Evidence)]
  EV --> MP[uss map] --> MM[(Map)]
  EV --> P{Profile}
  MM --> P
  P --> A[self-check]
  P -->|+ questions| B[read]
  P -->|+ earlier evidence and proof| C[fix]
  P -->|+ process file and owners| D[baseline]
  P -->|+ approved copy| F[watch]
```

A profile only selects and joins. It never scans again and never changes a finding or a verdict.
The value a client pays a person for is judgement: confirming steps, choosing a fix, doing it safely
and deciding what matters. The tool stays free and shows every risk.

## What each profile needs

| Input | self-check | read | fix | baseline | watch |
| --- | --- | --- | --- | --- | --- |
| Evidence | Yes | Yes | Two | Yes | Two |
| Map | Yes | Yes | Yes | AS-IS and TO-BE | Two |
| Question file | | Yes | | | |
| Record file | | Optional | Yes | Owners | Decisions |

## Files

- `uss/process/profiles.py`: required inputs, sections and finish test for each profile.
- `uss/process/actions.py`: the ordered table from requirement 3.
- `uss/process/drift.py`: compares evidence by `fingerprint` and maps by element id.
- `uss/process/report.py`: the executive and technical writers.

## Record file

Holds what a person tested, said or decided. It is private to the engagement and never committed here.

```toml
[[proof]]
finding = "<fingerprint>"
claim = "Old key is refused"
kind = "tested"               # tested, system-reported, self-reported
by = "Platform engineer"
on = 2027-02-10

[[decision]]
change = "<change id>"
choice = "approve"            # hold, approve, remove
reason = "Planned upgrade"
by = "Repo owner"
on = 2027-03-01
```

## Question file

```toml
[[question]]
id = "q1"
text = "Do you scan code for exposed credentials?"
engines = ["secrets", "gitleaks"]
```

Engine links are written by a person. The tool never guesses which engine answers a question.

## Reading v3 evidence correctly

| Fact in `uss-evidence/1` | Consequence |
| --- | --- |
| `fingerprint` uses rule, path and context | A moved file looks like one resolved and one new finding. `fix` and `watch` must check the path before saying "closed" |
| `partial` is true for `--only` and `--staged` | Such evidence cannot finish a profile |
| It has no CI run id | A report may say a check works on a commit, not that a run took place |
| `repo.name` is the folder name | Two clones can differ. Compare by commit history or ask; do not match on name |
| Only file contents are scanned | Git history is a stated limit in every report |

No schema change is needed for the first version. Adding a run id would need `uss-evidence/2`,
so it is left for later.

## Worked example: `self-check` with one check missing

From a first scan in which osv.dev could not be reached. The complete scan is in the spec index.

> **Fail.** 62 critical and 51 high findings on commit `55fbb0f`, 31 December 2026.
> One check did not run: known-vulnerable packages.
>
> **Do this next:** check whether any of the possible keys is live. 61 of the 62 are in one file,
> `final-scan/results.json`, which may be a copied report. Check that first.
>
> **Your security step cannot fail.** The scan in `ci.yml` writes an empty result, so it always looks clean.

Without grouping, the reader would face 62 separate alarms. That is why requirement 3.2 exists.

## Tests

- The worked example above, from saved evidence with invented names.
- Each finish test fails when any one of its conditions is removed.
- Change only a tool's wording: it is grouped. Change its read-only hint: it needs a decision.
- Lose an engine between two scans: `watch` reports the loss first and resolves nothing.
- Delete a file holding a secret: `fix` does not say "closed".
- For every profile, the set of findings at or above the policy level equals the set in the evidence.
- Verdict, counts and dates match across the executive and technical reports.
