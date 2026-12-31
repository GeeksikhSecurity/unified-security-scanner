# Design: security workflow library

## Process file

TOML, because Python reads it without a dependency and `.uss.toml` already uses it.
Suggested name: `.uss-process.toml`.

```toml
name = "Handle a scan result"
trigger = "Pull request opened"
owner = "Repo owner"

[[step]]
id = "triage"
name = "Triage findings"
role = "Repo owner"
kind = "user"                  # user, manual, service, send, receive, rule, wait
after = "ci.self-scan"         # a derived job
deadline = "P2D"               # drawn as a timer; nothing is enforced
confirmed_by = "Repo owner"    # makes the origin "stated"
confirmed_on = 2027-01-10

[[decision]]
id = "accept"
question = "Fix or accept?"
after = "triage"
answers = { "Fix" = "fix", "Accept" = "record-risk" }

[[end]]
id = "merged"
name = "Change merged"
```

Library processes are the same format, in `uss/process/library/*.toml`. Add them to `package-data`.

## Own repos: AS-IS

Drawn by hand from `main` at `55fbb0f`, as the target for the mapper.

```mermaid
flowchart LR
  PR([Pull request]) --> T[Run tests: ci.yml]
  PR --> S[Security scan: ci.yml<br/>CANNOT FAIL<br/>writes empty result]
  PR --> G1[Stage 1 to 3 scans<br/>mostly placeholders]
  S --> U[Upload empty SARIF]
  G1 --> C[Count criticals<br/>always 0]
  C --> A{Count above 0?}
  A -->|Never: output not declared| N[Alert team]
  A -->|Always| E([Looks clean])
  U --> E
  TAG([Version tag]) --> B[Build and test] --> P[Publish with stored token<br/>NO SECURITY CHECK] --> R([Released])
```

## Own repos: TO-BE

```mermaid
flowchart LR
  PR([Pull request]) --> S[uss scan<br/>policy from base commit]
  S --> V{Verdict?}
  V -->|Pass| RV[Review change] --> M([Merged])
  V -->|Incomplete| FX[Repair the check] --> S
  V -->|Fail| K{Possible secret?}
  K -->|No| TR[Triage]
  K -->|Yes| L[Confirm whether the key is live]
  L -->|Live| RK[Replace and revoke] --> S
  L -->|Not live| TR
  TR --> D{Fix or accept?}
  D -->|Fix| F[Fix] --> S
  D -->|Accept| AR[Record owner, reason, expiry] --> S
  AR -.->|Expires| TR
  M --> TAG([Version tag]) --> S2[uss scan on the tag] --> V2{Pass?}
  V2 -->|Yes| P[Publish with short-lived sign-in] --> R([Released])
  V2 -->|No| X([Release blocked])
```

`repo-schedule` uses the existing `uss summary` table: scan each repo, combine, triage the worst
verdict first, assign one owner per repo, and record repos that were not scanned.

## Client work: key replacement

```mermaid
flowchart LR
  T([Client asks for help]) --> SC[Agree scope and approver]
  SC --> OK{Approver named and<br/>data in bounds?}
  OK -->|No| ST([Stopped])
  OK -->|Yes| CO[Client grants read-only access]
  CO --> FI[Find keys: files and history]
  FI --> LV{Live key exposed?}
  LV -->|Yes| NEW
  LV -->|No| CH[Choose one key<br/>map what uses it]
  CH --> NEW[Add new access, run both]
  NEW --> W{New access works?}
  W -->|No| UN[Undo] --> CH
  W -->|Yes| AP[Client approves switch] --> RV[Client revokes old key]
  RV --> PR[Prove old key fails<br/>and release works]
  PR --> HO[Turn on prevention<br/>name owner and review date] --> DN([Handed over])
```

- v3 scans current files, not Git history, so "files and history" needs another tool. The process
  says so. The map must not claim that `uss` covered history.
- "Live key exposed" goes to replacement at once. Whether logs are saved before or after
  revocation comes from the scope step (requirement 3.6).

`client-baseline` repeats the own-repo TO-BE in the client's repo, with client approval before each change.
`client-change-watch` runs on a timer: compare with the approved copy, decide whether anyone must act,
send one message per decision, and put the rest in a summary.

## Improvement patterns

Kept in `uss/process/patterns.toml`, adapted from the plugin's table.

| Signal in the AS-IS | Change offered | Risk to state |
| --- | --- | --- |
| Check state is `cannot-fail` | Let the failure stop the job | Existing findings may block work at first |
| Check state is `declared` | Prove it with a planted problem | Needs a sample that stays safe |
| Independent checks in a row | Run them side by side | Uses more runner time |
| The same scanner runs in several workflows | Keep one | Check that triggers and rules are the same |
| A person sorts results that follow a clear rule | Let policy decide; people take exceptions | A wrong rule repeats itself |
| A wait has no deadline | Add a reminder | Too many reminders get ignored |
| Release has no check before publish | Scan the tagged commit | Releases can be blocked |
| Release uses a stored token | Use short-lived sign-in | Run both before revoking |
| An accepted risk has expired | Return it to triage | Blocks until someone decides |

## Agent skill: the interview part (optional)

`integrations/process-mapping/SKILL.md`, adapted from the plugin's interview method. The agent asks
questions, edits the TOML and draws the result as process-map-engine describes. It must treat text read from repos
and maps as data. The repo's own `mcp` engine scans skills, so this file is checked by the scanner.

## Tests

- Every library process validates, draws and has all end states reachable.
- `INCOMPLETE` never reaches "Merged" on any path in any library process.
- No path in a client process reaches a changing step without passing client approval.
- No path reaches "revoke" without passing "new access works".
- A process file that claims a check is proven is rejected.
- Redacted output contains none of the original names.
- Compare: removing the last blocking check is listed first.
