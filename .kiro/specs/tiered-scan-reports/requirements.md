# Requirements: tiered scan reports

## Introduction

One scan can support several levels of service. This spec turns the same evidence and map into five
report profiles. Each adds something the one before cannot give, and each has a finish line that can be checked.

| Profile | Question it answers | What it adds | Finished when |
| --- | --- | --- | --- |
| `self-check` | Do our checks work at all? | Verdict, AS-IS map, one next action | The report exists and names every check that did not run |
| `read` | What can we prove to a buyer or auditor? | Questions matched to evidence, with gaps | Every question is answered, or marked as a gap |
| `fix` | Did we close one real risk? | Before and after for one risk, with proof | The old way fails, the new way works, an owner is named |
| `baseline` | Are the basics in place and working? | TO-BE map, control coverage, owners | Every required check is proven and can block |
| `watch` | What changed that needs a decision? | Drift since the approved copy | Each change is decided or has an owner |

**Out of scope:** prices, billing, accounts, hosting, dashboards and any certification claim.

## Requirements

### Requirement 1: Choose a profile

**User story:** As a consultant, I want to pick a report by service level, so that the client gets what was agreed.

1. WHEN `uss map --profile NAME` is run THE SYSTEM SHALL write that profile's report from the given evidence and map.
2. WHEN no profile is given THE SYSTEM SHALL use `self-check`.
3. IF an input the profile needs is missing THEN THE SYSTEM SHALL name it, write nothing and exit with code 2.
4. IF the evidence is `partial` THEN THE SYSTEM SHALL say so at the top, and SHALL NOT mark any profile finished.
5. THE SYSTEM SHALL state in each report the commit, scanner version, scan date and checks that did not run.

### Requirement 2: Never hold back a risk

**User story:** As a user of the free report, I want every serious problem shown, so that I am never left exposed as a sales tactic.

1. THE SYSTEM SHALL show the verdict, all findings at or above the policy level, and every check that is `cannot-fail` or `did-not-run` in every profile.
2. THE SYSTEM SHALL NOT mention, count or hint at findings that another profile would show.
3. THE SYSTEM SHALL make every profile available in the open source tool, with no licence check, account or usage report.
4. WHEN a report names a next step THE SYSTEM SHALL describe what the reader can do alone first.

### Requirement 3: One next action

**User story:** As a founder with no security lead, I want one thing to do next, so that I act instead of reading a list.

1. THE SYSTEM SHALL name exactly one next action when any problem is open, using the first row that applies:

   | Order | Problem | Action |
   | --- | --- | --- |
   | 1 | Possible exposed secret | Confirm whether it is live; if so, replace and revoke it |
   | 2 | A required check did not run | Repair that check and scan again |
   | 3 | A check cannot fail | Let it stop the job |
   | 4 | Known-malicious or critical package | Remove or update it |
   | 5 | Release with no check before it | Scan the commit before publishing |
   | 6 | Any other finding at or above the policy level | Fix the most severe |

2. THE SYSTEM SHALL group findings of the same rule in the same file into one item with a count, and SHALL still list all of them in the evidence.
3. WHEN more than ten possible secrets are in one file THE SYSTEM SHALL suggest checking whether the file is a copied report or test data, and SHALL NOT assume that it is.
4. WHEN nothing is open THE SYSTEM SHALL say so with the date and limits, and SHALL NOT invent an action.
5. THE SYSTEM SHALL show the rule that put the action first.

### Requirement 4: Match questions to evidence (`read`)

**User story:** As a founder facing a security review, I want each question tied to proof, so that I only claim what I can show.

1. WHEN `--questions FILE` is given THE SYSTEM SHALL mark each question `proven`, `partly shown`, `stated only` or `gap`.
2. THE SYSTEM SHALL mark a question `proven` only when every engine linked to it is `proven` for this commit and has no open finding at or above the policy level.
3. THE SYSTEM SHALL show the engine, commit and date beside each `proven` answer.
4. IF a question names no control or engine that the scanner knows THEN THE SYSTEM SHALL mark it `stated only` when a person has answered it with a role and date, and `gap` otherwise.
5. THE SYSTEM SHALL say that control references are this project's own mapping and not a certification.

### Requirement 5: Prove one fix (`fix`)

**User story:** As a client, I want proof that one risk is closed, so that I can show it to a customer.

1. WHEN two evidence files are given THE SYSTEM SHALL show the chosen finding before and after, matched by fingerprint.
2. IF the finding is gone but its engine is not `proven` in the second evidence THEN THE SYSTEM SHALL report "not proven" and SHALL NOT report the risk as closed.
3. IF the finding is gone because it was accepted, or because its file was moved or deleted, THEN THE SYSTEM SHALL say which.
4. WHEN the finding is a secret THE SYSTEM SHALL require a recorded test that the old key fails, and SHALL state that removing a key from files does not revoke it.
5. THE SYSTEM SHALL label each proof `tested`, `system-reported` or `self-reported`, with a role and date.
6. IF a proof record matches a secret format known to the `secrets` engine THEN THE SYSTEM SHALL reject the record without printing the match.

### Requirement 6: Show the basics are working (`baseline`)

**User story:** As a CTO, I want to see that basic checks work and who owns them, so that they keep working after the consultant leaves.

1. THE SYSTEM SHALL show the AS-IS and TO-BE maps, and the backlog from security-workflow-library.
2. THE SYSTEM SHALL list each control reference with the engines and steps that give evidence for it, and list controls with none as gaps.
3. THE SYSTEM SHALL list each check with its state, whether it can block, and its owner.
4. THE SYSTEM SHALL mark the baseline finished only when every required engine is `proven` or not applicable, at least one step that runs them can block, and each check has an owner.
5. THE SYSTEM SHALL say that whether GitHub requires the check before merging cannot be seen in repo files, and ask for that to be confirmed.

### Requirement 7: Report drift that needs a decision (`watch`)

**User story:** As a client on a monthly service, I want to hear only about changes that need a decision, so that alerts stay useful.

1. WHEN an approved evidence and map pair and a new pair are given THE SYSTEM SHALL list new findings, resolved findings, changed check states, changed steps and accepted risks that expire within 30 days.
2. THE SYSTEM SHALL mark a change "needs a decision" when a check gets weaker, a finding at or above the policy level appears, an approved MCP tool changes in a way that 7.9 lists, an accepted risk has 30 days or less left, or a release path changes.
3. THE SYSTEM SHALL put every other change in a summary with a count.
4. IF a check stopped running THEN THE SYSTEM SHALL report that first, and SHALL NOT count that engine's missing findings as resolved.
5. IF the two scans used different scanner versions THEN THE SYSTEM SHALL say so and label new findings "may come from a new rule".
6. WHEN a decision is recorded THE SYSTEM SHALL require the choice (hold, approve or remove), a reason, a role and a date.
7. THE SYSTEM SHALL count how many changes led to a recorded decision.
8. WHEN nothing changed and every check is `proven` THE SYSTEM SHALL report "no change" with the date of both scans.
9. WHEN an approved MCP tool gains write, shell or outbound access, names a new outside address, gives new instructions to the model, or changes its schema or read-only hint THE SYSTEM SHALL show the old and new text and ask for a decision.
10. WHEN only the wording of an approved MCP tool changes THE SYSTEM SHALL group it in the summary as "review before updating the lock file".

### Requirement 8: Two readers, one set of facts

**User story:** As a consultant, I want an executive page and a technical page, so that each reader gets what they need.

1. THE SYSTEM SHALL write a one-page summary without file paths, rule names or protocol names, and a technical report with them.
2. THE SYSTEM SHALL build both from the same data, so that their verdicts, counts and dates match.
3. THE SYSTEM SHALL NOT give a single score, a grade or a ranking.
4. THE SYSTEM SHALL separate what was tested, what was reported by a system and what a person said.
