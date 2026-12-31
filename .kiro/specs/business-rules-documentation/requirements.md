# Requirements: business rules documentation

## Introduction

Business rules hide in code as limits, conditions, roles and exceptions. This spec finds candidates, records them with proof,
and lets people turn them into a short catalog. It works in three levels, and each level builds only on the one before.

| Level | Turns | Into | Who decides |
| --- | --- | --- | --- |
| 1. Facts | Source code | Rule candidates with file and line | Code only |
| 2. Current state | Facts | A plain-language catalog by business area | AI drafts, a person confirms |
| 3. Decisions | The catalog | Gaps, conflicts and what to keep, change or retire | A person |

**Out of scope:** changing code, legal advice, claims of policy compliance, and guessing why a rule exists.

## Requirements

### Requirement 1: Collect facts (level 1)

**User story:** As a new owner of old code, I want the rules hidden in it listed with proof, so that I can review them without reading every file.

1. WHEN `uss rules PATH --out DIR` is run THE SYSTEM SHALL collect candidates from conditions, limits, validations, permission checks, state changes, database constraints and config values.
2. THE SYSTEM SHALL record for each candidate its id, file, lines, exact condition, trigger, effect, enclosing function, commit and collection date.
3. THE SYSTEM SHALL leave out candidates that only test technical results, such as HTTP status codes, error numbers and protocol sizes, and SHALL count them by reason.
4. THE SYSTEM SHALL group candidates that test the same named value, and list every place in the group.
5. WHEN more than 50 groups remain THE SYSTEM SHALL show the first 50 by the written order in the design, and state how many were not shown.
6. THE SYSTEM SHALL list weak or outdated cryptography that it meets, and send it to the scan findings rather than the rule catalog.

### Requirement 2: Never look more certain than the evidence

**User story:** As an auditor, I want each rule to show how it was checked, so that a draft is not taken for policy.

1. THE SYSTEM SHALL give every level 1 output a "Known tooling gaps" section with unread files, languages, parse errors and rule types it cannot see.
2. IF a tool failed or a file was only partly read THEN THE SYSTEM SHALL cap confidence at low for that area, and SHALL NOT call it complete or clean.
3. THE SYSTEM SHALL give each rule a verification state: `confirmed`, `unverified` or `not a rule` with a reason.
4. THE SYSTEM SHALL set `confirmed` only when a named role confirms it, with a date.
5. THE SYSTEM SHALL show a measure it could not take as "not measured", never as zero.
6. THE SYSTEM SHALL state that rules set in databases, admin screens, contracts and people's habits cannot be seen in source code.

### Requirement 3: Write rules people can read (level 2)

**User story:** As a business owner, I want each rule in one plain sentence, so that I can say whether it is right.

1. THE SYSTEM SHALL write each rule as one sentence with who or what, the condition and the result, and one rule for each entry.
2. THE SYSTEM SHALL label each rule `structural` (true by definition) or `behavioral` (can be broken), and say what happens when it is broken.
3. THE SYSTEM SHALL keep these out of the rule list: goals, advice, events, plain data saving and error handling.
4. THE SYSTEM SHALL group rules by business area and list the terms they use, with one meaning for each term.
5. WHERE an AI model writes the sentence THE SYSTEM SHALL mark it `drafted by AI`, keep the exact condition beside it, and leave it `unverified`.
6. IF the numbers, comparison or named values in a sentence differ from the condition THEN THE SYSTEM SHALL reject the sentence.
7. WHEN the reason for a rule is not written in the code, history or a supplied document THE SYSTEM SHALL write "Reason unknown: ask the owner", and SHALL NOT suggest one as fact.

### Requirement 4: Trace rules both ways

**User story:** As a developer, I want to go from a rule to its code and tests and back, so that a change does not break a rule by accident.

1. THE SYSTEM SHALL link each rule to its code, the tests that name the same function or value, its policy reference and its owner, and mark each missing link.
2. WHEN the attack surface map exists THE SYSTEM SHALL list the entry points that lead to the rule and those that reach the same action without passing it.
3. THE SYSTEM SHALL call such an entry point a "possible bypass to check", and SHALL apply the path states of attack-surface-map.
4. WHEN a file changes THE SYSTEM SHALL list the confirmed rules it holds, and return a rule to `unverified` if its condition changed.
5. THE SYSTEM SHALL say "a test mentions this" and SHALL NOT claim that a test proves the rule.

### Requirement 5: Find trouble in the rules

**User story:** As a product owner, I want conflicts and copies found, so that customers are not treated by two different rules.

1. WHEN two rules test the same named value with different limits THE SYSTEM SHALL list them as a possible conflict with both locations.
2. WHEN the same rule appears in more than one place THE SYSTEM SHALL list the copies and whether they still match.
3. WHEN a rule depends on a fixed customer, user, date or environment name THE SYSTEM SHALL list it as a special case to question.
4. WHERE Git history is available THE SYSTEM SHALL show when the rule was last changed, and SHALL say when history is too shallow to know.
5. WHEN a policy document is supplied THE SYSTEM SHALL list policy statements with no rule found and rules with no policy found, as questions for the owner.

### Requirement 6: Help people decide (level 3)

**User story:** As a leader, I want a short list of decisions, so that the work ends in action and not in a long document.

1. THE SYSTEM SHALL ask the owner to choose a reason class for each rule under review: current evidence, history only, law or security, customer exception, technical workaround, none found or possibly outdated.
2. THE SYSTEM SHALL offer keep, standardize, simplify, automate, investigate and retire, and SHALL NOT choose one.
3. IF a rule has reason class "law or security" THEN THE SYSTEM SHALL require a named approver before "simplify" or "retire" is recorded.
4. THE SYSTEM SHALL name for each automation idea whether fixed code, AI with review, or a person should decide.
5. THE SYSTEM SHALL put at most ten decisions in the summary, ordered by possible bypass, conflict, special case and then missing owner.
6. THE SYSTEM SHALL build levels 2 and 3 only from the level below, and SHALL name the level 1 facts behind each statement.

### Requirement 7: Protect what the rules reveal

**User story:** As a client, I want my rules kept private, so that a catalog does not teach someone how to get around them.

1. THE SYSTEM SHALL apply requirement 6 of security-workflow-library to every output of this spec.
2. THE SYSTEM SHALL treat fraud limits, approval limits and possible bypasses as sensitive, and leave them out of the one-page summary unless the user asks for them.
3. THE SYSTEM SHALL send no source code to an outside service. WHERE an AI model is used, the user's own agent reads the output.
