# Design: business rules documentation

## Three levels

```mermaid
flowchart TB
  A["Source code"] --> B["Level 1: facts<br/>uss rules"]
  B --> C["Level 2: catalog<br/>AI drafts, owner confirms"]
  C --> D["Level 3: decisions<br/>owner"]
  D --> E["Keep, change or retire"]
```

The levels are not price levels. All of them work in the open source tool, as tiered-scan-reports requires. They describe
how far a statement is from the code, and therefore how much human checking it needs.

## What a trial showed (2026-12-31)

The question was whether code alone can list business rules. It cannot: it can only shorten the search.

| Measure | changedetection.io 0.71.5 | litellm 1.116.0 |
| --- | --- | --- |
| Conditions that compare with a fixed value | 769 | 11,489 |
| Of those, number limits that raise an error or return | 29 | 769 |

All 29 from the first package were then read by hand. Seven look like rules someone might own, such as "at most 100 backups"
or "at most 10 redirect addresses". The other 22 are technical: status codes, disk errors and formats. In a random
30 of the 397 number limits that raise an error in the second package, 27 were technical, mostly HTTP status codes.

So requirement 1.3 leaves out technical checks, 1.4 groups the rest and 1.5 limits the list. A person still decides
what is a rule. These are one reader's judgments on two packages, not a measured accuracy.

## Order for the first 50

1. The condition uses a permission, role, amount, limit, status or date name.
2. The effect refuses, charges, approves, deletes or sends something.
3. An entry point leads to it.
4. It appears in more than one place.
5. It names a customer, user or fixed date.

## Catalog entry

| Field | Example (invented) |
| --- | --- |
| Id | `BR-014` |
| Rule | An order over 5,000 must have a manager's approval before it is sent |
| Type | Behavioral. If broken: the order is held |
| Area | Orders |
| Exact condition | `order.total > 5000 and not order.approved_by` at `orders/send.py:88` |
| Trigger / effect | Send order / refused |
| Links | Test mentions it: yes. Policy: missing. Owner: missing |
| Reason | Unknown: ask the owner |
| State / confidence | Unverified, drafted by AI / medium |
| Entry points | 2 pass it. 1 reaches `send` without it: possible bypass to check |

## Files

- `uss/rules_doc/collect.py`: level 1 with the standard library `ast` module, writes `rules.json` (`uss-rules/1`).
- `uss/rules_doc/check.py`: compares each sentence with its condition, finds conflicts and copies.
- `integrations/business-rules/SKILL.md`: how the agent drafts level 2 and interviews the owner.
- `.uss-rules.toml`: the owner's confirmations, reasons and decisions. Private by default.

`uss/rules/` already holds Opengrep rules, so this module needs another name.

## Why tie rules to the attack surface

A limit that one route checks and another skips is both a business problem and a security problem, and a normal scanner
sees neither. This follows ASVS 5.0.0 chapter 2, which asks for documented business limits and for the application to enforce them.

## Sources

The word "rule", the structural and behavioral split, and "one rule, one sentence" follow published practice:
OMG *Semantics of Business Vocabulary and Business Rules* 1.0 (2008), and R. G. Ross, *Business Rule Concepts* (2009).

## Tests

- Planted sample with a limit, a permission check, a copy, a conflict and a status-code check: the last is left out and counted.
- A sentence that says 500 for a condition of 5000 is rejected.
- A parse error caps confidence and appears under known gaps.
- A rule with no written reason never gains one without a person.
- Changing the condition returns a confirmed rule to `unverified`.
