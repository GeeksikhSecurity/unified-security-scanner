# Design: upstream references

All sources were cloned and their license files read on 2026-12-31. This is a reading of the license files, not legal advice.

## Use now

| Source | Version and commit | License | Permitted use | What it gives the scanner |
| --- | --- | --- | --- | --- |
| [OWASP ASVS](https://github.com/OWASP/ASVS) | 5.0.0, `55c2dab` | CC BY-SA 4.0 | reference | Question ids for the attack surface and business rules |
| [OWASP AISVS](https://github.com/OWASP/AISVS) | 1.01, `4ec0395` | CC BY-SA 4.0 | reference | Chapter C10 on MCP: ids for tool locks, input checks and paths |
| [OWASP MCP Top 10](https://github.com/OWASP/www-project-mcp-top-10) | 2025 beta, `165fe0f` | Its files disagree: CC BY-SA in `LICENSE.md`, a non-commercial license in `README.md` and `index.md` | reference | Risk names MCP01 to MCP10 |
| [NIST OSCAL content](https://github.com/usnistgov/oscal-content) | `f0de6d8` | Public domain in the US, CC0 elsewhere | data | SSDF (SP 800-218) ids and example assessment results |
| [MCP conformance](https://github.com/modelcontextprotocol/conformance) | 0.2.0, `b07ce9d` | Moving from MIT to Apache-2.0 | tool | Tests for our MCP server |
| [AAIF Security and Privacy](https://github.com/aaif/wg-security-and-privacy) | Draft v0.1, `6e23475` | None found | reference | Best practices guide. v3 already cites its sections |
| [AAIF Workflows](https://github.com/aaif/wg-workflows-and-process-integration) | In review, `3b26c33` | None found | reference | Patterns for approval, acceptance and proposal before action |

## Try first

| Source | Commit | License | Question to answer |
| --- | --- | --- | --- |
| [Agent Security Regression Harness](https://github.com/OWASP/Agent-Security-Regression-Harness) | `0a016a2` | Apache-2.0 | Can it run our abuse tests against the MCP server? It is an early project |
| [Xpsd](https://github.com/OWASP/Xpsd) | `651cd08` | Apache-2.0 | Are its reachability opinions useful as imports? It needs an AI model, so it stays outside the scanner |
| [GenAI crosswalk](https://github.com/GenAI-Security-Project/crosswalk) | `6ab46dd` | CC BY-SA 4.0 | Useful for finding ids. **3,454 of its 3,782 mappings are marked `unreviewed`**, so check each one at its source |

## Watch only

| AAIF group | What its repo holds today |
| --- | --- |
| [Attestation and Evidence](https://github.com/aaif/wg-attestation-and-evidence) (`df353ad`) | Approved December 2026. The charter is expected in early 2027. It is the closest match to our evidence record |
| [Identity and Trust](https://github.com/aaif/wg-identity-and-trust) (`0363550`) | Charter |
| [Agent Context and Memory](https://github.com/aaif/wg-agent-context-and-memory) (`f61678c`) | Charter |
| [Observability](https://github.com/aaif/wg-observability-and-traceability) (`2f69c87`) | Tracing landscape |
| [Accuracy and Reliability](https://github.com/aaif/wg-accuracy-and-reliability) (`5d92845`) | Benchmark survey |
| [Governance, Risk and Regulatory](https://github.com/aaif/wg-governance-risk-and-regulatory) (`74faa33`) | Template only |

Agentic Commerce is left out: payments are not part of this scanner. Discord discussions were not read.

## How the working group patterns map to these specs

| Pattern | Where it is used here |
| --- | --- |
| Deterministic acceptance gate: fixed checks decide, and a pass means only what was checked | v3 verdict; mcp-first-modules requirement 1 |
| Human approval gate: a named person decides on an exact proposal | mcp-first-modules requirement 3.5; tiered-scan-reports requirement 7.6 |
| Proposal and execution split: the agent proposes, something else acts | `read`, `plan` and `ask` in mcp-first-modules |
| Tool boundary as a trust boundary | mcp-first-modules requirements 3.8 and 4 |

## First mappings to review

These are proposals. Requirement 2.3 applies before they ship.

| Rule or question | ASVS 5.0.0 | AISVS 1.01 | MCP Top 10 | SSDF 1.1 |
| --- | --- | --- | --- | --- |
| `mcp-command-injection` | 1.2.5 | 10.4.4 | MCP05 | PW.5 |
| `mcp-sql-injection` | 1.2.4 | 10.4.4 | | PW.5 |
| `mcp-path-traversal` | 5.3.2 | 10.4.4 | | PW.5 |
| `mcp-poisoned-description` | | 10.4.2 | MCP03 | PW.7 |
| `mcp-tool-changed` | | 10.4.8 | MCP03 | PW.4 |
| `mcp-unpinned-server` | | 10.1.1 | MCP04 | PW.4 |
| `mcp-credential-reference` | | | MCP01 | PW.7 |
| Entry point with no guard seen | 8.2.1, 8.3.1 | 10.2.5 for MCP tools | MCP07 | PW.7 |
| Entry point that may reach any outside address | 1.3.6, 13.2.4 | | | PW.7 |
| Business limit found, or skipped by one route | 2.1.3, 2.3.2 | | | PW.7 |

SSDF 1.2 is a draft, so 1.1 stays the reference. v3's existing `AAIF-BPG` ids point at a draft guide whose sections may move:
store the commit with them.

## Source entry

```toml
[[source]]
id = "asvs"
version = "5.0.0"
commit = "55c2dab2cbfc9b80c8e838c114febf3b9dea733d"
license = "CC-BY-SA-4.0"
use = "reference"
status = "final"
checked = 2026-12-31
```

Kept in `uss/references.toml`. `uss/controls.py` reads it in place of its fixed table. The list of valid ids for the build check
is fetched by the test at the pinned commit and is not stored here.

## What may be said

- Yes: "This rule tests part of ASVS 5.0.0 requirement 5.3.2."
- No: "ASVS compliant", "AAIF approved", "covers 60% of the MCP Top 10".

## Tests

- An invented id fails the build.
- A source with no license cannot be set to `data` or `tool`.
- Every AAIF reference is shown as "draft" in the report.
- An engine that did not run appears in OSCAL as not assessed.
