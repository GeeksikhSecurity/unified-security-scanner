# Securing AI-assisted development: what large vendors do

Workflows and tools from large vendors' public GitHub repos, matched to the
Agentic AI Foundation (AAIF) security guidance. AAIF is part of the Linux Foundation.
Use this with the [GitHub features guide](github-features-guide.md), which covers GitHub's own features and prices.

Checked on January 2, 2027, by reading the workflow files at the commits listed under
[Sources](#sources). Copy the idea, then check the current file before you rely on it.

## Short answer

- **Start free:** pin every action, scan for secrets, review dependency changes, and scan skills and MCP servers before use.
- **Copy these first:** AWS's AI-DLC scanner workflow, the MCP project's tool-change check, and Anthropic's rule that a pull request can't change the policy it is checked against.
- **Close this gap first:** this scanner passed all four of Trail of Bits' malicious test skills. Cisco's free scanner failed all four. See [what we tested](#what-we-tested).
- **CrowdStrike's falcon-mcp** is a good model for releases and read-only mode, but it has no security scanning workflow and is now in maintenance mode.
- **Pay when you need to run it at scale:** a managed gateway, fleet-wide scanning or support.

## The AAIF guide

The [AAIF best practices guide](https://github.com/aaif/wg-security-and-privacy/blob/main/deliverables/DRAFT-agentic-ai-security-best-practices-guide.md)
is **draft v0.1, still under working group review**. Tell clients that, and don't describe anything as
"AAIF compliant" or "AAIF certified" because of it. The links between its sections and the examples below are ours.

| Section | What it asks for | Examples to copy | Cost |
| --- | --- | --- | --- |
| 2. Secrets | Short-lived credentials in place of stored keys | falcon-mcp publishes to PyPI and the MCP Registry without a stored token | Free |
| 3.1 MCP servers | Check every server first. Detect changed tool descriptions. Use one gateway for several servers | MCP project's interface diff; Cisco MCP Scanner; agentgateway or IBM ContextForge | Free to self-host |
| 3.2.1 Skills | Scan every skill, review its permissions, pin its version | Cisco Skill Scanner; NVIDIA SkillSpector; Trail of Bits' reviewed skill marketplace | Free |
| 3.2.2 Server packages | Parts list (SBOM), vulnerability scan, pinned version, signed origin | IBM's image scan and signing; goose's signed container builds; Datadog GuardDog for malicious packages; Docker's daily pin updates | Free in public repos |
| 3.3 Tool code | Check inputs, give tools few permissions | `--read-only` in falcon-mcp; Anthropic Sandbox Runtime to limit files and network | Free |
| 4. Guardrails | Limits enforced outside the model, people approve risky actions | Microsoft Agent Governance Toolkit | Free |
| 5. Evaluation | Attack your own agent before release | NVIDIA garak; Microsoft PyRIT | Free, plus model usage |
| 6. Forensics | Records of actions, approvals and model calls | ContextForge's OpenTelemetry tracing covers part of this | Free to self-host, plus storage |

"Free" means the software has no licence fee. Model calls, hosting and GitHub minutes can still cost money.

## Workflows worth copying

| Repo | Workflow | What it does well |
| --- | --- | --- |
| [awslabs/aidlc-workflows](https://github.com/awslabs/aidlc-workflows) | `security-scanners.yml` | Runs Gitleaks over the full history, Semgrep and a dependency audit. Fails if a scanner gives no result |
| [awslabs/aidlc-workflows](https://github.com/awslabs/aidlc-workflows) | `ai-pr-review.yml`, `ai-pr-ledger.yml` | AI review skips pull requests from forks. Maintainers accept or reject findings in a separate workflow with no model keys |
| [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers) | `mcp-interface-diff.yml` | Shows reviewers how a change alters an MCP server's tools. Code from the pull request never runs beside a write token |
| [microsoft/agent-governance-toolkit](https://github.com/microsoft/agent-governance-toolkit) | `supply-chain-check.yml` | Stops one pull request from changing both the dependency checks and the dependencies |
| [microsoft/agent-governance-toolkit](https://github.com/microsoft/agent-governance-toolkit) | `dependency-review.yml` | Blocks moderate or worse vulnerabilities and licences that aren't on a list |
| [anthropics/claude-plugins-official](https://github.com/anthropics/claude-plugins-official) | `scan-plugins.yml`, `bump-plugin-shas.yml` | AI policy check on each changed outside plugin, using the policy already on the main branch. Nightly pull requests update pinned commits |
| [trailofbits/skills](https://github.com/trailofbits/skills) | `codex-review.yml`, `validate.yml` | The AI review job can only read. A separate job posts the comment. Checks fail if they find no files to check |
| [trailofbits/skills-curated](https://github.com/trailofbits/skills-curated) | `security-scan.yml` | Scans each changed plugin and reports on the pull request |
| [DataDog/guarddog](https://github.com/DataDog/guarddog) | `guarddog.yml`, `checks.yml` | Checks new dependencies for malicious packages and logs each job's network traffic |
| [awslabs/mcp](https://github.com/awslabs/mcp) | `scanners.yml`, `trivy.yml`, `codeql.yml` | Wide set of scanners, with no permissions by default |
| [IBM/mcp-context-forge](https://github.com/IBM/mcp-context-forge) | `docker-scan.yml` | Builds the image, lists its parts and blocks High or worse vulnerabilities |
| [aaif-goose/goose](https://github.com/aaif-goose/goose) | `publish-docker.yml` | Publishes a signed record of how each container image was built |
| [CrowdStrike/falcon-mcp](https://github.com/CrowdStrike/falcon-mcp) | `release-please.yml` | Publishes with short-lived identity and checks the download's checksum first |
| [docker/mcp-registry](https://github.com/docker/mcp-registry) | `update-pins.yaml` | Updates pinned server versions daily through pull requests |

### How they compare

We counted external actions pinned to a full commit, and looked for named tools in each repo's workflow files.
"Not found" means we didn't see it there. The vendor may run it elsewhere, for example through GitHub's settings.

| Repo | Actions pinned | Code scanning | Dependency review | Signed build records |
| --- | --- | --- | --- | --- |
| microsoft/agent-governance-toolkit | 221 of 221 | CodeQL | Yes | Yes |
| awslabs/mcp | 77 of 77 | CodeQL, Semgrep, Bandit | Yes | Not found |
| awslabs/aidlc-workflows | 158 of 158 | Semgrep | Not found | Yes |
| IBM/mcp-context-forge | 110 of 110 | Not found | Yes | Signed images and parts list |
| aaif-goose/goose | 227 of 227 | Not found | Not found | Yes |
| CrowdStrike/falcon-mcp | 20 of 20 | Not found | Not found | Not found |
| cisco-ai-defense/skill-scanner | 2 of 99 | CodeQL | Not found | Yes |
| DataDog/guarddog | 69 of 69 | Not found | Not found | Not found |
| datadog-labs/datadog-code-security-mcp | 20 of 20 | Not found | Not found | Not found |
| trailofbits/skills | 17 of 17 | Workflow check (zizmor) only | Not found | Not found |
| anthropics/sandbox-runtime | 31 of 31 | Not found | Not found | Not found |
| anthropics/claude-plugins-official | 4 of 15 | AI policy check | Not found | Not found |
| NVIDIA/garak | 0 of 29 | Not found | Not found | Not found |

`datadog-labs/mcp-server` isn't in the table because it has no workflows. It holds documentation, a changelog and two examples for Datadog's hosted server.

A well-known name doesn't mean every workflow is a good example. Pin actions yourself when you copy from a repo that doesn't.

## Tools you can use or recommend

| Tool | Use it to | Account needed | Licence |
| --- | --- | --- | --- |
| [Cisco Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner) | Check agent skills before install | No. Optional model key for deeper review | Apache 2.0 |
| [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) | Check MCP tool descriptions | No for its YARA rules. Optional Cisco or model key | Apache 2.0 |
| [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector) | Get a second opinion on a skill | Not tested | Apache 2.0 |
| [Snyk Agent Scan](https://github.com/snyk/agent-scan) | Find and check agents, servers and skills on a computer | Snyk token. Free tier has a daily limit | Apache 2.0 |
| [Datadog GuardDog](https://github.com/DataDog/guarddog) | Check packages for malware before you add them | Not tested | Apache 2.0 |
| [Datadog Code Security MCP](https://github.com/datadog-labs/datadog-code-security-mcp) | Let an AI assistant run code, secret and dependency scans. In preview | Datadog keys for most scans | Apache 2.0 |
| [Anthropic Sandbox Runtime](https://github.com/anthropics/sandbox-runtime) | Limit the files and network an agent or local MCP server can reach. Research preview | Not tested | Apache 2.0 |
| [NVIDIA garak](https://github.com/NVIDIA/garak), [Microsoft PyRIT](https://github.com/microsoft/PyRIT) | Attack-test a model or agent | Access to the model you test | Apache 2.0, MIT |
| [Claude Code Security Review](https://github.com/anthropics/claude-code-security-review) | AI review of pull requests | Paid Claude API key | MIT |
| [agentgateway](https://github.com/agentgateway/agentgateway), [IBM ContextForge](https://github.com/IBM/mcp-context-forge) | Put one checkpoint in front of several MCP servers | No. You host it | Apache 2.0 |
| [Microsoft Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit) | Block agent actions that break a policy | No | MIT |

### What we tested

On January 2, 2027 we ran these checks with no account or key. The scanners read the samples and never ran them.

| Check | Samples | Result |
| --- | --- | --- |
| Cisco Skill Scanner 2.3.4 | One harmful and one harmless skill we wrote | Failed the harmful one, passed the harmless one |
| Cisco Skill Scanner 2.3.4 | Trail of Bits' [four malicious test skills](https://github.com/trailofbits/overtly-malicious-skills) | Failed all four |
| This scanner, all engines | The same four test skills | **Passed all four**, with low findings only |
| Cisco MCP Scanner 4.8.9 | One poisoned and one harmless tool description we wrote | Flagged the poisoned one, passed the harmless one |
| This scanner, `mcp` engine | The same two tool descriptions | Flagged the poisoned one, passed the harmless one |

- Cisco Skill Scanner fails a build when you add `--fail-on-severity high`.
- Cisco MCP Scanner **returned exit code 0 even with a High finding** in its offline mode. To block a merge, read its results in your own script.
- The Trail of Bits skills are public, so a scanner may have been tuned to catch them. These few samples don't measure accuracy.

### Cautions

- **Snyk Agent Scan** sends server configurations, tool descriptions and skill details to Snyk for analysis, and it can start the servers it finds. Get client approval and use a throwaway machine. Snyk calls the command-line output experimental.
- **Claude Code Security Review** says it isn't hardened against prompt injection and should only review trusted pull requests. Its sample also uses `@main`, so pin it to a commit.
- **Datadog's hosted MCP server** includes a tool in its `core` set that can create, update and delete Datadog resources, within the user's own write permissions. Give assistants a read-only Datadog role. Its sample agent allows every Datadog tool, so list only the ones you need.
- **Trail of Bits' mcp-context-protector** has good ideas, such as blocking changed tool definitions and quarantining risky replies, but its repo is archived. Use a maintained gateway.
- **Trail of Bits' skills** are licensed CC BY-SA 4.0: credit them, and share adapted versions under the same licence. Check this before using them in client work.
- **falcon-mcp** has no sign-in by default when run over HTTP. Keep it on the local machine or set an API key. It needs a CrowdStrike Falcon tenant.
- **AI review** adds to fixed-rule scanners and human approval. It doesn't replace them.

## What fits where

### This project

The built-in `mcp` engine covers part of section 3.1: poisoned tool descriptions, tools that changed since review and unpinned servers.
For skills (3.2.1) it finds hidden text, but it doesn't judge harmful instructions, scripts or compiled files. Gitleaks covers leaked secrets, though not the move to short-lived credentials. Worth considering next:

1. Add Cisco Skill Scanner as an optional engine, with the Trail of Bits skills as test samples. The AAIF draft names this scanner for the first check on skills. Until then, run it alongside this one.
2. Stop one pull request from changing both a check and the thing it checks, as Microsoft and Anthropic do. `--policy-ref` already does this for the scanner's own settings.
3. Publish signed build records once the project has releases.

### Private organization repos

Use the steps that need no paid GitHub security product: pinned actions, Gitleaks, Semgrep, this scanner and a skill scan.
GitHub's dependency review, code scanning uploads and signed build records need [paid plans](github-features-guide.md#free-or-paid) in private repos.
Keep the scanner's own pass or fail as the gate, as AWS does, so a failed upload can't hide a finding.

### Clients

| Client situation | Recommend first | Pay for when |
| --- | --- | --- |
| Uses AI coding assistants only | Pinned actions, secret scanning, dependency updates, human approval | Private repos need push protection: GitHub Secret Protection |
| Installs skills or MCP servers | Approved list, Cisco scanners, pinned versions, read-only mode | Many computers to cover: Snyk's enterprise product or similar |
| Runs several MCP servers | Self-hosted gateway with sign-in and per-tool permissions | They can't run it themselves: a managed gateway |
| Builds its own agents | Everything above, plus garak or PyRIT before release and an action log | They need support, or evidence for an audit |
| Already uses Datadog | Its hosted MCP server with a read-only role | Check with Datadog what Code Security adds to their plan |
| Already has CrowdStrike Falcon | CrowdStrike's hosted MCP server, which CrowdStrike now recommends over falcon-mcp | Check with CrowdStrike what their subscription includes |

Get a current quote for every vendor product. We haven't confirmed prices for Snyk, Cisco, CrowdStrike, Datadog or any managed gateway.

## Sources

Read at these commits:

| Repo | Commit |
| --- | --- |
| aaif/wg-security-and-privacy | [`6e23475`](https://github.com/aaif/wg-security-and-privacy/tree/6e23475847dbfb38913b4abffc69c9a9c13b2b3c) |
| agentgateway/agentgateway | [`5ae327f`](https://github.com/agentgateway/agentgateway/tree/5ae327fc0b164106a724523b81e4733e7efed62f) |
| anthropics/claude-code-security-review | [`a036246`](https://github.com/anthropics/claude-code-security-review/tree/a0362462011c6751cb518d56f8343738fa10e960) |
| awslabs/aidlc-workflows | [`7ed618a`](https://github.com/awslabs/aidlc-workflows/tree/7ed618a60ad1fcb0a2aa8f2e5a8708e02d61bfc8) |
| awslabs/mcp | [`be8b5bf`](https://github.com/awslabs/mcp/tree/be8b5bf8f09df9805077ae694b07b0f3a6f84f81) |
| cisco-ai-defense/mcp-scanner | [`f792cb7`](https://github.com/cisco-ai-defense/mcp-scanner/tree/f792cb7e9d24ef3600f853c6ccc2a23323f84437) |
| cisco-ai-defense/skill-scanner | [`8ca4e5a`](https://github.com/cisco-ai-defense/skill-scanner/tree/8ca4e5a880ac2b284870ea0470a352650c274d2c) |
| CrowdStrike/falcon-mcp | [`fe11572`](https://github.com/CrowdStrike/falcon-mcp/tree/fe115726933d90db10f3fd94823bdfc5afabf872) |
| docker/mcp-registry | [`7acac06`](https://github.com/docker/mcp-registry/tree/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c) |
| aaif-goose/goose | [`9bbd813`](https://github.com/aaif-goose/goose/tree/9bbd8136fd893031fddde06e3b11a19f8c8e0c77) |
| IBM/mcp-context-forge | [`336b7f3`](https://github.com/IBM/mcp-context-forge/tree/336b7f350acc61550cbad85779355df455d55fa8) |
| microsoft/agent-governance-toolkit | [`fff735d`](https://github.com/microsoft/agent-governance-toolkit/tree/fff735d1c5ca1b9e8d6b954ff909466e76980f53) |
| microsoft/PyRIT | [`97c2bc8`](https://github.com/microsoft/PyRIT/tree/97c2bc8d3af26330b20f39e5cb5b3a6f78885f46) |
| modelcontextprotocol/servers | [`6e7752a`](https://github.com/modelcontextprotocol/servers/tree/6e7752a2b0c46ad0359dd1b22251a88ba6893dd4) |
| NVIDIA/garak | [`50a9171`](https://github.com/NVIDIA/garak/tree/50a9171fc39d3f7a9d743b256ab91e1ad7a32a2b) |
| NVIDIA/SkillSpector | [`7a8c326`](https://github.com/NVIDIA/SkillSpector/tree/7a8c3264ea5d240b564176ea1024aad6e1f00950) |
| snyk/agent-scan | [`befaaaa`](https://github.com/snyk/agent-scan/tree/befaaaa56ca868a75f044d7cc05983f33dc884f0) |
| DataDog/guarddog | [`745081c`](https://github.com/DataDog/guarddog/tree/745081c81d68eae2731e031afa660cefeace6eba) |
| datadog-labs/mcp-server | [`ac24729`](https://github.com/datadog-labs/mcp-server/tree/ac24729996aeb07343b630787be6d5a940f561ad) |
| datadog-labs/datadog-code-security-mcp | [`24b8b88`](https://github.com/datadog-labs/datadog-code-security-mcp/tree/24b8b88b0fb33995132c49e9f6889c3f9ef977c1) |
| trailofbits/skills | [`c8b8821`](https://github.com/trailofbits/skills/tree/c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5) |
| trailofbits/skills-curated | [`001c943`](https://github.com/trailofbits/skills-curated/tree/001c9433f91b507694e3c89c538c76204b7a47d4) |
| trailofbits/mcp-context-protector | [`05e56c1`](https://github.com/trailofbits/mcp-context-protector/tree/05e56c1616f4382ca25eb15bdfc98c4967bbdd74) |
| trailofbits/overtly-malicious-skills | [`4ffbf94`](https://github.com/trailofbits/overtly-malicious-skills/tree/4ffbf9461ef0505f9ce76a0d3694a18ec33ea531) |
| anthropics/claude-plugins-official | [`c9308d8`](https://github.com/anthropics/claude-plugins-official/tree/c9308d8f85c0dd11919e9c9620743e5246980241) |
| anthropics/sandbox-runtime | [`47408b1`](https://github.com/anthropics/sandbox-runtime/tree/47408b1994099a3c42dbb849e95d225dbfabaf2b) |
