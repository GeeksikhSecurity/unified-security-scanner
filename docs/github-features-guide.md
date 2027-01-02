# GitHub security features: what to use, free and paid

A guide for this project, for private organization repos, and for advising clients.
It draws on GitHub's own repos, mainly
[`github/github-mcp-server`](https://github.com/github/github-mcp-server).

Checked on January 2, 2027. Prices are US list prices and change, so check the
[sources](#sources) before quoting them.

## Short answer

- **Public repos:** most of GitHub's security features are free. Turn them on.
- **Private repos:** use the GitHub Team plan, Dependabot, rulesets and this scanner.
- **Before buying more:** run GitHub's two free risk assessments. Pay only if the results justify it.

## Free or paid

| Feature | Public repo | Private repo |
| --- | --- | --- |
| Dependabot alerts, security updates and version updates | Free | Free |
| Rulesets and protected branches | Free | Team plan |
| Secret scanning and push protection | Free | Team plan + Secret Protection |
| Custom secret patterns | Not included | Team plan + Secret Protection |
| CodeQL code scanning and SARIF upload | Free | Team plan + Code Security |
| Dependency review on pull requests | Free | Team plan + Code Security |
| Signed build records (artifact attestations) | Free | Enterprise Cloud |
| Required reviewers before a deployment | Free | Enterprise |
| Secret and code risk assessments | Not the target | Free with the Team plan |
| Actions on standard GitHub runners | Free | Monthly allowance, then metered |

The two paid products cover organization-owned repos. They can't be bought for private repos on a personal account.
For rulesets on a personal account's private repos, GitHub Pro is enough.

### Prices

| Product | Price per month |
| --- | --- |
| Free | $0 |
| Team | $4 per user |
| Enterprise | $21 per user |
| Secret Protection | $19 per active committer |
| Code Security | $30 per active committer |
| Copilot Business | $19 per seat |
| Copilot Enterprise | $39 per seat |
| Actions allowance for private repos | $12 (Free), $18 (Team) or $300 (Enterprise Cloud) of usage included |
| Actions after that, Linux 2-core | $0.006 per minute |

An active committer is anyone with a commit pushed in the last 90 days to a repo where
the product is on. Each person counts once, however many repos they work in.

**Example:** five people on Team, all committing to private repos.

| Setup | Per month |
| --- | --- |
| Team | $20 |
| Team + Secret Protection | $115 |
| Team + Secret Protection + Code Security | $265 |

**Costs that are easy to miss**

- Organization defaults can turn paid products on for new or transferred private repos. Check the default security configuration first.
- After you turn a product off, billing runs to the end of the monthly cycle.
- Some AI features, such as AI Scan and agentic autofix, use metered AI credits on top, even in public repos. Set a budget that stops usage first.

## GitHub's MCP server

It lets an AI assistant work with GitHub: repos, issues, pull requests, Actions runs and
security alerts. The code is MIT licensed. Run it yourself, or use the copy GitHub hosts
at `https://api.githubcopilot.com/mcp/`. Copilot tools need a Copilot plan, and reading
alerts in a private repo needs the paid product that creates them.

| Control | What it does |
| --- | --- |
| Read-only mode | Removes every tool that can change something |
| Toolsets | Loads only the groups you name, such as `repos` or `dependabot` |
| Lockdown mode | Hides public content written by people without push access, to reduce prompt injection |
| Fine-grained token | Limits which repos and permissions the assistant has |

We started version 2.4.2 and counted the tools it offered:

| Settings | Tools | Can make changes |
| --- | --- | --- |
| Default | 48 | 20 |
| Default, read-only | 28 | 0 |
| All toolsets | 97 | 38 |
| All toolsets, read-only | 59 | 0 |

**Start with this.** It reads code, pull requests, Actions runs and alerts, and can't change anything:

```bash
docker run -i --rm \
  -e GITHUB_PERSONAL_ACCESS_TOKEN \
  -e GITHUB_READ_ONLY=1 \
  -e GITHUB_LOCKDOWN_MODE=1 \
  -e GITHUB_TOOLSETS=context,repos,pull_requests,actions,code_security,dependabot,secret_protection \
  ghcr.io/github/github-mcp-server:v2.4.2@sha256:ee8e77d5aef64020a222d95900fc91064259dfd683b71db315c79a618d8eec97
```

For the hosted copy, send `X-MCP-Readonly: true`, `X-MCP-Lockdown: true` and `X-MCP-Toolsets`.

**Limits to tell clients about**

- Lockdown mode is a best-effort filter, not a security boundary. The token's permissions are the real limit.
- GitHub has no single switch that blocks its MCP server for everyone.
- Audit logs show MCP traffic as ordinary API calls, without naming the tool used.

## Workflows worth copying

These are the workflows in `github/github-mcp-server`, read at commit `abadc77`.

| Workflow | What it does | Use it? |
| --- | --- | --- |
| `mcp-diff.yml` | Starts the old and new server, compares their tools, and fails if either HTTP server didn't start | **Yes**, for any MCP server. `uss lock` compares source code; this compares the running server |
| `code-scanning.yml` | Runs CodeQL on the code and on the workflows | **Yes**, free for public repos. This project already does |
| `dependabot.yml` (settings) | Weekly updates, small ones grouped, 7-day wait for new action versions | **Yes** |
| `goreleaser.yml` | Builds a release and signs a record of how it was built | **Yes**, for public releases |
| `docker-publish.yml` | Builds a container image and sets up signing with cosign | If you ship containers |
| `registry-releaser.yml` | Publishes to the MCP Registry with a short-lived identity, not a stored key | If you publish an MCP server |
| `docs-check.yml` | Fails when generated docs are out of date | If you generate docs |
| `go.yml`, `lint.yml` | Build, test and lint with read-only access | The pattern, not the Go steps |
| `license-check.yml` | Updates licence files on the pull request | **Not as written.** It runs pull request code in a job that asks for write access |
| `issue-triage`, `pr-triage`, `pr-triage-dispatch.yml` | An AI agent sorts issues and pull requests | **Later.** See below |
| `close-inactive-issues.yml` | Closes old issues | Only for busy projects |

What they do well: every outside action is pinned to a full commit ID, and the
workflows state the access they need. Build, test and lint are read-only.

### Other official building blocks

| Repo | Use | Cost in private repos |
| --- | --- | --- |
| [`actions/dependency-review-action`](https://github.com/actions/dependency-review-action) | Blocks a pull request that adds a vulnerable package or an unwanted licence | Code Security |
| [`github/codeql-action`](https://github.com/github/codeql-action) | Code scanning, and uploading other tools' results | Code Security |
| [`actions/attest`](https://github.com/actions/attest) | Signs a record of where a build came from | Enterprise Cloud |
| [`actions/starter-workflows`](https://github.com/actions/starter-workflows) | Templates. Pin the actions before using one | Depends on the tool |
| [`github/gh-aw`](https://github.com/github/gh-aw) | AI agents inside Actions | Actions usage and AI usage |

**On AI agents in workflows:** GitHub says to use `gh-aw` with caution and at your own
risk. Versions 0.83.3 up to, but not including, 0.85.4 were retired after a
[security flaw](https://github.com/github/gh-aw/security/advisories/GHSA-8h78-hpm7-29gg).
If you try it, copy two ideas from GitHub's triage workflows: let ordinary code read the
untrusted text, and cap the number of runs each day.

## What fits where

### This project (public)

It already has CodeQL, OpenSSF Scorecard, pinned actions, weekly Dependabot updates and a protected `main`.

1. **Next: group the CodeQL updates.** The workflows use two versions of `codeql-action`. A Dependabot group would keep them in step.
2. **With the first 3.0 release: add a signed build record.** It is free here.
3. **Consider: a check of the running MCP server.** The `mcp` engine reads Python source and doesn't check TypeScript tool code, so a comparison like `mcp-diff.yml` would cover more.

Dependency review adds little here. The scanner has no Python dependencies, and `osv` already checks packages.

### Private organization repos

1. Use the Team plan and a ruleset on `main`: pull request required, no force pushes, no deletion.
2. Turn on Dependabot alerts and security updates.
3. Run this scanner as a required check. It doesn't need Code Security, because its results go in the job summary and a file. Leave out the SARIF upload step.
4. Scan the full Git history for secrets as well. This scanner reads current files only.
5. Run both free risk assessments. They can be repeated every 90 days.

**The gap that remains:** without Secret Protection, GitHub doesn't block a secret as it is
pushed to a private repo. A required check stops the merge, but the secret still has to be replaced.
A local commit hook helps, though people can skip it.

## What to recommend to clients

| Client | Recommend | Why |
| --- | --- | --- |
| Open-source project | Free plan, every free feature on | Nearly everything is already free |
| Small team, private code | Team, Dependabot, rulesets, this scanner | Covers the basics for $4 a user |
| Team that has leaked a secret, or handles customer keys | Add Secret Protection | The only option here where GitHub blocks the secret before it lands |
| Team building its own software in private | Add Code Security, if the free assessment finds real flaws | CodeQL looks deeper than this scanner's small rule set |
| Company that needs single sign-on, audit log streaming or deployment approvals | Enterprise | Team doesn't include them |
| Any client connecting AI to GitHub | Read-only MCP setup and fine-grained tokens | Limits what a mistake or an injected instruction can do |

**Show evidence first**

1. An organization owner runs the free secret and code risk assessments. The code one covers up to 20 repos.
2. Compare the findings with what the free tools already catch.
3. Price only the people who commit to the repos that need it.
4. Try it on a few repos before turning it on everywhere.

Don't promise that any of these tools finds every flaw. The recommendations above are
this project's judgment, not GitHub's.

## Sources

- [GitHub plans and prices](https://github.com/pricing)
- [Secret Protection and Code Security prices](https://github.com/security/plans)
- [What each security product includes](https://docs.github.com/en/get-started/learning-about-github/about-github-advanced-security)
- [How active committers are counted](https://docs.github.com/en/billing/concepts/product-billing/github-advanced-security)
- [Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
- [Copilot plans](https://docs.github.com/en/copilot/get-started/plans)
- [Code risk assessment](https://docs.github.com/en/code-security/concepts/code-scanning/risk-assessment)
- [MCP server policies and limits](https://github.com/github/github-mcp-server/blob/main/docs/policies-and-governance.md)
- [MCP server settings](https://github.com/github/github-mcp-server/blob/main/docs/server-configuration.md)
