# Unified Security Scanner

Runs security checks on a repository and **proves that they ran**.

A security check can look green because it found nothing, or because it never
worked. This scanner tells the two apart. Every check must find a planted
problem first. If a check is missing, crashes or misses its sample, the result
is `INCOMPLETE`, never a pass.

> Status: 3.0 alpha. It is a rewrite and shares no code with 2.x.

## What it checks

| Engine | Finds | Uses |
| --- | --- | --- |
| `secrets` | Current key formats, fast enough for a commit hook | Built in |
| `pipeline` | CI checks that cannot fail, fake scan results, unpinned downloads, workflows with write access to everything | Built in |
| `trust` | AWS trust policies (JSON) that let any GitHub repository sign in | Built in |
| `mcp` | Poisoned tool descriptions, changed tools, unsafe tool code, unpinned MCP servers, hidden text in skills | Built in |
| `repo` | Missing lockfile, licence or `AGENTS.md` | Built in |
| `gitleaks` | A wider set of secrets | [Gitleaks](https://github.com/gitleaks/gitleaks) |
| `code` | Shell, `eval`, SQL and similar flaws in Python and JavaScript | [Opengrep](https://github.com/opengrep/opengrep) with the rules in `uss/rules` |
| `osv` | Known-vulnerable and malicious packages | [OSV-Scanner](https://github.com/google/osv-scanner) and osv.dev |
| `zizmor` | GitHub Actions weaknesses | [zizmor](https://github.com/zizmorcore/zizmor) |

## Use it in GitHub Actions

Pin the action to a full commit SHA.

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  security:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@<commit-sha>
        with:
          persist-credentials: false
          fetch-depth: 0 # the base commit holds the policy
      - uses: GeeksikhSecurity/unified-security-scanner@<commit-sha>
```

On a pull request the policy and the MCP lock are read from the base commit, so the
change cannot loosen the gate that judges it. For other events, set `policy-ref` to choose the commit. Make the job a required check, or it only advises.

## Use it on your machine

You need Python 3.11 or later. The scanner has no Python dependencies.

```bash
git clone https://github.com/GeeksikhSecurity/unified-security-scanner
cd unified-security-scanner
tools/install.sh ~/.local/share/uss-tools   # Linux x86-64 only; elsewhere, install the four tools yourself
export PATH="$HOME/.local/share/uss-tools:$PATH"
pipx install .
uss selftest
uss scan /path/to/repo
```

| Command | Purpose |
| --- | --- |
| `uss scan [path]` | Run every check. Add `--json` or `--sarif` to save the results |
| `uss scan --staged --only secrets` | Check staged content, for a commit hook |
| `uss selftest` | Confirm that every engine finds its planted sample |
| `uss lock` | Record the MCP tool definitions you have reviewed |
| `uss summary *.json` | One table across many repos |

Exit codes: `0` pass, `1` findings, `2` incomplete or bad policy.

## Accept a risk

Create `.uss.toml`. Each entry needs a reason, an owner and an expiry within 180
days. After that date the finding blocks again.

```toml
fail_on = "high"

[[accept]]
rule = "zizmor-unpinned-uses"
path = ".github/workflows/legacy.yml"
reason = "Workflow is being removed"
owner = "maintainer-name"
expires = 2027-03-01
```

Accepted findings stay in the JSON report. `optional_engines = ["osv"]` lets a
check be missing without blocking, and the report still says it did not run.

A new or changed MCP tool blocks a pull request once the base branch has a lock.
To approve it, first merge an entry for `mcp-tool-changed` or `mcp-tool-unreviewed`
with the tool's file as the path. Then merge the tool with its updated lock.

A file that cannot be read in full gives `INCOMPLETE`. Fix it, or accept `code-unread`
(syntax not understood), `trust-unread` (invalid JSON), `pipeline-unread` (workflow jobs written in braces) or `file-unread` (text over 20 MB) for that path.

## Fit with an AI development lifecycle

- **AI-DLC:** `integrations/aidlc` holds a blocking check for the approval gate in
  [AI-DLC](https://github.com/awslabs/aidlc-workflows). It has been tested on its
  own, but not yet inside a full AI-DLC workflow.
- **Evidence:** the JSON report records the commit, each check's version and
  status, findings and accepted risks. Findings carry OpenSSF Baseline, NCSC and
  AAIF references. Those mappings are ours and are not a certification.

## Choosing GitHub features

[GitHub security features: what to use, free and paid](docs/github-features-guide.md)
covers GitHub's own tools, its MCP server and what to recommend to clients.

[Securing AI-assisted development: what large vendors do](docs/ai-sdlc-reference-repos.md)
compares vendors' public workflows and tools, matched to the Agentic AI Foundation's draft guidance.

## Limits

- It never runs code from the scanned repo, so it cannot confirm that a flaw is exploitable.
- It scans current files, not git history.
- It checks agent skills for hidden text, not for harmful instructions or scripts. Run a
  [dedicated skill scanner](docs/ai-sdlc-reference-repos.md#what-we-tested) as well.
- It needs Git 2.31 or later. Git filters are switched off, so a file that uses one, such as Git LFS,
  may be reported as an uncommitted change.
- `mcp` follows a tool's arguments through simple assignments inside one Python
  function. It misses flaws that cross functions, allows a tool that runs the SQL it is given, and does not check TypeScript tool code.
  A path check counts when it comes before the file is used and decides something. Whether it covers every route is not proved.
- `code` has a small rule set. Keep CodeQL on for public repos.
- Text rules for poisoned descriptions catch known wording, not every attack.
- Parameter descriptions held in a separate Python class are not checked for poisoned text.
- Binary files over 20 MB are skipped and listed in the report.
- `osv` runs on every repo and needs a connection to osv.dev. It sends package names
  and versions there.
- For cloud templates, containers or more languages, use AWS's
  [Automated Security Helper](https://github.com/awslabs/automated-security-helper).

## Licence

MIT
