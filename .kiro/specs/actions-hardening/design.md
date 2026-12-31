# Design: GitHub Actions hardening

## What v3 already covers

"Tested" means a planted workflow or policy was scanned with v3 (`4099dbe`, zizmor 1.33.1) on 2026-12-31.
The dates and preview states of GitHub features come from the article. Check GitHub's documentation before building on them.

| Advice | v3 today | Plan |
| --- | --- | --- |
| Avoid `pull_request_target` and similar triggers | Tested: `zizmor-dangerous-triggers` | None |
| Do not check out fork code with secrets | Tested: `zizmor-unsafe-checkout`, for `actions/checkout` only | Requirement 1.1 for `git` and `gh` |
| No untrusted text in scripts | Self-test: `zizmor-template-injection` | None |
| Pin actions to a full SHA | Self-test: `zizmor-unpinned-uses` | None |
| Lock transitive actions | Not covered | Requirement 1.4 |
| Refer to your own actions with `$/` | Tested: `zizmor-self-repository` | Fix ours, 4.3 |
| Limit token permissions | `zizmor-excessive-permissions`, `pipeline-write-all` | Tighten ours, 4.1 |
| Do not keep the token after checkout | `zizmor-artipacked` | None |
| No cache in release jobs | Tested: `zizmor-cache-poisoning` | `cache-mode` in ours, 4.2 |
| Dependabot cooldown | Tested: `zizmor-dependabot-cooldown` | None. Ours is already 7 days |
| Trusted publishing, not stored tokens | Tested: `zizmor-use-trusted-publishing` | None |
| Limit GitHub App tokens | Tested: `zizmor-github-app` | None |
| Replace personal access tokens | Tested: not reported | Requirement 1.2 |
| Do not expose all secrets | Tested: `zizmor-overprovisioned-secrets` | None |
| Use protected environments for releases | Not reported in the test | Requirement 1.3 |
| Id-based sign-in subjects | Tested: accepted, but the older format is not questioned | Requirement 2.1 |
| Trust by custom property | Tested: reported as `trust-no-subject`, critical | Requirement 2.2 |
| Scan workflows with CodeQL or zizmor | Both run on v3 | Confirm that they block, 3.5 |
| Review dependencies in pull requests | Not present | Requirement 4.5 |
| Limit outbound network access | Not covered; the native firewall is a preview | Offer, 5.3 |
| Organization and repository settings | Not visible in files | Requirement 3 |
| Bulk revocation and blocking an action | Not covered | Requirement 6 |

## Settings to confirm

| Setting | Wanted | Applies to |
| --- | --- | --- |
| Default token permission | Read only | All; older repos may still allow writes |
| Actions may approve pull requests | Off | All |
| Approval for outside contributors' runs | All of them | Public repos |
| Required checks before merging | The scan job is required | All; see below |
| Code scanning results required | On for high and critical | Repos with code scanning |
| Who and what may start a workflow | Maintainers only for deployment | Where rulesets are available |
| Full SHA pins required, lock file required | On, after evaluate mode | Where the policy is available |
| Immutable releases | On | Repos that publish releases or actions |
| Release environment | Reviewer and allowed branches or tags | Repos that release |
| Id-based sign-in subjects | On, with trust policies updated together | Repos that sign in to a cloud |
| Who may manage Actions secrets | Only those who need to | Organizations with custom roles |

**This repo today:** GitHub's branch data for `main` lists no required status checks, and no ruleset was returned.
Until the scan job is required, a failed scan can be merged. Requiring it is a manual settings change by the owner.

## This repo's workflows

Target: the v3 files, not the 2.x files on `main`, which v3 deletes.

```yaml
permissions: {}
cache-mode: none
jobs:
  self-scan:
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: $/
```

Both newer keys were added to a copy of v3's `ci.yml`. zizmor and the `pipeline` engine accepted them, and the
remaining low finding cleared. They have **not** been run on GitHub. The pull request must show a passing run.

`$/` also matters for the self-scan: it runs the action from the commit under test, not whatever is on the runner's disk.

## Lock files

Generate with GitHub's `gh-actions-lock`. The format was not available to test, so version 1 checks only whether the file
exists. SHA pins stay, which means `zizmor-unpinned-uses` still reports repos that use a lock file with readable versions.
That is a known false alarm. Accept it with an owner and expiry until task 5 is done.

SHA pins have a cost the article points out: Dependabot does not raise security alerts for them. Weekly Dependabot updates
partly cover this. The dependency review in 4.5 helps only if it can see the version.

## Order of attack paths in the map

The map from process-map-engine can show the chain, not only single flaws. When an outsider can start a workflow, mark
the start event "anyone can start this", and mark each later step that holds a secret, writes a cache or can publish.
A path from the first mark to the last is what the article's incidents have in common.

## Tests

- Each new rule: a planted sample, a safe version and a version that zizmor already reports.
- `gh pr checkout` in a plain `pull_request` workflow is not reported.
- A property-only trust policy is medium, not critical.
- A setting confirmed 91 days ago is shown as not confirmed.
- No path in `repo-incident` reaches "Closed" without the revocation test.
