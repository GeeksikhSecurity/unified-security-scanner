# Requirements: GitHub Actions hardening

## Introduction

Adapts Jesse Houwing's
[Keep the creepy crawlies out of your workflows: securing GitHub Actions in 2026](https://jessehouwing.net/secure-github-actions-keep-the-creepy-crawlies-out-of-you-workflows/)
(16 October 2026) to this scanner, its own workflows and the workflow library.

Scanner v3 already covers much of the advice, mostly through zizmor. This spec adds only what is missing.
The full comparison is in [design.md](design.md).

**Out of scope:** changing GitHub settings, reading settings through the GitHub API, and copying a rule that zizmor already has.

## Requirements

### Requirement 1: Find what v3 misses in workflow files

**User story:** As a maintainer, I want gaps in my workflows reported, so that known attack paths are closed before someone uses them.

1. WHEN a workflow started by `pull_request_target`, `issue_comment` or `workflow_run` fetches pull request code with `git` or `gh` in a `run` step THE SYSTEM SHALL report `process-untrusted-fetch` at high severity.
2. WHEN a stored secret other than `GITHUB_TOKEN` is passed to an input or variable that holds a GitHub token THE SYSTEM SHALL report `process-stored-token` at medium severity and suggest `GITHUB_TOKEN` first, then a GitHub App token limited by repository and permission.
3. WHEN a job publishes or deploys and names no environment THE SYSTEM SHALL report `process-release-no-environment` at low severity.
4. WHEN a repository uses outside actions and has no `.github/workflows/actions.lock` THE SYSTEM SHALL report `process-no-action-lock` once, at low severity.
5. THE SYSTEM SHALL put these rules in the `process` engine, each with a planted sample.
6. IF zizmor reports the same flaw on the same step THEN THE SYSTEM SHALL keep one finding.
7. THE SYSTEM SHALL NOT treat an action as safe because a lock file exists, until the scanner can read that file and match its entries.

### Requirement 2: Check newer sign-in rules correctly

**User story:** As a cloud owner, I want trust policies judged by current GitHub sign-in rules, so that a safer policy is not reported as a flaw.

1. WHEN a trust policy's subject names a repository without owner and repository ids THE SYSTEM SHALL report `trust-name-only-subject` at low severity, because a reused name could match it.
2. WHEN a trust policy limits access by a `repo_property_` claim and has no subject check THE SYSTEM SHALL report `trust-property-only` at medium severity, and SHALL NOT report `trust-no-subject`.
3. THE SYSTEM SHALL accept both the older and the id-based subject format as naming one repository.

### Requirement 3: Ask about settings that files cannot show

**User story:** As a CTO, I want a short list of GitHub settings to confirm, so that a clean file scan does not hide a weak setting.

1. WHEN the `baseline` profile is written THE SYSTEM SHALL list the settings in design.md that apply to the repository, each marked `confirmed`, `not confirmed` or `does not apply`.
2. THE SYSTEM SHALL mark a setting `confirmed` only when the process file gives a role and a date, and SHALL NOT mark it `proven`.
3. IF a confirmation is more than 90 days old THEN THE SYSTEM SHALL mark the setting `not confirmed`.
4. WHERE a setting depends on a paid plan, an organization or public visibility THE SYSTEM SHALL say so beside it.
5. THE SYSTEM SHALL say when an unconfirmed setting means that a check may not block a merge.

### Requirement 4: Apply the advice to this repo's own workflows

**User story:** As the owner of a public security tool, I want its workflows to follow the advice it gives, so that people can trust it.

Here "the system" means this repository's workflow files.

1. WHEN v3 is on `main` THE SYSTEM SHALL start each workflow with `permissions: {}` and grant access per job.
2. THE SYSTEM SHALL set `cache-mode: none` in each workflow, because none of them uses a cache.
3. THE SYSTEM SHALL refer to its own action with `$/` in place of `./`.
4. THE SYSTEM SHALL keep full commit SHA pins, and add a lock file once Dependabot updates it.
5. WHEN a pull request changes a dependency or an action THE SYSTEM SHALL run a dependency review.
6. WHERE a release workflow is added THE SYSTEM SHALL use trusted publishing, a protected environment, no cache and a scan of the tagged commit.
7. IF a newer workflow key causes GitHub or a pinned scanner to reject a file THEN THE SYSTEM SHALL leave that key out and record why.

### Requirement 5: Introduce controls without breaking work

**User story:** As a client, I want new controls tried before they block, so that hardening does not stop a release.

1. WHERE a control has a log or evaluate mode THE SYSTEM SHALL order the TO-BE steps as: turn on that mode, review results, fix, then enforce.
2. THE SYSTEM SHALL give each control an owner, an undo step and a date to decide on enforcement.
3. THE SYSTEM SHALL mark controls that GitHub calls a preview, and SHALL NOT make them a condition of a finished baseline.
4. WHEN a TO-BE switches sign-in subjects to the id-based format THE SYSTEM SHALL update the cloud trust policy in the same change.

### Requirement 6: Respond to a compromised action

**User story:** As a repo owner, I want a ready process for a compromised action, so that I can act within hours.

1. THE SYSTEM SHALL ship a `repo-incident` library process with these steps: find affected workflows and runs, block the action, stop runs, revoke exposed credentials, check logs and artifacts, restore from a known-good commit, and record what happened.
2. THE SYSTEM SHALL treat every secret that an affected job could read as exposed, even when logs show it masked.
3. THE SYSTEM SHALL include a check for new workflows, runners, tags and releases made during the incident.
4. WHEN credentials are revoked THE SYSTEM SHALL require a recorded test that each old one fails.
5. THE SYSTEM SHALL ask whether logs are saved before or after revocation, as security-workflow-library requirement 3.6 does.
