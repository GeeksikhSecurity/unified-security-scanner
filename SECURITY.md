# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 3.x (alpha) | Yes |
| 2.x and earlier | No |

Version 3 is a rewrite that shares no code with earlier versions.

## Reporting a Vulnerability

We take security vulnerabilities seriously. If you discover a security vulnerability in the Unified Security Scanner, please report it privately.

### How to Report

**Please do NOT report security vulnerabilities through public GitHub issues.**

Instead, please send an email to: **security@geeksikh.com**

Include the following information:
- Type of issue (e.g. buffer overflow, SQL injection, cross-site scripting, etc.)
- Full paths of source file(s) related to the manifestation of the issue
- The location of the affected source code (tag/branch/commit or direct URL)
- Any special configuration required to reproduce the issue
- Step-by-step instructions to reproduce the issue
- Proof-of-concept or exploit code (if possible)
- Impact of the issue, including how an attacker might exploit the issue

### Response Timeline

- **Initial Response**: Within 48 hours
- **Status Update**: Within 7 days
- **Fix Timeline**: Critical issues within 30 days, others within 90 days

### Security Updates

Fixes are made on the `main` branch and announced through GitHub Security Advisories.
If you pin the action to a commit SHA, update the pin to get a fix.

## Security Best Practices

When using the Unified Security Scanner:

1. **Pin it**: Use a full commit SHA for the action, and update it regularly
2. **Protect the policy**: On your own CI, pass the base commit as `--policy-ref` (the action does this on pull requests), so a change cannot loosen its own checks
3. **Make it required**: A check that is not required only advises
4. **Treat exit code 2 as a failure**: The scan was incomplete, so it is not a clean result
5. **Protect the reports**: Matched secrets are left out, but reports still show where weaknesses are

## Scope

This security policy applies to:
- The scanner and its rules (`uss/`)
- The GitHub Action (`action.yml`) and the tool installer (`tools/install.sh`)
- Integrations (`integrations/`)
- Documentation and examples

Out of scope:
- Flaws in Gitleaks, Opengrep, OSV-Scanner or zizmor (report these to their maintainers)
- Your own `.uss.toml` settings and accepted risks
