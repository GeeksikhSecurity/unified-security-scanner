# Changelog

All notable changes to the Unified Security Scanner will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] - 3.0.0 alpha

A rewrite in Python. It shares no code with earlier versions, so there is no upgrade path:
remove the old setup and follow the [README](README.md).

### Added
- Every engine must find a planted problem before its result counts. A missing, crashed or blind
  required check gives `INCOMPLETE` (exit code 2), never a pass.
- Built-in checks for secrets, CI steps that cannot fail, AWS trust policies, MCP tools and skills, and basic repo files.
- Gitleaks, Opengrep, OSV-Scanner and zizmor, pinned by version and SHA-256.
- A GitHub Action, a commit hook, SARIF and JSON reports, a multi-repo summary and an AI-DLC gate check.
- Accepted risks in `.uss.toml`, each with a reason, an owner and an expiry.
- A lock file for reviewed MCP tools.

### Changed
- The command is now `uss`, and it needs Python 3.11 and Git 2.31 or later.
- `.uss.toml` replaces `.securityrc.json`.

### Removed
- All earlier TypeScript code, rules and documentation, and the npm package files.
- Technical debt tracking and false-positive scoring.

### Security
- Pull requests are judged by the policy and MCP lock on their base commit, so they cannot approve their own changes.
- A file that cannot be read in full makes the scan incomplete, unless that file is an accepted risk.
- A scanned folder's own Git settings cannot run programs.

## 2.0.0

Changes in this version were not recorded here.

## [1.0.0] - 2024-10-06

### Added
- **Multi-Tool Orchestration**: Seamless integration of TruffleHog, Semgrep, and custom scanners
- **False Positive Reduction**: ML-powered and rule-based filtering achieving <5% FP rate
- **React/npm Specialization**: Custom rules for React hooks, Context API, and npm package security
- **Malicious Package Detection**: Identifies typosquatting, dependency confusion, and malicious scripts
- **Technical Debt Tracking**: Reports outdated packages, EOL dependencies, and upgrade paths
- **Multiple Output Formats**: SARIF (GitHub Security), JSON, HTML, and terminal output
- **CI/CD Integration**: Native GitHub Actions support, works with all major CI/CD platforms

### Security
- **Shell Injection Prevention**: Fixed critical vulnerabilities in npm command execution
- **Input Validation**: Added path sanitization to prevent command injection attacks
- **Dependency Scanning**: Self-scanning capabilities with automated vulnerability detection

### Performance
- **Parallel Execution**: Multi-worker scanning with configurable concurrency
- **Incremental Scanning**: Git diff-based scanning for CI/CD optimization
- **Caching**: Result caching for unchanged files to improve scan times

### Documentation
- Comprehensive README with installation and usage examples
- Security policy and vulnerability reporting guidelines
- Contributing guidelines for developers
- Code of conduct for community participation
