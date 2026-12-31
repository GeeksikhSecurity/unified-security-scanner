# Requirements: upstream references

## Introduction

Public work from OWASP, NIST and the Agentic AI Foundation (AAIF) can make the scanner's results easier to check
and compare. This spec says how the scanner may use it: which source, which version, under which license, and what a
reference may claim.

**Out of scope:** certification, compliance claims, copying standards into this repo, and downloads during a scan.

## Requirements

### Requirement 1: Pin every source

**User story:** As a maintainer, I want each outside source recorded with its version and license, so that a reference still means the same thing next year.

1. THE SYSTEM SHALL keep one source file with the name, owner, repo, full commit, version, status, license, date checked and permitted use of each source.
2. THE SYSTEM SHALL use exactly one permitted use for each source: `reference` (ids and links), `tool` (run in tests) or `data` (values used in code).
3. IF a source has no license, or its own files disagree about the license, THEN THE SYSTEM SHALL allow only `reference`.
4. THE SYSTEM SHALL keep text from share-alike sources out of this repo, and SHALL write rule messages in its own words.
5. THE SYSTEM SHALL mark a draft source as "draft" in every place that shows its references.
6. THE SYSTEM SHALL NOT download a source during a scan.

### Requirement 2: Map rules to references

**User story:** As a consultant, I want each finding linked to a known standard, so that a client can check it with someone else.

1. THE SYSTEM SHALL map rule names, not only rule groups, to references, and SHALL store the source version with each id.
2. THE SYSTEM SHALL show for each reference one relation: `tests part of`, `relates to` or `question to check`.
3. WHEN a mapping is added or changed THE SYSTEM SHALL require a reviewer's role, date and reason.
4. IF an id does not exist in the pinned version THEN THE SYSTEM SHALL fail its own build.
5. THE SYSTEM SHALL say that the mappings belong to this project and are not a certification, approval or endorsement by any body named.
6. THE SYSTEM SHALL list for each source the ids that no rule touches when a coverage list is asked for, and SHALL NOT show a percentage.

### Requirement 3: Follow upstream changes

**User story:** As a maintainer, I want to hear when a source changes, so that references do not rot.

1. WHEN the monthly source check runs outside a scan THE SYSTEM SHALL list sources with a newer version and mapped ids that were changed or removed.
2. THE SYSTEM SHALL NOT change a mapping by itself.
3. WHEN a source has not been checked for 180 days THE SYSTEM SHALL show its references as "not checked since" with the date.

### Requirement 4: Share evidence in a standard format

**User story:** As a client with an audit team, I want scan evidence in a format their tools read, so that nobody retypes it.

1. WHERE `--oscal FILE` is used THE SYSTEM SHALL write scan evidence as OSCAL assessment results, with the same verdict, counts, commit and date as the JSON evidence.
2. THE SYSTEM SHALL write a check that did not run as "not assessed", and SHALL NOT write it as satisfied.
3. THE SYSTEM SHALL test the output against the published OSCAL schema for a pinned version.
4. THE SYSTEM SHALL build this only after a named user asks for it.

### Requirement 5: Review public projects responsibly

**User story:** As a contributor to open source, I want a fixed way to review projects I do not own, so that the review helps and does not harm.

1. THE SYSTEM SHALL ship a library process named `public-repo-review`, with these steps in order: pin the commit, find the private reporting route, read, check known reports, reproduce locally, report privately, and close.
2. THE SYSTEM SHALL limit that process to public source and local copies, and SHALL route any test of a live system to a written approval step.
3. IF a project has no private reporting route THEN THE SYSTEM SHALL route to "Contact the maintainers privately" before anything is published.
4. WHILE a finding is not fixed or released from embargo THE SYSTEM SHALL label every output that holds it "Private", and leave it out of shared summaries.
5. THE SYSTEM SHALL record checks that found nothing, with the engines, languages and files not covered.
6. IF an engine failed or read a file only in part THEN THE SYSTEM SHALL NOT describe the review as clean.
