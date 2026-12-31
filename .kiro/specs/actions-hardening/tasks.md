# Tasks: GitHub Actions hardening

- [ ] 1. This repo's workflows (needs only v3 on `main`)
  - [ ] 1.1 Per-job permissions, `cache-mode: none` and `$/`, with a passing run on GitHub
  - [ ] 1.2 Add dependency review for pull requests, pinned to a SHA
  - [ ] 1.3 Owner makes the scan job a required check and confirms the other settings
  - _Requirements: 4.1, 4.2, 4.3, 4.5, 4.7_
- [ ] 2. Sign-in rules in the `trust` engine (needs only v3)
  - _Requirements: 2.1, 2.2, 2.3_
- [ ] 3. New rules (needs process-map-engine task 3)
  - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7_
- [ ] 4. Settings, rollout order and incident process (needs security-workflow-library task 1)
  - [ ] 4.1 Add the settings list to the process file and the `baseline` profile
  - [ ] 4.2 Add log-then-enforce steps to the pattern table
  - [ ] 4.3 Write `repo-incident` and walk it through once as an exercise
  - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 5.1, 5.2, 5.3, 5.4, 6.1, 6.2, 6.3, 6.4, 6.5_
- [ ] 5. Lock file and release workflow
  - [ ] 5.1 Confirm the lock file format and Dependabot support, then read and match entries
  - [ ] 5.2 Add the release workflow when the first v3 release is planned
  - _Requirements: 4.4, 4.6_

**Done when** this repo passes its own new rules and the owner has confirmed every setting that applies.
