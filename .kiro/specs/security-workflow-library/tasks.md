# Tasks: security workflow library

Start after process-map-engine task 5. Drawing (its task 6) can follow.

- [ ] 1. Process file
  - [ ] 1.1 Parse and validate the TOML; reject anything unclear, as `policy.py` does
  - [ ] 1.2 Join stated steps to derived jobs and report broken links
  - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7_
- [ ] 2. Own-repo processes
  - [ ] 2.1 Write `repo-change`, `repo-schedule` and `repo-release`; add `--library`
  - [ ] 2.2 Add path tests for `INCOMPLETE`, expired risks and possible secrets
  - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6_
- [ ] 3. Try it on this repo
  - [ ] 3.1 Add `.uss-process.toml` for this repo and have the owner confirm each step
  - [ ] 3.2 Walk three real pull requests through the map and record what was wrong
  - _Requirements: 4.4, 4.5_
- [ ] 4. Compare and backlog
  - [ ] 4.1 Add the pattern table and `--compare`
  - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 5.7_
- [ ] 5. Privacy
  - [ ] 5.1 Add `--redact`, the Git warning and the list of files written
  - _Requirements: 6.1, 6.2, 6.3, 6.4_
- [ ] 6. Client processes
  - [ ] 6.1 Write the three processes, with path tests for approval, stop, undo and proof
  - [ ] 6.2 Add `--init` with open questions
  - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 3.9, 4.1, 4.2_
- [ ] 7. Interview part of the agent skill (optional)
  - [ ] 7.1 Add it to the skill from process-map-engine task 6, and scan it with `uss scan --only mcp`
  - _Requirements: 4.3_

**Done when** this repo's own process is confirmed by its owner and one client process has been
walked through end to end with invented data.

Task 5 comes before task 6 on purpose: no client map before the privacy controls work.
