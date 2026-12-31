# Tasks: tiered scan reports

- [ ] 1. `self-check` (needs process-map-engine task 5)
  - [ ] 1.1 Add profile selection, input checks and the report header
  - [ ] 1.2 Add the ordered next action and grouping
  - [ ] 1.3 Write the executive and technical reports from one data object
  - [ ] 1.4 Test that every profile shows every serious finding
  - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 2.1, 2.2, 2.3, 2.4, 3.1, 3.2, 3.3, 3.4, 3.5, 8.1, 8.2, 8.3, 8.4_
- [ ] 2. `fix`
  - [ ] 2.1 Add the record file, with secret rejection
  - [ ] 2.2 Compare before and after; tell closed from accepted, moved, deleted and not proven
  - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6_
- [ ] 3. `baseline` (needs security-workflow-library task 4)
  - [ ] 3.1 Add control coverage, check owners and the finish test
  - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5_
- [ ] 4. `watch` (needs the MCP lock fix in #7)
  - [ ] 4.1 Add drift for findings, check states, steps and expiring risks
  - [ ] 4.2 Add decisions and the decision count
  - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8, 7.9, 7.10_
- [ ] 5. `read`
  - [ ] 5.1 Add the question file and the four answer states
  - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5_

**Done when** `self-check` and `fix` have each been used on two of the maintainer's own repos.
Build `watch` only after a 30-day trial shows that most alerts lead to a decision.
