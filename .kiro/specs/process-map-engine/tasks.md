# Tasks: process map engine

Start after v3 is on `main`. One pull request per numbered task, each with a test that fails first.

- [ ] 1. Strict workflow reader
  - [ ] 1.1 Write `yaml_subset.py` with `Unread(line, reason)`, including single-line maps
  - [ ] 1.2 Compare with PyYAML (test-only) on at least 100 public workflow files, and on random edits of them
  - _Requirements: 2.1, 2.3, 2.4, 2.5_
- [ ] 2. Process model and derivation
  - [ ] 2.1 Add `model.py` with origins, stable ids and `uss-process/1` JSON
  - [ ] 2.2 Add `derive.py` for triggers, jobs, `needs`, conditions, matrix and reusable workflows
  - [ ] 2.3 Add `uss.process` to the package list; test an installed wheel
  - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6_
- [ ] 3. `process` engine
  - [ ] 3.1 Add the three flaw rules, with the 2.x workflows as fixtures
  - [ ] 3.2 Add the planted sample, engine entry, control references and README row
  - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7_
- [ ] 4. Check states
  - [ ] 4.1 Join evidence to steps by commit, path and line range
  - [ ] 4.2 Test stale, dirty, broken and crashed-engine evidence
  - _Requirements: 3.1, 3.2, 3.3, 3.4_
- [ ] 5. `uss map` command, JSON and document
  - [ ] 5.1 Write `map.json` and `process.md`, with exit codes 0 and 2
  - [ ] 5.2 Add escaping, secret removal and safe file writing before any other writer
  - _Requirements: 1.7, 2.2, 3.6, 6.1, 6.2, 6.3, 6.4, 7.1, 7.3, 7.4, 7.5, 7.6, 7.7_
- [ ] 6. Visuals drawn by Claude
  - [ ] 6.1 Plan and group the visuals in `map.json`; write the Mermaid diagram
  - [ ] 6.2 Add `--check-visual`, with a broken copy of the example SVG for each failure
  - [ ] 6.3 Write `integrations/process-mapping/SKILL.md`: read the map, draw, check, look, fix
  - [ ] 6.4 Add the Novaes MIT notice as `THIRD_PARTY_NOTICES.md` and include it in the package
  - [ ] 6.5 Draw three maps with Claude; view them in light, dark, reduced motion and at phone width
  - _Requirements: 3.5, 3.7, 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 5.7, 5.8, 5.9, 5.10, 5.11, 7.2_

**Done when** `uss map` on commit `55fbb0f` shows the three baseline flaws, and on v3 shows
its self-scan as a check that can block.

**Useful on its own after task 3:** the new findings appear in every `uss scan`, before any drawing exists.
