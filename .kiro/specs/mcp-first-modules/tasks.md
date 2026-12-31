# Tasks: MCP-first modules

Tasks 1 to 4 need only v3 on `main`.

- [ ] 1. Module contract
  - [ ] 1.1 Add `uss/modules.py` with the contract, and list the v3 engines through it
  - [ ] 1.2 Add unread languages and known gaps to the evidence
  - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7_
- [ ] 2. Server with `check_repo` and `explain_finding`
  - [ ] 2.1 Add the optional, hash-pinned `[mcp]` extra and the `uss mcp --allow FOLDER` command
  - [ ] 2.2 Add folder, argument, size and network limits before the first module call
  - [ ] 2.3 Add text cleaning, error codes and the local log
  - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 3.9, 3.10, 4.1, 4.2, 4.3, 4.4, 4.5, 5.1, 5.2, 5.3, 5.4, 9.5, 9.6_
- [ ] 3. Prove the server
  - [ ] 3.1 Add routing prompts, abuse tests, self-scan, lock and conformance to CI
  - [ ] 3.2 Run golden prompts on three hosts and name the owner
  - _Requirements: 2.7, 9.1, 9.2, 9.3, 9.4, 9.7_
- [ ] 4. `review_mcp_tools`
  - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5_
- [ ] 5. `compare_scans` (shares code with tiered-scan-reports tasks 2 and 4)
  - _Requirements: 7.1, 7.2, 7.3, 7.4_
- [ ] 6. SARIF import
  - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5_
- [ ] 7. Offer `map_repo` and `document_rules` as their modules are finished

**Done when** the server passes task 3 with all built tools, and has been used on two of the maintainer's own repos.
