# Tasks: attack surface map

- [ ] 1. Entry points for Python, MCP and CI
  - [ ] 1.1 Add the pattern table, prefixes and language counts
  - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 5.2_
- [ ] 2. Guards
  - [ ] 2.1 Add route, router and application guards, and the project file
  - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6_
- [ ] 3. Reach and order
  - [ ] 3.1 Add call following with counts, then the order table and combinations
  - [ ] 3.2 Hand-check 50 paths and record how many were right
  - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 4.1, 4.2, 4.3, 4.4, 4.5, 5.3_
- [ ] 4. Output (needs process-map-engine tasks 5 and 6)
  - [ ] 4.1 Write the list, map and visual plan; add states, compare and the private label
  - [ ] 4.2 Join to the process map and offer it through `map_repo`
  - _Requirements: 5.1, 5.4, 6.1, 6.2, 6.3, 6.4, 6.5, 7.1, 7.2, 7.3, 7.4, 7.5_
- [ ] 5. JavaScript and TypeScript entry points
  - [ ] 5.1 Try Opengrep rules on two repos before choosing the method. Until then, list both languages as gaps

**Done when** the maintainer has used the map on two own repos and task 3.2 shows that at least 8 of 10 paths were real code paths.
