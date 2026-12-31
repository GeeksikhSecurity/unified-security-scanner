# Requirements: process map engine

## Introduction

`uss map` reads a repository's CI files and a scan's evidence, and draws the security process
that is really configured: what starts it, which checks run, which can block, and how it ends.
It writes a JSON map and a readable document. Claude's visual skills then draw the map as documentation,
and the scanner checks each drawing against the map.

**Out of scope:** running workflows, BPMN files, commercial or stand-alone diagram tools, GitLab or Jenkins files, and settings
held only on GitHub (branch protection, environments), which are not in repo files.

## Requirements

### Requirement 1: Derive the process from CI files

**User story:** As a maintainer, I want the process drawn from my workflow files, so that I see what runs and not what I remember.

1. WHEN `uss map PATH --out DIR` is run THE SYSTEM SHALL read each file in `.github/workflows` as triggers, jobs, `needs` links, conditions and steps.
2. THE SYSTEM SHALL give each derived element the file, first line and last line it came from, and the map the commit it was read at.
3. THE SYSTEM SHALL read workflows without running, importing or downloading anything they name.
4. WHEN a job uses a matrix THE SYSTEM SHALL draw the job once and note the number of runs, or "set at run time" when the file does not give it.
5. WHEN a job calls a reusable workflow in the same repo THE SYSTEM SHALL link to that workflow's map.
6. IF a job calls a reusable workflow in another repo THEN THE SYSTEM SHALL draw it as an outside step marked "not read".
7. WHEN the repository has no workflow files THE SYSTEM SHALL report "no CI process found" and SHALL NOT draw an empty process.

### Requirement 2: Refuse to guess

**User story:** As a security lead, I want to know when a file was not understood, so that a gap never looks like a clean process.

1. IF a workflow uses YAML that the reader does not support THEN THE SYSTEM SHALL list the file, line and reason as unread, and leave that workflow undrawn.
2. IF any workflow is unread THEN THE SYSTEM SHALL mark the map `incomplete` in every output and exit with code 2.
3. IF a workflow has duplicate keys, a `needs` link to a missing job, or a `needs` cycle THEN THE SYSTEM SHALL treat the workflow as unread.
4. THE SYSTEM SHALL read block and single-line lists and maps, quoted text, block text (`|` and `>`) and comments.
5. THE SYSTEM SHALL keep an expression it cannot evaluate as its original text, and SHALL NOT decide its result.

### Requirement 3: Show the true state of each check

**User story:** As a reviewer, I want each check marked by what is known about it, so that a green step is not mistaken for protection.

1. THE SYSTEM SHALL give every security check exactly one state, using the first row that applies:

   | State | Applies when |
   | --- | --- |
   | `cannot-fail` | The step's failure is discarded, or it writes a made-up result |
   | `did-not-run` | Evidence for this commit says the engine was not installed, failed its self-test or crashed |
   | `proven` | Evidence for this commit says the engine found its planted problem and ran |
   | `declared` | The step is in the file, and nothing more is known |

2. WHEN `--evidence FILE` is given and its commit matches the map's commit THE SYSTEM SHALL use it to set check states and attach findings to the steps whose lines they fall on.
3. IF the evidence is for another commit, or either copy had uncommitted changes, THEN THE SYSTEM SHALL ignore its engine states, leave the checks `declared`, and say why.
4. IF the evidence file has an unknown schema or is not valid JSON THEN THE SYSTEM SHALL stop with exit code 2 and write no map.
5. WHEN a check can block THE SYSTEM SHALL draw a decision after it with a failure path; WHEN it cannot, THE SYSTEM SHALL draw no decision and label the step "cannot fail".
6. THE SYSTEM SHALL describe `proven` as proof that the engine works on this commit, and SHALL NOT say it proves that a given CI run took place.
7. THE SYSTEM SHALL show check state in words as well as line style, so that it reads in black and white.

### Requirement 4: Report process flaws

**User story:** As a maintainer, I want flaws in the flow reported like any other finding, so that they reach the same gate and SARIF view.

1. WHEN a condition reads a job output that the job does not declare THE SYSTEM SHALL report `process-dead-decision` at medium severity.
2. WHEN a path reaches a publish or deploy step with no security check before it that can block THE SYSTEM SHALL report `process-release-unchecked` at medium severity.
3. WHEN a test step's failure is discarded THE SYSTEM SHALL report `process-masked-test` at medium severity.
4. THE SYSTEM SHALL provide these rules as an engine named `process`, which must find a planted sample of each flaw before its result counts.
5. IF the `process` engine meets an unread workflow THEN THE SYSTEM SHALL give it the status `error`, so that the verdict is not a pass.
6. THE SYSTEM SHALL say in the `process-release-unchecked` message that checks in other workflows or in GitHub settings were not considered.
7. WHEN the `pipeline` engine already reports a step THE SYSTEM SHALL NOT report the same flaw again under `process`.

### Requirement 5: Draw the map with Claude's visual skills

**User story:** As a consultant, I want clear visuals made by Claude from the scan's own data, so that I can document a process without buying or learning a diagram tool.

1. THE SYSTEM SHALL write `map.json` as the only source of steps, links and check states for every drawing.
2. WHERE Claude is available THE SYSTEM SHALL provide a skill that draws `map.json` as SVG files, using the visual skills Claude has.
3. THE SYSTEM SHALL also put a plain Mermaid diagram in `process.md`, so that the map can be read when Claude is not used.
4. THE SYSTEM SHALL plan one overview per workflow, and one detail visual for each job that holds a check, a release step or a flaw.
5. WHEN a visual would have more than 7 elements THE SYSTEM SHALL group steps in the plan, and list every grouped step in the document.
6. THE SYSTEM SHALL require each shape and line in an SVG to carry the id of the map element, group or link that it shows.
7. WHEN `uss map --check-visual MAP SVG` is run THE SYSTEM SHALL fail if a planned element or link is missing, unknown or repeated, or if a check's state is not written in words on its shape.
8. IF a visual fails its check THEN THE SYSTEM SHALL name each problem and exit with code 2, and the skill SHALL NOT present that visual as finished.
9. THE SYSTEM SHALL require a visual to be complete without animation, to work in light and dark, to honour reduced motion, and to hold a title and a description.
10. WHEN the same commit, evidence and options are used again THE SYSTEM SHALL write identical `map.json` and `process.md` files. Visuals may differ in look, but not in content.
11. THE SYSTEM SHALL NOT need any commercial or stand-alone diagram tool to create, view or check a map.

### Requirement 6: Write the process document

**User story:** As a founder, I want one page I can follow, so that I know what happens and what to fix without reading YAML.

1. THE SYSTEM SHALL write a Markdown document with the process sheet, the diagram, the steps, the check states, the flaws and the limits.
2. THE SYSTEM SHALL count checks that can block, checks that cannot, decision points, hand-offs, waiting points and end states.
3. THE SYSTEM SHALL state that the map shows configured automation, and list what repo files cannot show: human approvals, branch protection and what people do outside CI.
4. THE SYSTEM SHALL NOT state a time, cost or saving unless a person supplied the figures it comes from.

### Requirement 7: Treat repo content as hostile

**User story:** As a consultant scanning code I do not control, I want the map to be safe to open and share, so that a repo cannot attack its reader.

1. THE SYSTEM SHALL escape every repo-supplied name for its output format: JSON, Mermaid, SVG, Markdown or terminal.
2. IF an SVG holds a script, event handler, outside link, embedded HTML or document type declaration THEN THE SYSTEM SHALL reject it.
3. IF a name or condition matches a secret format known to the `secrets` engine THEN THE SYSTEM SHALL replace the match with "[removed]" in every output.
4. THE SYSTEM SHALL show at most the step name and the tool it runs, and SHALL NOT copy script bodies or environment values.
5. THE SYSTEM SHALL write only inside `--out`, SHALL NOT follow symbolic links out of it, and SHALL build file names from its own ids.
6. IF an output file exists and was not written by `uss map` THEN THE SYSTEM SHALL stop without overwriting it.
7. THE SYSTEM SHALL make no network requests.
