# Requirements: process map engine

## Introduction

`uss map` reads a repository's CI files and a scan's evidence, and draws the security process
that is really configured: what starts it, which checks run, which can block, and how it ends.
It writes a BPMN 2.0 file, an SVG, a readable document and a JSON model.

**Out of scope:** running workflows, executable BPMN, GitLab or Jenkins files, and settings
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

### Requirement 5: Draw a readable, valid diagram

**User story:** As a consultant, I want files that open in common BPMN tools, so that a client can edit the map without this scanner.

1. THE SYSTEM SHALL write a BPMN 2.0 file with `isExecutable="false"` in which every element and flow has a shape or line.
2. THE SYSTEM SHALL draw the SVG from the same coordinates as the BPMN file.
3. THE SYSTEM SHALL draw one overview per workflow, with jobs as sub-processes, and one diagram per job.
4. WHEN a diagram would have more than 30 elements THE SYSTEM SHALL fold runs of setup steps into one "Prepare" step, then split what remains into sub-processes.
5. THE SYSTEM SHALL list every folded step in the document.
6. THE SYSTEM SHALL use lanes for who or what does the work, and outside pools for registries, chat and other services.
7. IF a line would cross a shape that it does not connect THEN THE SYSTEM SHALL move the shape and lay out the diagram again, up to a fixed number of tries.
8. IF the diagram still fails its style or layout check THEN THE SYSTEM SHALL list the problem in the document and exit with code 2.
9. WHEN the same commit, evidence and options are used again THE SYSTEM SHALL write identical files.

### Requirement 6: Write the process document

**User story:** As a founder, I want one page I can follow, so that I know what happens and what to fix without reading YAML.

1. THE SYSTEM SHALL write a Markdown document with the process sheet, the diagram, the steps, the check states, the flaws and the limits.
2. THE SYSTEM SHALL count checks that can block, checks that cannot, decision points, hand-offs, waiting points and end states.
3. THE SYSTEM SHALL state that the map shows configured automation, and list what repo files cannot show: human approvals, branch protection and what people do outside CI.
4. THE SYSTEM SHALL NOT state a time, cost or saving unless a person supplied the figures it comes from.

### Requirement 7: Treat repo content as hostile

**User story:** As a consultant scanning code I do not control, I want the map to be safe to open and share, so that a repo cannot attack its reader.

1. THE SYSTEM SHALL escape every repo-supplied name for its output format: XML, SVG, Markdown or terminal.
2. THE SYSTEM SHALL write SVG with no scripts, event handlers, outside links or embedded HTML.
3. IF a name or condition matches a secret format known to the `secrets` engine THEN THE SYSTEM SHALL replace the match with "[removed]" in every output.
4. THE SYSTEM SHALL show at most the step name and the tool it runs, and SHALL NOT copy script bodies or environment values.
5. THE SYSTEM SHALL write only inside `--out`, SHALL NOT follow symbolic links out of it, and SHALL build file names from its own ids.
6. IF an output file exists and was not written by `uss map` THEN THE SYSTEM SHALL stop without overwriting it.
7. THE SYSTEM SHALL make no network requests.
