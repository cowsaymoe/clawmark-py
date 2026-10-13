# REA adoption plan

Status: candidates **1** and **9** selected, implemented, and validated with the
native Binary Ninja limits recorded below. Candidates **2–8** and **10–17**
remain unselected.

This plan records the 17 candidates from the review of
[`morluto/rea`](https://github.com/morluto/rea). Candidate numbers are stable so
the user can select a subset without renumbering the remaining work. Creating
this document establishes the proposal; it does not select every candidate for
implementation.

## Review basis

| Item | Reviewed state |
|---|---|
| ClawMark | `65ac5e3ca1bc8d2c30021ce837f3f27ac04328d7`, including the existing local edits during review |
| REA | [`ebc22d99d62225505c0a84f6e39823ba4ef2f829`](https://github.com/morluto/rea/tree/ebc22d99d62225505c0a84f6e39823ba4ef2f829) |
| Reference checkout | `../rea` relative to the ClawMark repository root |
| Method | Architecture, implementation, documentation, and regression-test inspection |
| Measurements | No comparative engine runs, reconstruction-quality measurements, or performance benchmarks were performed for this review |

All upstream references below are pinned to the reviewed commit. Their presence
on that commit does not establish availability in a particular published REA
package. The existing [ReAgent comparison](../design/REAGENT_COMPARISON.md)
concerns `Dryxio/reagent`, a different project.

ClawMark's [current architecture](../architecture.md) already supplies persistent
native projects, immutable extracted facts, checkpoint/resume, bounded naming
and repair requests, dependency indexing, compiler checks, native/source
comparisons, and evidence replay. The proposed work extends these components.
REA contributes shared CLI/MCP workflows, focused investigation operations,
additional native evidence, portable evidence records, and more input formats.

## Candidate catalog

Effort is relative: **S** means a localized addition; **M** means changes across
several modules; **L** means a substantial subsystem or provider integration.
These are planning estimates, not schedules or measured costs.

The strongest initial candidates are **1, 2, 3, 4, and 9**. Candidate **10**
supports reliable delivery. Candidate **8** is especially useful when interactive
agent investigation is a priority. Candidate **1** was the first completed change
and candidate **9** is the next selected change; the remaining recommendations
are not implementation commitments.

| ID | Candidate | Expected benefit | Effort |
|---|---|---|---|
| 1 | Verified input snapshots — complete | Bind imported bytes to the identity used by caches and reports | S–M |
| 2 | Focused investigation commands | Inspect functions, strings, references, and call paths directly | M |
| 3 | Value tracing across functions | Follow values through operations, parameters, calls, and returns | L |
| 4 | Switch and jump-table evidence | Record case values, defaults, destinations, and unresolved dispatch facts | M–L |
| 5 | Incorrect no-return recovery | Diagnose and selectively repair native analysis that truncates callers | M |
| 6 | Function and version comparisons | Explain changes between explicitly matched functions and builds | M |
| 7 | Portable evidence and unresolved questions | Export/import linked observations and preserve investigation history | M–L |
| 8 | MCP interface and shared services | Let coding assistants use the same analysis workflows as the CLI | L |
| 9 | Capabilities and unified diagnostics — complete | Explain tool readiness, target support, and available evidence | M |
| 10 | CI and interface conformance | Automate existing regressions and selected real-provider checks | S–M |
| 11 | Raw loading and supplied analysis seeds | Analyze explicitly mapped raw inputs and recover supplied entry points | M–L |
| 12 | Firmware and package ingestion | Select native components from containers while retaining their provenance | L |
| 13 | Go build-information extraction | Report embedded compiler, module, dependency, and build metadata | M |
| 14 | IDA and Hopper backends | Add engine choices with explicit extraction/evidence capabilities | L |
| 15 | Managed .NET analysis | Inspect metadata, CIL, native boundaries, and changes between assemblies | L |
| 16 | JavaScript/Electron analysis | Follow modules, source maps, IPC, and native-addon relationships | L |
| 17 | Android APK analysis | Inspect manifests, classes, methods, and references through JADX | L |

## Architecture and delivery order

Retain the reconstruction pipeline and its store. Add shared investigation
operations as needed, with typed inputs/results independent of command parsing.
A proposed `src/clawmark/investigation/` package can own those operations and
their contracts. Backend-specific parsing stays in `src/clawmark/backends/`;
compiler/source comparisons stay in `src/clawmark/validation/`. An optional MCP
adapter would translate requests into the same application operations.

Extend the existing SQLite/artifact store for durable evidence. Define explicit
schema versions and migrations instead of introducing a second reconstruction
cache. New input formats should have their own analysis contracts; they should
enter native reconstruction only after identifying an actual supported native
component.

The proposed sequence below applies to selected candidates and the shared work
they require. It is not a commitment to implement every row of the catalog.

| Delivery group | Candidates | Dependencies and completion condition |
|---|---|---|
| Input and capability foundations | 1, 9; relevant checks from 10 | Establish consistent input identity and truthful capability/error contracts before exposing additional operations |
| Focused investigation | 2, then 6 and/or 7 | Reuse the existing store; comparisons consume validated function records; portable comparisons use the bundle contract from 7 |
| Native evidence | 3 and 4 | Share the capability and evidence contracts; either feature can be implemented independently of the other |
| Native recovery | 5 | Require dedicated native fixtures and provenance before enabling any correction of analysis state |
| Agent interface | 8 | Build on operations from 2, retained evidence/views from 7, and capabilities from 9 |
| Additional inputs and engines | Selected items from 11–17 | Each gets an independent scope and provider/output contract; no requirement to implement the other extensions |

Candidate 10 can start immediately using the existing test suite. New tests for
a selected feature are part of that feature even if the broader CI candidate is
not selected. Shared contracts should be introduced only as their consumers
need them.

## Existing behavior to preserve

- Reconstruction retains every discovered substantive function or records its
  omission. A focused query reports its own selection scope and does not change
  whole-project coverage rules.
- Original decompiler output, stable native identities, operand widths, type
  layouts, and source-token bindings retain their provenance. Ambiguous symbols
  or native call targets remain unresolved.
- Observed, derived, and inferred evidence remain distinguishable. Missing or
  truncated evidence stays unknown. New checks require a valid correspondence
  before reporting a confirmed mismatch.
- Compiler eligibility, coverage, evidence hashes, and confirmed mismatches
  continue to govern scan/upload. Additional evidence cannot waive those gates.
- Naming defaults, full-function prompts, retry-inclusive request budgets,
  conservative repair guards, and manual-edit protection remain intact.
- New static inspection, comparison, and diagnostics operations make no model
  requests or uploads by default. They never execute or emulate target samples.
- Native backend access remains serialized, with bounded work and cancellation.
  Preserve the module-based PyGhidra worker launch and ownership of the Binary
  Ninja GUI bridge.
- Cache identities cover result-affecting inputs. Schema or analysis-policy
  changes have an explicit reuse/invalidation decision and preserve completed
  work wherever its identity still matches.

## Core work packages

### 1. Verified input snapshots

**Status:** complete for the selected reconstruction scope, with the native
Binary Ninja validation limit recorded below.

**Resolved gap:** the pipeline and Ghidra adapter previously hashed the original
file before the worker imported that path. Replacing or modifying it between
those reads could separate cache identity from analyzed bytes. Binary Ninja's
existing staging check provided a local precedent.

**Reuse:** REA's [target snapshot][rea-snapshot] and its changed-source checks.

**Implemented work:**

- Added a shared `InputSnapshot` context manager with SHA-256 and byte-count
  verification, 1 MiB reads, deadlines, cancellation, and owned cleanup.
- Made reconstruction acquire the binary before packing checks, symbol
  resolution, or cache identity calculation. Metadata, native imports, selective
  evidence reopening, and publication use the committed copy.
- Retained the original path for provenance and adjacent PDB lookup. Ghidra
  preparation snapshots the selected PDB before GUID parsing and retains both
  inputs across worker closes. Native PDB discovery cannot bypass that policy.
- Added Ghidra worker and Binary Ninja bridge checks before native import and
  analysis publication. Direct adapter opens also acquire snapshots; radare2
  reconstruction receives the pipeline's verified copy.
- Added input records to extracted facts, native projects, manifest schema 5,
  and exported evidence. The new policy requires fresh analysis and extraction
  without deleting or retroactively verifying historical caches.

**Implementation:** shared acquisition in `src/clawmark/inputs.py`, pipeline
ownership and publication checks, an optional backend preparation contract,
deferred symbol resolution, and verification in both native process adapters.

**Acceptance covered:** source replacement and in-place mutation during copying,
source changes after acquisition, cancellation and interruption, corrupt copies
and cached identities, adjacent/supplied/cached PDBs, cleanup ownership, selective
evidence reopening, and preservation of a completed export after failed resume.
The native Ghidra fixture verifies committed bytes and project reuse without
executing the fixture.

**Delivery decision (2026-10-13):** implemented for reconstruction, its
programmatic entry point, and reconstruction within `scan`. Shared snapshots
are acquired before packing checks or symbol resolution and remain alive through
selective evidence and publication. Applied PDBs are copied before GUID parsing.
Ghidra and Binary Ninja validate identities at their process boundaries; radare2
reconstruction consumes the same private binary copy.

The `verified-input-v1` policy requires one fresh extraction and native analysis.
Historical caches remain intact without acquiring verification claims. Existing
naming/repair keys still govern downstream reuse; there is no migration between
old and new native identities and no SQLite schema change. Manifest schema 5 and
evidence record digest, byte count, and policy without exposing temporary paths.
Copy/verification work uses the existing `ANALYSIS_TIMEOUT`; no new CLI flags or
settings are introduced. Legacy `analyze` and new seed formats are deferred.

**Validation (2026-10-13):** the offline discovery suite passed (305 tests,
8 opt-in native skips), as did Ruff lint and formatting checks. The explicit
Ghidra backend suite passed all 31 tests, including seven native static fixture
cases. Its new snapshot fixture replaces the original after acquisition,
checks the imported function and input record, and confirms native project reuse.
The ARM64 fixture needed the installed `ld.lld-19` exposed as `ld.lld` through a
temporary PATH entry; no system tool installation or fixture execution was used.
The licensed Binary Ninja GUI lane was not run; its offline staging, verification,
and bridge contracts passed. Using the changed bridge requires reinstalling the
ClawMark plugin and restarting the GUI. No model requests or uploads were made.

### 2. Focused investigation commands

**Reuse:** [function workflows][rea-functions], [literal tracing][rea-literals],
and [call-path traversal][rea-call-paths].

**Proposed work:**

- Add shared operations for binary overview, exact function selection, literal
  search, references, and caller/callee traversal.
- Return a function record containing available native identity, pseudocode,
  assembly, strings, calls, references, and evidence limitations. Preserve exact
  addresses and reject ambiguous symbol selection.
- Query cached facts when sufficient; acquire only the required backend work
  when facts are missing. Reuse the existing context index where applicable.
- Return structured JSON with selection scope, completeness, omission counts,
  and stable paging. Traversal uses explicit work limits and cancellation.

Proposed command families are `inspect`, `function`, `search`, `xrefs`, and
`trace`. Their exact arguments will be finalized when this candidate is selected;
these commands are not currently implemented.

**Likely touchpoints:** `cli.py`, a shared investigation service, `backends/base.py`,
and `reconstruction/context.py` / `store.py`.

**Acceptance:** inspect one selected function without emitting an entire C
project or creating an LLM provider. Cover duplicate names, missing functions,
recursive graphs, incomplete references, cancellation, and paging. A query
served entirely from retained facts starts no native backend.

### 3. Value tracing across functions

**Reuse:** REA's [native value-flow schema][rea-value-schema],
[Ghidra extraction][rea-ghidra-bridge], and [trace composition][rea-value-trace].

**Proposed work:**

- Extend selected native evidence with stable operation IDs, typed operands,
  definition/use edges, parameter uses, memory/branch effects, and omitted counts.
- Derive cheap facts from the HighFunction already used for decompilation.
  Additional expensive extraction stays selective and independently cached.
- Compose argument and return bindings only across admitted resolved calls.
  Bound functions, call sites, depth, graph size, and serialized output.
- Preserve unknown memory aliases, call effects, variadic arguments, and
  indirect targets. Bind every graph to the binary digest and analysis profile.
- Expose the graph to investigation and context retrieval. Add quality checks
  only for properties that can be mapped to source with adequate authority.

**Likely touchpoints:** `backends/ghidra_evidence.py`, evidence contracts,
`reconstruction/context.py`, and shared investigation operations.

**Acceptance:** source-owned fixtures cover parameter/return flow, repeated calls,
recursion, indirect calls, graph truncation, and cancellation. Reject cross-binary
edges. Deliberately altered constants or arguments must remain distinguishable
from matching observations. A derived flow graph is not treated as a complete
taint analysis or proof of semantic equivalence.

### 4. Switch and jump-table evidence

**Reuse:** typed case/default handling and table observations in the
[Ghidra bridge][rea-ghidra-bridge].

**Proposed work:**

- Export dispatch sites, explicit numeric case values, default destinations,
  backing-table observations, and ambiguous/unresolved mappings separately.
- Preserve shared destinations, signed values, selector transformations, and
  the difference between a table index and the source switch value.
- Add a source comparison only when case/default correspondence is established.
  Unsupported instruction/table forms remain visible as unknown.

**Likely touchpoints:** `backends/ghidra_evidence.py`,
`validation/source_evidence.py`, and `validation/quality.py`.

**Acceptance:** fixtures cover dense and sparse switches, shared case bodies,
negative labels, defaults, optimized code, and selected AArch64 relative tables.
Negative controls remove or alter a case/default. Check correct classification
of mismatches and unknowns, with bounded evidence output.

### 5. Incorrect no-return recovery

**Reuse:** [REA's correction script][rea-no-return] and its
[native verification cases][rea-no-return-tests].

**Proposed work:**

- First expose terminal-call/no-return observations that can explain truncated
  caller bodies.
- Evaluate a narrow recovery policy on ClawMark's pinned Ghidra/PyGhidra pair.
  Require corroborating evidence before changing flags or refitting a body.
- Preserve independent function entries, user/debug signatures, calling
  conventions, and genuine non-returning functions. An upstream import-name
  allowlist alone is insufficient justification for a general correction.
- Record the original observation, correction basis, and resulting native facts.
  Include the recovery policy in native project identity.

**Likely touchpoints:** `backends/ghidra_recovery.py`, `ghidra_worker.py`,
`ghidra.py`, and native recovery tests.

**Acceptance:** trusted fixtures include a wrong flag, a propagated wrong flag,
a real terminating callee, and an adjacent independent entry. Confirm recovered
instructions and preserved identities through native evidence. A case without
adequate evidence remains a reported limitation. Function-count improvement
alone cannot establish correctness.

### 6. Function and version comparisons

**Reuse:** [function comparison][rea-comparison] and its normalization of
control-flow locations and relationship coverage.

**Proposed work:**

- Compare explicitly selected function pairs or unambiguous known identities.
  Report changes to calls, references, strings, CFG, and available code text.
- Normalize only coordinates whose relationship is known, such as offsets
  within a selected function. Preserve constants and unknown relocations.
- Compare provider-specific code text only under compatible producer identities.
  Incomplete evidence cannot establish unchanged behavior.
- Support retained local facts first; portable inputs use candidate 7's bundle
  contract when that candidate is selected.

**Acceptance:** report deliberate changes while tolerating valid ordering and
address relocation. Cover missing functions, repeated calls, incomplete graphs,
and different providers. Automatic matching of arbitrary stripped functions and
behavioral equivalence are additional research beyond this initial scope.

### 7. Portable evidence and unresolved questions

**Reuse:** [evidence records][rea-evidence], [bundles][rea-bundles],
[question histories][rea-unknowns], and [retained views][rea-views].

**Proposed work:**

- Extend current exported evidence with versioned records containing artifact
  identity, producer/profile, operation, parameters, locations, confidence,
  limitations, and links to supporting observations.
- Add canonical export/import and selected views over the existing artifact
  store. Validate digests, references, duplicates, scope, and schema versions.
- Preserve open, investigating, contradicted, blocked, and resolved question
  histories, including supporting/contradicting evidence and the basis for a
  resolution.
- Keep existing quality replay usable. Define compatibility for older exports
  without inventing evidence fields they never recorded.

**Acceptance:** round-trip bundles retain all facts and unknowns; modified records,
broken references, incompatible scopes, and divergent histories are rejected
clearly. Import, export, and retained views need no model or native engine.
Content digests check record integrity; they do not attest that an external
producer's claim is true. Target-derived text remains analysis data.

### 8. MCP interface and shared services

**Reuse:** [operation contracts][rea-tool-contracts], shared application workflows,
and [evidence views][rea-views].

**Proposed work:**

- Add an optional Python MCP adapter over the investigation services. Keep SDK
  and transport concerns outside native backends and domain contracts.
- Use one operation definition for input/output schemas, availability,
  side effects, and documentation. Start with the selected static operations.
- Manage explicit target/provider sessions, serialized native work, cancellation,
  and retained evidence. Return summaries/pages with references to complete facts.
- Mark target text as untrusted data. Preserve partial observations and meaningful
  errors when a request fails or exceeds its delivery budget.
- Keep ClawMark's existing CLI LLM-provider tool restrictions intact; they serve
  a different role from an externally requested MCP investigation.

**Dependencies:** selected query services from 2, retained evidence from 7, and
the capability contracts from 9. Choose the Python SDK and supported clients
against current documentation during implementation.

**Acceptance:** exercise real stdio requests and compare their facts with the
equivalent CLI operation. Cover schemas, target changes, oversized responses,
missing evidence, cancellation, and session cleanup. MCP startup must not
initialize a native engine or model until an operation requires it.

### 9. Capabilities and unified diagnostics

**Status:** complete with the native Binary Ninja validation limit below. The
selected scope includes target-aware diagnostics and structured native failures.

**Reuse:** [provider capability contracts][rea-provider-contracts] and
[doctor reporting][rea-doctor].

**Implemented work:**

- Added shared, lazy capability descriptors and `clawmark doctor` with human and
  versioned JSON output. Reports distinguish implemented operations, local
  readiness, native import, and evidence actually collected.
- Unified setup verification and the public Binary Ninja doctor with the shared
  service. Default checks use local settings/files/package metadata and bounded
  executable checks. Native startup and GUI contact require `--probe`.
- Added `--target` header/packing/compiler preflight on verified snapshots, with
  optional native import/analysis in temporary projects. Probes collect metadata
  and a function count, disable symbol acquisition, and retain unconfirmed-cleanup
  directories instead of claiming success. They never execute target programs.
- Added typed native failure categories and additive worker/bridge error fields,
  preserving legacy messages and input-integrity codes. Reconstruction retains
  these details in omissions, evidence gaps, and failure/status records.
- Made doctor independent of analyzer/provider construction and deferred unrelated
  CLI environment parsing. Provider checks inspect configuration and credential
  presence only; `--require-provider` makes them blocking.

**Delivery decisions (2026-10-13):** local checks by default, explicit native
probes, a 60-second work deadline, and bounded cleanup. Required checks cover the
selected backend and compiler; provider readiness is advisory unless requested.
The new [doctor guide](../guides/DOCTOR.md) defines command and report contracts.
There is no SQLite migration or native analysis policy change. Changed worker
and bridge hashes refresh extracted facts without deleting historical caches or
introducing unaudited reuse mappings. Matching native analysis and downstream
naming/repair identities retain their existing reuse rules.

**Acceptance:** incomplete installations produce actionable reports and meaningful
exit statuses. Unsupported evidence is not returned as an empty successful
observation. Capability discovery stays lazy and does not silently switch engines.
Existing command behavior and explicit backend selection remain covered.

**Validation (2026-10-13):** offline discovery passed (335 tests, 11 opt-in native
skips). The final focused doctor/Binary Ninja suite passed (53 tests, four native
skips), including transport timeout/authentication/resource categories. Ruff lint
and formatting checks passed. Installed commands were exercised outside the
checkout, including startup without site packages, invalid environment settings,
JSON/error statuses, and credential redaction.

The explicit Ghidra backend and doctor lane passed (34 tests, one licensed Binary
Ninja skip): all seven existing Ghidra native fixtures plus Ghidra/radare2 static
target probes ran. The final target-probe rerun also passed. Tests verified input
digests, metadata/function inventory, unverified decompilation/evidence scope,
temporary-project cleanup, and unchanged originals. Separate runtime probes
confirmed Ghidra's selected JDK and radare2 startup. The ARM64 fixture used the
installed `ld.lld-19` through a temporary `ld.lld` PATH alias.

Binary Ninja's local installation check correctly detected the stale installed
plugin without contacting the GUI. The licensed native lane was not run; using
the changed bridge requires `clawmark-binaryninja install` and a GUI restart.
Offline bridge, ownership, staging, extraction, and diagnostics contracts passed.
No target fixture was executed, no model requests or uploads were made, and no
comparative performance or reconstruction-quality benchmark is claimed.

### 10. CI and interface conformance

**Reuse:** the separation of checks in [REA's CI][rea-ci] and
[testing guidance][rea-testing].

**Proposed work:**

- Run existing offline tests and Ruff checks in CI with the required compiler
  prerequisites, explicit model/upload isolation, and preserved failure output.
- Add installed-package and public-command checks, including error results and
  use from outside the checkout.
- Maintain separate real-provider jobs with explicit native prerequisites.
  Synthetic providers verify contracts; actual provider fixtures verify engine
  behavior. Optional licensed engines need their own configured environments.
- Add source-owned fixtures for selected evidence/recovery features. Include
  intentional errors and incomplete observations in their expected results.

**Acceptance:** malformed fixtures and failed prerequisites cannot be counted as
successful native verification. CI reports which real providers ran. No job
executes target samples, uploads reconstructed sources, or calls paid models.
Adapt the workflow structure to Python rather than importing REA's Node build.

## Optional extensions

Each extension is a separate selection. Its acceptance criteria apply only after
its input, output, dependencies, and supported target/host combinations are
defined. Supporting a new language does not automatically make its outputs
eligible for the existing C validation and ZeroPath packaging path.

### 11. Raw loading and supplied analysis seeds

Port the validation and identity rules from [analysis seeds][rea-seeds] and
[raw-binary loading][rea-raw]. Introduce explicit admitted architecture, mapping,
and entry settings plus a validated function/code/label seed input. Record seeds
as caller-supplied facts and include their contents in native project identity.
REA's initial raw support is limited to specific little-endian x86, x86-64,
ARM, and AArch64 profiles; other languages and memory maps need separate work.

Acceptance covers invalid addresses, conflicting/overlapping seeds, uninitialized
storage, changed seed content, architecture changes, and cache invalidation.
Verify mapped bytes and entry coordinates independently on source-owned fixtures.

### 12. Firmware and package ingestion

Adapt [firmware report handling][rea-firmware] and the
[artifact graph][rea-artifacts] into an intake workflow. Inventory or extract
with explicitly configured engines, record parent/child digests and locations,
then let a caller select a supported native component for reconstruction.
Retain partial extraction, unsupported contents, and resource-limit outcomes.

Acceptance uses small source-owned archives and firmware fixtures with known
contents. Verify hashes, selected ranges, cancellation, output ownership, and
limits. Decompression lineage does not establish an exact original byte offset
for every extracted byte. Extraction does not execute an extracted program.

### 13. Go build-information extraction

Adapt the [Go readers][rea-go] to report compiler strings, modules, replacements,
dependency versions, build settings, and original source ranges from supported
ELF, PE, and thin Mach-O inputs. Retain unfamiliar records and undecodable bytes.
Make this usable independently of Ghidra and reusable as analysis context.

Acceptance covers inline and pointer encodings, missing metadata, malformed
ranges, duplicate settings, and moduleless inputs. Verification needs no target
execution or installed Go runtime. Embedded metadata alone does not prove that a
particular dependency vulnerability is reachable.

### 14. IDA and Hopper backends

Use the [IDA][rea-ida] and [Hopper][rea-hopper] integrations as adapter references.
Map each supported operation to ClawMark's backend and evidence contracts; report
unsupported facts explicitly. Preserve ownership of attached GUI databases and
identify the producing engine/version in every cached result.

Acceptance requires shared backend-contract tests and actual engine runs on
trusted static fixtures, including cleanup, partial extraction, and resume.
Commercial engines and suitable licenses are separate prerequisites. Their
availability or popularity does not establish better reconstruction quality.

### 15. Managed .NET analysis

Borrow the boundaries of the [managed provider][rea-dotnet]: metadata, CIL,
member identity, native declarations, and comparisons across builds. Bind tokens
to assembly identity. Define a separate managed result and output/validation
contract; evaluate external C# decompiler integration only if source export is
selected.

Acceptance includes known assemblies with overloads, native declarations,
unsupported deployment forms, and malformed/partial metadata. Never load or
execute an assembly to inspect it. Report which facts come from metadata, CIL,
or separately imported reconstructed source.

### 16. JavaScript/Electron analysis

Borrow [application analysis][rea-javascript] for directories/ASAR, source maps,
module relationships, IPC boundaries, and native-addon handoffs. Decide whether
to port selected functionality or use an optional external REA adapter; document
the runtime and maintenance costs of that choice before implementation.

Acceptance uses small applications with known module/IPC relationships, missing
maps, dynamic unresolved references, and matching/mismatched native artifacts.
Static graph reachability remains distinct from observed execution. Any native
handoff must identify the exact component digest.

### 17. Android APK analysis

Adapt the [Android workflow][rea-android] around a configured JADX/JDK toolchain.
Expose manifest, class, method, and reference inspection with exact artifact and
member identities. Define the managed output/validation contract separately from
native C reconstruction; extracted native libraries can use existing backends.

Acceptance includes overloaded methods, static initializers, missing bodies,
malformed packages, and engine failures. The initial workflow requires no device,
emulator, or application execution. ADB/device control is a separate capability.

## Validation and measurement

For each selected implementation, establish the current baseline using the same
source-owned fixtures and backend settings used after the change. Extend
[existing tests](../../tests/README.md) and
[benchmarks](../../benchmarks/README.md) instead of maintaining a parallel suite.

Relevant local checks, run inside the repository's Linux/WSL virtual environment:

```bash
python -m unittest discover -s tests -t .
ruff check .
ruff format . --check
```

For selected native changes, configure the documented toolchain and run the
applicable explicit lane:

```bash
CLAWMARK_TEST_GHIDRA=1 python -m unittest tests.test_backends
python -m unittest tests.test_ghidra_decompile tests.test_fidelity
CLAWMARK_TEST_BINARYNINJA=1 python -m unittest tests.test_binaryninja
```

These are implementation checks, not a claim that they were run to create this
plan. Native prerequisites and the scope of any skipped lane must be reported.
The manual paid-model workflow is excluded from routine verification.

Record the following when evaluating a completed candidate:

- Correctly recovered facts, detected deliberate errors, and remaining unknowns;
  separate inventory, source-validation, and evidence coverage.
- Cold and resumed elapsed time, native operation counts, peak memory, evidence
  size, cache hits, and model attempts where model work was explicitly selected.
- Unchanged original inputs, truthful source/address mappings, cancellation
  behavior, and preserved completed work across resumes.
- For CLI/MCP work, equivalent facts and failure meanings through both interfaces.

Use benchmark observations to assess benefit. Smaller responses, more discovered
functions, or cleaner compilation alone do not establish faster analysis,
behavioral equivalence, or better SAST recall. A live scanner comparison is a
separately selected experiment.

## Reuse and licensing

REA is mainly TypeScript with Java/Python bridges. Prefer Python/PyGhidra ports
of selected algorithms, contracts, and fixtures that fit ClawMark's existing
architecture. For larger optional integrations, compare a maintained external
adapter with a port before selecting the dependency strategy.

REA-authored code is [MIT licensed][rea-license]. Preserve applicable copyright
and license notices with copied or adapted portions, recording the upstream path
and revision. [Third-party components][rea-notices] retain their own terms;
REA's license does not supply commercial engine licenses.

Browser automation, Frida, live-process capture, emulation, and device control
would expand ClawMark's static-analysis scope. They are outside these work
packages and require their own product decision and plan.

## Selection record

| Decision | Current state |
|---|---|
| Selected candidate IDs | 1 — verified input snapshots; 9 — capabilities and unified diagnostics |
| Recommended core | 1, 2, 3, 4, 9 |
| Delivery support | 10 |
| Agent workflow option | 8, using the shared work from 2, 7, and 9 |
| Optional extensions | 11–17, individually selectable |
| Completed work | Repository comparison, planning, and candidates 1 and 9 implementation |
| Implementation | Candidates 1 and 9 complete with the validation limits above; candidates 2–8 and 10–17 deferred pending selection |

For subsequent selections, record the chosen IDs here and refine their work
packages into individual changes with exact contracts, migration decisions, and
verification gates. Preserve the catalog IDs and reasons for any deferred work.

[rea-snapshot]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/ghidra/GhidraTargetSnapshot.ts
[rea-functions]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/application/EnhancedTools.ts
[rea-literals]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/application/EnhancedLiteralTracing.ts
[rea-call-paths]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/application/CallPathTracing.ts
[rea-value-schema]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/domain/native/nativeValueFlow.ts
[rea-ghidra-bridge]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/bridge/ghidra/ReaGhidraBridge.java
[rea-value-trace]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/application/native/NativeValueTrace.ts
[rea-no-return]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/bridge/ghidra/ReaGhidraNoReturnFix.java
[rea-no-return-tests]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/scripts/verify-real-ghidra-noreturn.mjs
[rea-comparison]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/domain/functionComparison.ts
[rea-evidence]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/domain/evidence.ts
[rea-bundles]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/domain/evidenceBundle.ts
[rea-unknowns]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/domain/residualUnknown.ts
[rea-views]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/application/analysisView/AnalysisViewService.ts
[rea-tool-contracts]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/contracts/toolContractTypes.ts
[rea-provider-contracts]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/application/AnalysisProvider.ts
[rea-doctor]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/application/Doctor.ts
[rea-ci]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/.github/workflows/ci.yml
[rea-testing]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/docs/testing.md
[rea-seeds]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/ghidra/GhidraAnalysisSeeds.ts
[rea-raw]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/docs/raw-binary.md
[rea-firmware]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/firmware/FirmwareReports.ts
[rea-artifacts]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/domain/artifactGraph.ts
[rea-go]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/go/GoBinaryProvider.ts
[rea-ida]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/ida/IdaProvider.ts
[rea-hopper]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/hopper/HopperProvider.ts
[rea-dotnet]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/dotnet/ManagedStaticProvider.ts
[rea-javascript]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/application/javascript/JavaScriptApplicationService.ts
[rea-android]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/src/application/android/AndroidAnalysisService.ts
[rea-license]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/LICENSE
[rea-notices]: https://github.com/morluto/rea/blob/ebc22d99d62225505c0a84f6e39823ba4ef2f829/THIRD_PARTY_NOTICES.md
