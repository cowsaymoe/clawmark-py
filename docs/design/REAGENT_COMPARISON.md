# ReAgent comparison

Reviewed on 2026-09-19 for ClawMark's goal: recover C that preserves useful
security-relevant behavior for ZeroPath, with predictable cost on large binaries.

ClawMark revision: `eae7bb6` on `feature/scalable-reconstruction`.
ReAgent revision: [`d12cea338c61898b06a86fe8adb25275fa9d5615`](https://github.com/Dryxio/reagent/tree/d12cea338c61898b06a86fe8adb25275fa9d5615).
Its Ghidra bridge revision: [`faaf05363796cbc43eac7924f3b6981cd5e40619`](https://github.com/Dryxio/ghidra-bridge/tree/faaf05363796cbc43eac7924f3b6981cd5e40619).
These are the repository heads inspected, rather than assumptions about a
published package version.

**Recommendation: add ReAgent's evidence collection, structural verification,
and repair-planning techniques to ClawMark's existing pipeline.** Preserve
ClawMark's deterministic bulk export, conservative repairs, persistent native
projects, and shared request budget. ReAgent's full generation/checker loop is
better suited to selected functions requiring deeper investigation.

This review inspected implementation and tests in both upstream repositories.
It also ran eight isolated checks against ReAgent's deterministic verifier and
ClawMark's repair guard using C strings and synthetic evidence. It did not run
ReAgent's end-to-end LLM workflow, invoke a model, upload code, or execute/emulate
a sample. Recommendations about performance are implementation-based inferences;
there is no new comparative throughput or reconstruction-accuracy benchmark.

The projects have different centers of gravity:

| Area | Current ClawMark | ReAgent | Implication for this project |
|---|---|---|---|
| Main output | Whole discovered inventory exported as C, with source-to-binary provenance and ZeroPath packaging | Candidate C/C++ implementations for selected addresses, classes, or bounded manifests, often integrated into an existing source project | Keep ClawMark's complete export; select expensive enrichment work separately |
| Native analysis | Headless Ghidra/PyGhidra worker with persistent projects; explicit radare2 alternative | Ghidra evidence through a bridge CLI or local JSON export backend | Both use Ghidra; the valuable additions are above the decompiler |
| Default model work | Naming is opt-in; repairs follow compiler diagnostics; valid output can need zero calls | Generation and an LLM checker run for each fresh reversal attempt | A wholesale workflow replacement would add recurring per-function model work |
| Validation | Compiler eligibility, provenance/coverage checks, strict guards on permitted repair edits | LLM review, deterministic structural checks, parity signals, configured build/test gates | Add binary-to-export checks that also run when no LLM is used |
| Context | ABI, callee signatures, matching imports/strings, size-filtered declarations within a byte limit | Function evidence bundles, graph neighborhoods, layouts, source context, optional evidence requests | Retrieve context by actual references and record unavailable evidence |
| Persistence | SQLite jobs, immutable artifacts, native projects, resume protection, per-invocation usage | Export files, session checkpoints, evidence manifests, JSON knowledge graph, per-call logs | Extend the existing store rather than introduce a second job/cache system |

The upstream [workflow](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/agents/loop.py#L31)
and [backend interfaces](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/backend/protocol.py#L18)
support these distinctions. ClawMark's relevant implementation is in
[reconstruction_pipeline.py](../../src/clawmark/reconstruction/pipeline.py),
[ghidra_worker.py](../../src/clawmark/backends/ghidra_worker.py), and [repair_guard.py](../../src/clawmark/reconstruction/repair_guard.py).

**1. Export richer binary evidence and explicit type layouts — highest value.**

The bridge exports assembly, normalized high P-code, CFG blocks, calling
conventions, and type field offsets/sizes. P-code is Ghidra's intermediate
representation of operations; a CFG records how basic blocks connect.
These provide evidence about calls, branching, memory accesses, and returns
beyond the text of decompiled C.
[IR exporter](https://github.com/Dryxio/ghidra-bridge/blob/faaf05363796cbc43eac7924f3b6981cd5e40619/ghidra_ai_bridge/exporters/runner.py#L322),
[layout exporter](https://github.com/Dryxio/ghidra-bridge/blob/faaf05363796cbc43eac7924f3b6981cd5e40619/ghidra_ai_bridge/exporters/runner.py#L27).

ClawMark currently retains C, signatures, warnings, a function-level call graph,
native type declarations, and provenance. It does not persist per-function
assembly/P-code/CFG evidence through the backend contract. Extend the worker to
return structured call sites, direct target addresses, indirect-call uncertainty,
thunk targets, return evidence, and memory access widths. Preserve type identity,
field offsets, sizes, alignment, address space, and target ABI alongside rendered
declarations. This would support the existing call-linkage and ARM32 header work.

Adapt the technique carefully: reuse the HighFunction from ordinary decompilation
for inexpensive facts, and request/cache a separate normalized analysis only
where needed. The bridge runs two decompiler passes for every function; copying
that default would add work. Its P-code operands are rendered as strings; our
schema should preserve operand size, kind, and address explicitly. Use
instruction/reference iterators for call sites: the upstream exporter also walks
function addresses byte by byte when collecting outgoing references.

**2. Add binary-to-export verification before model work.**

ReAgent's [structural verifier](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/verification/objective.py#L13)
checks such things as missing calls, lost branching, and simple constant-return
mismatches, with an explicit unknown result when evidence is insufficient.
Borrow this separate verification stage and extend it with address-aware call
matching, known argument/return facts, and layout checks.

Run it against every emitted function, including zero-LLM output. Our current
repair guard protects edits relative to decompiled C; it cannot detect a defect
already present in that C or introduced by name normalization. Start with the
known failures: unresolved `FUN_...` references, skipped thunk targets, argument
loss, and dropped return values. Run the checks again after accepted changes.
Record checked and unchecked properties separately from compiler eligibility.

Call counts alone cannot establish correctness. A changed destination, length,
field offset, or signed comparison can preserve those counts. Tail calls,
inlining, repeated calls to one callee, and unresolved indirect calls also need
explicit treatment. Preserve our strict edit guard; heuristic agreement is
additional evidence, not permission to make arbitrary behavioral changes.
Repairing syntax must preserve vulnerable operations rather than make them safe.

**3. Retrieve evidence by function references to improve context quality.**

The bridge builds per-function bundles from call, string, and global references.
ReAgent can retain these relationships and request further evidence through a
bounded set of read-only operations.
[Context queries](https://github.com/Dryxio/ghidra-bridge/blob/faaf05363796cbc43eac7924f3b6981cd5e40619/ghidra_ai_bridge/query.py#L200),
[evidence retrieval](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/agents/reverser.py#L140).

ClawMark's `_context()` currently finds imports/strings through text matching,
then appends declarations smaller than 2,000 bytes until the overall context is
cut to the byte budget. That can include irrelevant declarations and omit a
large type actually required by the function.

Index function-to-callee, function-to-global/string, and symbol-to-type links in
our existing SQLite store. Construct context from the failing diagnostic and
those references, using complete structured records and explicit omitted-record
counts. Keep the target function body intact. Cache each evidence request using
the binary, address, native settings, and evidence schema.

Our worker can provide this directly. An optional investigation step should only
run for unresolved, selected functions, and its model calls must consume the
same invocation-wide budget. The bridge CLI's context path joins separate
reference indexes; the inspected direct JSON backend primarily reads fields
embedded in function records. Those paths need conformance tests before being
treated as interchangeable.
[JSON context reader](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/backend/exports.py#L123).

**4. Plan and prioritize repair work without reducing export coverage.**

ReAgent can build a bounded manifest from seed addresses and direct callees,
record dependencies outside that selection, and schedule functions in dependency
order. It also exposes cost planning before model work.
[Target planning](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/core/target_plan.py#L87),
[function scheduling](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/core/function_picker.py#L47),
[estimation](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/cli/cmd_estimate.py#L13).

Add a ClawMark preflight report showing discovery, cache hits, extraction gaps,
compiler blockers, uncertain call links, oversized model inputs, selected repair
jobs, and remaining request allowance. Shared declarations come first; then
callee/caller dependencies and functions whose fixes unblock the most coverage.
Security-sensitive call paths can guide additional investigation. Keep all
discovered bodies in the C export regardless of repair priority.

Use an iterative traversal with strongly connected components for recursive
groups and reuse the cached graph. The inspected upstream class runner selects
again after each attempt; its dependency picker traverses remaining candidates
and queries their references each time. Importing that loop directly could add
repeated graph work on our larger inventories. Token/cost estimates should be
labelled estimates and use configured prices, not presented as spending limits.

**5. Use parser-backed identity and source spans where the C is parseable.**

ReAgent has an optional Clang indexer driven by compilation commands. It obtains
definition/body spans from the AST and rejects unsupported or ambiguous rewrites.
This is relevant to ClawMark's increasingly complicated identifier replacement,
prototype extraction, and source mapping.
[Clang indexing](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/parity/clang_index.py#L12).

Use a C token model during initial cleanup and an AST after declarations permit
parsing. Associate definitions and references with binary addresses; prefer
Ghidra token/symbol evidence when available. Preserve our uniquely anchored edit
fallback for code the parser cannot consume. An AST is not a prerequisite for
retaining failed functions in the export.

This may help replace the global-alias regex pass, but there is no measured speed
gain yet. Profile an implementation on the existing 7,345-function case and
compare source hashes and call links. ReAgent's C++ source replacement machinery
does not itself solve ClawMark's target/host ABI conflicts.

**6. Make uncertainty, validation evidence, and failed attempts inspectable.**

ReAgent models evidence gaps with function/site, origin, kind, and reason; its
coverage reports distinguish stale, attempted, accepted, and failed work and show
separate verification results. It can export stored evidence without querying
Ghidra or invoking a model.
[Evidence gaps](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/core/models.py#L296),
[coverage](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/reports/coverage.py#L12),
[snapshot export](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/reports/evidence.py#L20).

Extend `MANIFEST.json` and quality reports with per-function evidence availability,
unresolved indirect calls, inferred types, call-target resolution, and return
uncertainty. Keep inventory coverage, compiler eligibility, and behavioral
evidence as separate fields. A function can be emitted and parseable while its
behavior remains uncertain.

ReAgent also records each model request/response and round result. ClawMark
already records attempt usage and caches accepted work, but richer opt-in local
audit records would help reproduce rejected repairs without paying for a new
call. Store content-addressed payloads with settings and diagnostic hashes.
[Per-call audit records](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/llm/observed.py#L50).

**The isolated checker experiment establishes a boundary on what to copy.**

The supplied evidence contained the original C, a callee count, and P-code opcode
records. The default ReAgent structural tolerances were used. Its LLM checker,
build gates, parity engine, and runtime harness were not invoked. The ClawMark
column concerns permitted edits to that original C, not correctness relative to
an independently analyzed binary.

| Supplied candidate | ReAgent structural result | ClawMark repair guard permits edit |
|---|---|---|
| Unchanged function | PASS | Yes |
| Change `memcpy` length from 16 to 4 | PASS | No |
| Replace `sink_a(x)` with `sink_b(x)` | PASS | No |
| Change a memory offset from 8 to 16 | PASS | No |
| Remove the function's single call | PASS | No |
| Remove its single returned value | PASS | No |
| Remove four distinct calls | FAIL | No |
| Change a constant return from 7 to 8 | FAIL | No |

The full ReAgent pipeline could reject the cases its structural checker misses.
These probes therefore do not rank the end-to-end tools. They show why its
structural checker should supplement, rather than replace, our repair guard.
Exact inputs, opcode evidence, and outcomes are preserved in
[REAGENT_COMPARISON.json](REAGENT_COMPARISON.json).

There are several implementation choices that should stay specific to each
project:

- **Per-function generation plus LLM checking.** A fresh successful first round
  includes at least one generation and one checker call. Its configured budget
  defaults to 80 logical calls per function; ClawMark's default is 100 provider
  attempts shared across the invocation, including its retries. For 1,000 fresh
  successful reversals, the upstream loop therefore implies at least 2,000
  logical calls before additional investigations or retries. This is a call-flow
  inference, not a price or runtime benchmark. Make a second model review a
  selective option after deterministic checks.
  [Loop](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/agents/loop.py#L100),
  [defaults](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/config/schema.py#L106).
- **Whole-graph JSON persistence.** The graph uses a list of edges and rewrites
  its complete JSON state on context ingestion. Adopt its relationships and
  evidence provenance using indexed tables in our store. Its implementation
  would introduce avoidable repeated serialization at our scale.
  [Graph persistence](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/core/knowledge_graph.py#L34).
- **Generic parity thresholds.** Some signals are tied to existing game-project
  stubs or line counts. Short wrappers can be legitimate and security-relevant;
  floating-point and assembly checks must match the target architecture. Use
  applicable checks with explicit evidence, not a universal short-body rule.
  [Parity signals](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/src/re_agent/parity/signals.py#L11).
- **Runtime/emulation harnesses.** The documented upstream benchmark reports
  three specific x86 functions and 21 matching observations, with negative
  controls. It does not establish general large-binary accuracy. Borrow the
  negative-control methodology for our static known-source fixtures; ClawMark's
  current workflow excludes sample execution and emulation.
  [Published experiment](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/docs/validation-0.3.md#L7).

ClawMark already has several of the upstream design ideas: a backend protocol,
cached native analysis, checkpoint/resume, bounded model work, isolated candidate
validation, and persistent acceptance decisions. Reimplementing those would add
less value than repairing the existing export and extending its evidence model.
The upstream verifier can also accept an unknown structural result when other
configured conditions pass; our reports should preserve that distinction rather
than treating acceptance as proof of equivalence.

The recommended implementation order is:

1. **Finish the existing correctness fixes:** preserve native call aliases and
   thunk destinations; reconcile shared declarations with target ABI. Retain the
   global-rename performance work from [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).
   Acceptance: the known 22 direct edges resolve in symbolized and stripped
   fixtures, with explicit thunk redirection, and header-blocked functions become
   eligible for individual checking.
2. **Add structured evidence and a deterministic quality report:** export cheap
   call/layout/return facts first; add cached, selective CFG/P-code evidence.
   Acceptance: independent schema tests and deliberately corrupted candidates
   distinguish detected mismatches from unknowns without model calls.
3. **Index evidence and schedule repairs by dependency:** add preflight planning,
   diagnostic-directed context, recursive-group handling, and affected-file
   revalidation. Acceptance: full export coverage is retained, request budgets
   remain global, and completed resumes perform no new native/model work.
4. **Add optional deeper investigation and review:** only for remaining selected
   functions, within the existing budget. Acceptance: compare incremental benefit
   against the deterministic baseline using the same fixtures and corpus.

Evaluation should continue to separate call-target fidelity, argument/return
recovery, memory widths/offsets, compiler results, runtime, memory, cache reuse,
and provider attempts. Include O0/O2 and stripped variants, and expand the
known-source corpus to ARM32/AArch64. Measure ZeroPath finding quality when actual
scans are authorized; compiler acceptance and structural checks cannot supply
that measurement.

ReAgent publishes an [MIT license](https://github.com/Dryxio/reagent/blob/d12cea338c61898b06a86fe8adb25275fa9d5615/LICENSE).
Retain the applicable upstream copyright and license notices when copying code.
The recommendations above can also be implemented directly against our existing
interfaces. This review adds documentation and probe results, not production
pipeline changes.
