# Scalable reconstruction, followed by headless Ghidra

## Decisions

- Deterministic emission and validation precede selective AI repair.
- AI naming is enabled by default in combined function/variable batches, as
  requested after the initial scalability work. Keep the configured model and
  support `--no-rename`; see [the naming guide](../guides/NAMING.md).
- Default to 100 provider attempts per invocation, including retries, and one
  worker. Usage that a provider does not report remains unknown.
- Stop uploads on incomplete output unless `--allow-partial` is explicit.
- Preserve interrupted work and original decompiler output.
- Complete and verify radare2 improvements before integrating headless Ghidra.
- After the backend comparison, use Ghidra/PyGhidra as the default for
  `reconstruct` and `scan`, as requested on 2026-09-19. Keep radare2 explicit.

## Phase 1: current pipeline

1. Fix truncated whole-function input and empty type samples. Bound prompts at
   48,000 UTF-8 bytes, context at 8,000 bytes, and individual contextual strings at
   256 bytes. Record structured provider usage and stage metrics; remove paid
   connectivity probes.
2. Introduce independent extraction, normalization, emission, validation, repair,
   and packaging stages. Persist job state in a dedicated SQLite store with
   immutable content-addressed artifacts under `.clawmark-cache/`, outside export
   directories. Leave the vulnerability-analysis database intact. Include backend
   versions/settings and dependent facts in cache identities; commit atomically.
3. Recover shared declarations before emission; preserve address-based identities
   and original operations. Do not exclude function bodies solely because they
   exceed the AI size limit. Remove default tiny-body exclusion. Cache rename
   lookups and use efficient graph traversal. Limit grouped files to 100 functions
   or 256 KiB, isolating oversized functions. Validate headers first and report
   per-function source spans, dispositions, and byte coverage.
4. Repair only diagnostics that block useful output. Try deterministic fixes,
   then uniquely anchored model edits with complete function input. Preserve
   calls, comparisons, constants, and memory operations; reject uncertain changes.
   Revalidate before acceptance and keep the original on rejection. Allow two
   rounds per function/dependency revision. Count every retry against the shared
   request cap, stop on permanent provider errors, and open a circuit after three
   consecutively exhausted transient failures. Serialize backend access; bounded
   model jobs consume immutable inputs.
5. Add `--repair auto|off`, `--rename`, `--max-llm-calls`, `--llm-workers`,
   `--resume`, `--cache-dir`, and `--allow-partial`. Preserve negative flag aliases
   and output overwrite safeguards. Default scan/upload gating to validation and
   coverage; preserve incomplete artifacts and return nonzero on incomplete
   reconstruction. Legacy unknown coverage needs explicit partial-upload consent.

## Phase 2: headless Ghidra

Introduce a backend contract and adapt radare2 without changing its extracted
facts. Add an isolated PyGhidra worker with persistent projects, one writer per
project, reusable decompiler interfaces, and bounded timeouts. Export the same
normalized facts and provenance. Use recovered symbols/types and Function ID
evidence without substituting bodies based on similarity. Pin compatible
Ghidra/PyGhidra dependencies and run under WSL.

Add `--backend radare2|ghidra`, defaulting to Ghidra/PyGhidra after the user's
decision following comparative testing. Preserve explicit radare2 decompiler
choices with `--backend radare2` and reject incompatible options. Include the
pinned Python bindings in the normal installation and document the native
Ghidra/JDK setup. MCP and automatic model escalation are subsequent work.

## Verification and gates

- Run existing invariants plus tests for full function input, sample selection,
  prompt limits, zero-call valid output, interruption/resume, invalidation,
  corruption, concurrent budgets/retries, rejected repair preservation, oversized
  and tiny bodies, bounded grouping, source maps, and strict upload boundaries.
- Benchmark static extraction on local ELF x86-64, ARM32, and AArch64 samples,
  including stripped/static binaries; include synthetic large bodies and 10,000
  functions. Never execute or emulate samples.
- Record extraction time, memory, normalization, validation coverage, request
  usage, and cold/resumed runtime. Keep timing observations separate from
  deterministic test assertions.
- Phase 1 gate: all offline tests pass; completed runs reuse artifacts without
  new model calls; all discovered bodies have truthful dispositions; validation
  coverage is preserved or improved against the measured baseline.
- Ghidra quality target: backend contract tests, no unexplained function/parseable
  coverage loss, complete provenance, and recorded runtime/repair comparisons.
  This was originally a prerequisite to changing the default; the user's
  subsequent decision selects Ghidra while the remaining quality work continues.
- Live ZeroPath quality comparisons require explicitly authorized scans. Compiler
  validation alone establishes neither semantic equivalence nor scanner recall.

## Implementation record

Implemented on `feature/scalable-reconstruction`, including both phases,
comparative measurements, and the subsequent Ghidra default change.

- Phase 1: completed. The staged pipeline, content-addressed artifacts, SQLite
  repair state, bounded attempts and prompts, opt-in naming, complete-body export,
  deterministic declarations, bounded grouping, source spans, coverage and upload
  gates, usage history, and interruption-safe publication are implemented.
- Phase 1 verification: all 249 original invariant checks and the new offline
  contracts pass. Current radare2 exports preserve or improve local validation
  coverage against revalidated baseline artifacts. Completed resumes perform no
  new decompilations or provider calls on the corpus. The 10,000-function fixture
  validates fully and resumes in 3.179 seconds with its oversized body intact.
- Phase 2: implemented after the Phase 1 contracts and corpus checks. The backend
  interface, serialized PyGhidra worker, pinned toolchain, native project
  cache, recovered types/provenance, writer lock, and enforced deadlines are in
  place. All 47 pipeline/backend tests pass with native integration enabled,
  including a killed worker and rejection of a second project writer.
- Ghidra default: selected by the user after comparative testing on 2026-09-19.
  CLI/API reconstruction and scanning, setup, and the single-backend benchmark
  use Ghidra/PyGhidra by default. Paired benchmarks select each backend explicitly.
  Discovery and parseable coverage still differ across the corpus, and the larger
  sample is partial with both backends. The quality target remains unmet;
  validation and upload gates remain in effect.
- Default-change verification: the invariant runner and all 53 pipeline/backend/
  scoring tests pass with native Ghidra enabled. Static CLI and API smoke checks
  verify default reconstruction and local scanning, unchanged source on a cached
  resume, explicit radare2 selection, actionable conflicting-option/missing-
  toolchain errors, and both setup launchers. All checks use zero provider calls
  and no uploads; Ruff passes.
- Live ZeroPath quality gate: not evaluated. No uploads or paid model calls were
  made. Local compiler results do not establish scanner recall or repair quality
  with the user's configured model.

See [BENCHMARK_RESULTS.md](../benchmarks/BENCHMARK_RESULTS.md) for measurements, limitations,
corpus identities, and reproduction commands; [GHIDRA.md](../guides/GHIDRA.md) documents
installation and operation. Evidence-based follow-up work is resolving backend
coverage differences, evaluating real scanner findings when authorized, and
reducing cold checkpoint I/O without losing accepted model work. Ghidra MCP and
automatic model escalation remain outside these two implementation phases.

## Follow-up from the backend comparison

The deterministic follow-up and the ReAgent-inspired recommendations are now
implemented on `feature/scalable-reconstruction`; see [FIDELITY.md](../guides/FIDELITY.md).
They include address-backed aliases/thunks, target declarations and callback
types, token matching, native evidence and quality gating, SQLite reference
retrieval, dependency scheduling, preflight planning, compiler/AST caches, and
static replay. Clang and cross-target source fixtures were added. Optional extra
LLM investigation/review remains deferred. The list below records the original
problems; individual decompiler limitations and actual scanner recall still
require measurement rather than being inferred from implementation.

The known-source experiment in [BACKEND_COMPARISON.md](../benchmarks/BACKEND_COMPARISON.md)
exposed correctness gaps that function counts and local parse coverage did not
catch. The following list records the follow-up requirements from that comparison;
the implementation above addresses them, with measured outcomes and remaining
limitations in [FIDELITY_RESULTS.md](../benchmarks/FIDELITY_RESULTS.md):

1. Preserve every native function alias at definitions, direct calls, and
   function-pointer references. Resolve Ghidra's `FUN_...` names to the same
   emitted identifiers as its address-based internal identities. Preserve
   import-thunk targets when omitting their bodies, so calls still reach the
   external sink. Verify the 22 known direct edges in symbols and stripped
   fixtures, allowing explicitly recorded thunk redirection.
2. Read radare2 cross-references from a supported structured command and
   normalize call and tail-call targets by address. Test the installed 5.9.7
   schema as well as older `callrefs` records; never silently accept an empty
   call graph when the binary has known calls. Abort metadata extraction on
   backend death and avoid caching partial metadata as complete. Stop scheduling
   functions against a dead session instead of reporting thousands of repeated
   body failures after a single deadline expires.
3. Enable required casts for radare2 reconstruction, include the setting in
   extraction identity, and test byte offsets and access widths. Evaluate
   native parameter/return analysis before spending model requests on wrappers.
   Do not infer a safe or equivalent return just to satisfy the compiler.
4. Reconcile recovered declarations with the target ABI and host validation
   environment. The ARM32 `wpa_supplicant` experiment exposes shared-header
   conflicts that block every emitted body; resolve dependencies and symbol
   namespaces while preserving target widths, rather than discarding types.
5. Add explicit call-linkage and argument/return uncertainty to quality reports.
   Keep strict compiler success separate from the existing local gate. Treat
   unsupported wide-integer/array expressions as unresolved until their
   operations can be lowered faithfully.
6. Repeat the source oracle and corpus timings after these changes. Extend the
   known-source corpus to ARM32 and AArch64 before generalizing x86-64 accuracy.
   Measure actual ZeroPath findings only when an external scan is authorized.
7. Profile real-corpus normalization in addition to synthetic orchestration.
   Ghidra's 7,345-body `wpa_supplicant` export still spends about 66 seconds there
   on a completed extraction-cache resume. Preserve operation and source hashes
   when improving identifier/declaration processing. The follow-up profile puts
   62.8 seconds in global-name replacement, mostly regex substitution; optimize
   unusual native alias matching as well as ordinary identifier lookup.
