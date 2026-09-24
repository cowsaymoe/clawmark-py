# Reconstruction evidence and repair planning

The deterministic reconstruction pipeline keeps native identities through C
emission, checks selected properties against exported evidence, and plans model
repairs after compilation. Ghidra/PyGhidra remains the default. Extra LLM
investigation and independent model review are deferred.

## Usage

```bash
# Export C, validate it, and inspect the repair plan without creating a provider.
python -m clawmark reconstruct ./binary -o ./out --plan-only

# Reuse that export and run ordinary bounded diagnostic repairs.
python -m clawmark reconstruct ./binary -o ./out --resume --max-llm-calls 100

# Request additional static CFG/P-code for at most 25 selected functions.
python -m clawmark reconstruct ./binary -o ./out --resume --repair off \
    --evidence selective --max-evidence-functions 25

# Recheck exported evidence against the actual current C, without a backend/model.
python -m clawmark.validation.quality ./out --report ./quality-replay.json
```

`--plan-only` still performs or reuses native extraction and writes a complete
deterministic export. It skips both naming and repair requests, even if `--rename`
was also supplied. Compilation or coverage failures retain the plan and C and
return nonzero under the normal reconstruction gate. Plan generation is not a
promise that every proposed repair can fit the prompt or succeed.

Both `reconstruct` and `scan` accept `--evidence basic|selective` and
`--max-evidence-functions` (default 100). Basic evidence reuses the ordinary
decompilation. Selective evidence prioritizes mismatches, then other unresolved
functions in stable address order. Its function limit includes cached selections:
a resume does not silently select another batch. This limit is independent of
the existing global provider-attempt limit. Native queries remain serialized.

## Compiler toolchain

Clang is recommended for AST checks and target-aware validation. Install `clang`,
`llvm`, and `lld` through the system package manager, or set `CLANG_PATH` to an
existing Clang executable. `LLVM_BIN_DIR` can point to the directory containing
LLVM's linker, nm, objdump, and strip tools for the cross-target fixture benchmark.
These are native tools, not additional Python packages. `scripts/setup_environment.py` checks for
Clang and reports the available fallback.

The target mappings cover ELF x86-32, x86-64, ARM32, and AArch64, including
big-endian ARM variants, plus Windows PE x86-32 and x86-64. Windows validation
uses the Windows ABI, including 32-bit `long` on 64-bit targets. Ghidra exports
pointer, integer, and long sizes. Its C
headers use compiler resource headers and project-local library declarations,
avoiding host POSIX typedefs and macros. Known standard sink names/signatures are
retained; other prototypes come from recovered types. Callback declarators are
rendered inline when Ghidra's transient type names would otherwise be undefined.
Explicit `pointer32` and `pointer64` aliases retain pointer semantics and their
declared widths with Clang's Microsoft extensions. Other compilers supply only
the alias matching their native pointer width; unsupported widths remain errors.
Recovered `wchar_t` definitions receive a separate name to retain their signedness
and size without conflicting with the compiler's standard headers.

GCC remains the syntax-check fallback. Missing Clang, unsupported targets, missing
data organization, invalid ASTs, and uncertain calling conventions are not proof
of target fidelity. They remain evidence gaps. Neither toolchain runs a sample.

The explicit radare2 backend enables `pdg` casts to retain access widths and
pointer arithmetic. This can expose blocking diagnostics in `BADSPACEBASE`
fragments and other unsupported decompiler expressions. Such bodies remain in
the export and their failures are reported; the measured tradeoff is recorded in
[FIDELITY_RESULTS.md](../benchmarks/FIDELITY_RESULTS.md).

## Output and interpretation

PE loader entries come from `AddressOfEntryPoint`, including when a DLL's many
exports make native entry enumeration ambiguous. The export labels loader roles
as `pe_entry`, `dll_entry`, or `driver_startup`. These can wrap the application's
`main`, `DllMain`, or `DriverEntry`; their original ABI types stay unchanged.
MSVC console startup can also identify `main`/`wmain` through a reachable native
CRT call chain, matching source tokens, and argument widths. When arguments are
optimized away, an unchanged native call result returned after CRT cleanup can
establish the application routine. Conflicting narrow and wide CRT matches retain
the name `application_main` and both alternatives.
Established startup parameters get names such as `driver_object`, `argc`, and
`argv`. `native_role` and `native_variable_renames` record these separately from AI.

Use `scan --require-naming` or `upload ./out --require-naming` when completed
function/variable naming is required before ZeroPath submission. Every eligible
function must have a naming decision; provider failures, exhausted budgets, and
oversized requests block this gate even with `--allow-partial`. Meaningful native
names remain intact and uncertain locals may keep their original names. This is
a naming coverage requirement, not proof that every inferred name is correct.
The ordinary compilation, provenance, coverage, and evidence gates still apply.

C++ calls use their own native instruction targets before lexical normalization,
including internal overloads with identical printed names in one caller. Complete
operator and MSVC local-scope spellings become C identities; a short alias cannot
rewrite only the suffix of a qualified name. Changes to that parser refresh native
source-token bindings while preserving the analyzed Ghidra project.
Address-taken callbacks require agreement between the token's native symbol storage,
a function entry, and an instruction reference, so duplicate destructor names retain
their distinct targets.

| Artifact | Meaning |
|---|---|
| `MANIFEST.json` | Addresses, emitted symbols/spans, coverage, source hashes, and quality/evidence hashes; schema 3. |
| `QUALITY_REPORT.json` | Per-function `pass`, `mismatch`, or `unknown` checks and recovered-layout comparisons. |
| `EVIDENCE.json` | Binary identity, symbol/thunk registry, type layouts, basic native packets, and selected CFG/P-code packets. |
| `REPAIR_PLAN.json` | Remaining compiler blockers, ordered jobs, oversized input estimates, dependency groups, cache state, and request ceiling. |
| `TARGET.json` | Target metadata used for compilation. |
| `compile_commands.json` | Portable compiler arguments and source paths relative to the project root. |

**A pass covers only its named property.** The checker does not prove semantic
equivalence, recover all missed functions, or establish ZeroPath finding recall.
Mapped direct call targets require native instruction references, matching Ghidra
source tokens/P-code sites, and an unambiguous valid source AST. Repeated targets,
tail calls, indirect calls, incomplete evidence, and unsupported mappings stay
unknown. Simple constant returns can be corroborated by a bounded straight-line
instruction P-code analysis; branches and unsupported operations invalidate that
proof. This inspects IR statically and does not emulate the sample.

The comparison contract also supports independently established argument and
memory facts. Ghidra's ordinary recovered arguments and memory-access summaries
are inferred; they do not become blocking proofs simply because they exist.
Recovered layout checks compare C size, alignment, and field offsets with the
recovered registry. A disagreement with an inferred layout remains unknown until
corroborated. Deliberate corruption tests exercise the established-fact contract.

New exports with confirmed mismatches are partial and require `--allow-partial`
for scanning/upload. Unknown evidence alone does not block them. Upload also
requires current compilation, complete coverage, matching source hashes, and
matching quality/evidence/target files. Missing or stale new-format evidence
requires regeneration or explicit partial handling. Legacy manifests retain the
existing coverage/compilation gate and have unknown evidence quality.

Replay writes a separate report outside the owned export. It does not bless
manual edits by updating the export's provenance. Resume retains the existing
manual-edit protection.

## Caching and scheduling

SQLite indexes binary-scoped calls and references to functions, types, layouts,
imports, globals, and strings. Diagnostics can retrieve a named declaration even
when a shared header cannot compile. Context includes whole records within byte
limits and counts omissions; target function bodies remain intact.

Repair scheduling computes recursive dependency groups iteratively, repairs
shared headers first, then visits callee groups with stable impact ordering.
Scheduling never determines which bodies are exported. Candidate acceptance
requires the existing operation guard, fewer compiler blockers without new
blockers, and no new confirmed mismatches. Restored candidates are rechecked.

Native analysis identities exclude exporter/evidence versions, so exporter changes
can reuse existing Ghidra projects. Derived artifacts have separate schema keys.
SQLite additions preserve old repair history; incompatible extraction/source or
dependency revisions are not silently reused. Source compiler and AST caches
include source, all project headers, compiler identity, and target flags. Treating
all shared headers as dependencies conservatively rechecks all units after a
header change; body-only changes reuse other units' results.

Basic packets store compact memory/return summaries. Full typed P-code and CFGs
are retained only for selective requests. Per-function evidence limits create
explicit gaps rather than truncating C. Completed resumes reuse extraction,
compiler/AST results, and selected evidence without new native/model calls.

## Verification

```bash
python -m tests.test_reconstructor
python -m unittest tests.test_pipeline tests.test_backends tests.test_comparison tests.test_fidelity
CLAWMARK_TEST_GHIDRA=1 python -m unittest tests.test_backends
python -m benchmarks.benchmark_fidelity --report ./cross-target-fidelity.json
python -m benchmarks.compare_backends --trials 1 --report ./backend-fidelity.json
```

The cross-target fixture uses Clang/LLVM to compile, strip, and inspect trusted
ARM32/AArch64 O0/O2 variants. It checks an independent symbol/disassembly oracle
before testing exports. Its binaries are never executed. The paired comparison
retains literal call-edge scores and separately reports edges preserved through
explicit import-thunk redirection. Historical benchmark reports are unchanged.

The techniques are implemented within ClawMark's existing architecture; ReAgent
and Ghidra MCP are not runtime dependencies. No additional model checker is
enabled, and the configured model and retry-inclusive global budget are retained.

See [FIDELITY_RESULTS.md](../benchmarks/FIDELITY_RESULTS.md) for the measured accuracy, runtime,
cache behavior, and remaining limits of this implementation.
