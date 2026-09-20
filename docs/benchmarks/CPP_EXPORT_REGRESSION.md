# C++ export regression: 3cxsbc

Measured on 2026-09-19 using Ghidra 12.1.3, PyGhidra 3.1.0, and Clang 21.1.8.
Input: x86-64 ELF, SHA-256
`11da5f8754e0f564a0dbeda50c9a030bc7d09f383e4f8f6f8aba86c0adff5e83`.

The original scan emitted 7,805 functions but reported zero parseable functions.
Malformed shared headers prevented source validation. Both header repair requests
exceeded the 48,000-byte prompt limit, so neither reached a model provider.
The first measurements below are historical. The follow-up at the end records
the subsequent import correction and successful local upload eligibility check.

## Export changes

- Normalize complete C++ namespaces, template specializations, and destructors;
  preserve separate type and function identities.
- Preserve Ghidra pointer-offset annotations as comments in C declarations.
- Export omitted callback/dynamic-string types from native type tokens, with
  source digests and offsets protecting identical names in different contexts.
- Represent opaque classes using their recorded byte extents and keep inferred
  layout provenance.
- Preserve pointer-to-array return types in both definitions and prototypes.
- Give imported C++ functions distinct C names. Resolve overloads only with
  consistent native prototypes and call edges selecting one external target.
- Show initial validation errors and extraction gaps in the terminal.

## Results

A fresh native pass reproduced all eight extraction failures and cached the
7,805 successful bodies with the new type evidence. The final exporter was then
checked by replaying those immutable facts through normalization, emission,
compiler validation, and evidence checks in an isolated workspace.

| Measurement | Original scan | Final export replay |
|---|---:|---:|
| Discovered functions | 8,749 | 8,749 |
| Emitted functions | 7,805 | 7,805 |
| Functions passing the local syntax gate | 0 | 6,945 |
| Shared-header blocking diagnostics | 12 | 0 |
| Source blocking diagnostics | Not checked | 15 |
| Source files with blocking diagnostics | Not checked | 9 |
| Native extraction failures | 8 | 8 |
| Provider attempts | 0 | 0 |

The final replay also retains **30,353 other type diagnostics**. Passing the local
syntax gate does not establish a valid AST for every operation, semantic
equivalence, or ZeroPath coverage. Counts are conservative across source groups:
a blocking error in one function marks every function in that file unresolved.

The eight native failures are:

| Addresses | Ghidra result |
|---|---|
| `0x274734`, `0x27478d`, `0x274ecf` | Cannot properly adjust input varnodes |
| `0x3715bb`, `0x37167e`, `0x3717a6`, `0x372583`, `0x37265b` | Decompiler timeout |

The remaining syntax blockers include overloads without a unique caller-specific
target, an unsupported `int3` cast, `BADSPACEBASE`, and malformed indexed
expressions. Remaining type diagnostics include undeclared globals, indirect-call
types, and inferred parameter/return mismatches. Those require further native
type/symbol recovery and export work; increasing the model budget does not fill
the missing native bodies.

The final replay took about 114 seconds **after loading cached facts**, with
about 98 seconds in validation. It used a workspace and replay store under WSL
`/tmp`. A separate fresh native pass took about 513 seconds for extraction,
including five 60-second timeouts. These measure different stages and storage
locations; they are not an end-to-end speed comparison.

## Verification of the first export fix

All 110 regression tests passed, including actual native C and C++ fixture
extraction. Ruff formatting, lint, and whitespace checks passed. Fixtures and
the sample were analyzed statically; test runs used no paid models or uploads.

To recheck an existing owned export without provider calls or submission:

```bash
python clawmark.py scan samples/3cxsbc --resume \
  --no-upload --repair off --max-llm-calls 0
```

At this stage, the default scan gate still rejected the incomplete reconstruction.
The following changes address those remaining blockers.

## Follow-up: ELF import and native source bindings

A fresh comparison reproduced the same 8,749-function inventory with Ghidra's
default image base of `0x100000`. Importing this ELF at its linked base of zero
produced 10,852 functions. The three input-varnode failures were incorrect
function starts inside a larger function; the five timed-out entries were in
non-executable data. The corrected import removes those erroneous entries and
recovers additional code. This comparison used fresh native projects, ruling
out stale cache contents as the explanation.

ClawMark now preserves zero-based ELF shared objects/PIEs at zero, using Ghidra's
ELF parser to identify their preferred base. Ghidra otherwise chooses a synthetic
base for these inputs; see the pinned [ELF loader implementation](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/Base/src/main/java/ghidra/app/util/opinion/ElfLoaderOptionsFactory.java).
The import policy participates in the native project identity, so earlier
analysis cannot be silently reused after the address policy changes.

Two exporter changes resolve the remaining source errors:

- Bind each printed C++ call to its own native instruction target, preserving
  distinct overloads within one caller. Calls in shared tails require matching
  instruction references even when outside the function's listed ranges.
- Export omitted native byte references as elements of incomplete arrays.
  Their containing object extent and initializer stay unknown. These bindings,
  like type bindings, require the original source digest and exact token spans.

| Measurement | Reported scan after first fixes | Corrected native extraction and export |
|---|---:|---:|
| Discovered functions | 8,749 | 10,852 |
| Emitted functions | 7,805 | 9,916 |
| Functions passing the local syntax gate | 6,945 | 9,916 |
| Import/linkage entries excluded | 936 | 936 |
| Native extraction failures | 8 | 0 |
| Blocking source diagnostics | 15 | 0 |
| Source files with blocking diagnostics | 9 | 0 |
| Other type diagnostics | 30,353 | 36,506 |
| Provider attempts | 9 (failed requests) | 0 |
| Recorded coverage complete | No | Yes |

The corrected run emitted all 9,916 discovered non-import functions, covering
1,474,559 native bytes. Its quality report records 1,996 passing properties,
zero confirmed mismatches, and 14,341 unknown properties. The remaining type
diagnostics and unknowns limit semantic confidence; these counts measure the
existing local syntax/coverage gate, not compiler cleanliness or scanner recall.

The real `scan --no-upload --repair off --max-llm-calls 0` run completed in about
381 seconds, including 168 seconds extracting fresh C/evidence and 189 seconds
in validation/evidence checks. It reused the corrected native analysis and used
a WSL `/tmp` cache and output. A subsequent `--resume` completed in 20.3 seconds,
with zero decompilations and 109 cached compiler checks. Earlier timings used
different storage and analysis cache states; these are not a controlled speed
ratio against the user's NTFS workspace.

The production upload validator also passed with its default settings, without
`--allow-partial`, in 67.5 seconds. This was a local check; no ZeroPath submission
or model request was made. All 118 regression tests passed, including native
PIE/C++ exception addresses, two overloads in one caller, and an undefined byte
table. Formatter, lint, and whitespace checks also passed.

To refresh the existing reconstruction and then submit it through the normal
scan flow, using the same cache that owns that output:

```bash
python clawmark.py scan samples/3cxsbc --resume --repair off --max-llm-calls 0
```

Add `--no-upload` for a local-only check. The first run after this importer update
performs fresh native analysis; later runs reuse the corrected project and
completed extraction. For a new output under WSL, placing the cache in the Linux
filesystem can also reduce filesystem overhead. See [the Ghidra guide](../guides/GHIDRA.md)
and [fidelity limits](../guides/FIDELITY.md).
