# Reconstruction scalability review

Reviewed baseline: `3171899` (2026-09-18). The intended output is reconstructed C
for ZeroPath, with findings traceable to binary addresses.

## Findings

1. Whole-function rewriting sends only the first 3,000 characters, then replaces
   the entire body. A fake-provider check accepted a 35-character replacement for
   a 3,902-character function whose final call was absent from the prompt. This
   can erase the behavior a scanner needs to inspect.
2. Reconstruction performs function naming, variable naming, rewriting, and type
   inference before validation. For 10,000 functions eligible for every pass,
   this is roughly 20,800 requests before retries. Naming should be optional and
   repairs should follow deterministic emission and validation.
3. Reconstruction has no intermediate persistent state. Unlike `analyze`, it
   cannot reuse completed functions after interruption. Cache each stage with
   explicit input, backend, settings, prompt, and model identities.
4. Shared context repeats the longest 50 strings without bounding their lengths.
   One synthetic 100,000-character string produced 100,049 characters of context.
   Select references relevant to each function and bound complete requests.
5. Type inference stops at the first oversized sample. The largest-first ordering
   can produce a paid request with no code, even when later samples fit.
6. Connected-component grouping has no maximum size. A synthetic 1,001-function
   graph produced one `main.c`, increasing the coverage affected by a parse error.
7. Renaming rebuilds a binary-wide alias lookup for each function. Synthetic
   100/200/400-function passes took 0.035/0.145/0.583 seconds respectively on the
   review machine. Cache the lookup by mapping revision and use efficient graph
   queues. These are microbenchmarks, not whole-binary throughput measurements.
8. Reconstruction always requests deep analysis and issues repeated metadata
   queries. `PARALLEL_ANALYSIS` is documented but unused. Persist extracted facts
   and serialize backend access while allowing bounded independent model jobs.
9. `MAX_FUNCTION_SIZE` currently removes large bodies from the exported project.
   AI eligibility and export coverage should be separate decisions.
10. `scan` requires successful AI rewriting. Its gate should instead evaluate
    validation and coverage, accepting complete output that needed no model calls.

The existing reconstruction invariant suite passed during review. Targeted checks
used fake providers. No paid model calls, sample execution, or uploads were used.

## Recommended architecture

Analyze once and cache -> recover shared facts/types -> emit normalized C ->
validate -> repair specific unresolved problems within a budget -> revalidate ->
package for ZeroPath. Preserve original artifacts, address identity, and explicit
coverage gaps throughout. Syntax success does not prove behavioral equivalence.

## Backend choice

Recent local runs already use `pdg`, Ghidra's native decompiler within radare2.
[r2ghidra](https://github.com/radareorg/r2ghidra) supplies the decompiler component,
not the complete Ghidra analysis environment.

After improving orchestration, integrate full headless Ghidra through
[PyGhidra](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/PyGhidra/src/main/py/README.md).
Its persistent projects and direct Python API suit bulk extraction. Compare
coverage, repair requests, memory, and runtime on the same binaries before
changing the default. No comparative Ghidra benchmark was performed in the review.
The subsequent [backend comparison](../benchmarks/BACKEND_COMPARISON.md) records those results;
the user then selected Ghidra/PyGhidra as the default on 2026-09-19.

[GhidraMCP](https://github.com/LaurieWired/GhidraMCP) is useful for interactive
investigation; its documented GUI-plugin workflow is not the proposed bulk
reconstruction controller.

[Function ID](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/FunctionID/src/main/doc/fid.xml)
and [BSim](https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GhidraClass/BSim/README.md)
can provide identification and similarity evidence. Similarity does not justify
automatically replacing code or assuming an unknown library variant is safe.
