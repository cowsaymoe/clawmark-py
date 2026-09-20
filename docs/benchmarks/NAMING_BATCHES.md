# Batched naming regression

Measured on 2026-09-19. This measures request packing and source preservation;
it does not measure real-model naming accuracy, inference latency, or dollars.
No real model requests or ZeroPath uploads were made.

## Synthetic request count

`tests/test_naming.py` supplies 130 small complete functions, each with one local
parameter to rename, to a recording fake provider. All 130 function names and
130 parameters are changed in three requests containing 64, 64, and 2 functions.

The previous two-pass scheduler would require 11 function-name requests (batches
of at most 12) and 130 variable-name requests for these same small inputs: 141
requests before retries. The new scheduler needs three combined requests. Both
Claude Code and Codex adapters are tested with mocked subprocess responses to
verify that each complete batch uses one CLI invocation and the native JSON schema.

## Large ELF planning

Input: local `samples/3cxsbc`, SHA-256
`11da5f8754e0f564a0dbeda50c9a030bc7d09f383e4f8f6f8aba86c0adff5e83`.
Reconstruction used Ghidra 12.1.3 / PyGhidra 3.1.0 and its cached native extraction.

The production scan pipeline ran with naming enabled, `--repair off`,
`--max-llm-calls 0`, and `--no-upload`. A measurement wrapper around the real batch
planner counted complete requests without dispatching them. Limits were 64
functions, 48,000 request bytes, and an estimated 8,000 response tokens per batch.

| Measurement | Result |
|---|---:|
| Emitted functions passing the syntax gate | 9,916 |
| Functions eligible for naming | 9,751 |
| Eligible local variables | 33,443 |
| Functions fitting complete naming requests | 9,750 |
| Planned combined batches | 351 |
| Largest complete request | 47,993 UTF-8 bytes |
| Total serialized request size | 14,757,217 bytes |
| Provider attempts made | 0 |

One function exceeds the complete-request limits and keeps its recovered names.
The byte measurements include request envelopes and schemas; they are not model
token counts. Before deduplicating native context, the same planning exercise
needed 435 batches and 19,328,358 serialized bytes. Sharing repeated ABI, type,
and import records within each batch reduced these to the values above.

The default shared budget is still 100 attempts per invocation. A complete fresh
naming pass for this sample would require more than one invocation at that budget,
even with no retries. `--resume` reuses each function's completed decisions and
continues the remaining work. The zero-call measurement deliberately leaves all
AI naming pending; passing the syntax gate is not evidence of semantic naming
accuracy or a clean native build.

The full 137-test suite passed with native Ghidra checks enabled. Regressions cover
scoped variable mappings, symbol/local collisions, preserved literals and fields,
shared context references, complete UTF-8 requests, response sizing, parallel
request budgets and retries, partial-response recovery, changed batch membership,
and reuse of unchanged function decisions. See [the naming guide](../guides/NAMING.md)
for configuration and output locations.
