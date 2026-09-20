# C++ export regression: 3cxsbc

Measured on 2026-09-19 using Ghidra 12.1.3, PyGhidra 3.1.0, and Clang 21.1.8.
Input: x86-64 ELF, SHA-256
`11da5f8754e0f564a0dbeda50c9a030bc7d09f383e4f8f6f8aba86c0adff5e83`.

The original scan emitted 7,805 functions but reported zero parseable functions.
Malformed shared headers prevented source validation. Both header repair requests
exceeded the 48,000-byte prompt limit, so neither reached a model provider.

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

## Verification and use

All 110 regression tests passed, including actual native C and C++ fixture
extraction. Ruff formatting, lint, and whitespace checks passed. Fixtures and
the sample were analyzed statically; test runs used no paid models or uploads.

To recheck an existing owned export without provider calls or submission:

```bash
python clawmark.py scan samples/3cxsbc --resume \
  --no-upload --repair off --max-llm-calls 0
```

Successful extraction stays cached; failed functions can be retried. Keep the
cache when updating the exporter. The default scan gate still rejects this
incomplete project. An explicit partial submission is available after reviewing
its reports:

```bash
python clawmark.py upload 3cxsbc_reconstructed --allow-partial
```

Partial submission accepts the recorded gaps; it does not repair invalid source
or establish scanner coverage. See [the Ghidra guide](../guides/GHIDRA.md) and
[fidelity limits](../guides/FIDELITY.md).
