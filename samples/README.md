# ClawMark test sample

`vulnsample.c` is a deliberately vulnerable program used to test ClawMark. It is
first-party test fixture code, unlike `test_files/`, which holds third-party
binaries.

It serves two purposes at once:

1. **Ground truth for reconstruction.** The source is right here, so decompiled
   output can be compared against exactly what the compiler consumed — which is
   the only way to tell "the decompiler recovered this correctly" from "the
   decompiler produced something plausible."
2. **Known-answer test for the scan.** Every vulnerability is intentional and
   tagged with its CWE, so a scan that misses one is a false negative you can
   point at rather than guess about.

## Building

```bash
make            # vulnsample          -- symbols intact, easiest to compare
make stripped   # vulnsample_stripped -- no symbol table, the realistic case
```

Built at `-O1 -no-pie`. Optimization is deliberate: `-O0` flatters a decompiler
in ways real binaries do not. `-no-pie` keeps addresses fixed so source and
output are easier to line up by hand.

The functions have external linkage on purpose. As `static`, GCC inlined all but
one of them into `main` at `-O1`, leaving nothing to reconstruct.

## Planted vulnerabilities

| Function | CWE | Issue |
|---|---|---|
| `record_create` | CWE-120 | `strcpy` into a 32-byte field with no length check |
| `alloc_notes` | CWE-190 | `count * size` can wrap before `malloc` |
| `log_event` | CWE-134 | user-controlled string used as a format argument |
| `export_record` | CWE-78 | user input concatenated into a `system()` command |
| `load_profile` | CWE-22 | path joined without normalization, so `../` escapes |
| `delete_record` | CWE-416 | fields read after the record is freed |
| `set_admin` | CWE-787 | upper-bound check only, so a negative index writes OOB |
| `authenticate` | CWE-208 | `strcmp` on a secret leaks length by timing |
| (file scope) | CWE-798 | hardcoded API token |

## Usage

```bash
python clawmark.py reconstruct samples/vulnsample --output /tmp/vs --force
python clawmark.py scan samples/vulnsample --sarif /tmp/vs.sarif
```

## Do not run it

These binaries are for static analysis only. Nothing here needs to execute to be
analyzed, and `export_record` passes attacker-controlled text to `system()`.
