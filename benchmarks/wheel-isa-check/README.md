# Linux x86-64 Python Wheel SIGILL & AVX Benchmark

This directory contains the reproducible corpus manifest, recorded results, verification script, and MIT-licensed static checkers behind the 30-wheel Linux x86-64 `SIGILL` benchmark published by Clearline Tools.

- **Interactive zero-network browser checker:** <https://clearlinetools.github.io/wheel-native-abi-guard-lab.html>
- **Full engineering note:** <https://clearlinetools.github.io/blog/python-wheel-sigill-avx-check.html>

## Summary of Recorded Results (30 Unmodified PyPI Wheels)

Ground truth was collected by running unmodified Linux x86-64 PyPI wheels in QEMU user-mode 8.2.2 (`-cpu Nehalem`, no AVX/AVX2/AVX-512) with network access disabled (see [`inputs.tsv`](inputs.tsv) and [`probes.tsv`](probes.tsv)). Twenty wheels across 8 projects and 15 releases exited with `SIGILL` (exit code 132); ten safe control wheels (including NumPy and Polars LTS CPU) contained AVX kernels behind runtime CPUID/IFUNC dispatch and succeeded twice.

| Method | Detected / 20 SIGILL | False alerts / 10 safe | Notes |
|---|---:|---:|---|
| `auditwheel 6.8.2` (ISA warnings) | 0 | 0 | Checks GNU properties / manylinux tags, not unguarded AVX execution |
| `abi3audit 0.0.26` | N/A | N/A | Audited 11 stable-ABI members in 7 wheels (0 ABI mismatches); 23 wheels had no abi3 members |
| `elfx86exts 9ebf6de` + [`elfx.py`](elfx.py) | 20 | 10 | Any AVX/AVX2/AVX-512 instruction triggers an alert (flags every runtime-dispatched fat wheel) |
| [`objdump.py`](objdump.py) (initial 75% rule) | 20 | 2 | False alerts on NumPy and StringZilla |
| [`prototype.py`](prototype.py) (107-line `iced-x86`) | 17 | 1 | Missed 3 `ipctk` wheels; 1 false alert on NumPy |
| [`objdump.py`](objdump.py) (post-hoc 90% rule) | 17 | 0 | Threshold chosen after viewing initial 75% results |
| `objdump.py` (leave-one-project-out CV) | 17 | 1 | Out-of-project check; false alert on StringZilla |

An additional 13 wheels from the same product families ([`additional.tsv`](additional.tsv), [`additional-results.tsv`](additional-results.tsv)) showed identical agreement between the 90% `objdump` rule and the `iced-x86` prototype (8/9 SIGILL detected, 1/3 safe false alert on `imops 0.13.0`, 0/1 false alert on `ipctk 1.6.2` which raises a clear `ImportError`).

## Reproduce Verification Locally

```sh
python3 -B verify.py
node --test check.test.mjs
```

If you download the original unmodified wheels listed in [`inputs.tsv`](inputs.tsv) from PyPI into a local directory `$WHEEL_DIR`, you can also verify every wheel SHA-256 and re-run the static scanners offline:

```sh
python3 -B verify.py "$WHEEL_DIR"
OBJDUMP=x86_64-linux-gnu-objdump python3 -B objdump.py "$WHEEL_DIR/<wheel>.whl"
python3 -B prototype.py "$WHEEL_DIR/<wheel>.whl"
```

## Browser Engine (`check.mjs`)

[`check.mjs`](check.mjs) is a zero-dependency JavaScript module that parses ZIP central directories, ELF64 `.text` sections, `.dynsym` (`STT_GNU_IFUNC`), and `.gnu.version_r` (`GLIBC_*`) symbols in-memory. It implements 4 KiB region VEX/EVEX dominance, CPUID/XGETBV/IFUNC detection, localized unguarded EVEX warnings (for the `ipctk 1.6.1` pattern), and `_avx2` sibling skipping.

## License

Original scripts, tables, and documentation in this directory are released under the [MIT License](LICENSE). Third-party wheels on PyPI remain under their respective licenses and are not redistributed here.
