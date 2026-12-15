# Third-party crates in sb-cloud-search

The crates a default build can link (normal dependencies, transitively, including platform-specific ones such as the
Windows crates; dev-dependencies used only by tests aren't
listed). All are permissively licensed. Versions are pinned by `Cargo.lock`. Regenerate this list when it changes.

| crate | version | license |
|---|---|---|
| aho-corasick | 1.1.5 | Unlicense OR MIT |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 |
| bstr | 1.14.0 | MIT OR Apache-2.0 |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 |
| crossbeam-deque | 0.8.8 | MIT OR Apache-2.0 |
| crossbeam-epoch | 0.9.21 | MIT OR Apache-2.0 |
| crossbeam-utils | 0.8.23 | MIT OR Apache-2.0 |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 |
| digest | 0.10.7 | MIT OR Apache-2.0 |
| generic-array | 0.14.7 | MIT |
| globset | 0.4.22 | Unlicense OR MIT |
| hmac | 0.12.1 | MIT OR Apache-2.0 |
| ignore | 0.4.35 | Unlicense OR MIT |
| itoa | 1.0.19 | MIT OR Apache-2.0 |
| libc | 0.2.191 | MIT OR Apache-2.0 |
| log | 0.4.35 | MIT OR Apache-2.0 |
| memchr | 2.8.4 | Unlicense OR MIT |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 |
| quote | 1.0.47 | MIT OR Apache-2.0 |
| regex-automata | 0.4.19 | MIT OR Apache-2.0 |
| regex-syntax | 0.8.12 | MIT OR Apache-2.0 |
| same-file | 1.0.6 | Unlicense/MIT |
| serde | 1.0.230 | MIT OR Apache-2.0 |
| serde_core | 1.0.230 | MIT OR Apache-2.0 |
| serde_derive | 1.0.230 | MIT OR Apache-2.0 |
| serde_json | 1.0.157 | MIT OR Apache-2.0 |
| sha2 | 0.10.9 | MIT OR Apache-2.0 |
| subtle | 2.6.1 | BSD-3-Clause |
| syn | 3.0.10 | MIT OR Apache-2.0 |
| typenum | 1.20.1 | MIT OR Apache-2.0 |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| walkdir | 2.5.1 | Unlicense/MIT |
| winapi-util | 0.1.11 | Unlicense OR MIT |
| windows-link | 0.2.1 | MIT OR Apache-2.0 |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 |
| zmij | 1.0.23 | MIT |

Direct dependencies and why:
- `regex-syntax`: the regex parser; the planner reads its HIR, and verification compiles the same HIR.
- `hmac`, `sha2`: keyed names and the test sealer (production sealing is the rustic_core fork's `seal_extension`, phase 2).
- `regex-automata`: verification on the real bytes (rg's regex engine), compiled from the planner's HIR.
- `serde`, `serde_json`: the `.ipynb` extractor (typed parsing; outputs are skipped unbuilt).
- `ignore`: path filters with rg's own `-g` semantics (its gitignore-style overrides); its directory-walking parts are unused here.
