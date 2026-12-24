# Performance measurements

Every number here comes from a run on the machine and date given. Do not mix setups in one table.

## Batch GCD (`pkg/batchgcd`)

One `batchgcd.Compute` call on 2048-bit moduli: product tree, then remainder tree.

| Moduli | Time | Allocated | Allocations | Time against the row above |
| --- | --- | --- | --- | --- |
| 1 000 | 0.74 s | 27 MB | 13 075 | |
| 10 000 | 19.0 s | 330 MB | 130 103 | × 26 |
| 100 000 | 714 s | 3.9 GB | 1 300 538 | × 37 |

**The scaling is not quasi-linear.** The algorithm is, when the multiplication is. `math/big` multiplies large numbers with
Karatsuba, in about n^1.58, which gives × 38 when n is multiplied by 10. The largest steps of the tree dominate, and the
measure tends to that figure. It stays far below comparing every pair, which gives × 100.

"Allocated" is the total over the run, not the peak memory.

## Full scan (`internal/analyze`)

`analyze.Analyze` with the default options (10 000 Fermat rounds) on moduli without a small factor, 8 workers.

| Keys | Time | Allocated | Allocations |
| --- | --- | --- | --- |
| 1 000 | 14.7 s | 18.6 GB | 105 065 503 |
| 10 000 | 179 s | 186 GB | 1 050 367 176 |
| 100 000 | not measured | | |

Up to 10 000 keys the Fermat loop dominates and grows with the number of keys. At 100 000 keys, batch GCD alone takes 12 minutes
and becomes a large part of the total.

## WebAssembly module (`crates/rsa-core-wasm`)

Size of `rsa_core_wasm_bg.wasm` after `wasm-bindgen`, measured on 2026-12-24 with `task wasm:build` (Apple M1, macOS,
Rust 1.99.1, wasm-bindgen 0.2.130, release profile of `Cargo.toml`, no `wasm-opt`).

| Raw | gzip level 9 (Go `compress/gzip`) | Budget (gzip) |
| --- | --- | --- |
| 127 576 bytes | 48 960 bytes | 56 300 bytes |

The budget is `maxGzipBytes` in `dev/wasm/main.go`, about 15 % above the measure. The JavaScript glue is not counted.

## Conditions of the Go measures

Apple M1, 8 cores, 8 GB of memory, macOS, Go 1.27.5, 2026-12-24, one run per size. The machine was busy with other work (load
average between 8 and 20): read these times as an upper bound.

```bash
go test -run '^$' -bench 'BatchGCD' -benchtime=1x -benchmem -timeout 60m ./pkg/batchgcd/
go test -run '^$' -bench 'Scan/10{3,4}$' -benchtime=1x -benchmem -timeout 60m ./internal/analyze/
```

The scan of 100 000 keys exists (`-bench 'Scan/100000$'`) but was not measured: at the rate above it needs more than 40 minutes.

The moduli come from a fixed seed, so every machine measures the same numbers. The 100 000 cases take more than 10 minutes each:
select a size with `-bench 'BatchGCD/10000$'`.
