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
| 127 682 bytes | 49 020 bytes | 56 300 bytes |

The budget is `maxGzipBytes` in `dev/wasm/main.go`, about 15 % above the measure. The JavaScript glue is not counted.

Time of the calls in Node 22 on the same machine, one run each. The keys have no small factor, so every check runs.

| `check_key`, modulus | Time | `shared_primes`, set | Time |
| --- | --- | --- | --- |
| 2048 bits | 0.1 s | 250 keys of 2048 bits (64 000 bytes) | 0.3 s |
| 4096 bits | 0.4 s | 1000 keys of 2048 bits (256 000 bytes) | 2.6 s |
| 8192 bits | 2.3 s | 500 keys of 4096 bits (256 000 bytes) | 2.5 s |
| 16 384 bits | 15.5 s | 250 keys of 16 384 bits (512 000 bytes) | 7.0 s |

This is why the binding refuses a modulus over 8192 bits and a set over 256 KiB. A call can still take more than 2 seconds: a page
must run it in a Web Worker.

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
