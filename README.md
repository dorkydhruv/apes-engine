# `monad-apes-engine`

Deterministic Rust reference solver, formal oracle harness, `50,000`-tx tail-latency benchmark suite, and adversarial security & economic evaluation for **Monad MIP 605: Application-Preferred Execution Sequencing (APES)** over **Cadence Multiple Concurrent Proposers (MCP)**.

- **Full Technical Report (`APES-01`..`APES-06` + `BAM-01`..`BAM-04`):** [docs/apes_security_notes.md](docs/apes_security_notes.md)
- **`forum.monad.xyz` MIP-605 Summary Post:** [docs/forum_post_mip605.md](docs/forum_post_mip605.md)

## Quick Reproduction

> **Benchmark Mode Note:** Always pass `--release` when reproducing solver latencies. Debug builds disable LLVM vectorization/inlining on CSR and Tarjan passes and distort timings by >10x; all reported numbers below are measured in `--release` mode.

```bash
# 1. Run all 57 unit, property, fuzz, and O(N^3) pairwise oracle equivalence tests
cargo test --workspace

# 2. Reproduce all 5 MIP 605 spec-level exploits & verified mitigations (APES-01..APES-05)
cargo run --release -p apes-cli -- attacks

# 3. Reproduce all 4 Jito BAM -> Monad APES / Cadence MCP quantitative studies (BAM-01..BAM-04)
cargo run --release -p apes-cli -- bam

# 4. Reproduce p50 / p99 / p99.9 / Max latencies across 1k, 10k, and 50k txs (incl. APES-06 mega-SCC DoS)
cargo run --release -p apes-bench --example latency_report
```

---

## Workspace Crates

| Crate / Document | Purpose |
| :--- | :--- |
| `crates/apes-core` | Strictly deterministic (`BTreeMap`/`BTreeSet` only; `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`, `#![forbid(unsafe_code)]`) MIP 605 §§3.2–3.4 engine: exact `I256` intermediate linear scoring, §3.4 runtime frame checks, twin-bucket condensed preference graph, reverse-CSR + `DemotionRecord` strata barriers, iterative generation-stamped Tarjan SCC solver, Cadence MCP stale/gap nonce handling, `AsymmetricCycleBlame`, `demotion_batch_size` / `max_demotions_per_block` DoS bounds, `max_rank_slippage` sub-slot TTL, `MultiOpinionFeeFloor`, and 1-byte sequencing receipts (`status_byte`). |
| `crates/apes-sim` | Replayable multi-app scenarios (`propamm_example`, `mip605_figure6_helper_cycle`), 5 MIP 605 adversarial exploit & mitigation PoCs (`src/attacks.rs`), and 4 Jito BAM $\to$ Monad APES / Cadence MCP quantitative studies (`src/bam_lessons.rs`). |
| `crates/apes-bench` | Criterion suite (`benches/ordering.rs`) and `p50` / `p99` / `p99.9` / `Max` percentile harness (`examples/latency_report.rs`) across `Acyclic`, `Figure6Bridges`, `DenseMultiHop`, and `GlobalCascade` mega-SCC workloads (`1k / 10k / 50k` txs). |
| `crates/apes-cli` | CLI runner (`info`, `example --format {json,dot}`, `attacks [--json]`, `bam [--json]`). |
| [docs/apes_security_notes.md](docs/apes_security_notes.md) | Full two-part adversarial security & empirical evaluation report (`APES-01`..`APES-06` + `BAM-01`..`BAM-04`). |
| [docs/forum_post_mip605.md](docs/forum_post_mip605.md) | Concise summary note formatted for the `forum.monad.xyz` MIP 605 discussion thread. |

---

## Summary of Key Findings

### 1. Six Adversarial / Specification Findings (`APES-01`..`APES-06`)
- **`APES-06` (Consensus Slot-Budget DoS via 1-Mega-SCC Cascade — `776 ms` $\to$ `36.4 ms`):** Chaining `834` low-fee helper cycles across single-opinion markets merges `~47,500` vertices into **1 block-wide mega-SCC**, forcing `834` sequential Tarjan rescans (`~0.93 ms/demotion` at `50k` txs = **`775.99 ms` p50**, blowing a `100 ms` Cadence slot budget by `~7.8x`). Mitigated via two strictly permutation-invariant rules (fuzz-verified across 1,200 multi-SCC shuffles): (a) `demotion_batch_size = 64` (`k = min(64, max(1, M / 3))`, a deterministic bounded-latency relaxation of §3.3.5 for $M > 5$ that remains verbatim MIP 605 on isolated $\le 5$-tx cycles, cutting `50k` p50 to **`36.39 ms` — `21.5x` speedup**), and (b) `max_demotions_per_block` (executes verbatim §3.3.5 up to iteration $K$, then collapses residual SCC unanimity links to §3.3.1 Default Order in **`42.83 ms`** at $K = 16$).
- **`APES-03` (`int128` Intermediate `a_i * v` Overflow Inside Valid `register()` Bounds):** `(slope = 2^127 - 1, intercept = -2^127, max_parameter = 2)` passes §3.2 `register()`, yet intermediate `slope * 2` overflows signed 128-bit multiplication (C++ `__int128` UB / saturating score collapse). Fixed via two-limb 256-bit `eval_linear_i256`.
- **`APES-02` (`< 4`-Byte Calldata Evasion of `AllOtherSelectors`):** §3.4.1 skipping §3.4.2 on `0..=3`-byte frames lets non-static `receive()`/`fallback()` calls bypass `AllOtherSelectors` catch-all penalties in `U_A(t) = min(...)`.
- **`APES-01` (`multi* > single*` Dummy-App Scope Spoofing):** Permissionless `register()` + upper-bound `interaction_list` lets callers append an uncalled dummy app to flip `singleOutOfSet` $\to$ `multiOutOfSet` unless `register()` enforces `multi*(v) <= single*(v)` at endpoints $v \in \{0, \text{max\_parameter}\}$.
- **`APES-04` (Zero-Helper Same-EOA Nonce Collateral Demotion):** Under §3.3.5 $D = \{d\} \cup (\text{nonce\_successors}(d) \cap Y)$, an earlier multi-app hedge (`nonce = 0`) drags a pure single-opinion `500 gwei` CLOB `CANCEL` (`nonce = 1`) behind a `101 gwei` sniper with zero helper contracts.
- **`APES-05` (State-Dependent Router Catch-22):** Tight single-app declarations face front-run §3.4.2 frame-revert griefing, while superset declarations face multi-opinion cycle demotion into stale `DECLAREDPARAM` reverts.

### 2. Four Production ACE Studies Grounded in Jito BAM (`BAM-01`..`BAM-04`)
- **`BAM-01` (Sub-Slot Rank-Slippage TTL):** `abort_on_demotion` misses 100% of Figure-6 victims (`demotion_count == 0`); `max_rank_slippage = Some(1)` drops degraded toxic fills from `100% -> 0%`, and pairing with `AsymmetricCycleBlame` recovers `50/50` optimal rank-0 Figure-6 fills.
- **`BAM-02` (Cadence MCP Duplicate-Copy Billing):** Protocol-deduplicated header-only billing (`4,000` gas per redundant MCP copy across $P = 5$ proposers) cuts $q = 25\%$ stale-quote snipes from `25.20%` ($k = 1$) to `0.20%` ($k = 5$) and reduces maker slot cost by **44.8%** without TEEs.
- **`BAM-03` (1-Byte Verifiable Sequencing Receipts):** Encodes all 5 provenance states (`Unanimous`, `FeeTieBreak`, `CycleDemoted`, `Wildcard`, `WildcardDeferred`), displacement bit, and canonical `scc_nibble` into `1 byte/tx` (`50 KB` per 50k-tx block).
- **`BAM-04` (Multi-Opinion Priority-Tax Alignment):** Eliminates `0 gwei/gas` Figure-6 priority laundering via a `3x` fee multiplier (`MultiOpinionFeeFloor = 35 gwei/gas` $\implies$ `>= 105 gwei/gas` vs. `100 gwei/gas` victim) while exempting `0 gwei` retail single-opinion cancels and `S`-set keepers.

---

## `--release` Tail-Latency Benchmarks (`1k / 10k / 50k` Txs)

Captured via `cargo run --release -p apes-bench --example latency_report` on Apple Silicon (`aarch64-apple-darwin`, `rustc` `--release`):

| Workload (`--release`) | Txs | SCCs | Demotions | Cap Collapses | Samples | p50 | p99 | p99.9 | Max |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `acyclic_baseline` | 1,000 | 0 | 0 | 0 | 200 | 0.30 ms | 0.70 ms | 0.79 ms | 0.92 ms |
| `acyclic_baseline` | 10,000 | 0 | 0 | 0 | 60 | 3.14 ms | 3.60 ms | 3.60 ms | 3.66 ms |
| `acyclic_baseline` | 50,000 | 0 | 0 | 0 | 25 | **19.67 ms** | 21.40 ms | 21.40 ms | 22.45 ms |
| `figure6_10pct_baseline` | 1,000 | 15 | 33 | 0 | 200 | 0.24 ms | 0.28 ms | 0.28 ms | 0.28 ms |
| `figure6_10pct_baseline` | 10,000 | 78 | 333 | 0 | 60 | 4.42 ms | 4.55 ms | 4.55 ms | 4.57 ms |
| `figure6_10pct_baseline` | 50,000 | 391 | 1,666 | 0 | 25 | **29.98 ms** | 30.39 ms | 30.39 ms | 30.51 ms |
| `figure6_10pct_asymmetric` | 50,000 | 391 | 1,666 | 0 | 25 | **29.30 ms** | 29.73 ms | 29.73 ms | 29.84 ms |
| `dense_multihop_15pct_baseline` | 10,000 | 189 | 400 | 0 | 60 | 4.28 ms | 4.54 ms | 4.54 ms | 4.73 ms |
| `dense_multihop_15pct_baseline` | 50,000 | 958 | 2,000 | 0 | 25 | **33.29 ms** | 34.78 ms | 34.78 ms | 36.08 ms |
| `dense_multihop_15pct_asymmetric` | 50,000 | 958 | 2,000 | 0 | 25 | **33.05 ms** | 33.28 ms | 33.28 ms | 33.39 ms |
| `global_cascade_5pct_baseline` (1-Mega-SCC DoS) | 50,000 | 1 | 834 | 0 | 25 | **775.99 ms** | 780.40 ms | 780.40 ms | 789.36 ms |
| `global_cascade_5pct_asymmetric` (1-Mega-SCC DoS) | 50,000 | 1 | 834 | 0 | 25 | **783.01 ms** | 788.51 ms | 788.51 ms | 792.37 ms |
| `global_cascade_5pct_cap16` (`max_demotions = 16`) | 50,000 | 1 | 16 | 1 | 25 | **42.83 ms** | 43.34 ms | 43.34 ms | 43.36 ms |
| `global_cascade_5pct_batch64` (`batch_size = 64`) | 50,000 | 1 | 14 | 0 | 25 | **36.39 ms** | 36.80 ms | 36.80 ms | 37.11 ms |

---

## Validator Integration Path & Commit Lineage

### Intended Monad Client Boundary (`category-labs/monad-bft` $\to$ `category-labs/monad`)
1. **Consensus / Cadence MCP Merger (`category-labs/monad-bft`):** Merges the $P$ finalized concurrent proposer transaction lists for the slot, deduplicates identical `(sender, nonce, tx_hash)` copies (billing header/sig-verify gas only per `BAM-02`), and hands the deduplicated batch + known on-chain `base_nonces` to `apes_core::resolve_with_base_nonces`.
2. **Block Translation & EVM Execution (`category-labs/monad`):** Runs deterministic DAG resolution + pre-execution `max_rank_slippage` TTL pruning (`BAM-01`) inside the sub-100 ms translation window, feeds conflict-free `waves`/`lanes` to parallel execution workers, enforces §3.4 sub-frame method/`DECLAREDPARAM` checks (`apes_core::runtime`, hardened for `< 4`-byte catch-all frames per `APES-02`), and commits the 1-byte `status_byte` (`BAM-03`) to each transaction receipt.

### Reference Commit Lineage
- `58e6342` (`init`): Core 4-crate workspace, twin-bucket + reverse-CSR Tarjan solver, $O(N^3)$ MIP-605 reference oracle, Cadence nonce-gap audit, and baseline Criterion harness.
- `80ef119` (`core`): Exact two-limb `I256` linear scoring, MIP-605 §3.4 runtime frame checker, BAM receipt/TTL/fee-floor primitives, and `APES-06` mega-SCC batch/bounded demotion bounds.
- `8326f28` (`sim, bench, cli`): Reproducible `APES-01`..`APES-05` PoCs, `BAM-01`..`BAM-04` quantitative Cadence MCP studies, Graphviz DOT exporter, and `50k`-tx mega-SCC latency report.
- `228dbb6` (`docs`): Root `README.md`, full technical evaluation report, and `forum.monad.xyz` summary note.
