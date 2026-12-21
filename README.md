# `monad-apes-engine`

Deterministic Rust reference solver, formal oracle harness, `50,000`-tx tail-latency benchmark suite, and adversarial security & economic evaluation for **Monad MIP 605: Application-Preferred Execution Sequencing (APES)** over **Cadence Multiple Concurrent Proposers (MCP)**.

- **Full Technical Report (`APES-01`..`APES-06` + `BAM-01`..`BAM-04`):** [docs/apes_security_notes.md](docs/apes_security_notes.md)
- **`forum.monad.xyz` MIP-605 Summary Post:** [docs/forum_post_mip605.md](docs/forum_post_mip605.md)

## Quick Reproduction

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
- **`APES-06` (Consensus Slot-Budget DoS via 1-Mega-SCC Cascade — `776 ms` $\to$ `36.4 ms`):** Because single-opinion swaps on a market already form a top-to-bottom chain (`score_max -> ... -> score_min`), bridging above `score_max` and below `score_min` pulls the entire market chain into one SCC; linking `834` helper cycles (`5%` of a `50k`-tx block) merges `~47,500` vertices into **1 block-wide mega-SCC**, forcing `834` sequential Tarjan rescans (**`775.99 ms` p50**, `~7.8x` over a `100 ms` budget). Tested two strictly permutation-invariant **latency-bounding relaxations of §3.3.5** (not drop-in §3.3.5 equivalence once triggered): `demotion_batch_size = 64` (**`36.39 ms` p50**, verbatim §3.3.5 for $M \le 5$, batch relaxation for $M > 5$) and `max_demotions_per_block = 16` (**`42.83 ms` p50**, verbatim §3.3.5 up to cap $K$, then Default-Order collapse).
- **`APES-03` (Signed `int128` Intermediate `a_i * v` Overflow Inside Valid `register()` Bounds):** `(slope = 2^127 - 1, intercept = -2^127, max_parameter = 2)` passes §3.2 endpoint `register()` checks, yet intermediate `slope * 2` overflows **signed** 128-bit multiplication (C++ signed `__int128` UB, whereas unsigned wraps and saturating math collapses ties). Fixed via widened signed 256-bit `eval_linear_i256`.
- **`APES-02` (Declaration-vs.-Frame Gap on `< 4`-Byte Vault/Wrapper Calldata):** On native-MON vaults/wrappers/hooks with `receive()` (`0`-byte calldata) or `< 4`-byte `fallback()`, a multi-frame tx can execute **both** a declared 4-byte high-score call and a `0`-byte `receive()` deposit; §3.4.1 classifying `< 4`-byte frames as "no method" skips §3.4.2 and prevents `AllOtherSelectors` from clamping `U_A(t) = min(...)`.
- **`APES-01` (Conditional Clause-Design Hazard When `multi* > single*`):** *Conditional on unused upper-bound declarations remaining valid and an app registering `multi*(v) > single*(v)`:* callers can list an uninvoked second opinionated app to select `multi*`. Caught in $O(1)$ at endpoints $v \in \{0, \text{max\_parameter}\}$ via `has_scope_spoofing_hazard`.
- **`APES-04` (Zero-Helper Same-EOA Nonce-Coupled Collateral Demotion):** When a maker submits `tx_0` (`nonce 0`, 2-venue rebalance, `100 gwei`) and `tx_1` (`nonce 1`, pure single-opinion CLOB `CANCEL`, `500 gwei`) on the same EOA, a single sniper tx (`101 gwei`) closes the 3-vertex cycle `tx_0 -(nonce)-> tx_1 -> tx_snipe -> tx_0`, and §3.3.5 $D = \{d\} \cup (\text{nonce\_successors}(d) \cap Y)$ drags `tx_1` behind `tx_snipe`.
- **`APES-05` (State-Dependent Router Catch-22):** Tight single-app declarations face front-run §3.4.2 frame-revert griefing, while superset declarations face multi-opinion cycle demotion into stale `DECLAREDPARAM` reverts.

### 2. Four Production ACE Studies Grounded in Jito BAM (`BAM-01`..`BAM-04`)
- **`BAM-01` (Sub-Slot Rank-Slippage TTL — Why `abort_on_demotion` Misses Figure 6):** `abort_on_demotion` (`demotion_count > 0`) misses 100% of Figure-6 victims because single-opinion victim `x` is never directly demoted (`demotion_count == 0`), only externally displaced; `max_rank_slippage = Some(1)` cuts degraded fills from `100% -> 0%`.
- **`BAM-02` (Simulated Cadence MCP Duplicate-Header Billing RFC):** Under a **simulated RFC fee assumption** (`4,000` header/sig-verify gas vs. `45,000` full exec gas per deduplicated `(sender, nonce)` copy across $P = 5$ proposers), broadcasting oracle updates to $k = 5$ proposers at $q = 25\%$ collusion cuts stale-quote snipes from `25.20%` ($k = 1$) to `0.20%` ($k = 5$) and saves **44.8%** in maker slot cost.
- **`BAM-03` (1-Byte Verifiable Sequencing Receipts):** Encodes all 5 provenance states (`Unanimous`, `FeeTieBreak`, `CycleDemoted`, `Wildcard`, `WildcardDeferred`), displacement bit, and canonical `scc_nibble` into `1 byte/tx` (`50 KB` per 50k-tx block).
- **`BAM-04` (Multi-Opinion Priority-Tax Trade-Off):** Eliminates `0 gwei/gas` Figure-6 priority laundering via a `3x` fee multiplier (`MultiOpinionFeeFloor = 35 gwei/gas` $\implies$ `>= 105 gwei/gas` vs. `100 gwei/gas` victim) while exempting `0 gwei` single-app cancels and `S`-set keepers (noting the trade-off against collateral fee floors on un-whitelisted multi-pool routers in quiet blocks).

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
1. **Consensus / Cadence MCP Merger (`category-labs/monad-bft`):** Merges the $P$ finalized concurrent proposer transaction lists for the slot, deduplicates identical `(sender, nonce, tx_hash)` copies (with `BAM-02` modeling a proposed header-only deduplication fee schedule), and hands the deduplicated batch + known on-chain `base_nonces` to `apes_core::resolve_with_base_nonces`.
2. **Block Translation & EVM Execution (`category-labs/monad`):** Runs deterministic DAG resolution + pre-execution `max_rank_slippage` TTL pruning (`BAM-01`) inside the sub-100 ms translation window, feeds conflict-free `waves`/`lanes` to parallel execution workers, enforces §3.4 sub-frame method/`DECLAREDPARAM` checks (`apes_core::runtime`, hardened for `< 4`-byte catch-all frames per `APES-02`), and commits the 1-byte `status_byte` (`BAM-03`) to each transaction receipt.

### Reference Commit Lineage
- `58e6342` (`init`): Core 4-crate workspace, twin-bucket + reverse-CSR Tarjan solver, $O(N^3)$ MIP-605 reference oracle, Cadence nonce-gap audit, and baseline Criterion harness.
- `80ef119` (`core`): Exact two-limb `I256` linear scoring, MIP-605 §3.4 runtime frame checker, BAM receipt/TTL/fee-floor primitives, and `APES-06` mega-SCC batch/bounded demotion bounds.
- `8326f28` (`sim, bench, cli`): Reproducible `APES-01`..`APES-05` PoCs, `BAM-01`..`BAM-04` quantitative Cadence MCP studies, Graphviz DOT exporter, and `50k`-tx mega-SCC latency report.
- `228dbb6` (`docs`): Root `README.md`, full technical evaluation report, and `forum.monad.xyz` summary note.
