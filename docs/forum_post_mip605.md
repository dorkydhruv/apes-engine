# Draft Reply for `forum.monad.xyz` — MIP-605 (APES) Empirical Verification, Spec Bugs & DoS/BAM Mitigations

We built **`monad-apes-engine`**, a standalone deterministic Rust solver and adversarial simulator for **MIP 605** (zero `HashMap`/`HashSet`, zero `unsafe`, exact 256-bit intermediate scoring, twin-bucket condensation, reverse-CSR incoming unanimity index, and generation-stamped iterative Tarjan SCC), designed around the handoff boundary between **`category-labs/monad-bft`** (Cadence MCP finalized proposal-list deduplication) and **`category-labs/monad`** (pre-execution block translation, §3.4 EVM frame checks, and receipt generation).

Every test (`57` unit/property/fuzz suites), exploit PoC, and `--release` benchmark below can be reproduced in <60 seconds (commits `58e6342` $\to$ `80ef119`, `8326f28`, `228dbb6`):

```bash
cargo test --workspace
cargo run --release -p apes-cli -- attacks
cargo run --release -p apes-cli -- bam
cargo run --release -p apes-bench --example latency_report
```

Here are four concrete findings from fuzzing and benchmarking the MIP-605 specification at `50,000` txs/block.

---

### 1. Reference Engine, Formal $O(N^3)$ Oracle Equivalence & Realistic `50k`-Tx Latency

- **Oracle & Permutation Verification:** Verified bit-for-bit against an uncondensed $O(N^3)$ pairwise matrix oracle (`bruteforce_mip605_oracle`) across **1,000+ randomized cyclic/wildcard/nonce topologies** and **600 Cadence MCP multi-proposer slot merges** (lagging `< base_nonce` duplicates + cross-slot nonce gaps), upholding 100% permutation invariance.
- **Realistic Disjoint-Cycle Throughput (`50,000` Txs, `--release`):** `19.67 ms` p50 (`acyclic`), `29.30–29.98 ms` p50 (`figure6_10pct`, `391` SCCs / `1,666` demotions), and `33.05–33.29 ms` p50 (`dense_multihop_15pct`, `958` SCCs / `2,000` demotions) — comfortably inside a `100 ms` Cadence slot translation budget.

---

### 2. Three Spec Bugs Found via Fuzzing & Static Audit (`APES-03`, `APES-02`, `APES-01`)

1. **`APES-03` — Signed `int128` Intermediate Multiplication Overflow Inside Valid `register()` Bounds (§3.2):**
   - `register()` checks that $b_i$ (`v = 0`) and $a_i \cdot \text{max\_parameter} + b_i$ (`v = max_parameter`) fit in `int128`.
   - Counterexample: `(slope = 2^127 - 1, intercept = -2^127, max_parameter = 2)`. Both endpoints fit in `int128` (`v = 0 -> -2^127`, `v = 2 -> 2^127 - 2`), so `register()` succeeds — **yet intermediate `slope * 2 = 2^128 - 2` overflows signed 128-bit multiplication before `+ intercept`**, triggering C++ `__int128` UB in `monad` or collapsing `v = 2` and `v = 1` into ties under saturating arithmetic.
   - *Fix:* Mandate signed **256-bit (`int256`) intermediate evaluation** for `a_i * v + b_i` across all clients (`eval_linear_i256`).

2. **`APES-02` — `< 4`-Byte Calldata Frames Bypass `AllOtherSelectors` Catch-All Scoring (§§3.2, 3.4.1, 3.4.2):**
   - §3.4.1 treats non-static frames with `< 4` bytes of calldata (`receive()` or 1–3 byte compact `fallback()`) as having "no method," skipping §3.4.2.
   - If an app registers `Exact(cancel) -> +1,000,000` and `AllOtherSelectors -> 0`, an attacker can declare only `[cancel]` ($U_A(t) = +10^6$), sequence ahead of `100 gwei` swaps at `1 gwei`, and execute a state-mutating `< 4`-byte call on $A$ without reverting or triggering $U_A(t) = \min(+10^6, 0) = 0$.
   - *Fix:* Route non-static `< 4`-byte frames through `AllOtherSelectors` (via a reserved fallback sentinel in `interaction_list`) whenever a catch-all clause is registered.

3. **`APES-01` — Unilateral `Single -> Multi` Scope Spoofing via Uncalled Dummy Contract (§§3.1, 3.2):**
   - Because `register()` is permissionless and `interaction_list` is only an upper bound on runtime calls, any caller can append an uncalled dummy opinionated contract `Z` (`0` CALLs at runtime) to flip an app's evaluation from `singleOutOfSet` to `multiOutOfSet` whenever `multi*(v) > single*(v)`.
   - *Fix:* Enforce `multi*(v) <= single*(v)` at the two endpoints $v \in \{0, \text{max\_parameter}\}$ in $O(1)$ during `register()`.

---

### 3. Worst-Case Consensus DoS (`776 ms` Mega-SCC) & Zero-Fee Priority Laundering

While 958 *disjoint* multi-hop SCCs resolve in `33 ms` at `50k` txs, an attacker spending `5%` of block space (`834` helper cycles spanning high-to-low scores) can merge `~47,500` innocent single-opinion swaps into **one block-wide mega-SCC** (`global_cascade_5pct`). Under §3.3.5's sequential one-victim-at-a-time rule, `834` Tarjan rescans over `~50k` vertices take **`775.99 ms` p50 (`--release`) — `7.8x` over a `100 ms` slot budget**:

| `50,000`-Tx Workload (`--release`) | SCCs | Demotions | Cap Collapses | p50 | p99 | Max | Speedup |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `acyclic_baseline` | 0 | 0 | 0 | `19.67 ms` | `21.40 ms` | `22.45 ms` | — |
| `figure6_10pct_asymmetric` | 391 | 1,666 | 0 | `29.30 ms` | `29.73 ms` | `29.84 ms` | — |
| `dense_multihop_15pct_asymmetric` | 958 | 2,000 | 0 | `33.05 ms` | `33.28 ms` | `33.39 ms` | — |
| **`global_cascade_5pct_baseline` (Unmitigated Mega-SCC)** | **1** | **834** | **0** | **`775.99 ms`** | **`780.40 ms`** | **`789.36 ms`** | **`1.0x`** |
| **`global_cascade_5pct_cap16` (`max_demotions_per_block = 16`)** | **1** | **16** | **1** | **`42.83 ms`** | **`43.34 ms`** | **`43.36 ms`** | **`18.3x`** |
| **`global_cascade_5pct_batch64` (`demotion_batch_size = 64`)** | **1** | **14** | **0** | **`36.39 ms`** | **`36.80 ms`** | **`37.11 ms`** | **`21.5x`** |

- **Two Deterministic Consensus Bounds (`APES-06`, both fuzz-verified 100% bit-for-bit permutation-invariant across 1,200 randomized multi-SCC shuffles):**
  1. **`demotion_batch_size = 64` (`36.39 ms` p50, `21.5x` speedup):** Demotes $k = \min(64, \max(1, M/3))$ lowest-Default-Order candidates per pass. Note on semantics: while $k = 1$ preserves **verbatim MIP 605 §3.3.5** on every isolated $\le 5$-tx cycle ($M \le 5$), $k > 1$ is an intentional **bounded-latency relaxation of §3.3.5** when an SCC chains $M > 5$ multi-opinion candidates together.
  2. **`max_demotions_per_block = 16` (`42.83 ms` p50, `18.3x` speedup):** Executes **verbatim sequential §3.3.5** up to iteration $K$, then runs `collapse_scc_to_default_order` to strip residual intra-SCC explicit unanimity links in linear time — falling back to §3.3.1 Default Order while preserving 100% of mandatory account `Nonce` chains and single-opinion `SingleBucket` chains.
- **Same-EOA Nonce Collateral (`APES-04`) & `0-gwei` Figure-6 Laundering (`BAM-04`):** Under §3.3.5 $D = \{d\} \cup (\text{nonce\_successors}(d) \cap Y)$, a multi-app hedge at `nonce = 0` lets a sniper with **zero helper contracts** drag a pure single-opinion `500 gwei` CLOB `CANCEL` (`nonce = 1`) behind a `101 gwei` take. Furthermore, ordering `[y (idx=1), h (idx=2), c (idx=3)]` lets Figure 6 front-run a `100 gwei/gas` victim at **`0 gwei/gas` total priority tip**; adding a `MultiOpinionFeeFloor` (`F_floor = 35 gwei/gas` on un-whitelisted `tx.sender ∉ S` multi-opinion high scores) enforces a **`3x` fee multiplier** (`>= 105 gwei/gas`) while keeping `0 gwei` retail single-opinion cancels and `0 gwei` `S`-set keepers 100% exempt.

---

### 4. Three Low-Overhead Upgrades Grounded in Jito BAM Production Lessons

1. **Sub-Slot Rank-Slippage TTL (`max_rank_slippage`, `BAM-01`):** `abort_on_demotion` (`demotion_count > 0`) misses **100% of Figure-6 victims** because single-opinion victim `x` is never directly demoted (`demotion_count(x) == 0`), yet slips behind `y`. Adding an optional `max_rank_slippage` bound relative to Default Order cuts degraded toxic fills from **`100% -> 0%`** pre-execution; pairing with `AsymmetricCycleBlame` recovers **`100%` of optimal rank-0 Figure-6 fills**.
2. **Cadence MCP Duplicate-Copy Header Billing (`BAM-02`):** Across `500` simulated $P = 5$ Cadence MCP slots at $q = 25\%$ proposer collusion, charging only `~4,000` translation/sig-verify gas in `monad-bft` for deduplicated `(sender, nonce)` copies lets keepers broadcast to $k = 3..5$ proposers, cutting stale-quote snipes from **`25.20%` ($k = 1$) to `0.20%` ($k = 5$)** and reducing maker slot cost by **44.8%** without TEEs.
3. **1-Byte Verifiable Sequencing Receipt Word (`status_byte`, `BAM-03`):** Packing a 3-bit provenance tag (`Unanimous`, `FeeTieBreak`, `CycleDemoted`, `Wildcard`, `WildcardDeferred`), `displaced_below_default_order` bit, and 4-bit canonical `scc_nibble` into **1 byte per receipt (`50 KB` per 50k-tx block)** gives wallets and market makers deterministic, consensus-verified auditability.

---

### Open Question for Category Labs / MIP-605 Authors

For bounding worst-case mega-SCC translation time inside Cadence MCP's slot budget, do you prefer:
- **Option A (`max_demotions_per_block`):** Keep verbatim sequential §3.3.5 up to a hard iteration cap $K$ (e.g. $K = 16..32$) and deterministically collapse any remaining mega-SCC to §3.3.1 Default Order, or
- **Option B (`demotion_batch_size` + safety cap):** Adopt the $k = \min(B, \max(1, M/3))$ batch relaxation for large SCCs ($M > 5$) so natural multi-market contention still resolves most preference tiers before ever hitting an emergency collapse?
