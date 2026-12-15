# Draft Reply for `forum.monad.xyz` — MIP-605 (APES) Empirical Verification, Spec Bugs & DoS/BAM Mitigations

We built **`monad-apes-engine`**, a deterministic Rust implementation and adversarial simulator for **MIP 605** (zero `HashMap`/`HashSet`, zero `unsafe`, exact 256-bit intermediate scoring, twin-bucket condensation, reverse-CSR incoming unanimity index, and generation-stamped iterative Tarjan SCC).

Every test, exploit PoC, and `--release` benchmark below can be reproduced in <60 seconds:

```bash
cargo test --workspace
cargo run --release -p apes-cli -- attacks
cargo run --release -p apes-cli -- bam
cargo run --release -p apes-bench --example latency_report
```

Here are four concrete findings from fuzzing and benchmarking the spec at `50,000` txs/block.

---

### 1. Reference Engine, Formal Oracle Equivalence & Realistic `50k`-Tx Latency

- **Oracle & Permutation Verification:** Tested across **1,000+ randomized cyclic/wildcard/nonce topologies** against an uncondensed $O(N^3)$ pairwise matrix oracle (`bruteforce_mip605_oracle`) and **600 Cadence multi-proposer slot merges** (stale `< base_nonce` duplicates + cross-slot nonce gaps), verifying bit-for-bit equivalence and 100% permutation invariance.
- **`50,000`-Tx `--release` Throughput (Disjoint Cycles):**
  - `acyclic`: **p50 `19.67 ms`** (`p99 21.40 ms`, ~2.54M tx/s)
  - `figure6_10pct` (`391` SCCs, `1,666` demotions): **p50 `29.30–29.98 ms`**
  - `dense_multihop_15pct` (`958` SCCs, `2,000` demotions): **p50 `33.05–33.29 ms`**

---

### 2. Three Spec Bugs Found via Fuzzing & Static Audit (`APES-01`, `APES-02`, `APES-03`)

1. **`APES-03` — Signed `int128` Intermediate Multiplication Overflow Inside Valid `register()` Bounds (§3.2):**
   - `register()` checks that $b_i$ (`v = 0`) and $a_i \cdot \text{max\_parameter} + b_i$ (`v = max_parameter`) fit in `int128`.
   - Counterexample: `(slope = 2^127 - 1, intercept = -2^127, max_parameter = 2)`. Both endpoints fit in `int128` (`v = 0 -> -2^127`, `v = 2 -> 2^127 - 2`), so `register()` succeeds — **yet `slope * 2 = 2^128 - 2` overflows signed 128-bit multiplication before `+ intercept`**, triggering C++ `__int128` UB or collapsing `v = 2` and `v = 1` into ties under saturating math.
   - *Fix:* Mandate signed **256-bit (`int256`) intermediate evaluation** for `a_i * v + b_i` across all clients (`eval_linear_i256`).

2. **`APES-02` — `< 4`-Byte Calldata Frames Bypass `AllOtherSelectors` Catch-All Scoring (§§3.2, 3.4.1, 3.4.2):**
   - §3.4.1 treats non-static calls with `< 4` bytes of calldata (`receive()` or 1–3 byte compact `fallback()`) as having "no method," skipping §3.4.2.
   - If an app registers `Exact(cancel) -> +1,000,000` and `AllOtherSelectors -> 0`, an attacker can declare only `[cancel]` ($U_A(t) = +10^6$), sequence ahead of `100 gwei` swaps at `1 gwei`, and execute a state-mutating `< 4`-byte call on $A$ without reverting or triggering $U_A(t) = \min(+10^6, 0) = 0$.
   - *Fix:* Route non-static `< 4`-byte frames through `AllOtherSelectors` (via a reserved fallback sentinel in `interaction_list`) whenever a catch-all clause is registered.

3. **`APES-01` — Unilateral `Single -> Multi` Scope Spoofing via Uncalled Dummy Contract (§§3.1, 3.2):**
   - Because `register()` is permissionless and `interaction_list` is only an upper bound on runtime calls, any caller can append an uncalled dummy opinionated contract `Z` (`0` CALLs at runtime) to flip an app's evaluation from `singleOutOfSet` to `multiOutOfSet` whenever `multi*(v) > single*(v)`.
   - *Fix:* Check `multi*(v) <= single*(v)` at the two endpoints $v \in \{0, \text{max\_parameter}\}$ in $O(1)$ during `register()`.

---

### 3. Worst-Case Consensus DoS (`776 ms` Mega-SCC) & Zero-Fee Priority Laundering

- **`APES-06` — `776 ms` Block-Wide Mega-SCC Cascade (`7.8x` Over a `100 ms` Slot Budget):**
  - While 958 *disjoint* multi-hop SCCs resolve in `33 ms` at `50k` txs, an attacker spending `5%` of block space (`834` helper cycles spanning high-to-low scores) can merge `~47,500` innocent single-opinion swaps into **one mega-SCC** (`global_cascade_5pct`). Under §3.3.5's one-victim-at-a-time rule, `834` sequential Tarjan rescans over `~50k` vertices take **`775.99 ms` p50 (`--release`)**.
  - *Tested Fix (`21.5x` speedup $\to$ `36.39 ms`):* Adaptive batch demotion (`k = min(64, max(1, M / 3))` lowest-Default-Order candidates per pass — **100% identical to verbatim MIP 605 on every isolated $\le 5$-tx cycle**) breaks all `834` cycles in **`14` passes (`36.39 ms` p50)**, backed by a hard `max_demotions_per_block` cap (`42.83 ms` at `cap = 16`) that falls back to Default Order while preserving 100% of account nonces and single-opinion bucket chains.
- **`APES-04` & `BAM-04` — Same-EOA Nonce Collateral Demotion & `0-gwei` Figure-6 Front-Running:**
  - Under §3.3.5 $D = \{d\} \cup (\text{nonce\_successors}(d) \cap Y)$, an earlier multi-app hedge (`nonce = 0`) allows a sniper with **zero helper contracts** to drag a pure single-opinion `500 gwei` CLOB `CANCEL` (`nonce = 1`) behind a `101 gwei` take (`APES-04`).
  - In Figure 6, ordering `[y (idx=1), h (idx=2), c (idx=3)]` lets an attacker front-run a `100 gwei/gas` victim at **`0 gwei/gas` total priority tip**. Enforcing a `MultiOpinionFeeFloor` (`F_floor = 35 gwei/gas` on un-whitelisted `tx.sender ∉ S` multi-opinion high scores) creates a **`3x` cost multiplier** across `{c, y, h}` (`>= 105 gwei/gas` > `100 gwei/gas` victim), making Figure 6 strictly negative-EV while leaving `0 gwei` single-opinion retail cancels and `0 gwei` `S`-set keepers 100% exempt (`BAM-04`).

---

### 4. Three Low-Overhead Upgrades Grounded in Jito BAM Production Lessons

1. **Sub-Slot Rank-Slippage TTL (`max_rank_slippage`, `BAM-01`):** Checking `demotion_count > 0` (`abort_on_demotion`) misses **100% of Figure-6 victims** because the single-opinion victim `x` is never directly demoted (`demotion_count(x) == 0`), yet slips behind `y`. Adding an optional `max_rank_slippage` bound relative to Default Order cuts degraded toxic fills from **`100% -> 0%`** pre-execution; pairing with `AsymmetricCycleBlame` (stripping outgoing unanimity trampolines from demoted $D$ and its downstream nonce chain) recovers **`100%` of optimal rank-0 Figure-6 fills**.
2. **Cadence MCP Duplicate-Copy Header Billing (`BAM-02`):** Across `500` simulated $P = 5$ Cadence MCP slots at $q = 25\%$ proposer collusion, charging only `~4,000` translation/sig-verify gas for deduplicated `(sender, nonce)` copies lets keepers broadcast to $k = 3..5$ proposers, slashing stale-quote snipes from **`25.20%` ($k = 1$) to `0.20%` ($k = 5$)** and reducing total maker slot cost by **44.8%** without TEEs.
3. **1-Byte Verifiable Sequencing Receipt Word (`status_byte`, `BAM-03`):** Packing a 3-bit provenance tag (`Unanimous`, `FeeTieBreak`, `CycleDemoted`, `Wildcard`, `WildcardDeferred`), `displaced_below_default_order` bit, and 4-bit canonical `scc_nibble` into **1 byte per receipt (`50 KB` per 50k-tx block)** gives wallets and market makers deterministic, consensus-verified BAM-grade auditability.
