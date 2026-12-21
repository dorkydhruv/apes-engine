# Adversarial Security & Edge-Case Analysis of APES (MIP 605)

**Reproducibility:** Every counterexample, simulation study, and `--release` benchmark below is implemented and verified in `monad-apes-engine`:
```bash
cargo test --workspace
cargo run --release -p apes-cli -- attacks
cargo run --release -p apes-cli -- bam
cargo run --release -p apes-bench --example latency_report
```

---

## Executive Ranking (Impact on MIP 605 Specification & App Developers)

| ID | Attack / Edge Case | MIP 605 Surface | Severity / Nature |
|---|---|---|---|
| **APES-06** | Consensus Slot-Budget DoS via Block-Wide 1-Mega-SCC Cascade (`776 ms` at 50k txs) | §3.3.5 (Sequential Single-Victim Cycle Demotion) | **Critical (Consensus Liveness / Slot Budget DoS)** — `834` sequential mega-SCC Tarjan rescans blow a `100 ms` Cadence slot budget by `~7.8x`; bounded to `36.39–42.83 ms` via explicit §3.3.5 latency relaxations |
| **APES-03** | Signed `__int128` Intermediate Multiplication Overflow & Negative-Slope `min` Clamping | §3.2 (`register` & `LinearScore`) | **High (Signed Overflow UB / Score Collapse)** — passes endpoint `register()` checks yet overflows signed 128-bit `a * v` before `+ b` |
| **APES-02** | Declaration-vs.-Frame Gap on `< 4`-Byte Vault/Wrapper Calldata (`receive` / `fallback`) | §§3.2, 3.4.1, 3.4.2 | **High (Catch-All / `min`-Score Bypass)** — multi-frame tx executing a declared 4-byte call + `0`-byte `receive()` frame bypasses `AllOtherSelectors` |
| **APES-04** | Zero-Helper Nonce-Coupled Collateral Demotion of Single-Opinion CLOB `CANCEL`s | §§3.3.3, 3.3.5 | **High (Market-Maker Sniping)** — 3-tx cycle through `tx_0 -(nonce)-> tx_1` drags a `500 gwei` single-opinion cancel behind a `101 gwei` sniper |
| **APES-01** | Clause-Design Hazard: `Single -> Multi` Scope Classification When `multi* > single*` | §§3.1, 3.2 (`Clause` 4-branch matrix) | **Conditional Medium (Clause Lint)** — when unused upper-bound declarations are permitted and an app sets `multi* > single*`, callers can select `multi*` |
| **APES-05** | The Static Declaration Dilemma: State-Dependent Frame-Revert Griefing vs. Superset Demotion | §§3.1, 3.3.5, 3.4.2, 3.4.3 | **Medium (Router / Aggregator UX & Gas Griefing)** — catch-22 between §3.4.2 frame revert and multi-opinion cycle demotion |

---

## Finding 1 (`APES-02`): Declaration-vs.-Frame Gap on `< 4`-Byte Vault/Wrapper Calldata (`receive` / `fallback`)

### 1. Attack / Edge Case Summary
- **Precondition:** An opinionated native-MON vault, liquid-staking wrapper, or hook contract $A$ exposes a non-static `< 4`-byte entrypoint (`receive() external payable` with `0`-byte calldata, or a compact `1..=3`-byte `fallback()`) alongside a high-priority 4-byte administrative/cancel selector (`Exact(cancelWithdraw) -> +1,000,000`) and a catch-all clause (`AllOtherSelectors -> 0`), expecting $U_A(t) = \min_{m} \text{score}(m)$ to clamp any transaction that also deposits/trades on $A$ down to score $\le 0$.
- **What breaks (Declaration-vs.-Frame Gap):** Under MIP 605 §3.4.1, a non-static execution frame's method is defined as the first 4 bytes of calldata; **if calldata is shorter than 4 bytes (`0..=3` bytes), the frame is classified as having "no method" and §3.4.2 skips the method check**. Even if a caller **actually executes** their declared 4-byte `cancelWithdraw` frame (so every declared selector is genuinely invoked!) and then executes a `0`-byte `receive()` deposit/mint frame on $A$ in the same transaction, the `receive()` frame bypasses `AllOtherSelectors` and leaves $U_A(t) = \min\{+1{,}000{,}000\} = +1{,}000{,}000$.

### 2. Minimal Reproducible Counterexample
Implemented in [`poc2_short_calldata_catchall_evasion`](file:///Users/dhruv/dev/apes-engine/crates/apes-sim/src/attacks.rs) and [`runtime.rs`](file:///Users/dhruv/dev/apes-engine/crates/apes-core/src/runtime.rs):
- **Preferences on Vault `A`:** `Exact(CANCEL) -> +1,000,000`; `AllOtherSelectors -> 0`.
- **Transactions:**
  - `tx_victim` (`priority_fee = 100 gwei`): declares `[(A, [SWAP])]`, scores $M(\text{victim}, A) = 0$.
  - `tx_attacker` (`priority_fee = 1 gwei`): declares `[(A, [CANCEL])]`, scores $M(\text{attacker}, A) = +1{,}000{,}000$.
- **Multi-Frame Runtime Trace:**
  - Unanimity edge `tx_attacker -> tx_victim` places `tx_attacker` at rank `0` despite paying `100x` lower fee.
  - At runtime, Frame 1 invokes the declared 4-byte `CANCEL` (`AllowedDeclared`), and Frame 2 invokes `CALL(target = A, calldata = "", value > 0)` (`0`-byte `receive()`). Under §3.4.1/§3.4.2 (`ShortCalldataPolicy::BypassPerMip605`), `check_execution_frame` permits Frame 2 (`AllowedShortCalldataBypass`) without clamping $U_A(t)$ to `0`.

### 3. Proposed Fix / Guardrail
- **Protocol Rule Update (§3.4.1 / §3.4.2):** Define a reserved fallback/short-calldata sentinel (e.g., `SHORT_CALLDATA_SENTINEL` or a dedicated `receive_or_short_fallback` flag in `interaction_list`). Whenever an opinionated application has an active `AllOtherSelectors` catch-all clause, **any non-static `< 4`-byte calldata frame targeting $A$ must match `AllOtherSelectors`**: if undeclared, the frame reverts immediately before running code; if declared alongside `CANCEL`, $U_A(t) = \min(+1{,}000{,}000, 0) = 0$, restoring `tx_victim` (`100 gwei > 1 gwei`) to rank `0` (`ShortCalldataPolicy::EnforceCatchAllOnShortCalldata`).

---

## Finding 2 (`APES-04`): Zero-Helper Nonce-Chain Collateral Demotion of Pure Single-Opinion `CANCEL`s

### 1. Attack / Edge Case Summary
- **Precondition:** A market maker or keeper submits two sequential nonces from the same EOA in one slot: `tx_0` (`nonce = 0`, multi-opinion cross-venue inventory hedge on `(Venue_A, Venue_B)`) followed by `tx_1` (`nonce = 1`, **pure single-opinion** high-fee limit-order `CANCEL` on `CLOB_M`).
- **What breaks:** APES aims to protect single-opinion transactions from multi-opinion preference cycles. However, MIP 605 §3.3.5 defines the demotion set of a cycle victim $d$ as **$D = \{d\} \cup (\text{nonce\_successors}(d) \cap Y)$**, removing all unanimity links between $D$ and $Y \setminus D$ and imposing $(Y \setminus D) \to D$. A sniper requires **zero helper contracts** to close a 3-transaction cycle through `tx_0 -(nonce)-> tx_1`, causing `tx_0`'s demotion to drag the pure single-opinion `tx_1` into $D$, strip `tx_1`'s `+1,000,000` cancel preference, and **force `tx_snipe` ahead of `tx_1`**. Notably, even `AsymmetricCycleBlame` alone cannot rescue `tx_1` because `tx_snipe` sits inside $Y \setminus D$.

### 2. Minimal Reproducible Counterexample
Implemented in [`poc4_nonce_collateral_demotion_and_amplification`](file:///Users/dhruv/dev/apes-engine/crates/apes-sim/src/attacks.rs):
- **Transactions:**
  - `mm_hedge` (`sender = MM, nonce = 0, fee = 100 gwei`): declares `[(Venue_A, v=10), (Venue_B, v=100)]`.
  - `mm_cancel` (`sender = MM, nonce = 1, fee = 500 gwei`): pure single-opinion `[(CLOB_M, [CANCEL])]` $\implies M(\text{mm\_cancel}, \text{CLOB\_M}) = +1{,}000{,}000$.
  - `tx_snipe` (`sender = Sniper, fee = 101 gwei`): declares `[(CLOB_M, [ORDER -> 0]), (Venue_A, v=100)]`.
- **Graph & Demotion Trace:**
  - Edges form cyclic component $Y = \{\text{mm\_hedge}, \text{mm\_cancel}, \text{tx\_snipe}\}$:
    $$\text{mm\_hedge} \xrightarrow{\text{nonce}} \text{mm\_cancel} \xrightarrow{\text{CLOB\_M } (+10^6 > 0)} \text{tx\_snipe} \xrightarrow{\text{Venue\_A } (100 > 10)} \text{mm\_hedge}$$
  - Multi-opinion candidates in $Y$: `mm_hedge` (`100 gwei`) and `tx_snipe` (`101 gwei`).
  - §3.3.5 picks $d = \text{mm\_hedge}$ and forms $D = \{\text{mm\_hedge}, \text{mm\_cancel}\}$.
  - `mm_cancel -> tx_snipe` is deleted and `tx_snipe -> mm_cancel` is imposed, yielding final execution order **`[tx_snipe, mm_hedge, mm_cancel]`**—the `101 gwei` sniper lifts the stale quote before the `500 gwei` single-opinion cancel executes.

### 3. Proposed Fix / Guardrail
1. **Market-Maker Key / Nonce Architecture:** Never share an EOA nonce stream between multi-opinion routing/hedging and urgent single-opinion cancellations or oracle updates (or adopt RIP-7712 / 2D parallel nonces on Monad). Isolating `mm_cancel` onto a dedicated EOA breaks the nonce edge and restores `[mm_cancel, tx_snipe, mm_hedge]`.
2. **Pre-Execution Demotion Guardrail (`DemotionGuardrail`):** Allowing transactions to specify `abort_on_demotion` / `worst_allowed_rank` drops poisoned multi-nonce batches pre-execution rather than executing hedged legs after a sniped quote.

---

## Finding 3 (`APES-03`): Signed `__int128` Intermediate Multiplication Overflow & Negative-Slope `min` Clamping

### 1. Attack / Edge Case Summary
- **Precondition (Part A — Consensus Arithmetic Hazard):** Under MIP 605 §3.2, `LinearScore` stores `int128 slope` ($a_i$) and `int128 intercept` ($b_i$), and `register()` reverts unless both $b_i$ and $a_i \cdot \text{max\_parameter} + b_i$ fit inside `int128` ($[-2^{127}, 2^{127}-1]$).
- **What breaks:** Endpoint validity ($v = 0$ and $v = \text{max\_parameter}$ fitting in `int128`) **does not imply that the intermediate product $a_i \cdot v$ fits in signed `int128`**! When $a_i$ and $b_i$ have opposite signs, $a_i \cdot v$ can reach $2^{128} - 2$ before adding $b_i = -2^{127}$ brings the sum back into `int128`. In a C++ execution client evaluating `(a_i * (__int128)v) + b_i` directly in **signed** `__int128`, **this triggers signed integer overflow Undefined Behavior (UB)** (note: unsigned `unsigned __int128` modular arithmetic wraps cleanly mod $2^{128}$ without UB, whereas saturating signed `i128` collapses distinct parameters into score ties and checked `i128` aborts translation on a validly `register()`ed clause).
- **Precondition & Failure Mode (Part B — Negative-Slope `min` Clamping):** When a clause uses a negative slope ($a_1 < 0$, ranking tighter liquidation spreads/slippage $v$ higher) alongside an auxiliary method on the same app with constant score $b_2$, $U_A(t) = \min_m \text{score}(m)$ clamps all $v$ where $a_1 v + b_1 > b_2$ down to $b_2$, erasing real economic spread improvements into a `FeeTieBreak` gas auction.

### 2. Minimal Reproducible Counterexample
Implemented in [`poc3_int128_intermediate_overflow_and_min_clamping`](file:///Users/dhruv/dev/apes-engine/crates/apes-sim/src/attacks.rs) and [`scoring.rs`](file:///Users/dhruv/dev/apes-engine/crates/apes-core/src/scoring.rs):
- **Clause:** `slope = 2^127 - 1 (i128::MAX)`, `intercept = -2^127 (i128::MIN)`, `max_parameter = 2`.
  - $v = 0 \implies -2^{127} \in \text{int128}$ (valid).
  - $v = 2 \implies (2^{127}-1)\cdot 2 - 2^{127} = +2^{127} - 2 \in \text{int128}$ (valid — **`register()` succeeds**).
- **Divergence at $v = 2$ vs. $v = 1$:**
  - At $v = 1$: exact score is $-1$.
  - At $v = 2$: intermediate $(2^{127}-1)\cdot 2 = 2^{128} - 2 > \text{i128::MAX}$. Saturating `int128` computes `i128::MAX + i128::MIN = -1 == score(v = 1)`, collapsing a $2^{127}-1$ advantage into a tie won by `tx(v = 1)`'s higher gas fee!

### 3. Proposed Fix / Guardrail
1. **Mandate `int256` Intermediate Evaluation in MIP 605 §3.2:** Explicitly specify `int128((int256(slope) * int256(uint256(v))) + int256(intercept))` in consensus block translation (implemented in `apes-core` via exact zero-dependency two-limb [`eval_linear_i256`](file:///Users/dhruv/dev/apes-engine/crates/apes-core/src/scoring.rs)).
2. **Optional Tightened `register()` Check:** Require `slope * max_parameter` itself to fit in `int128` (`!has_i128_intermediate_mul_overflow`) if clients wish to evaluate scores in native 128-bit registers without widening.

---

## Finding 4 (`APES-01`): Conditional Clause-Design Hazard (`multi* > single*`) & `S`-Set Keeper Splitting

### 1. Attack / Edge Case Summary
- **Precondition (Conditional on two requirements):** (a) MIP 605 treats `interaction_list` strictly as an upper-bound *may-call* list (permitting declared entries that receive `0` runtime calls), **and** (b) an application author registers a non-monotone §3.2 clause where `multiOutOfSet(v) > singleOutOfSet(v)` (or `multiInSet(v) > singleInSet(v)`).
- **What breaks:**
  1. **Unilateral `Single -> Multi` Upgrade:** Any sender can convert a single-opinion transaction on $A$ into a multi-opinion transaction at negligible declaration-gas cost—and **zero runtime execution change**—by appending a self-deployed dummy opinionated contract $Z$ to `interaction_list`. Consequently, if an app configures `multiOutOfSet(v) > singleOutOfSet(v)` anywhere on $[0, \text{max\_parameter}]$ (e.g., steep negative parameter penalty on `singleOutOfSet` paired with a flat router score on `multiOutOfSet`), callers with bad parameters $v$ spoof `multiOutOfSet` to front-run better-parameterized single-app users.
  2. **`S`-Set Two-EOA Splitting:** Setting `multiInSet = 0` on an oracle update prevents a keeper $k \in S$ from bundling an atomic cross-app trade in the *same* transaction, but in a 400 ms batch slot $k \in S$ can submit a pure single-opinion update (`singleInSet = +1,000,000`, immune to cycle demotion) from EOA 1 and a slightly higher-fee swap from an unlinked EOA 2 ($\notin S$), capturing the immediate post-update slot `[keeper_update, accomplice_swap, retail_swap]`.

### 2. Minimal Reproducible Counterexample
Implemented in [`poc1_scope_flip_and_sender_set_split`](file:///Users/dhruv/dev/apes-engine/crates/apes-sim/src/attacks.rs):
- **Clause on `DEX_A` (`max_parameter = 100`):** `singleOutOfSet(v) = -10v + 1000`, `multiOutOfSet(v) = 950`.
- `tx_honest` (`v = 20, fee = 100 gwei`, declares `[DEX_A]`): `SingleOpinion` $\implies 800$.
- `tx_attacker` (`v = 90, fee = 1 gwei`, declares `[DEX_A, Dummy_Z]`): `MultiOpinion` $\implies 950 > 800$ (instead of `100 < 800`), front-running `tx_honest` without ever invoking `Dummy_Z`.

### 3. Proposed Fix / Guardrail
- **`O(1)` Registration Scope-Monotonicity Check (`has_scope_spoofing_hazard`):** Because $f_{\text{multi}}(v) - f_{\text{single}}(v)$ is affine on $[0, \text{max\_parameter}]$, checking just the two endpoints $v = 0$ and $v = \text{max\_parameter}$ is necessary and sufficient to verify `multiInSet(v) <= singleInSet(v)` and `multiOutOfSet(v) <= singleOutOfSet(v)` across the entire parameter domain. The registration precompile (or SDK compiler) should reject or warn on non-monotone clauses.

---

## Finding 5 (`APES-05`): The Static Declaration Dilemma (State-Dependent Branch Revert Griefing vs. Superset Demotion)

### 1. Attack / Edge Case Summary
- **Precondition:** On-chain DEX aggregators and smart-order routers choose among multiple opinionated pools (`Pool_A`, `Pool_B`) dynamically based on live execution-time reserves, while `interaction_list` must be signed statically *before* block execution.
- **What breaks (Catch-22):**
  1. **Tight Declaration (`[Pool_A]`):** Keeps the transaction `SingleOpinion` (lower intrinsic declaration gas, `singleOutOfSet` score, and immunity from multi-opinion cycle demotion), **but** an attacker can front-run `Pool_A` by 1 tick so the router's runtime `if (quoteA >= quoteB)` branch falls through to `Pool_B.swap()`, triggering an immediate **§3.4.2 undeclared-method frame revert** even when `Pool_B` satisfies the user's slippage limit.
  2. **Superset Declaration (`[Pool_A, Pool_B]`):** Avoids §3.4.2 frame revert, **but** flips the router into a `MultiOpinion` transaction—exposing every unused fallback venue in `interaction_list` as an attack surface for cycle injection and demotion, pushing the router behind conflicting trades until `DECLAREDPARAM` (§3.4.3) or slippage reverts anyway.

### 2. Minimal Reproducible Counterexample
Implemented in [`poc5_state_dependent_branch_revert_griefing`](file:///Users/dhruv/dev/apes-engine/crates/apes-sim/src/attacks.rs):
- **Tight router (`[(Pool_A, v=50)]`, `fee = 40 gwei`):** `tx_nudge` (`[(Pool_A, v=100)]`, `fee = 1 gwei`) executes first; router's runtime fallback frame `Pool_B.swap()` fails with `RevertedUndeclaredMethod`.
- **Superset router (`[(Pool_A, v=50), (Pool_B, v=50)]`, `fee = 40 gwei`):** Collides in a 3-cycle with `bot1(Pool_B=10, Z=100, fee=45)` and `bot2(Z=10, Pool_A=100, fee=50)`; demoted last (`CycleDemoted`) where live `required_min_param = 60 > 50` fails with `RevertedDeclaredParamViolation`.

### 3. Proposed Fix / Guardrail
1. **Graceful Router `try / catch` + `STATICCALL` Probing:** Because §3.4.2 reverts *only the offending sub-frame* (not the whole transaction) and §3.4.1 exempts `STATICCALL`, routers should probe quotes via `STATICCALL` and wrap secondary opinionated pool `CALL`s in `try / catch` rather than assuming declared parity.
2. **Protocol `DemotionGuardrail` (`abort_on_demotion` / `worst_allowed_rank`) + `AsymmetricCycleBlame`:** Pairing superset declarations with pre-execution demotion bounds drops cycle-demoted routes cleanly during block translation instead of burning execution gas on stale `DECLAREDPARAM` reverts.

---

## Finding 6 (`APES-06`): Consensus Slot-Budget DoS via Block-Wide Mega-SCC Cascade (`776 ms` $\to$ `36.39 ms`)

### 1. Attack / Edge Case Summary
- **Precondition:** MIP 605 §3.3.5 specifies strictly **sequential, one-victim-at-a-time** cycle demotion: while any cyclic component exists, select the single lowest-Default-Order candidate $d$, strip links between $D = \{d\} \cup (\text{nonce\_successors}(d) \cap Y)$ and $Y \setminus D$, and recompute SCCs.
- **What breaks (How `5%` of Txs Merge `~47,500` Swaps Into 1 SCC):** On localized cycles (`391` disjoint Figure-6 SCCs / `1,666` demotions or `958` multi-hop SCCs / `2,000` demotions at `50,000` txs), incremental subset Tarjan solves the entire `50,000`-tx block in **`29.3–33.3 ms`** (`--release`). Why does `CyclicProfile::GlobalCascade { pct: 5 }` behave so differently? On any market $M$, single-opinion swaps with distinct scores already form a top-to-bottom directed preference chain (`score_max -> ... -> score_min`). An attacker does **not** need an edge to each swap: placing one multi-app tx above `score_max`, one below `score_min`, and bridging back (`y_bot -> h -> c_top`) makes **every single-opinion swap sandwiched on that market mutually reachable**, collapsing the whole market chain into the same SCC. Linking `834` such 3-tx bridges (`5%` of the block) across markets merges `~47,500` vertices into **one block-wide mega-SCC**. Peeling off **one** $D$ per iteration leaves `|Y \ D| ≈ 50,000` intact across all `834` sequential Tarjan rescans (`~0.93 ms` per rescan), pushing block-translation latency to **`775.99–783.01 ms` p50** — **exceeding a `100 ms` Cadence slot budget by `~7.8x`**.

### 2. Reproducible `--release` Benchmark (`cargo run --release -p apes-bench --example latency_report`)

| Workload (`50,000` Txs, `--release`) | SCCs | Demotions | Cap Collapses | p50 | p99 | Max | Speedup |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `acyclic_baseline` | 0 | 0 | 0 | `19.67 ms` | `21.40 ms` | `22.45 ms` | — |
| `figure6_10pct_asymmetric` | 391 | 1,666 | 0 | `29.30 ms` | `29.73 ms` | `29.84 ms` | — |
| `dense_multihop_15pct_asymmetric` | 958 | 2,000 | 0 | `33.05 ms` | `33.28 ms` | `33.39 ms` | — |
| **`global_cascade_5pct_baseline` (Unmitigated Mega-SCC)** | **1** | **834** | **0** | **`775.99 ms`** | **`780.40 ms`** | **`789.36 ms`** | **`1.0x` (7.8x over 100 ms)** |
| **`global_cascade_5pct_asymmetric` (Unmitigated Mega-SCC)** | **1** | **834** | **0** | **`783.01 ms`** | **`788.51 ms`** | **`792.37 ms`** | **`1.0x`** |
| **`global_cascade_5pct_cap16` (`max_demotions_per_block = 16`)** | **1** | **16** | **1** | **`42.83 ms`** | **`43.34 ms`** | **`43.36 ms`** | **`18.3x` faster** |
| **`global_cascade_5pct_batch64` (`demotion_batch_size = 64`)** | **1** | **14** | **0** | **`36.39 ms`** | **`36.80 ms`** | **`37.11 ms`** | **`21.5x` faster** |

### 3. Proposed Fix / Guardrail (Implemented & Permutation-Fuzzed in `apes-core`)
Combine two deterministic consensus bounds with `BAM-04` superlinear multi-app declaration gas (both verified 100% bit-for-bit permutation-invariant across 1,200 randomized multi-SCC shuffles with buckets, nonces, wildcards, and guardrails in `property_batch_demotion_and_cap_fallback_strict_permutation_invariance`):
1. **Adaptive Mega-SCC Batch Demotion (`EngineConfig::demotion_batch_size = 64` — Bounded-Latency §3.3.5 Relaxation):** Within a cyclic component containing $M$ multi-opinion candidates, demote the `k = min(64, max(1, M / 3))` lowest-Default-Order candidates simultaneously in a single partition pass.
   - *Equivalence boundary:* For every isolated $\le 5$-tx cycle (`M <= 5`), `k == 1` (**strict bit-for-bit equivalence with verbatim MIP 605 §3.3.5**). When an adversarial mega-SCC chains $M > 5$ multi-opinion candidates together, `k > 1` acts as an intentional **bounded-latency relaxation of §3.3.5** (trading strict sequential single-victim order inside large mega-SCCs for a **`21.5x` speedup: `775.99 ms -> 36.39 ms` p50** in `14` Tarjan passes).
2. **Hard Per-Block Demotion Cap (`EngineConfig::max_demotions_per_block = Some(16..32)` — Verbatim §3.3.5 Prefix + Default-Order Collapse):** Executes verbatim sequential §3.3.5 up to iteration $K$; if cyclic components still remain, `CondensedGraph::collapse_scc_to_default_order` strips remaining intra-SCC explicit unanimity links in $O(|Y| + \deg(Y))$, falling back deterministically to MIP 605 §3.3.1 Default Order (**`42.83 ms` p50** at $K = 16$) while **preserving 100% of mandatory account `Nonce` chains and single-opinion `SingleBucket` chains**.


---

# Part II: Production ACE Lessons from Jito BAM Applied to APES & Cadence MCP

Jito's **Block Assembly Marketplace (BAM)** runs Application-Controlled Execution (ACE) in production across over half of Solana's active validator stake. Although BAM relies on out-of-protocol AMD SEV-SNP TEEs over single-leader slots whereas Monad's APES (MIP 605) enforces deterministic in-protocol consensus rules over **Cadence Multiple Concurrent Proposers (MCP)**, four production lessons from BAM map directly to concrete protocol gaps and low-overhead upgrades in APES.

All four studies below are reproducibly implemented in `crates/apes-sim/src/bam_lessons.rs` and can be executed via:

```bash
cargo run -q -p apes-cli -- bam
cargo run -q -p apes-cli -- bam --json
```

---

## BAM-01 — Sub-Slot Expiry / Rank-Slippage TTL (Why `abort_on_demotion` Alone Misses Figure-6 Victims)

### 1. Lesson & APES Gap
In BAM, latency-sensitive takers and market makers attach a **Sub-Slot TTL** so orders automatically drop rather than executing late against moved quotes. In APES, a transaction caught in or displaced by a multi-app preference cycle lands behind snipers and executes in a toxic post-shift state unless it carries an explicit pre-execution sequencing expiry.

Crucially, **checking `demotion_count > 0` (`abort_on_demotion`) is insufficient**: in MIP 605 Figure 6 (`c -> y -> h -> c` vs. single-opinion victim `x`), `x` is **never directly demoted** (`demotion_count(x) == 0`). Instead, the attacker's phantom cancel `c` is demoted behind `y` while retaining `c -> x`, silently pushing `x` from `default_rank = 0` to `execution_rank = 3` behind `y`.

### 2. Reproducible Simulation (`simulate_subslot_ttl`, 100 Adversarial Cycle Slots)
We simulate `100` adversarial cycle slots (`50` Figure-6 helper-cycle attacks against a single-opinion victim `x`, plus `50` 3-app contention cycles directly demoting a 2-DEX router victim `r`, at `$1,200` adverse-selection loss per degraded fill) using `DemotionGuardrail::max_rank_slippage` (`execution_rank <= default_rank + max_rank_slippage`) in `apes-core`:

| Policy | Optimal Fills | Degraded Toxic Fills | Clean TTL Aborts | Toxic Fill Rate | Cumulative Loss |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Baseline MIP 605 (no TTL) | 0 | 100 | 0 | 100.00% | $120,000 |
| Baseline + `abort_on_demotion` only | 0 | 50 | 50 | 50.00% | $60,000 |
| Baseline + Sub-Slot Rank-Slippage TTL (`max_rank_slippage = 1`) | 0 | 0 | 100 | 0.00% | $0 |
| `AsymmetricCycleBlame` + Sub-Slot Rank-Slippage TTL | 50 | 0 | 50 | 0.00% | $0 |

### 3. Proposed Protocol Upgrade
Expose an optional 2-field sequencing TTL header on APES transactions (`abort_on_demotion: bool`, `max_rank_slippage: Option<u16>`), evaluated deterministically during post-Kahn block translation (`resolve.rs` Step 6d) before EVM execution begins:
- Drops degraded fills to **`0.00%`** without burning EVM execution gas on `DECLAREDPARAM` reverts.
- When paired with `AsymmetricCycleBlame`, all `50/50` Figure-6 victims recover optimal top-of-block execution (`rank 0`) instead of aborting.

---

## BAM-02 — Cadence MCP "Censorship-Resistance Tax" & Duplicate-Copy Deduplication

### 1. Lesson & APES + Cadence MCP Gap
BAM relies on TEE enclave privacy so a single slot leader cannot inspect and selectively drop an urgent oracle update or maker cancel. Under Monad's public **Cadence Multiple Concurrent Proposers ($P = 5$)** without TEEs, a keeper sending an `ORACLE_UPDATE` to only $k = 1$ proposer grants that proposer a temporary exclusion monopoly (which an arbitrageur can bribe with probability $q$). Broadcasting duplicate `(sender, nonce)` copies to $k > 1$ proposers defeats single-proposer censorship ($P(\text{excluded}) = q^k$), **but** if Monad bills full execution gas for duplicate copies across concurrent proposer lists, keepers pay up to a `5x` censorship-resistance tax.

### 2. Reproducible Simulation (`simulate_cadence_censorship_tax`, $P = 5$, 500 Slots/Point — Simulated RFC Fee Assumption)
> **Note on Fee Schedule Assumption:** Monad has not finalized a duplicate-inclusion gas schedule for Cadence MCP. The `4,000`-gas header/sig-verify figure below is a **simulated RFC proposal** modeled to quantify how much censorship tax keepers save compared to unrefunded `45,000` execution-gas billing on redundant `(sender, nonce)` copies.

I simulated a 100-market maker portfolio (`$500` LVR loss per sniped slot; `45,000` primary update execution gas vs. a simulated `4,000` bytes/sig-verify translation fee per deduplicated MCP copy at `100 gwei`, `$200/MON`), merging surviving proposals and running `apes_core::resolve`:

| Collusion $q$ | Fanout $k$ | Sniped Slots | Snipe Rate | Avg Gas (Unrefunded) | Avg Gas (Dedup Refund) | Portfolio Cost/Slot (Unrefunded) | Portfolio Cost/Slot (Dedup) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10.0% | 1 | 59 | 11.80% | 39,690 | 39,690 | $138.38 | $138.38 |
| 10.0% | 3 | 0 | 0.00% | 122,580 | 51,896 | $245.16 | **$103.79** |
| 10.0% | 5 | 0 | 0.00% | 202,770 | 59,024 | $405.54 | $118.04 |
| 25.0% | 1 | 126 | 25.20% | 33,660 | 33,660 | $193.32 | $193.32 |
| 25.0% | 2 | 36 | 7.20% | 65,790 | 43,896 | **$167.58** | $123.79 |
| 25.0% | 3 | 8 | 1.60% | 100,980 | 49,320 | $209.96 | **$106.64** |
| 25.0% | 5 | 1 | 0.20% | 171,270 | 56,142 | $343.54 | $113.28 |
| 40.0% | 1 | 210 | 42.00% | 26,100 | 26,100 | $262.20 | $262.20 |
| 40.0% | 4 | 10 | 2.00% | 109,350 | 49,900 | $228.70 | **$109.80** |
| 40.0% | 5 | 5 | 1.00% | 134,100 | 52,510 | $273.20 | $110.02 |

### 3. Proposed Protocol Upgrade
During Cadence MCP slot merging, **deduplicate identical `(sender, nonce, tx_hash)` copies prior to APES DAG construction** and charge redundant copies **only calldata/signature-verification inclusion gas (~`4,000` gas)** rather than full `gas_limit` / execution gas. At $q = 25\%$, this shifts the keeper's optimal fanout from $k^* = 2$ (`7.20%` snipe rate, `$167.58/slot`) to $k^* = 3..5$ (`1.60% -> 0.20%` snipe rate, `$106.64–$113.28/slot`, saving **44.8%** without TEEs).

---

## BAM-03 — Verifiable Sequencing Receipts (1-Byte EVM Audit Status Word)

### 1. Lesson & APES Gap
Institutional liquidity providers in BAM required verifiable ordering attestations proving *why* a transaction landed at a given position. Under APES, a `50 gwei` order can execute *after* a `1 gwei` cancel due to unanimity, or a `99 gwei` declaring transaction can lose all preferences because an earlier same-EOA transaction was a legacy wildcard (§3.3.4) — yet standard EVM receipts expose zero sequencing provenance.

### 2. Compact 1-Byte `status_byte` Specification & Reproducible Trace (`simulate_verifiable_receipts`)
`apes-core` exports both full `SequencingProvenance` (`CycleDemoted { scc_id, blame_tx }`, `WildcardDeferred { wildcard_predecessor }`, etc., with `scc_id` canonicalized by minimum component `default_rank` for strict permutation invariance) and a **1-byte EVM receipt word** (`DecodedReceiptStatusByte`):
- **Bits `0..=2` (3-bit provenance tag):** `0 = Unanimous`, `1 = FeeTieBreak`, `2 = CycleDemoted`, `3 = Wildcard`, `4 = WildcardDeferred`
- **Bit `3` (`0x08`):** `displaced_below_default_order` (`execution_rank > default_rank`)
- **Bits `4..=7` (4-bit saturating SCC nibble):** `(scc_id + 1).min(15)` when `CycleDemoted`, else `0`

| Rank | Tx | Role | Provenance | `status_byte` | Tag | Displaced | SCC Nibble |
| ---: | :--- | :--- | :--- | :--- | ---: | :---: | ---: |
| 0 | `0x..000067` | Cross-Venue Arb Leg B (40 gwei) | `Unanimous` | `0x00` | 0 | `false` | 0 |
| 1 | `0x..000069` | Isolated Vault Rebalance (20 gwei) | `FeeTieBreak` | `0x01` | 1 | `false` | 0 |
| 2 | `0x..000065` | Maker JIT Cancel (1 gwei, high score) | `Unanimous` | `0x00` | 0 | `false` | 0 |
| 3 | `0x..000066` | Cross-Venue Arb Leg A (50 gwei) | `Unanimous` | **`0x08`** | 0 | **`true`** | 0 |
| 4 | `0x..000068` | Low-Fee Cycle-Closing Arb Leg C (5 gwei) | `CycleDemoted { scc_id: 0, blame_tx: 0x..68 }` | **`0x1a`** | 2 | **`true`** | 1 |
| 5 | `0x..00006a` | Legacy Unannotated Router | `Wildcard` | `0x03` | 3 | `false` | 0 |
| 6 | `0x..00006b` | Same-EOA Follow-up Order After Wildcard | `WildcardDeferred { wildcard_predecessor: 0x..6a }` | **`0x04`** | 4 | `false` | 0 |

### 3. Overhead
Because APES sequencing is deterministic in-consensus over the finalized Cadence MCP proposal list, every Monad full node derives the exact same `status_byte` (verified bit-identical across 32 random batch shuffles) at **`1 byte/tx` (`50 KB` per 50,000-tx block)** — achieving BAM-grade wallet and market-maker observability without external multi-KB TEE signature bundles.

---

## BAM-04 — Plugin Fee / Priority-Tax Alignment (Defeating `0-gwei` Figure-6 Priority Laundering)

### 1. Lesson & APES Gap
BAM pairs priority lanes with explicit plugin fees so unauthenticated callers cannot spam top-of-block lanes for free. In baseline MIP 605 Figure 6, because canonical tie-breaking uses `(priority_fee DESC, tx_index ASC, tx_id ASC)`, an attacker ordering their bundle `[y (idx=1), h (idx=2), c (idx=3)]` places `c` lowest in Default Order even when **`fee(c) = fee(y) = fee(h) = 0 gwei/gas`** — allowing a **`0 gwei`** 3-tx bundle to front-run a **`100 gwei/gas` (`15,000,000 gwei` priority tip)** victim!

### 2. The `3x` Multiplier of `MultiOpinionFeeFloor` (`simulate_priority_tax_alignment`)
Requiring un-whitelisted **multi-opinion** transactions (`ScopeFilter::MultiOpinionOnly` / `OpinionScope::MultiOpinion`, `SenderFilter::Any`) to pay at least `F_floor` to claim scores above `score_cap` (`MultiOpinionFeeFloor { score_cap: Score(0), min_priority_fee: PriorityFee(35) }`) creates a **`3x` cost multiplier** on Figure-6 cycles:
1. Phantom cancel `c` is multi-opinion (`{M, Z1}`), so `c` must pay `>= F_floor` (`35 gwei/gas`) to outscore victim `x` on `M`.
2. For `c` (not `y`!) to be chosen as the lowest-Default-Order demotion victim in `{c, y, h}`, `y` and `h` must *also* pay `>= F_floor` (`35 gwei/gas` each), forcing total attacker priority fee `>= 3 * F_floor = 105 gwei/gas > 100 gwei/gas`!
3. Meanwhile, **`0 gwei` single-opinion retail `CANCEL`s** and **`0 gwei` `S`-set whitelisted multi-app oracle keepers** (`SenderFilter::AllowList`) are **100% exempt**.

| Regime | Min Attacker Sum Fee (`gwei/gas`) | 3-Tx Priority Tip (`gwei`) | Decl Surcharge Gas | `0`-Fee Retail Cancel | `0`-Fee `S`-Set Keeper | Negative-EV vs. Honest Bid |
| :--- | ---: | ---: | ---: | :---: | :---: | :---: |
| Baseline MIP 605 (no fee floor, flat gas) | **0** | **0** | 0 | `true` | `true` | `false` |
| `MultiOpinionFeeFloor` (`F_floor = 35 gwei/gas`) | **105** | **15,750,000** | 0 | `true` | `true` | **`true`** |
| `MultiOpinionFeeFloor (35)` + Quadratic Decl Gas `G_decl(m)` | **105** | **16,926,000** | **33,600** | `true` | `true` | **`true`** |

### 3. Proposed Protocol Upgrade & Collateral Trade-Off
1. **Dynamic Multi-Opinion Score-Band Fee Floor (Trade-Off Aware):** Clamp un-whitelisted (`tx.sender ∉ S`) multi-opinion scores above neutral `0` unless `tx.priority_fee >= F_floor`, making `0-gwei` Figure-6 cycles negative-EV while keeping single-opinion retail cancels free. *Trade-off:* Setting `F_floor` too aggressively imposes collateral tip floors on legitimate un-whitelisted multi-pool DEX routers during low-congestion blocks, so `F_floor` should track active market tip percentiles (or pair with moderate superlinear declaration gas) rather than a high static constant.
2. **Superlinear Multi-App Declaration Intrinsic Gas:** Bill `G_decl(m) = 2,400 * m + 3,200 * m * (m - 1)` intrinsic gas for `m` declared opinionated contracts (`2,400` gas for `m = 1`; `11,200` gas/tx = `33,600` gas across a 3-tx Figure-6 bundle; `48,000` gas for `m = 4`), pricing multi-app Tarjan SCC work directly at block admission.
