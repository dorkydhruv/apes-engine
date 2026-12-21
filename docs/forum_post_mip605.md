# MIP-605 Empirical Solver, Edge-Case Notes & Latency Bounds (`monad-apes-engine`)

I spent some time implementing a standalone Rust solver and simulation harness for **MIP-605** (`monad-apes-engine` — deterministic `BTreeMap`/`BTreeSet` state, zero `unsafe`, two-limb `i256` intermediate linear scoring, twin-bucket condensation for single-opinion chains, and generation-stamped iterative Tarjan SCC). I structured the input/output boundary around the handoff from `monad-bft` (deduplicated Cadence MCP slot batch + account `base_nonces`) into `monad` (pre-execution DAG translation, §3.4 frame checks, and receipt output).

Everything below is reproducible locally in under a minute (`--release` matters for the graph benchmarks):

```bash
cargo test --workspace
cargo run --release -p apes-cli -- attacks
cargo run --release -p apes-cli -- bam
cargo run --release -p apes-bench --example latency_report
```

While testing my condensed solver against an unoptimized $O(N^3)$ pairwise matrix oracle across 1,000+ random cyclic/wildcard/nonce graphs and 600 multi-proposer nonce-gap merges, I ran into a few spec edge cases and latency behaviors worth flagging.

---

### 1. Signed `int128` Intermediate Multiply Overflow Inside Valid `register()` Bounds (`APES-03`)

In §3.2, `LinearScore` stores signed `int128` `slope` ($a_i$) and `intercept` ($b_i$), and `register()` checks that the two endpoints fit in `int128`: $b_i$ (at $v = 0$) and $a_i \cdot \text{max\_parameter} + b_i$ (at $v = \text{max\_parameter}$).

When $a_i$ and $b_i$ have opposite signs, endpoint validity does **not** guarantee that the intermediate product $a_i \cdot v$ fits in signed `int128`. Counterexample:
- `slope = 2^127 - 1`, `intercept = -2^127`, `max_parameter = 2`
- $v = 0 \implies -2^{127}$ (fits in `int128`)
- $v = 2 \implies (2^{127} - 1)\cdot 2 - 2^{127} = 2^{127} - 2$ (fits in `int128`, so `register()` passes)

At $v = 2$, evaluating `a_i * v` directly in **signed** `__int128` in C++ hits signed integer overflow (`2^128 - 2 > INT128_MAX`), which is Undefined Behavior (whereas unsigned 128-bit arithmetic wraps mod $2^{128}$, and saturating 128-bit arithmetic collapses $v = 2$ and $v = 1$ to the same score `-1`).

**Suggestion:** Explicitly specify widened **signed 256-bit (`int256`) intermediate evaluation** for `(int256(a_i) * int256(uint256(v))) + int256(b_i)` in §3.2 (implemented via `eval_linear_i256` in `apes-core`).

---

### 2. Why `abort_on_demotion` Misses Figure-6 Displacement (`max_rank_slippage`, `BAM-01`)

Looking at how Solana's Jito BAM uses sub-slot TTLs to drop displaced orders rather than executing them against stale state, I tested adding pre-execution demotion guardrails to APES transactions.

The sharpest surprise came from MIP-605 Figure 6 (`c -> y -> h -> c` vs. single-opinion victim `x`):
- An `abort_on_demotion` flag (`demotion_count > 0`) saves **0% of Figure-6 victims**, because `x` is single-opinion and is **never directly demoted** (`demotion_count(x) == 0`). Instead, the attacker's multi-opinion cancel `c` is demoted behind `y` while keeping its unanimity edge `c -> x`, externally pushing `x` from `default_rank = 0` down behind `y`.
- Checking **`max_rank_slippage`** (`execution_rank <= default_rank + K`) during block translation catches external trampoline displacement as well as direct cycle demotions (cutting degraded fills from `100% -> 0%` in my 100-slot testbench; pairing with outgoing-trampoline stripping on demoted $D$ lets `x` retain rank `0`).

---

### 3. `50,000`-Tx Tail Latency: Disjoint Loops (`~30 ms`) vs. One Bridged Mega-SCC (`776 ms`, `APES-06`)

On blocks with hundreds of *separate* loops (`391` Figure-6 SCCs or `958` multi-hop SCCs at `50,000` txs), incremental subset Tarjan finishes in **`29–33 ms` p50 (`--release`)**.

Then I tested a worst-case bridging topology (`global_cascade_5pct`): how can just `5%` of a block (`834` 3-tx helper cycles) pull `~47,500` isolated single-opinion swaps into **one single SCC**?
- On any active market $M$, single-opinion swaps with distinct scores already form a top-to-bottom directed chain (`score_max -> ... -> score_min`). An attacker doesn't need an edge to each swap: placing one multi-app tx above `score_max`, one below `score_min`, and bridging back (`y_bot -> h -> c_top`) makes **every single-opinion swap sandwiched on that market mutually reachable**, collapsing the whole chain into the SCC. Linking `834` such bridges across markets merges `~47,500` vertices into one component.
- Because §3.3.5 demotes **one** $D$ at a time and re-runs Tarjan on the remaining `~50,000`-node component `834` times (`~0.93 ms/pass`), translation latency jumps to **`775.99 ms` p50** (`~7.8x` over a `100 ms` budget):

| `50,000`-Tx Workload (`--release`) | SCCs | Demotions | Cap Collapses | p50 | p99 | Max |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `acyclic_baseline` | 0 | 0 | 0 | `19.67 ms` | `21.40 ms` | `22.45 ms` |
| `figure6_10pct_baseline` | 391 | 1,666 | 0 | `29.98 ms` | `30.39 ms` | `30.51 ms` |
| `dense_multihop_15pct_baseline` | 958 | 2,000 | 0 | `33.29 ms` | `34.78 ms` | `36.08 ms` |
| **`global_cascade_5pct_baseline` (Sequential §3.3.5)** | **1** | **834** | **0** | **`775.99 ms`** | **`780.40 ms`** | **`789.36 ms`** |
| **`global_cascade_5pct_cap16` (`max_demotions = 16`)** | **1** | **16** | **1** | **`42.83 ms`** | **`43.34 ms`** | **`43.36 ms`** |
| **`global_cascade_5pct_batch64` (`batch_size = 64`)** | **1** | **14** | **0** | **`36.39 ms`** | **`36.80 ms`** | **`37.11 ms`** |

I tested two deterministic latency-bounding relaxations (both fuzz-verified bit-for-bit permutation-invariant across 1,200 multi-SCC shuffles, though **neither is drop-in §3.3.5 semantic equivalence once triggered**):
1. **`max_demotions_per_block = 16` (`42.83 ms` p50):** Runs verbatim sequential §3.3.5 up to 16 demotions; if an SCC still remains, strips residual intra-SCC explicit unanimity links so remaining vertices fall back to §3.3.1 Default Order (preserving all account `Nonce` chains and single-opinion bucket chains).
2. **`demotion_batch_size = 64` (`36.39 ms` p50):** Demotes $k = \min(64, \max(1, M/3))$ lowest-Default-Order candidates per pass. For small isolated cycles ($M \le 5$), $k = 1$ (matching §3.3.5), while for $M > 5$ it trades strict single-victim §3.3.5 order for `14`-pass convergence.

---

### 4. Smaller Spec & Economic Edge Cases Worth Noting

- **Declaration-vs.-Frame Gap on `< 4`-Byte Vault/Wrapper Calldata (`APES-02`, §§3.2, 3.4.1, 3.4.2):** On native-MON vaults, liquid-staking wrappers, or hooks that expose a non-static `receive() external payable` (`0`-byte calldata) or `< 4`-byte `fallback()` alongside a high-priority 4-byte method (e.g., `cancelWithdraw()`), a multi-frame caller can **execute both** the declared 4-byte method and a `0`-byte `receive()` deposit in the same tx. Because §3.4.1 treats `< 4`-byte frames as having "no method," `AllOtherSelectors` (`score 0`) never enters $U_A(t) = \min(\dots)$. Routing non-static `< 4`-byte frames on catch-all contracts through a reserved fallback sentinel closes the gap.
- **Same-EOA Nonce-Coupled Collateral Demotion (`APES-04`, §§3.3.3, 3.3.5):** If a market maker submits `tx_0` (`nonce 0`, multi-app rebalance across `Venue_A` and `Venue_B`, `100 gwei`) and `tx_1` (`nonce 1`, pure single-opinion `CANCEL` on `CLOB_M`, `500 gwei`) from the **same EOA**, a single multi-app sniper `tx_snipe` (`CLOB_M` + `Venue_A`, `101 gwei`) closes a 3-vertex cycle:
  `tx_0 --(nonce 0->1)--> tx_1 --(CLOB_M: cancel > take)--> tx_snipe --(Venue_A)--> tx_0`.
  When `tx_0` (`100 < 101 gwei`) is demoted, $D = \{\text{tx}_0\} \cup (\text{nonce\_successors}(\text{tx}_0) \cap Y) = \{\text{tx}_0, \text{tx}_1\}$ drags `tx_1` behind `tx_snipe` with zero helper contracts. Makers will need separate EOAs (or 2D nonces) for cancel lanes.
- **Clause-Design Hazard When `multi* > single*` (`APES-01`, §§3.1, 3.2):** *Conditional on unused declared entries remaining valid upper bounds:* if an app author registers a clause with `multi*(v) > single*(v)`, callers can list an uninvoked second opinionated contract to select the `multi*` branch. An $O(1)$ two-endpoint lint at `register()` (`v = 0` and `v = max_parameter`) flags non-monotone clauses.
- **Economic Trade-Offs (`BAM-02`, `BAM-04`, `BAM-03`):**
  - *Figure-6 at `0 gwei` (`BAM-04`):* Ordering `[y (idx=1), h (idx=2), c (idx=3)]` lets Figure 6 front-run a `100 gwei/gas` victim at `0 gwei/gas` tip. A multi-opinion score-band fee floor (`35 gwei/gas` on un-whitelisted `tx.sender ∉ S` multi-app high scores) creates a `3x` cost multiplier (`>= 105 gwei/gas`) while leaving `0 gwei` single-app cancels free—though setting it too high taxes legitimate multi-pool routers in quiet blocks.
  - *Simulated Cadence MCP Duplicate-Header Billing (`BAM-02`):* Under a **simulated RFC fee assumption** where `monad-bft` charges only `~4,000` header/sig-verify gas (rather than full `45,000` execution gas) for deduplicated `(sender, nonce)` copies across $P = 5$ proposers, broadcasting oracle updates to $k = 5$ proposers at $25\%$ proposer collusion cuts stale-quote snipes from `25.2%` to `0.2%` at `44.8%` lower maker slot cost.
  - *1-Byte Receipt Provenance (`BAM-03`):* Packing a 3-bit provenance tag, displacement bit, and 4-bit SCC nibble into `1 byte/receipt` (`50 KB` per `50k`-tx block) gives wallets and makers deterministic visibility into why a tx moved.

---

### Question for the Authors

On bounding worst-case mega-SCC latency (`APES-06`), would you lean toward a hard sequential §3.3.5 iteration cap that collapses residual mega-SCCs to Default Order (`max_demotions_per_block`), an adaptive batch relaxation for large components (`demotion_batch_size`), or pricing multi-app declarations superlinearly in intrinsic gas so building an 800-cycle bridge is prohibitively expensive?
