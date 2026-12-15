//! Prints a Markdown table of SCC counts, demotion loop counts, fallback collapses, and
//! p50 / p99 / p99.9 / max ordering latencies (run with `--release`) across 1k, 10k, and 50k
//! transaction blocks, including the 50k mega-SCC consensus DoS vector and its batch/bounded
//! demotion mitigations.

use apes_bench::{CyclicProfile, measure_latency_percentiles_with_config};
use apes_core::{ApesResult, CycleResolutionPolicy, EngineConfig};

fn main() -> ApesResult<()> {
    let base = |policy: CycleResolutionPolicy| EngineConfig {
        cycle_policy: policy,
        ..EngineConfig::default()
    };

    let configs: [(&str, CyclicProfile, EngineConfig); 9] = [
        (
            "acyclic_baseline",
            CyclicProfile::Acyclic,
            base(CycleResolutionPolicy::BaselinePriorityFeeDemotion),
        ),
        (
            "figure6_10pct_baseline",
            CyclicProfile::Figure6Bridges { pct: 10 },
            base(CycleResolutionPolicy::BaselinePriorityFeeDemotion),
        ),
        (
            "figure6_10pct_asymmetric",
            CyclicProfile::Figure6Bridges { pct: 10 },
            base(CycleResolutionPolicy::AsymmetricCycleBlame),
        ),
        (
            "dense_multihop_15pct_baseline",
            CyclicProfile::DenseMultiHop { pct: 15 },
            base(CycleResolutionPolicy::BaselinePriorityFeeDemotion),
        ),
        (
            "dense_multihop_15pct_asymmetric",
            CyclicProfile::DenseMultiHop { pct: 15 },
            base(CycleResolutionPolicy::AsymmetricCycleBlame),
        ),
        (
            "global_cascade_5pct_baseline",
            CyclicProfile::GlobalCascade { pct: 5 },
            base(CycleResolutionPolicy::BaselinePriorityFeeDemotion),
        ),
        (
            "global_cascade_5pct_asymmetric",
            CyclicProfile::GlobalCascade { pct: 5 },
            base(CycleResolutionPolicy::AsymmetricCycleBlame),
        ),
        (
            "global_cascade_5pct_cap16",
            CyclicProfile::GlobalCascade { pct: 5 },
            EngineConfig {
                cycle_policy: CycleResolutionPolicy::AsymmetricCycleBlame,
                max_demotions_per_block: Some(16),
                ..EngineConfig::default()
            },
        ),
        (
            "global_cascade_5pct_batch64",
            CyclicProfile::GlobalCascade { pct: 5 },
            EngineConfig {
                cycle_policy: CycleResolutionPolicy::AsymmetricCycleBlame,
                demotion_batch_size: 64,
                max_demotions_per_block: Some(32),
                ..EngineConfig::default()
            },
        ),
    ];

    println!(
        "| Workload (`--release`) | Txs | SCCs | Demotions | Cap Collapses | Samples | p50 | p99 | p99.9 | Max |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|");

    for (label, profile, cfg) in &configs {
        for &(n, samples) in &[(1_000u32, 200usize), (10_000, 60), (50_000, 25)] {
            let s = measure_latency_percentiles_with_config(*label, n, *profile, cfg, samples)?;
            println!(
                "| `{}` | {} | {} | {} | {} | {} | {:.2} ms | {:.2} ms | {:.2} ms | {:.2} ms |",
                s.label,
                s.block_size,
                s.sccs_detected,
                s.demotions_applied,
                s.sccs_fallback_collapsed,
                s.samples,
                s.p50_us as f64 / 1_000.0,
                s.p99_us as f64 / 1_000.0,
                s.p999_us as f64 / 1_000.0,
                s.max_us as f64 / 1_000.0,
            );
        }
    }
    Ok(())
}
