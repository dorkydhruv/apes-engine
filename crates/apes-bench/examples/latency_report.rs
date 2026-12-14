//! Prints a Markdown table of SCC counts, demotion loop counts, and p50 / p99 / p99.9 / max
//! ordering latencies across 1k, 10k, and 50k transaction blocks and cyclic densities.

use apes_bench::{CyclicProfile, measure_latency_percentiles};
use apes_core::{ApesResult, CycleResolutionPolicy};

fn main() -> ApesResult<()> {
    let configs = [
        (
            "acyclic_baseline",
            CyclicProfile::Acyclic,
            CycleResolutionPolicy::BaselinePriorityFeeDemotion,
        ),
        (
            "figure6_10pct_baseline",
            CyclicProfile::Figure6Bridges { pct: 10 },
            CycleResolutionPolicy::BaselinePriorityFeeDemotion,
        ),
        (
            "figure6_10pct_asymmetric",
            CyclicProfile::Figure6Bridges { pct: 10 },
            CycleResolutionPolicy::AsymmetricCycleBlame,
        ),
        (
            "dense_multihop_15pct_baseline",
            CyclicProfile::DenseMultiHop { pct: 15 },
            CycleResolutionPolicy::BaselinePriorityFeeDemotion,
        ),
        (
            "dense_multihop_15pct_asymmetric",
            CyclicProfile::DenseMultiHop { pct: 15 },
            CycleResolutionPolicy::AsymmetricCycleBlame,
        ),
        (
            "global_cascade_5pct_baseline",
            CyclicProfile::GlobalCascade { pct: 5 },
            CycleResolutionPolicy::BaselinePriorityFeeDemotion,
        ),
        (
            "global_cascade_5pct_asymmetric",
            CyclicProfile::GlobalCascade { pct: 5 },
            CycleResolutionPolicy::AsymmetricCycleBlame,
        ),
    ];

    println!("| Workload | Txs | SCCs | Demotions | Samples | p50 | p99 | p99.9 | Max |");
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|");

    for &(label, profile, policy) in &configs {
        for &(n, samples) in &[(1_000u32, 200usize), (10_000, 60), (50_000, 25)] {
            let s = measure_latency_percentiles(label, n, profile, policy, samples)?;
            println!(
                "| `{}` | {} | {} | {} | {} | {:.2} ms | {:.2} ms | {:.2} ms | {:.2} ms |",
                s.label,
                s.block_size,
                s.sccs_detected,
                s.demotions_applied,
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
