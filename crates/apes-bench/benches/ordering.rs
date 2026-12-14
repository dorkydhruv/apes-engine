//! Criterion benchmarks for `apes-core` scoring, canonical sorting, and MIP 605 resolution
//! across acyclic, 10% Figure-6 helper-cycle, and 15% dense multi-hop cyclic blocks at
//! 1k, 10k, and 50k transactions.

use std::hint::black_box;

use apes_bench::{CyclicProfile, build_cyclic_workload, synthetic_batch};
use apes_core::{CycleResolutionPolicy, EngineConfig, resolve};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};

fn bench_scoring(c: &mut Criterion) {
    let mut group = c.benchmark_group("score_rows");
    for &n in &[1_000u32, 10_000, 50_000] {
        let Ok((registry, txs)) = synthetic_batch(n, 16, 0x5eed) else {
            continue;
        };
        group.throughput(Throughput::Elements(u64::from(n)));
        group.bench_with_input(BenchmarkId::from_parameter(n), &txs, |b, txs| {
            b.iter(|| {
                for tx in txs {
                    let _ = black_box(registry.score_tx(black_box(tx), false));
                }
            });
        });
    }
    group.finish();
}

fn bench_canonical_sort(c: &mut Criterion) {
    let mut group = c.benchmark_group("canonical_sort");
    for &n in &[1_000u32, 10_000, 50_000] {
        let Ok((_, txs)) = synthetic_batch(n, 16, 0x5eed) else {
            continue;
        };
        group.throughput(Throughput::Elements(u64::from(n)));
        group.bench_with_input(BenchmarkId::from_parameter(n), &txs, |b, txs| {
            b.iter(|| {
                let mut keys: Vec<_> = txs.iter().map(|t| t.tie_break_key()).collect();
                keys.sort_unstable();
                black_box(keys.len())
            });
        });
    }
    group.finish();
}

fn bench_resolve(c: &mut Criterion) {
    let mut group = c.benchmark_group("resolve");
    group.sample_size(20);

    let workloads = [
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

    for &(label, profile, policy) in &workloads {
        let cfg = EngineConfig {
            cycle_policy: policy,
            ..EngineConfig::default()
        };
        for &n in &[1_000u32, 10_000, 50_000] {
            let markets = (u64::from(n) / 125).max(16);
            let Ok((registry, txs)) = build_cyclic_workload(n, markets, profile, 0x5eed) else {
                continue;
            };
            group.throughput(Throughput::Elements(u64::from(n)));
            group.bench_with_input(
                BenchmarkId::new(label, n),
                &(&registry, &txs),
                |b, &(reg, txs)| {
                    b.iter(|| black_box(resolve(black_box(reg), black_box(txs), black_box(&cfg))));
                },
            );
        }
    }
    group.finish();
}

criterion_group!(benches, bench_scoring, bench_canonical_sort, bench_resolve);
criterion_main!(benches);
