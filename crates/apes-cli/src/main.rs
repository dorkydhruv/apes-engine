//! `apes-cli`: run APES scenarios, export JSON/DOT DAG traces, and execute the 5-vector
//! APES security & edge-case PoC suite.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use anyhow::{Context, Result, bail};
use apes_core::{CycleResolutionPolicy, DagEdgeKind, EngineConfig, ResolvedDag, TxId};
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "apes-cli",
    version,
    about = "Monad APES sequencing simulator & security harness"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum ScenarioChoice {
    #[default]
    Propamm,
    Figure6,
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum PolicyChoice {
    #[default]
    Baseline,
    AsymmetricBlame,
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum OutputFormat {
    #[default]
    Json,
    Dot,
}

#[derive(Subcommand)]
enum Command {
    /// Print engine version and default configuration.
    Info,
    /// Resolve a built-in example scenario and export its trace as JSON or Graphviz DOT.
    Example {
        #[arg(long, value_enum, default_value_t = ScenarioChoice::Propamm)]
        scenario: ScenarioChoice,
        #[arg(long, value_enum, default_value_t = PolicyChoice::Baseline)]
        policy: PolicyChoice,
        #[arg(long)]
        lanes: bool,
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
    },
    /// Execute and verify all 5 MIP 605 adversarial attack / edge-case PoCs (`APES-01`..`APES-05`).
    Attacks {
        /// Emit structured JSON instead of a Markdown summary.
        #[arg(long)]
        json: bool,
    },
    /// Execute all 4 Jito BAM -> Monad APES / Cadence MCP quantitative simulation studies.
    Bam {
        /// Emit structured JSON instead of Markdown tables.
        #[arg(long)]
        json: bool,
    },
}

fn short_tx(id: &TxId) -> String {
    let s = id.to_string();
    let tail = &s[s.len().saturating_sub(6)..];
    format!("0x..{tail}")
}

fn render_dot(name: &str, dag: &ResolvedDag) -> Result<String> {
    let mut out = String::new();
    writeln!(out, "digraph {:?} {{", name)?;
    writeln!(out, "  rankdir=LR;")?;

    let receipt_by_id: BTreeMap<&TxId, _> = dag.receipts.iter().map(|r| (&r.tx_id, r)).collect();
    let abort_by_id: BTreeMap<&TxId, _> = dag.aborted.iter().map(|a| (&a.tx_id, a)).collect();

    for (idx, id) in dag.nodes.iter().enumerate() {
        if let Some(r) = receipt_by_id.get(id) {
            writeln!(
                out,
                "  n{idx} [label=\"{}\\nrank={} {:?} status=0x{:02x} (dem={})\", shape=box];",
                short_tx(id),
                r.execution_rank,
                r.reason,
                r.status_byte,
                r.demotion_count
            )?;
        } else if let Some(a) = abort_by_id.get(id) {
            writeln!(
                out,
                "  n{idx} [label=\"{}\\nABORTED: {:?}\", shape=octagon, style=dashed];",
                short_tx(id),
                a.reason
            )?;
        }
    }

    for e in &dag.edges {
        let (label, style) = match e.kind {
            DagEdgeKind::UnanimousPreference => ("unanimous", "solid"),
            DagEdgeKind::CycleResolvedFallback => ("demoted_fallback", "dashed"),
            DagEdgeKind::Nonce => ("nonce", "bold"),
            DagEdgeKind::WildcardBarrier => ("wildcard", "dotted"),
        };
        writeln!(
            out,
            "  n{} -> n{} [label=\"{label}\", style={style}];",
            e.from.0, e.to.0
        )?;
    }

    writeln!(out, "}}")?;
    Ok(out)
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Info => {
            let config = EngineConfig::default();
            println!("apes-cli {}", env!("CARGO_PKG_VERSION"));
            println!("{}", serde_json::to_string_pretty(&config)?);
        }
        Command::Example {
            scenario,
            policy,
            lanes,
            format,
        } => {
            let scenario = match scenario {
                ScenarioChoice::Propamm => apes_sim::propamm_example(),
                ScenarioChoice::Figure6 => apes_sim::mip605_figure6_helper_cycle(),
            }
            .context("building example scenario")?;
            scenario.validate().context("validating example scenario")?;

            let cycle_policy = match policy {
                PolicyChoice::Baseline => CycleResolutionPolicy::BaselinePriorityFeeDemotion,
                PolicyChoice::AsymmetricBlame => CycleResolutionPolicy::AsymmetricCycleBlame,
            };
            let config = EngineConfig {
                cycle_policy,
                strict_registry_check: true,
                enable_guardrails: true,
                abort_on_nonce_gap: false,
                partition_lanes: lanes,
                ..EngineConfig::default()
            };

            let resolved_dag = scenario.resolve(&config).context("resolving scenario")?;
            match format {
                OutputFormat::Dot => {
                    print!("{}", render_dot(&scenario.name, &resolved_dag)?);
                }
                OutputFormat::Json => {
                    let rows = scenario
                        .transactions
                        .iter()
                        .map(|tx| {
                            let row = scenario.registry.score_tx(tx, true)?;
                            Ok(serde_json::json!({ "tx_id": tx.tx_id, "row": row }))
                        })
                        .collect::<Result<Vec<_>, apes_core::ApesError>>()?;
                    let out = serde_json::json!({
                        "config": config,
                        "scenario": scenario,
                        "preference_rows": rows,
                        "resolved_dag": resolved_dag,
                    });
                    println!("{}", serde_json::to_string_pretty(&out)?);
                }
            }
        }
        Command::Attacks { json } => {
            let summaries = apes_sim::run_all_attack_pocs().context("running APES attack PoCs")?;
            for s in &summaries {
                if !s.exploit_reproduced || !s.mitigation_verified {
                    bail!(
                        "PoC {} failed verification (exploit={}, mitigation={})",
                        s.id,
                        s.exploit_reproduced,
                        s.mitigation_verified
                    );
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&summaries)?);
            } else {
                println!("# Monad APES (MIP 605) Adversarial PoC Verification\n");
                for s in &summaries {
                    println!("## {}: {} ({})", s.id, s.title, s.mip_sections);
                    println!(
                        "- Status: Exploit Reproduced = `{}`, Mitigation Verified = `{}`",
                        s.exploit_reproduced, s.mitigation_verified
                    );
                    println!("- Vulnerable behavior: {}", s.vulnerable_trace);
                    println!("- Mitigated behavior:  {}\n", s.mitigated_trace);
                }
            }
        }
        Command::Bam { json } => {
            let report = apes_sim::run_all_bam_studies().context("running BAM -> APES studies")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("# Jito BAM -> Monad APES & Cadence MCP Quantitative Studies\n");

                println!(
                    "## 1. Sub-Slot Expiry / Rank-Slippage TTL ({} Adversarial Cycle Slots, ${}/toxic fill)\n",
                    report.subslot_ttl.total_slots, report.subslot_ttl.loss_per_toxic_fill_usd
                );
                println!(
                    "| Policy | Optimal Fills | Degraded Toxic Fills | Clean TTL Aborts | Toxic Fill Rate | Cumulative Loss |"
                );
                println!("| :--- | ---: | ---: | ---: | ---: | ---: |");
                for r in &report.subslot_ttl.rows {
                    println!(
                        "| {} | {} | {} | {} | {:.2}% | ${} |",
                        r.policy_name,
                        r.protected_optimal_fills,
                        r.degraded_toxic_fills,
                        r.clean_ttl_aborts,
                        f64::from(r.degraded_fill_rate_bps) / 100.0,
                        r.cumulative_toxic_loss_usd
                    );
                }
                println!();

                println!(
                    "## 2. Cadence MCP Censorship-Resistance Tax (P = {} Proposers, {} Slots/Point)\n",
                    report.cadence_censorship.concurrent_proposers,
                    report.cadence_censorship.slots_per_point
                );
                println!(
                    "| Collusion q | Fanout k | Sniped Slots | Snipe Rate | Avg Gas (Unrefunded) | Avg Gas (Dedup Refund) | Portfolio Cost/Slot (Unrefunded) | Portfolio Cost/Slot (Dedup) |"
                );
                println!("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
                for r in &report.cadence_censorship.rows {
                    println!(
                        "| {:.1}% | {} | {} | {:.2}% | {} | {} | ${:.2} | ${:.2} |",
                        f64::from(r.collusion_prob_bps) / 100.0,
                        r.fanout_k,
                        r.sniped_slots,
                        f64::from(r.snipe_rate_bps) / 100.0,
                        r.avg_gas_unrefunded,
                        r.avg_gas_dedup_refunded,
                        (r.expected_cost_cents_unrefunded as f64) / 100.0,
                        (r.expected_cost_cents_dedup_refunded as f64) / 100.0
                    );
                }
                println!();

                println!(
                    "## 3. Verifiable Sequencing Receipts (1-Byte EVM Status Word, {} Permutations Verified)\n",
                    report.verifiable_receipts.permutation_trials_verified
                );
                println!(
                    "| Rank | Tx | Role | Provenance | Status Byte | Tag | Displaced | SCC Nibble |"
                );
                println!("| ---: | :--- | :--- | :--- | :--- | ---: | :---: | ---: |");
                for e in &report.verifiable_receipts.entries {
                    println!(
                        "| {} | `{}` | {} | `{:?}` | `{}` | {} | {} | {} |",
                        e.execution_rank,
                        short_tx(&e.tx_id),
                        e.label,
                        e.provenance,
                        e.status_byte_hex,
                        e.decoded.provenance_tag,
                        e.decoded.displaced_below_default_order,
                        e.decoded.scc_nibble
                    );
                }
                println!();

                println!(
                    "## 4. Plugin Fee / Priority-Tax Alignment (Victim = {} gwei/gas, {} gas/tx)\n",
                    report.priority_tax.victim_fee_per_gas_gwei,
                    report.priority_tax.victim_exec_gas
                );
                println!(
                    "| Regime | Min Attacker Sum Fee (gwei/gas) | 3-Tx Priority Tip (gwei) | Decl Surcharge Gas | 0-Fee Retail Cancel | 0-Fee S-Set Keeper | Negative-EV vs Honest Bid |"
                );
                println!("| :--- | ---: | ---: | ---: | :---: | :---: | :---: |");
                for r in &report.priority_tax.rows {
                    println!(
                        "| {} | {} | {} | {} | {} | {} | {} |",
                        r.regime_name,
                        r.min_attacker_sum_fee_per_gas_gwei,
                        r.attacker_total_priority_tip_gwei,
                        r.attacker_declaration_surcharge_gas,
                        r.zero_fee_retail_cancel_preserved,
                        r.zero_fee_whitelisted_keeper_preserved,
                        r.frontrun_strictly_unprofitable_vs_honest_bid
                    );
                }
            }
        }
    }
    Ok(())
}
