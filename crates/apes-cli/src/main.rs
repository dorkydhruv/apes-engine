//! `apes-cli`: run APES scenarios and inspect their preference rows and resolved DAGs.

use anyhow::{Context, Result};
use apes_core::{CycleResolutionPolicy, EngineConfig};
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(name = "apes-cli", version, about = "Monad APES sequencing simulator")]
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

#[derive(Subcommand)]
enum Command {
    /// Print engine version and default configuration.
    Info,
    /// Resolve a built-in example scenario and print its preference rows and `ResolvedDag` as JSON.
    Example {
        #[arg(long, value_enum, default_value_t = ScenarioChoice::Propamm)]
        scenario: ScenarioChoice,
        #[arg(long, value_enum, default_value_t = PolicyChoice::Baseline)]
        policy: PolicyChoice,
        #[arg(long)]
        lanes: bool,
    },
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
            };

            let rows = scenario
                .transactions
                .iter()
                .map(|tx| {
                    let row = scenario.registry.score_tx(tx, true)?;
                    Ok(serde_json::json!({ "tx_id": tx.tx_id, "row": row }))
                })
                .collect::<Result<Vec<_>, apes_core::ApesError>>()?;
            let resolved_dag = scenario.resolve(&config).context("resolving scenario")?;

            let out = serde_json::json!({
                "config": config,
                "scenario": scenario,
                "preference_rows": rows,
                "resolved_dag": resolved_dag,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
    }
    Ok(())
}
