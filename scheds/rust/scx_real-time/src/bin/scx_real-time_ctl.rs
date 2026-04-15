// SPDX-License-Identifier: GPL-2.0
//
// Copyright (c) 2026, Oracle and/or its affiliates.
// Copyright (c) 2026, Joseph Salisbury <joseph.salisbury@oracle.com>
//
// This software may be used and distributed according to the terms of the
// GNU General Public License version 2.

// Runtime control utility for scx_real-time task-name scheduler-local RT
// rules. The BPF scheduler reads these rules directly during classification.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use libbpf_rs::{MapCore, MapFlags, MapHandle};
use std::path::Path;

#[path = "../common.rs"]
mod common;

use common::{
    decode_comm, decode_rt_config, encode_comm, encode_control_config, encode_rt_config, RtPolicy,
    RT_CONTROL_PIN_PATH, RT_NAME_PIN_PATH, TASK_COMM_LEN,
};

#[derive(Parser, Debug)]
#[command(name = "scx_real-time_ctl")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Add or replace a task-name RT rule.
    Add {
        name: String,
        #[arg(long, value_enum, default_value_t = RtPolicy::Fifo)]
        policy: RtPolicy,
        #[arg(
            short = 'p',
            long = "priority",
            default_value_t = 99,
            value_parser = clap::value_parser!(u32).range(1..=99)
        )]
        priority: u32,
    },
    /// Remove a task-name RT rule.
    Del { name: String },
    /// List configured task-name RT rules.
    List,
    /// Remove all task-name RT rules.
    Reset,
}

fn count_name_rules(map: &MapHandle) -> usize {
    map.keys()
        .filter(|key| key.len() == TASK_COMM_LEN && !decode_comm(key).is_empty())
        .count()
}

fn sync_rule_count(name_map: &MapHandle, control_map: &MapHandle) -> Result<()> {
    let nr_rules = count_name_rules(name_map);
    let key = 0u32.to_ne_bytes();
    let value = encode_control_config(nr_rules as u32);

    control_map
        .update(&key, &value, MapFlags::ANY)
        .context("failed to update task-name RT rule count")?;

    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    if !Path::new(RT_NAME_PIN_PATH).exists() {
        bail!("pinned name map not found at {}", RT_NAME_PIN_PATH);
    }
    if !Path::new(RT_CONTROL_PIN_PATH).exists() {
        bail!("pinned control map not found at {}", RT_CONTROL_PIN_PATH);
    }

    let map = MapHandle::from_pinned_path(RT_NAME_PIN_PATH)
        .context("failed to open pinned task-name map")?;
    let control_map = MapHandle::from_pinned_path(RT_CONTROL_PIN_PATH)
        .context("failed to open pinned task-name control map")?;

    match cli.command {
        Commands::Add {
            name,
            policy,
            priority,
        } => {
            let key = encode_comm(&name)?;
            let value = encode_rt_config(policy, priority);

            map.update(&key, &value, MapFlags::ANY)
                .with_context(|| format!("failed to add task name '{}'", name))?;
            sync_rule_count(&map, &control_map)?;

            println!("Added '{}' as {}:{}.", name, policy.as_str(), priority);
        }
        Commands::Del { name } => {
            let key = encode_comm(&name)?;

            match map.delete(&key) {
                Ok(_) => {
                    sync_rule_count(&map, &control_map)?;
                    println!("Removed '{}'.", name);
                }
                Err(_) => {
                    bail!("failed to remove '{}' (may not exist)", name);
                }
            }
        }
        Commands::List => {
            let mut entries = Vec::new();

            for key in map.keys() {
                if key.len() != TASK_COMM_LEN {
                    continue;
                }

                let name = decode_comm(&key);
                if name.is_empty() {
                    continue;
                }

                let Some(value) = map
                    .lookup(&key, MapFlags::ANY)
                    .with_context(|| format!("failed to read policy for '{}'", name))?
                else {
                    continue;
                };

                let (policy, priority) = decode_rt_config(&value)?;
                entries.push((name, policy, priority));
            }

            entries.sort_by(|left, right| left.0.cmp(&right.0));

            println!("Configured scheduler-local task-name RT policies:");
            for (name, policy, priority) in entries {
                println!("- {} => {}:{}", name, policy.as_str(), priority);
            }
        }
        Commands::Reset => {
            let mut keys_to_delete = Vec::new();

            for key in map.keys() {
                if key.len() == TASK_COMM_LEN {
                    keys_to_delete.push(key);
                }
            }

            let mut removed = 0usize;
            for key in keys_to_delete {
                if map.delete(&key).is_ok() {
                    removed += 1;
                }
            }
            sync_rule_count(&map, &control_map)?;

            println!("Removed {} task-name RT policies.", removed);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_has_no_conflicting_flags() {
        Cli::command().debug_assert();
    }

    #[test]
    fn add_accepts_long_policy_and_short_priority() {
        let cli = Cli::try_parse_from([
            "scx_real-time_ctl",
            "add",
            "cyclictest",
            "--policy",
            "rr",
            "-p",
            "80",
        ])
        .unwrap();

        let Commands::Add {
            name,
            policy,
            priority,
        } = cli.command
        else {
            panic!("expected add command");
        };

        assert_eq!(name, "cyclictest");
        assert_eq!(policy, RtPolicy::Rr);
        assert_eq!(priority, 80);
    }
}
