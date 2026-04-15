// SPDX-License-Identifier: GPL-2.0
//
// Copyright (c) 2026, Oracle and/or its affiliates.
// Copyright (c) 2026, Joseph Salisbury <joseph.salisbury@oracle.com>
//
// This software may be used and distributed according to the terms of the
// GNU General Public License version 2.

#![allow(dead_code)]

use anyhow::{anyhow, bail, Result};
use clap::ValueEnum;

pub const TASK_COMM_LEN: usize = 16;

pub const RT_NAME_PIN_PATH: &str = "/sys/fs/bpf/scx_real-time/rt_name_map";
pub const RT_CONTROL_PIN_PATH: &str = "/sys/fs/bpf/scx_real-time/rt_control_map";

pub const LOCAL_FIFO_POLICY: u32 = 1;
pub const LOCAL_RR_POLICY: u32 = 2;

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum RtPolicy {
    Fifo,
    Rr,
}

impl RtPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fifo => "fifo",
            Self::Rr => "rr",
        }
    }

    pub fn to_raw(self) -> u32 {
        match self {
            Self::Fifo => LOCAL_FIFO_POLICY,
            Self::Rr => LOCAL_RR_POLICY,
        }
    }

    pub fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            LOCAL_FIFO_POLICY => Some(Self::Fifo),
            LOCAL_RR_POLICY => Some(Self::Rr),
            _ => None,
        }
    }
}

pub fn encode_comm(name: &str) -> Result<[u8; TASK_COMM_LEN]> {
    let name = name.trim();
    if name.is_empty() {
        bail!("task name must not be empty");
    }

    let name_bytes = name.as_bytes();
    if name_bytes.len() >= TASK_COMM_LEN {
        bail!(
            "task name '{}' is {} bytes; Linux task comm names must be at most {} bytes",
            name,
            name_bytes.len(),
            TASK_COMM_LEN - 1,
        );
    }

    let mut comm = [0u8; TASK_COMM_LEN];
    comm[..name_bytes.len()].copy_from_slice(name_bytes);
    Ok(comm)
}

pub fn decode_comm(comm: &[u8]) -> String {
    let len = comm
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(comm.len());
    String::from_utf8_lossy(&comm[..len]).into_owned()
}

pub fn encode_rt_config(policy: RtPolicy, rt_priority: u32) -> [u8; 8] {
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&policy.to_raw().to_ne_bytes());
    bytes[4..].copy_from_slice(&rt_priority.to_ne_bytes());
    bytes
}

pub fn decode_rt_config(bytes: &[u8]) -> Result<(RtPolicy, u32)> {
    if bytes.len() < 8 {
        bail!("invalid rt config size {}", bytes.len());
    }

    let policy_raw = u32::from_ne_bytes(bytes[..4].try_into().unwrap());
    let rt_priority = u32::from_ne_bytes(bytes[4..8].try_into().unwrap());

    let policy =
        RtPolicy::from_raw(policy_raw).ok_or_else(|| anyhow!("unknown policy {}", policy_raw))?;

    if !(1..=99).contains(&rt_priority) {
        bail!("invalid RT priority {}", rt_priority);
    }

    Ok((policy, rt_priority))
}

pub fn encode_control_config(nr_rules: u32) -> [u8; 8] {
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&nr_rules.to_ne_bytes());
    bytes
}

pub fn decode_control_config(bytes: &[u8]) -> Result<u32> {
    if bytes.len() < 8 {
        bail!("invalid control config size {}", bytes.len());
    }

    Ok(u32::from_ne_bytes(bytes[..4].try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_comm_rejects_empty_and_overlong_names() {
        assert!(encode_comm("").is_err());
        assert!(encode_comm("123456789012345").is_ok());
        assert!(encode_comm("1234567890123456").is_err());
    }

    #[test]
    fn encode_comm_zero_pads_task_comm() {
        let encoded = encode_comm("cyclictest").unwrap();
        assert_eq!(&encoded[..10], b"cyclictest");
        assert!(encoded[10..].iter().all(|byte| *byte == 0));
        assert_eq!(decode_comm(&encoded), "cyclictest");
    }

    #[test]
    fn rt_config_round_trips_valid_values() {
        let encoded = encode_rt_config(RtPolicy::Rr, 80);
        assert_eq!(decode_rt_config(&encoded).unwrap(), (RtPolicy::Rr, 80));
    }

    #[test]
    fn rt_config_rejects_invalid_values() {
        let mut invalid_policy = encode_rt_config(RtPolicy::Fifo, 99);
        invalid_policy[..4].copy_from_slice(&99u32.to_ne_bytes());
        assert!(decode_rt_config(&invalid_policy).is_err());

        let invalid_priority = encode_rt_config(RtPolicy::Fifo, 100);
        assert!(decode_rt_config(&invalid_priority).is_err());
    }

    #[test]
    fn control_config_round_trips_rule_count() {
        let encoded = encode_control_config(42);
        assert_eq!(decode_control_config(&encoded).unwrap(), 42);
    }
}
