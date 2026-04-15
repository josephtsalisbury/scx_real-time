// SPDX-License-Identifier: GPL-2.0
//
// Copyright (c) 2026, Oracle and/or its affiliates.
// Copyright (c) 2026, Joseph Salisbury <joseph.salisbury@oracle.com>
//
// This software may be used and distributed according to the terms of the
// GNU General Public License version 2.

mod bpf_skel;
mod common;
pub use bpf_skel::*;
pub mod bpf_intf;
pub use bpf_intf::*;

use std::collections::BTreeSet;
use std::mem::MaybeUninit;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::anyhow;
use anyhow::Context;
use anyhow::Result;
use clap::Parser;
use libbpf_rs::MapCore;
use libbpf_rs::MapFlags;
use libbpf_rs::OpenObject;
use scx_utils::build_id;
use scx_utils::compat;
use scx_utils::libbpf_clap_opts::LibbpfOpts;
use scx_utils::scx_ops_attach;
use scx_utils::scx_ops_load;
use scx_utils::scx_ops_open;
use scx_utils::try_set_rlimit_infinity;
use scx_utils::uei_exited;
use scx_utils::uei_report;
use scx_utils::UserExitInfo;

use common::encode_comm;
use common::encode_control_config;
use common::encode_rt_config;
use common::RtPolicy;
use common::RT_CONTROL_PIN_PATH;
use common::RT_NAME_PIN_PATH;

const SCHEDULER_NAME: &str = "scx_real-time";
const NSEC_PER_USEC: u64 = 1_000;
const MAX_SLICE_US: u64 = u64::MAX / NSEC_PER_USEC;

#[derive(Debug, Parser)]
#[command(
    name = "scx_real-time",
    version,
    disable_version_flag = true,
    about = "RT-style sched_ext scheduler with scheduler-local class+priority ordering."
)]
struct Opts {
    /// Exit debug dump buffer length. 0 indicates default.
    #[clap(long, default_value = "0")]
    exit_dump_len: u32,

    /// Round-robin slice for scheduler-local RR tasks in microseconds.
    #[clap(long, default_value = "2000")]
    rr_slice_us: u64,

    /// Slice for non-RT best-effort tasks in microseconds.
    #[clap(long, default_value = "4000")]
    be_slice_us: u64,

    /// Slice for best-effort tasks pinned to protected latency CPUs.
    #[clap(long, default_value = "1")]
    protected_be_slice_us: u64,

    /// Reserve a protected latency CPU pair for scheduler-local RT wakeups.
    #[clap(long, action = clap::ArgAction::SetTrue)]
    protect_latency_cpus: bool,

    /// Primary CPU in the protected latency sibling pair. When latency
    /// protection is enabled, -1 auto-selects a quiet SMT sibling pair based on
    /// current interrupt distribution.
    #[clap(long, default_value = "-1", allow_hyphen_values = true)]
    protected_cpu: i32,

    /// SMT sibling CPU in the protected latency sibling pair.
    #[clap(long, default_value = "-1", allow_hyphen_values = true)]
    protected_cpu_sibling: i32,

    /// Treat sched_ext tasks whose `comm` exactly matches COMM as
    /// scheduler-local RT. This does not call sched_setscheduler(2) or match
    /// the thread-group leader name.
    #[clap(long = "rt-task-name", value_name = "COMM")]
    rt_task_names: Vec<String>,

    /// Scheduler-local RT policy to apply to matching task-name rules.
    #[clap(long, value_enum, default_value_t = RtPolicy::Fifo)]
    named_rt_policy: RtPolicy,

    /// Scheduler-local RT priority to apply to matching task-name rules.
    #[clap(long, default_value_t = 99, value_parser = clap::value_parser!(u32).range(1..=99))]
    named_rt_priority: u32,

    /// Print the resolved protected CPU pair and exit.
    #[clap(long, action = clap::ArgAction::SetTrue)]
    print_protected_pair: bool,

    /// Enable verbose output, including libbpf details.
    #[clap(short = 'v', long, action = clap::ArgAction::SetTrue)]
    verbose: bool,

    /// Print scheduler version and exit.
    #[clap(short = 'V', long, action = clap::ArgAction::SetTrue)]
    version: bool,

    #[clap(flatten, next_help_heading = "Libbpf Options")]
    pub libbpf: LibbpfOpts,
}

#[derive(Clone, Copy, Debug)]
struct ProtectedPair {
    cpu: i32,
    sibling: i32,
    auto_selected: bool,
    enabled: bool,
}

struct Scheduler<'a> {
    skel: BpfSkel<'a>,
    struct_ops: Option<libbpf_rs::Link>,
    verbose: bool,
}

impl<'a> Scheduler<'a> {
    /**
     * parse_cpu_list() - Parse a Linux CPU list string
     * @cpu_list: Linux CPU list such as "0-3,8"
     *
     * Splits a sysfs-style CPU list into the individual CPU ids it names.
     *
     * Return: A vector of CPU ids on success, or an error if the input cannot
     * be parsed.
     */
    fn parse_cpu_list(cpu_list: &str) -> Result<Vec<i32>> {
        let mut cpus = Vec::new();

        for part in cpu_list.trim().split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }

            if let Some((start, end)) = part.split_once('-') {
                let start: i32 = start.parse().context("invalid CPU range start")?;
                let end: i32 = end.parse().context("invalid CPU range end")?;

                if start > end {
                    return Err(anyhow!("invalid CPU range {start}-{end}"));
                }

                for cpu in start..=end {
                    cpus.push(cpu);
                }
                continue;
            }

            cpus.push(part.parse().context("invalid CPU id")?);
        }

        if cpus.is_empty() {
            return Err(anyhow!("empty CPU list"));
        }

        Ok(cpus)
    }

    /**
     * parse_optional_cpu_list() - Parse a sysfs CPU list that may be empty
     * @cpu_list: Linux CPU list or an empty/none/null sentinel
     *
     * Some topology files use an empty string, "none", or "(null)" when no CPU
     * is configured. Treat those as an empty set while still rejecting malformed
     * non-empty CPU lists.
     *
     * Return: A vector of CPU ids on success.
     */
    fn parse_optional_cpu_list(cpu_list: &str) -> Result<Vec<i32>> {
        let cpu_list = cpu_list.trim();

        if cpu_list.is_empty() || cpu_list == "none" || cpu_list == "(null)" {
            return Ok(Vec::new());
        }

        Self::parse_cpu_list(cpu_list)
    }

    /**
     * online_cpus() - Read the set of online CPUs from sysfs
     *
     * Return: A set containing the currently online CPU ids, or an error if
     * the sysfs CPU list cannot be read or parsed.
     */
    fn online_cpus() -> Result<BTreeSet<i32>> {
        let online = std::fs::read_to_string("/sys/devices/system/cpu/online")
            .context("failed to read /sys/devices/system/cpu/online")?;

        Ok(Self::parse_cpu_list(&online)?.into_iter().collect())
    }

    /**
     * read_thread_siblings() - Read the sysfs SMT sibling list for a CPU
     * @cpu: CPU whose topology file should be read
     *
     * Return: Parsed CPU ids from thread_siblings_list.
     */
    fn read_thread_siblings(cpu: i32) -> Result<Vec<i32>> {
        let siblings_path = PathBuf::from(format!(
            "/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list"
        ));
        let siblings = std::fs::read_to_string(&siblings_path).with_context(|| {
            format!(
                "failed to read protected CPU sibling topology from {}",
                siblings_path.display()
            )
        })?;

        Self::parse_cpu_list(&siblings)
    }

    /**
     * detect_sibling_cpu_optional() - Resolve the SMT sibling for a CPU when present
     * @cpu: CPU whose SMT sibling should be located
     *
     * Reads the kernel topology data for @cpu and returns the first distinct
     * sibling CPU listed for the same core. If the topology reports only @cpu,
     * the system is treated as not exposing an SMT sibling for that CPU.
     *
     * Return: %Some(sibling) when a distinct sibling exists, otherwise %None.
     */
    fn detect_sibling_cpu_optional(cpu: i32) -> Result<Option<i32>> {
        for sibling in Self::read_thread_siblings(cpu)? {
            if sibling != cpu {
                return Ok(Some(sibling));
            }
        }

        Ok(None)
    }

    /**
     * sibling_pairs() - Enumerate online SMT sibling pairs
     *
     * Walks the online CPU set, resolves each CPU's sibling, and returns each
     * online sibling pair once in deterministic order.
     *
     * Return: A vector of sibling pairs on success, or an error if the
     * topology cannot be resolved.
     */
    fn sibling_pairs() -> Result<Vec<(i32, i32)>> {
        let online_cpus = Self::online_cpus()?;
        let mut seen = BTreeSet::new();
        let mut pairs = Vec::new();

        for cpu in online_cpus.iter().copied() {
            let Some(sibling) = Self::detect_sibling_cpu_optional(cpu)? else {
                continue;
            };
            if !online_cpus.contains(&sibling) {
                continue;
            }

            let pair = if cpu < sibling {
                (cpu, sibling)
            } else {
                (sibling, cpu)
            };

            if seen.insert(pair) {
                pairs.push(pair);
            }
        }

        Ok(pairs)
    }

    /**
     * interrupt_total_for_cpu() - Look up the aggregated interrupt total for a CPU
     * @interrupt_totals: Per-CPU interrupt totals indexed by CPU id
     * @cpu: CPU whose total should be read
     *
     * Return: The observed interrupt total for @cpu, or a large sentinel value
     * if the CPU id is out of range for the parsed interrupt table.
     */
    fn interrupt_total_for_cpu(interrupt_totals: &[u64], cpu: i32) -> u64 {
        usize::try_from(cpu)
            .ok()
            .and_then(|idx| interrupt_totals.get(idx))
            .copied()
            .unwrap_or(u64::MAX / 4)
    }

    /**
     * auto_select_single_protected_cpu() - Choose one quiet protected CPU
     * @interrupt_totals: Aggregated per-CPU interrupt totals
     *
     * Used on systems that do not expose an online SMT sibling pair. The same
     * CPU id is returned for both slots so the existing protected-CPU fast paths
     * keep working while effectively reserving a single CPU.
     *
     * Return: The selected protected CPU encoded as a degenerate pair.
     */
    fn auto_select_single_protected_cpu(
        activity_totals: &[u64],
        preferred_cpus: &BTreeSet<i32>,
    ) -> Result<ProtectedPair> {
        let online_cpus = Self::online_cpus()?;
        let mut scored_cpus = Vec::new();

        for cpu in online_cpus.iter().copied() {
            scored_cpus.push((
                cpu,
                cpu == 0,
                !preferred_cpus.contains(&cpu),
                Self::interrupt_total_for_cpu(activity_totals, cpu),
            ));
        }

        let chosen = scored_cpus
            .iter()
            .min_by_key(|(cpu, contains_cpu0, not_preferred, total_activity)| {
                (*not_preferred, *contains_cpu0, *total_activity, *cpu)
            })
            .copied()
            .ok_or_else(|| anyhow!("failed to select a protected CPU"))?;
        let (cpu, _, _, _) = chosen;

        Ok(ProtectedPair {
            cpu,
            sibling: cpu,
            auto_selected: true,
            enabled: true,
        })
    }

    /**
     * read_cpu_table_totals() - Aggregate per-CPU counts from a /proc CPU table
     * @path: Procfs table with CPU columns, such as /proc/interrupts
     *
     * Parses a procfs table whose first line names CPU columns and whose later
     * lines contain numeric per-CPU counters after a colon.
     *
     * Return: A vector containing the totals for each CPU, or an error if the
     * table cannot be parsed.
     */
    fn read_cpu_table_totals(path: &str) -> Result<Vec<u64>> {
        let contents =
            std::fs::read_to_string(path).with_context(|| format!("failed to read {path}"))?;
        let mut lines = contents.lines();
        let header = lines
            .next()
            .ok_or_else(|| anyhow!("unexpected empty {path}"))?;
        let cpu_count = header
            .split_whitespace()
            .filter(|field| field.starts_with("CPU"))
            .count();

        if cpu_count == 0 {
            return Err(anyhow!("failed to parse CPU columns from {path}"));
        }

        let mut totals = vec![0u64; cpu_count];
        for line in lines {
            let Some((_, rest)) = line.split_once(':') else {
                continue;
            };

            let mut values = Vec::with_capacity(cpu_count);
            for field in rest.split_whitespace().take(cpu_count) {
                match field.parse::<u64>() {
                    Ok(value) => values.push(value),
                    Err(_) => {
                        values.clear();
                        break;
                    }
                }
            }

            if values.len() != cpu_count {
                continue;
            }

            for (cpu, value) in values.into_iter().enumerate() {
                totals[cpu] = totals[cpu].saturating_add(value);
            }
        }

        Ok(totals)
    }

    /**
     * read_cpu_activity_totals() - Aggregate per-CPU interrupt and softirq counts
     *
     * Combines /proc/interrupts and /proc/softirqs so protected CPU selection
     * accounts for both hard IRQ delivery and deferred softirq work. Both can
     * create isolated latency spikes that the BPF dispatch policy cannot
     * preempt away.
     *
     * Return: A vector containing activity totals for each CPU.
     */
    fn read_cpu_activity_totals() -> Result<Vec<u64>> {
        let mut totals = Self::read_cpu_table_totals("/proc/interrupts")?;
        let softirq_totals = Self::read_cpu_table_totals("/proc/softirqs")?;

        if softirq_totals.len() != totals.len() {
            return Err(anyhow!(
                "/proc/interrupts CPU count {} does not match /proc/softirqs CPU count {}",
                totals.len(),
                softirq_totals.len()
            ));
        }

        for (total, softirq_total) in totals.iter_mut().zip(softirq_totals) {
            *total = total.saturating_add(softirq_total);
        }

        Ok(totals)
    }

    /**
     * read_optional_cpu_set() - Read an optional sysfs CPU list into a set
     * @path: Sysfs CPU-list path
     *
     * Missing or empty files are treated as empty sets. This lets the
     * auto-selector prefer kernel-isolated CPUs when the host exposes that
     * information without making isolation mandatory on all systems.
     *
     * Return: Parsed CPU ids, or an error if a present non-empty list is invalid.
     */
    fn read_optional_cpu_set(path: &str) -> Result<BTreeSet<i32>> {
        let contents = match std::fs::read_to_string(path) {
            Ok(contents) => contents,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(BTreeSet::new());
            }
            Err(err) => return Err(err).with_context(|| format!("failed to read {path}")),
        };

        Ok(Self::parse_optional_cpu_list(&contents)?
            .into_iter()
            .collect())
    }

    /**
     * usec_to_nsec() - Convert a non-zero microsecond CLI value to nanoseconds
     * @option: Option name for diagnostics
     * @usec: User-supplied microsecond value
     *
     * Return: Converted nanoseconds, or an error on zero/overflow.
     */
    fn usec_to_nsec(option: &str, usec: u64) -> Result<u64> {
        if usec == 0 {
            return Err(anyhow!("{option} must be greater than zero"));
        }

        usec.checked_mul(NSEC_PER_USEC).ok_or_else(|| {
            anyhow!("{option} value {usec} us is too large; maximum is {MAX_SLICE_US} us")
        })
    }

    /**
     * preferred_latency_cpus() - Read CPUs the kernel already treats as isolated
     *
     * nohz_full / isolated CPUs are the best candidates for sub-100us latency
     * measurement because they avoid a class of periodic kernel activity. The
     * scheduler still falls back to activity counters when no such CPU exists.
     *
     * Return: Union of sysfs nohz_full and isolated CPU sets.
     */
    fn preferred_latency_cpus() -> Result<BTreeSet<i32>> {
        let mut cpus = Self::read_optional_cpu_set("/sys/devices/system/cpu/nohz_full")?;
        cpus.extend(Self::read_optional_cpu_set(
            "/sys/devices/system/cpu/isolated",
        )?);
        Ok(cpus)
    }

    /**
     * auto_select_protected_pair() - Choose a low-interrupt protected pair
     *
     * Scores online SMT sibling pairs by kernel isolation state and observed
     * hard+soft IRQ activity. A lower-numbered CPU is only a final tie breaker;
     * it must not override a quieter latency CPU.
     *
     * Return: The automatically selected protected pair on success, or an
     * error if no usable pair can be found.
     */
    fn auto_select_protected_pair() -> Result<ProtectedPair> {
        let activity_totals = Self::read_cpu_activity_totals()?;
        let preferred_cpus = Self::preferred_latency_cpus()?;
        let mut scored_pairs = Vec::new();

        for (cpu, sibling) in Self::sibling_pairs()? {
            let cpu_activity = Self::interrupt_total_for_cpu(&activity_totals, cpu);
            let sibling_activity = Self::interrupt_total_for_cpu(&activity_totals, sibling);
            let not_preferred = u8::from(!preferred_cpus.contains(&cpu))
                + u8::from(!preferred_cpus.contains(&sibling));

            scored_pairs.push((
                cpu,
                sibling,
                cpu == 0 || sibling == 0,
                not_preferred,
                cpu_activity.saturating_add(sibling_activity),
                cpu_activity.max(sibling_activity),
            ));
        }

        if scored_pairs.is_empty() {
            return Self::auto_select_single_protected_cpu(&activity_totals, &preferred_cpus);
        }

        let chosen = scored_pairs
            .iter()
            .min_by_key(
                |(cpu, _, contains_cpu0, not_preferred, total_activity, max_activity)| {
                    (
                        *not_preferred,
                        *contains_cpu0,
                        *total_activity,
                        *max_activity,
                        *cpu,
                    )
                },
            )
            .copied()
            .ok_or_else(|| anyhow!("failed to select a protected CPU pair"))?;
        let (cpu, sibling, _, _, _, _) = chosen;

        Ok(ProtectedPair {
            cpu,
            sibling,
            auto_selected: true,
            enabled: true,
        })
    }

    /**
     * resolve_protected_pair() - Resolve the protected latency CPU pair
     * @opts: Parsed scheduler command-line options
     *
     * Uses explicit CLI overrides when provided and otherwise falls back to
     * automatic protected-pair selection.
     *
     * Return: The resolved protected pair on success, or an error if the
     * requested pair is invalid.
     */
    fn resolve_protected_pair(opts: &Opts) -> Result<ProtectedPair> {
        let explicit = opts.protected_cpu >= 0 || opts.protected_cpu_sibling >= 0;

        if !opts.protect_latency_cpus && !opts.print_protected_pair && !explicit {
            return Ok(ProtectedPair {
                cpu: -1,
                sibling: -1,
                auto_selected: false,
                enabled: false,
            });
        }

        let protected_pair = if opts.protected_cpu < 0 {
            if opts.protected_cpu_sibling >= 0 {
                return Err(anyhow!(
                    "--protected-cpu-sibling requires an explicit --protected-cpu"
                ));
            }

            Self::auto_select_protected_pair()?
        } else {
            let sibling = if opts.protected_cpu_sibling >= 0 {
                opts.protected_cpu_sibling
            } else {
                Self::detect_sibling_cpu_optional(opts.protected_cpu)?.unwrap_or(opts.protected_cpu)
            };

            ProtectedPair {
                cpu: opts.protected_cpu,
                sibling,
                auto_selected: false,
                enabled: true,
            }
        };

        Self::validate_protected_pair(protected_pair)
    }

    /**
     * validate_protected_pair() - Validate that a protected pair is usable
     * @protected_pair: Resolved protected CPU pair
     *
     * Return: The input pair on success, or an error when either CPU is offline
     * or invalid.
     */
    fn validate_protected_pair(protected_pair: ProtectedPair) -> Result<ProtectedPair> {
        if !protected_pair.enabled {
            return Ok(protected_pair);
        }

        if protected_pair.cpu < 0 || protected_pair.sibling < 0 {
            return Err(anyhow!(
                "protected CPU pair {}/{} contains an invalid CPU id",
                protected_pair.cpu,
                protected_pair.sibling
            ));
        }

        let online_cpus = Self::online_cpus()?;
        if !online_cpus.contains(&protected_pair.cpu) {
            return Err(anyhow!(
                "protected CPU {} is not online",
                protected_pair.cpu
            ));
        }

        if !online_cpus.contains(&protected_pair.sibling) {
            return Err(anyhow!(
                "protected CPU sibling {} is not online",
                protected_pair.sibling
            ));
        }

        Ok(protected_pair)
    }

    /**
     * warn_if_noisy_explicit_pair() - Warn about explicit non-isolated latency CPUs
     * @protected_pair: Resolved protected CPU pair
     *
     * Explicit CPU selection is honored, but sub-100us max latency depends on
     * avoiding hard IRQs, softirqs, and periodic kernel activity on those CPUs.
     */
    fn warn_if_noisy_explicit_pair(protected_pair: ProtectedPair) -> Result<()> {
        if !protected_pair.enabled || protected_pair.auto_selected {
            return Ok(());
        }

        let preferred_cpus = Self::preferred_latency_cpus()?;
        let cpu_preferred = preferred_cpus.contains(&protected_pair.cpu);
        let sibling_preferred = protected_pair.cpu == protected_pair.sibling
            || preferred_cpus.contains(&protected_pair.sibling);

        if cpu_preferred && sibling_preferred {
            return Ok(());
        }

        eprintln!(
            "warning: protected CPU pair {}/{} is not fully listed in nohz_full or isolated; external IRQ/softirq activity can cause latency spikes",
            protected_pair.cpu, protected_pair.sibling
        );

        Ok(())
    }

    /**
     * resolve_named_rt_names() - Resolve startup task-name RT rules
     * @opts: Parsed scheduler command-line options
     *
     * Validates exact task-name matches against the Linux comm length limit,
     * deduplicates them while preserving the requested order, and enforces the
     * backing map capacity.
     *
     * Return: The final list of task names whose matching tasks should receive
     * scheduler-local RT treatment at startup.
     */
    fn resolve_named_rt_names(opts: &Opts) -> Result<Vec<String>> {
        let mut seen = BTreeSet::new();
        let mut names = Vec::new();

        for requested_name in opts.rt_task_names.iter() {
            let name = requested_name.trim();
            let _ = encode_comm(name)?;

            if seen.insert(name.to_string()) {
                names.push(name.to_string());
            }
        }

        if names.len() > RT_NAME_MAP_MAX_ENTRIES as usize {
            return Err(anyhow!(
                "configured {} named RT task names but only {} are supported",
                names.len(),
                RT_NAME_MAP_MAX_ENTRIES,
            ));
        }

        Ok(names)
    }

    /**
     * cleanup_rt_control_maps() - Remove any pinned runtime control maps
     *
     * Best-effort cleanup for the pinned task-name control map used by
     * scx_real-time and the companion runtime control utility.
     */
    fn cleanup_rt_control_maps() {
        for path in [RT_NAME_PIN_PATH, RT_CONTROL_PIN_PATH] {
            if Path::new(path).exists() {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /**
     * pin_and_populate_rt_control_maps() - Pin and seed runtime control maps
     * @skel: Loaded BPF skeleton whose control maps should be pinned
     * @named_rt_names: Startup task names that should receive RT treatment
     * @policy: Scheduler-local RT policy to assign to startup task-name rules
     * @priority: Scheduler-local RT priority to assign to startup rules
     *
     * Pins the control map under bpffs and preloads any startup task-name rules
     * before the scheduler attaches. The BPF policy reads the map directly on
     * enqueue and CPU selection, so runtime updates are immediately visible.
     *
     * Return: %Ok(()) on success, or an error if pinning or preload fails.
     */
    fn pin_and_populate_rt_control_maps(
        skel: &mut BpfSkel<'a>,
        named_rt_names: &[String],
        policy: RtPolicy,
        priority: u32,
    ) -> Result<()> {
        if let Some(pin_dir) = Path::new(RT_NAME_PIN_PATH).parent() {
            std::fs::create_dir_all(pin_dir)
                .with_context(|| format!("failed to create BPF pin dir {}", pin_dir.display()))?;
        }

        Self::cleanup_rt_control_maps();

        skel.maps
            .rt_name_map
            .pin(RT_NAME_PIN_PATH)
            .with_context(|| format!("failed to pin rt_name_map at {}", RT_NAME_PIN_PATH))?;

        skel.maps
            .rt_control_map
            .pin(RT_CONTROL_PIN_PATH)
            .with_context(|| format!("failed to pin rt_control_map at {}", RT_CONTROL_PIN_PATH))?;

        let control_key = 0u32.to_ne_bytes();
        let control_value = encode_control_config(named_rt_names.len() as u32);
        skel.maps
            .rt_control_map
            .update(&control_key, &control_value, MapFlags::ANY)
            .context("failed to initialize task-name RT rule count")?;

        for name in named_rt_names.iter() {
            let key = encode_comm(name)?;
            let value = encode_rt_config(policy, priority);
            skel.maps
                .rt_name_map
                .update(&key, &value, MapFlags::ANY)
                .with_context(|| format!("failed to preload task-name RT rule '{}'", name))?;
        }

        Ok(())
    }

    /**
     * init() - Open, configure, and attach the scheduler BPF programs
     * @opts: Parsed scheduler command-line options
     * @open_object: Storage for the libbpf open object backing the skeleton
     * @protected_pair: Optional protected latency CPU pair to program into rodata
     * @named_rt_names: Startup task names that should receive RT treatment
     *
     * Applies userspace-selected slice lengths and protected CPUs, loads the
     * BPF object, initializes the runtime control maps, and attaches the
     * sched_ext struct_ops implementation.
     *
     * Return: An initialized scheduler on success, or an error if BPF loading
     * or attachment fails.
     */
    fn init(
        opts: &'a Opts,
        open_object: &'a mut MaybeUninit<OpenObject>,
        protected_pair: ProtectedPair,
        named_rt_names: &[String],
    ) -> Result<Self> {
        try_set_rlimit_infinity();

        let mut skel_builder = BpfSkelBuilder::default();
        skel_builder.obj_builder.debug(opts.verbose);

        let open_opts = opts.libbpf.clone().into_bpf_open_opts();
        let mut skel = scx_ops_open!(skel_builder, open_object, real_time_ops, open_opts)?;
        skel.struct_ops.real_time_ops_mut().exit_dump_len = opts.exit_dump_len;

        let rr_slice_ns = Self::usec_to_nsec("--rr-slice-us", opts.rr_slice_us)?;
        let be_slice_ns = Self::usec_to_nsec("--be-slice-us", opts.be_slice_us)?;
        let protected_be_slice_ns =
            Self::usec_to_nsec("--protected-be-slice-us", opts.protected_be_slice_us)?;

        let rodata = skel.maps.rodata_data.as_mut().unwrap();
        rodata.rr_slice_ns = rr_slice_ns;
        rodata.be_slice_ns = be_slice_ns;
        rodata.protected_be_slice_ns = protected_be_slice_ns;
        rodata.protected_cpu = if protected_pair.enabled {
            protected_pair.cpu
        } else {
            -1
        };
        rodata.protected_cpu_sibling = if protected_pair.enabled {
            protected_pair.sibling
        } else {
            -1
        };
        rodata.stats_enabled = u32::from(opts.verbose);

        skel.struct_ops.real_time_ops_mut().flags = *compat::SCX_OPS_ENQ_EXITING
            | *compat::SCX_OPS_ENQ_LAST
            | *compat::SCX_OPS_ENQ_MIGRATION_DISABLED;

        let mut skel = scx_ops_load!(skel, real_time_ops, uei)?;

        if compat::is_sched_ext_enabled().unwrap_or(false) {
            return Err(anyhow!("another sched_ext scheduler is already running"));
        }

        if let Err(err) = Self::pin_and_populate_rt_control_maps(
            &mut skel,
            named_rt_names,
            opts.named_rt_policy,
            opts.named_rt_priority,
        ) {
            Self::cleanup_rt_control_maps();
            return Err(err);
        }

        let struct_ops = match scx_ops_attach!(skel, real_time_ops) {
            Ok(link) => Some(link),
            Err(err) => {
                Self::cleanup_rt_control_maps();
                return Err(err);
            }
        };

        println!(
            "{} {}",
            SCHEDULER_NAME,
            build_id::full_version(env!("CARGO_PKG_VERSION"))
        );
        if protected_pair.enabled {
            println!(
                "protected CPU pair: {}/{} ({})",
                protected_pair.cpu,
                protected_pair.sibling,
                if protected_pair.auto_selected {
                    "auto"
                } else {
                    "explicit"
                }
            );
        } else {
            println!("protected CPU pair: disabled");
        }
        if named_rt_names.is_empty() {
            println!("named RT rules: none");
        } else {
            println!(
                "named RT rules: policy={} prio={} names={}",
                opts.named_rt_policy.as_str(),
                opts.named_rt_priority,
                named_rt_names.join(", "),
            );
        }

        Ok(Self {
            skel,
            struct_ops,
            verbose: opts.verbose,
        })
    }

    /**
     * get_metrics() - Format verbose scheduler counters
     * @self: Scheduler instance owning the BPF accounting state
     *
     * Return: A single-line metrics string suitable for periodic verbose
     * logging.
     */
    fn get_metrics(&self) -> String {
        let bss = self.skel.maps.bss_data.as_ref().unwrap();
        format!(
            "enq={} disp={} fifo={} rr={} be={} keep={}",
            bss.nr_enqueued,
            bss.nr_dispatched,
            bss.nr_fifo,
            bss.nr_rr,
            bss.nr_be,
            bss.nr_keep_running,
        )
    }

    /**
     * exited() - Test whether the scheduler should exit
     * @self: Scheduler instance whose UEI state should be checked
     *
     * Return: %true if the kernel has requested exit, otherwise %false.
     */
    fn exited(&mut self) -> bool {
        uei_exited!(&self.skel, uei)
    }

    /**
     * run() - Execute the userspace scheduler control loop
     * @self: Scheduler instance to drive until shutdown
     * @shutdown: Shared shutdown flag updated by the Ctrl-C handler
     *
     * Prints periodic statistics in verbose mode and tears down the active
     * struct_ops attachment before returning the kernel exit record.
     *
     * Return: The final userspace exit information on success, or an error if
     * teardown reporting fails.
     */
    fn run(&mut self, shutdown: Arc<AtomicBool>) -> Result<UserExitInfo> {
        while !shutdown.load(Ordering::Relaxed) && !self.exited() {
            if self.verbose {
                println!("{}", self.get_metrics());
            }
            std::thread::sleep(Duration::from_secs(1));
        }

        drop(self.struct_ops.take());

        uei_report!(&self.skel, uei)
    }
}

/**
 * main() - Parse CLI options and run the userspace scheduler controller
 *
 * Return: %Ok(()) on success, or an error if initialization or runtime
 * control fails.
 */
fn main() -> Result<()> {
    let opts = Opts::parse();

    if opts.version {
        println!(
            "{} {}",
            SCHEDULER_NAME,
            build_id::full_version(env!("CARGO_PKG_VERSION"))
        );
        return Ok(());
    }

    let protected_pair = Scheduler::resolve_protected_pair(&opts)?;
    let named_rt_names = Scheduler::resolve_named_rt_names(&opts)?;
    if opts.print_protected_pair {
        println!("{} {}", protected_pair.cpu, protected_pair.sibling);
        return Ok(());
    }
    Scheduler::warn_if_noisy_explicit_pair(protected_pair)?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();
    ctrlc::set_handler(move || shutdown_clone.store(true, Ordering::Relaxed))
        .context("failed to set Ctrl-C handler")?;

    let mut open_object = MaybeUninit::uninit();
    let mut sched = Scheduler::init(&opts, &mut open_object, protected_pair, &named_rt_names)?;
    let run_result = sched.run(shutdown.clone());
    shutdown.store(true, Ordering::Relaxed);
    Scheduler::cleanup_rt_control_maps();
    let uei = run_result?;

    if uei.should_restart() {
        println!("scheduler requested restart");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cpu_list_accepts_singletons_ranges_and_whitespace() {
        assert_eq!(
            Scheduler::parse_cpu_list("0-2, 4,6").unwrap(),
            vec![0, 1, 2, 4, 6]
        );
    }

    #[test]
    fn parse_cpu_list_rejects_empty_and_reversed_ranges() {
        assert!(Scheduler::parse_cpu_list("").is_err());
        assert!(Scheduler::parse_cpu_list("4-2").is_err());
    }

    #[test]
    fn parse_optional_cpu_list_accepts_empty_sentinels() {
        assert!(Scheduler::parse_optional_cpu_list("").unwrap().is_empty());
        assert!(Scheduler::parse_optional_cpu_list("none")
            .unwrap()
            .is_empty());
        assert!(Scheduler::parse_optional_cpu_list("(null)")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn protected_cpu_options_accept_negative_sentinel_values() {
        let opts = Opts::try_parse_from([
            "scx_real-time",
            "--protected-cpu",
            "-1",
            "--protected-cpu-sibling",
            "-1",
        ])
        .unwrap();

        assert_eq!(opts.protected_cpu, -1);
        assert_eq!(opts.protected_cpu_sibling, -1);
    }

    #[test]
    fn usec_to_nsec_rejects_zero_and_overflow() {
        assert_eq!(Scheduler::usec_to_nsec("--rr-slice-us", 1).unwrap(), 1000);
        assert!(Scheduler::usec_to_nsec("--rr-slice-us", 0).is_err());
        assert!(Scheduler::usec_to_nsec("--rr-slice-us", MAX_SLICE_US + 1).is_err());
    }

    #[test]
    fn disabled_protected_pair_does_not_require_online_cpu_lookup() {
        let pair = ProtectedPair {
            cpu: -1,
            sibling: -1,
            auto_selected: false,
            enabled: false,
        };

        assert_eq!(Scheduler::validate_protected_pair(pair).unwrap().cpu, -1);
    }

    #[test]
    fn enabled_protected_pair_rejects_negative_cpu_ids() {
        let pair = ProtectedPair {
            cpu: -1,
            sibling: 0,
            auto_selected: false,
            enabled: true,
        };

        assert!(Scheduler::validate_protected_pair(pair).is_err());
    }
}
