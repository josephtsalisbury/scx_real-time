# scx_real-time

This is a user-defined scheduler used within
[`sched_ext`](https://github.com/sched-ext/scx/tree/main), which is a Linux
kernel feature that enables implementing kernel thread schedulers in BPF and
dynamically loading them.

## Overview

`scx_real-time` is a `sched_ext` scheduler with a native BPF dispatch policy.
This scheduler is a prototype to replicate real-time performance that is 
obtained via PREEMPT_RT. 

Policy summary:

- scheduler-local class ordering: RT-class > best-effort
- fixed-priority ordering for scheduler-local RT tasks, with priority `99`
  highest and `1` lowest
- FIFO treatment uses `SCX_SLICE_INF`
- RR treatment uses a configurable finite slice
- optional exact task-name rules for sched_ext tasks, configured at startup or
  at runtime
- task-name rules are scheduler-local hints; they do not call
  `sched_setscheduler(2)` and do not move tasks into kernel `SCHED_FIFO` or
  `SCHED_RR`
- best-effort fallback class for tasks that do not match a configured RT name
- optional protected latency CPUs for scheduler-local RT wakeups

The implementation creates one DSQ per scheduler-local RT priority and one
global DSQ for best-effort work. Dispatch drains RT queues from priority `99`
down to `1`, then lets only non-protected CPUs drain global best-effort work.
Best-effort work pinned to the protected latency pair is inserted on the target
protected CPU's local DSQ with a short protected slice, so per-CPU work can make
progress without allowing migratable best-effort load onto latency CPUs.

## Typical Use Case

Use this scheduler as an experimental baseline for latency-sensitive and
fixed-priority workload testing under `sched_ext`, while keeping the design
small and easy to modify.

The protected latency CPU pair is opt-in. Use `--protect-latency-cpus` to
auto-select a quiet SMT sibling pair, or pass `--protected-cpu` and
`--protected-cpu-sibling` explicitly. `--print-protected-pair` prints the
auto-selected pair without loading the scheduler, which is useful for
benchmark harnesses.

## Benchmark Snapshot

The following snapshot was captured on May 3, 2026, on
`6.19.0-2.el10ueknext.x86_64`. Lower latency is better.

Both the EEVDF baseline and `scx_real-time` kept `cyclictest` in
`SCHED_OTHER`. The `scx_real-time` run protected CPU 26 and its SMT sibling CPU
62, then used `--rt-task-name cyclictest --named-rt-policy rr
--named-rt-priority 99 --rr-slice-us 100 --protected-be-slice-us 1` to give the
matching `cyclictest` thread scheduler-local RR/99 treatment.

- `cyclictest`: 15 complete 30-minute runs per scheduler, CPU 26, 1000 us
  interval, main thread on CPU 0
- load during `cyclictest`: 72 `stress-ng --cpu-method matrixprod` workers,
  system-wide
- `cyclictest` mean average latency: 55.19 us on EEVDF and 52.49 us on
  `scx_real-time`
- `cyclictest` worst max latency: 40332 us on EEVDF and 89 us on
  `scx_real-time`
- `cyclictest` max-latency p99 across runs: 40332 us on EEVDF and 89 us on
  `scx_real-time`

![cyclictest latency per run](docs/cyclictest-30min-15run-avg-max.png)

![cyclictest aggregate latency](docs/cyclictest-30min-15run-aggregate.png)

## Building

Build the scheduler and companion runtime control utility from the repository
root:

```bash
cargo build --release -p scx_real-time
```

This produces:

- `target/release/scx_real-time`
- `target/release/scx_real-time_ctl`

## Running The Scheduler

The scheduler must be started with privileges that can load and attach BPF
programs, so the examples below use `sudo`.

Basic examples:

- Print the auto-selected protected CPU pair without loading the scheduler:
  `sudo ./scx_real-time --print-protected-pair`
- Start the scheduler without reserving protected latency CPUs:
  `sudo ./scx_real-time`
- Start the scheduler with an auto-selected protected latency pair:
  `sudo ./scx_real-time --protect-latency-cpus`
- Start the scheduler with verbose statistics:
  `sudo ./scx_real-time -v`
- Force an explicit protected pair:
  `sudo ./scx_real-time --protected-cpu 4 --protected-cpu-sibling 52`
- Force a single protected CPU on a non-SMT machine:
  `sudo ./scx_real-time --protected-cpu 7`
- Force a single protected CPU on an SMT machine:
  `sudo ./scx_real-time --protected-cpu 7 --protected-cpu-sibling 7`
- Treat sched_ext tasks named `cyclictest` as scheduler-local FIFO/99:
  `sudo ./scx_real-time --rt-task-name cyclictest`
- Treat sched_ext tasks named `mytask` as scheduler-local RR/80:
  `sudo ./scx_real-time --rt-task-name mytask --named-rt-policy rr --named-rt-priority 80`
- Change the runtime slices:
  `sudo ./scx_real-time --rr-slice-us 2000 --be-slice-us 4000`
- Override the protected best-effort slice for work pinned to protected CPUs:
  `sudo ./scx_real-time --protect-latency-cpus --protected-be-slice-us 2`

## Priority And Policy Semantics

This scheduler has two effective scheduling classes:

- FIFO / RR: scheduler-local RT class, ordered by priority from `99` down to
  `1`
- everything else: best-effort class unless matched by exact task name

Within the RT class:

- priority `99` is the highest RT priority
- priority `1` is the lowest RT priority
- higher-numbered RT work runs ahead of lower-numbered RT work
- FIFO treatment uses `SCX_SLICE_INF`
- RR treatment uses the configured finite slice from `--rr-slice-us`

For exact task-name rules:

- a sched_ext task receives scheduler-local RT treatment when its current
  thread `comm` exactly matches a configured rule
- thread-group leader `comm` is not matched implicitly
- startup rules come from `--rt-task-name`
- runtime rules come from `scx_real-time_ctl`
- rules are read directly by the BPF scheduler
- matching tasks remain in their existing kernel scheduling class
- best-effort tasks confined to the protected CPU pair use the target protected
  CPU's local DSQ with the short protected slice, so they can occupy a
  protected CPU for up to that bounded slice before scheduler-local RT work
  preempts them
- protected CPUs do not drain the global best-effort queue; non-protected CPUs
  handle that queue so migratable best-effort load stays off the protected
  latency pair

Examples:

- `--named-rt-priority 99`: matching work gets the highest scheduler-local RT
  priority
- `--named-rt-priority 80`: matching work loses to scheduler-local RT work at
  priorities `81..99`
- `--named-rt-priority 1`: matching work gets the lowest scheduler-local RT
  priority

Use normal Linux tools such as `chrt` when you need real kernel `SCHED_FIFO`,
`SCHED_RR`, or `SCHED_DEADLINE` semantics. Those kernel classes remain owned by
the kernel scheduler. The FIFO/RR labels in this scheduler are scheduler-local
class tags for sched_ext tasks; `scx_real-time` does not try to replace the
kernel RT or deadline schedulers.

## Named RT Rules

Matching is exact against the Linux `comm` field, so configured names must fit
within the usual 15 visible characters plus the terminating NUL. Multi-threaded
applications often give all threads the same `comm`; in that case, a name rule
matches all of those threads. Use distinct thread names or a more specific
launch mechanism when only one thread should receive RT treatment.

Examples:

- Add a FIFO/99 rule at scheduler startup:
  `sudo ./scx_real-time --rt-task-name cyclictest`
- Add two startup rules with RR/80 treatment:
  `sudo ./scx_real-time --rt-task-name mytask --rt-task-name helper --named-rt-policy rr --named-rt-priority 80`
- Add a runtime rule while the scheduler is already running:
  `sudo ./scx_real-time_ctl add cyclictest --policy fifo --priority 99`

Runtime updates take effect as soon as the BPF map update is visible to the
scheduler. No userspace polling worker is involved.

## `scx_real-time_ctl`

The tree also includes `src/bin/scx_real-time_ctl.rs`, a small companion CLI
for managing exact task-name to scheduler-local RT-policy mappings while the
scheduler is running.

Supported operations:

- `add`: add or replace a task-name rule
- `del`: remove a task-name rule
- `list`: print configured task-name rules
- `reset`: clear all configured task-name rules

The tool expects the following pinned maps to exist:

- `/sys/fs/bpf/scx_real-time/rt_name_map`
- `/sys/fs/bpf/scx_real-time/rt_control_map`

Examples:

```bash
sudo ./scx_real-time_ctl add cyclictest --policy fifo --priority 99
sudo ./scx_real-time_ctl add mytask --policy rr --priority 80
sudo ./scx_real-time_ctl list
sudo ./scx_real-time_ctl del mytask
sudo ./scx_real-time_ctl reset
```

## Production Ready?

No. This is a policy prototype for experimentation and validation, not a
drop-in replacement for full kernel `PREEMPT_RT` semantics.
