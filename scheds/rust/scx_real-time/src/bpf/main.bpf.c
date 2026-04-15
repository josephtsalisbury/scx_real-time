/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scx_real-time: BPF half of a small RT-oriented sched_ext scheduler.
 *
 * High-level behavior:
 *   - Userspace programs the slice lengths, optional protected SMT sibling
 *     pair, and optional task-name RT rules via a pinned control map. Named
 *     RT rules are scheduler-local hints; they do not move tasks into the
 *     kernel RT scheduling classes.
 *   - init() creates one DSQ per RT priority and one global DSQ for best-effort
 *     work.
 *   - select_cpu() gives RT wakeups a dedicated low-latency path: prefer an
 *     idle protected CPU when allowed, otherwise keep the previous CPU if it is
 *     idle, and only then fall back to generic idle/default placement.
 *   - enqueue() sends RT-class work to priority DSQs and kicks the selected CPU
 *     for preemption. Migration-disabled tasks stay on the current CPU's local
 *     DSQ because they cannot be migrated. RT work confined to the protected
 *     pair also uses the target CPU's local DSQ for the shortest wakeup path.
 *     dispatch() drains RT DSQs in priority order before considering
 *     best-effort work.
 *   - Best-effort tasks normally flow into the global BE DSQ. If userspace
 *     enables a protected latency pair, best-effort tasks confined to that pair
 *     use the target CPU's local DSQ with a shorter slice so per-CPU kernel
 *     workers can make progress without opening the protected CPUs to generic
 *     migratable best-effort load.
 *   - dispatch() drains RT work first. Protected CPUs do not drain the global
 *     BE queue, which keeps migratable best-effort load off the
 *     latency-focused pair. Non-protected CPUs continue draining global BE
 *     work normally.
 *
 * Scheduling rules:
 *   - The policy uses scheduler-local FIFO/RR class tags. The tag values
 *     intentionally match the Linux policy numbers for compact control map
 *     encoding, but they do not move tasks into kernel RT classes.
 *   - Local FIFO and RR use strict fixed-priority ordering based on the
 *     configured named-RT priority, with priority 99 highest and 1 lowest.
 *   - Normal sched_ext tasks may be treated as named-RT work by exact task-name
 *     match against the task comm. Native kernel RT tasks are expected to remain
 *     owned by the kernel; p->policy checks here are defensive only.
 *   - Local FIFO uses SCX_SLICE_INF, local RR uses rr_slice_ns, and best-effort
 *     uses be_slice_ns unless the task is confined to the protected pair, in
 *     which case protected_be_slice_ns is used on the protected CPU's local
 *     DSQ.
 *   - The protected pair is intended to reduce wakeup jitter for
 *     latency-sensitive RT work without completely starving pinned helper tasks.
 *     On systems without SMT, userspace may collapse the pair onto a single CPU.
 *
 * This implementation avoids vtime helper compatibility paths and relies on
 * explicit DSQs plus preemption kicks to keep the policy small and predictable.
 *
 * Copyright (c) 2026, Oracle and/or its affiliates.
 * Copyright (c) 2026, Joseph Salisbury <joseph.salisbury@oracle.com>
 */
#include <scx/common.bpf.h>
#include "intf.h"

char _license[] SEC("license") = "GPL";

UEI_DEFINE(uei);

enum {
	LOCAL_FIFO_POLICY = 1,
	LOCAL_RR_POLICY = 2,

	RT_PRIO_MIN = 1,
	RT_PRIO_MAX = 99,
	RT_PRIO_CNT = 99,

	DSQ_RT_BASE = 1000,  /* DSQ_RT_BASE + [0..98] */
	DSQ_BE = 2000,
};

const volatile u32 stats_enabled = 0;
const volatile u64 rr_slice_ns = 2ULL * 1000 * 1000;
const volatile u64 be_slice_ns = 4ULL * 1000 * 1000;
const volatile u64 protected_be_slice_ns = 1ULL * 1000;
const volatile s32 protected_cpu = 0;
const volatile s32 protected_cpu_sibling = 36;

volatile u64 nr_enqueued, nr_dispatched, nr_keep_running;
volatile u64 nr_fifo, nr_rr, nr_be;
volatile u64 rt_dsq_hint_lo, rt_dsq_hint_hi;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct rt_name_key);
	__type(value, struct rt_name_config);
	__uint(max_entries, RT_NAME_MAP_MAX_ENTRIES);
} rt_name_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, u32);
	__type(value, struct rt_control_config);
	__uint(max_entries, RT_CONTROL_MAP_MAX_ENTRIES);
} rt_control_map SEC(".maps");

/**
 * stat_inc() - Conditionally increment a scheduler statistic
 * @stat: Statistic counter to increment
 *
 * Increments @stat only when verbose accounting is enabled from userspace.
 */
static __always_inline void stat_inc(volatile u64 *stat)
{
	if (stats_enabled)
		__sync_fetch_and_add(stat, 1);
}

/**
 * is_protected_cpu() - Test whether a CPU belongs to the protected pair
 * @cpu: CPU to test
 *
 * Return: %true if @cpu matches either protected sibling, otherwise %false.
 */
static __always_inline bool is_protected_cpu(s32 cpu)
{
	if (protected_cpu < 0)
		return false;

	return cpu == protected_cpu || cpu == protected_cpu_sibling;
}

/**
 * task_allows_cpu() - Test whether a task may run on a CPU
 * @p: Task whose cpumask should be examined
 * @cpu: CPU to test
 *
 * Return: %true when @cpu is valid and present in @p's allowed mask.
 */
static __always_inline bool task_allows_cpu(const struct task_struct *p, s32 cpu)
{
	if (cpu < 0)
		return false;

	return bpf_cpumask_test_cpu(cpu, p->cpus_ptr);
}

/**
 * try_claim_idle_cpu() - Claim an idle CPU for RT wakeup placement
 * @p: Task being placed
 * @cpu: Candidate CPU
 *
 * Rejects disallowed CPUs and then atomically claims the idle CPU when possible.
 *
 * Return: @cpu on success, otherwise -EBUSY.
 */
static __always_inline s32 try_claim_idle_cpu(const struct task_struct *p, s32 cpu)
{
	if (!task_allows_cpu(p, cpu))
		return -EBUSY;

	if (!scx_bpf_test_and_clear_cpu_idle(cpu))
		return -EBUSY;

	return cpu;
}

/**
 * rt_pick_cpu() - Prefer stable idle CPUs for RT wakeups
 * @p: Task being woken
 * @prev_cpu: Previously used CPU
 * @wake_flags: Wake flags passed by sched_ext
 * @is_idle: Output flag indicating that the returned CPU was claimed idle
 *
 * Prefers the protected latency CPUs when the task may run there, then the
 * previous CPU if it is idle, then any full-idle core, and finally any idle
 * CPU before delegating to the default picker.
 *
 * Return: Selected CPU id.
 */
static __always_inline s32 rt_pick_cpu(struct task_struct *p, s32 prev_cpu,
				       u64 wake_flags, bool *is_idle)
{
	s32 cpu;

	if (task_allows_cpu(p, prev_cpu) && is_protected_cpu(prev_cpu)) {
		cpu = try_claim_idle_cpu(p, prev_cpu);
		if (cpu >= 0) {
			*is_idle = true;
			return cpu;
		}
	}

	cpu = try_claim_idle_cpu(p, protected_cpu);
	if (cpu >= 0) {
		*is_idle = true;
		return cpu;
	}

	if (protected_cpu_sibling != protected_cpu) {
		cpu = try_claim_idle_cpu(p, protected_cpu_sibling);
		if (cpu >= 0) {
			*is_idle = true;
			return cpu;
		}
	}

	if (task_allows_cpu(p, prev_cpu)) {
		cpu = try_claim_idle_cpu(p, prev_cpu);
		if (cpu >= 0) {
			*is_idle = true;
			return cpu;
		}
	}

	cpu = scx_bpf_pick_idle_cpu(p->cpus_ptr, SCX_PICK_IDLE_CORE);
	if (cpu >= 0) {
		*is_idle = true;
		return cpu;
	}

	cpu = scx_bpf_pick_idle_cpu(p->cpus_ptr, 0);
	if (cpu >= 0) {
		*is_idle = true;
		return cpu;
	}

	return scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, is_idle);
}

/**
 * task_confined_to_protected_cpus() - Test whether a task is confined to the protected pair
 * @p: Task whose CPU mask should be examined
 *
 * Return: %true if @p can run only on the protected pair, otherwise %false.
 */
static __always_inline bool task_confined_to_protected_cpus(
	const struct task_struct *p)
{
	if (protected_cpu < 0)
		return false;

	if (p->nr_cpus_allowed == 1)
		return task_allows_cpu(p, protected_cpu) ||
		       (protected_cpu_sibling != protected_cpu &&
			task_allows_cpu(p, protected_cpu_sibling));

	if (p->nr_cpus_allowed != 2)
		return false;

	if (protected_cpu_sibling == protected_cpu)
		return false;

	return task_allows_cpu(p, protected_cpu) &&
	       task_allows_cpu(p, protected_cpu_sibling);
}

/**
 * protected_local_cpu() - Choose a protected local DSQ target for a task
 * @p: Task whose CPU mask should be examined
 * @fallback_cpu: Current task CPU to prefer when it is protected and allowed
 *
 * Return: A protected CPU allowed by @p when one is found, otherwise
 * @fallback_cpu.
 */
static __always_inline s32 protected_local_cpu(const struct task_struct *p,
					       s32 fallback_cpu)
{
	if (task_allows_cpu(p, fallback_cpu) && is_protected_cpu(fallback_cpu))
		return fallback_cpu;

	if (task_allows_cpu(p, protected_cpu))
		return protected_cpu;

	if (protected_cpu_sibling != protected_cpu &&
	    task_allows_cpu(p, protected_cpu_sibling))
		return protected_cpu_sibling;

	return fallback_cpu;
}

/**
 * clamp_rt_prio() - Clamp an RT priority into the supported range
 * @prio: Raw RT priority from the task
 *
 * Return: @prio clamped into the inclusive range [1, 99].
 */
static __always_inline u8 clamp_rt_prio(u32 prio)
{
	if (prio < RT_PRIO_MIN)
		return RT_PRIO_MIN;
	if (prio > RT_PRIO_MAX)
		return RT_PRIO_MAX;
	return (u8)prio;
}

/**
 * named_rt_rules_enabled() - Test whether task-name RT rules are configured
 *
 * Runtime control updates keep this cheap count in sync with rt_name_map so the
 * wake/enqueue hot path can avoid a comm read and hash lookup when no exact-name
 * rules exist.
 *
 * Return: %true when at least one task-name RT rule is configured.
 */
static __always_inline bool named_rt_rules_enabled(void)
{
	const struct rt_control_config *cfg;
	u32 key = 0;

	cfg = bpf_map_lookup_elem(&rt_control_map, &key);
	return cfg && cfg->nr_rules > 0;
}

/**
 * task_lookup_named_rt_live() - Look up a task's configured named-RT rule
 * @p: Task whose current comm should be examined
 * @cfg_out: Output configured RT policy/priority from the control map
 *
 * Return: %true when @p's current comm matches a configured task name.
 */
static __always_inline bool task_lookup_named_rt_live(
	const struct task_struct *p, struct rt_name_config *cfg_out)
{
	struct rt_name_key key = {};
	const struct rt_name_config *cfg;

	if (!named_rt_rules_enabled())
		return false;

	if (bpf_probe_read_kernel_str(key.comm, sizeof(key.comm), p->comm) > 0) {
		cfg = bpf_map_lookup_elem(&rt_name_map, &key);
		if (cfg) {
			*cfg_out = *cfg;
			return true;
		}
	}

	return false;
}

/**
 * mark_rt_dsq_hint() - Mark an RT priority DSQ as worth checking in dispatch
 * @rt_prio: Effective RT priority for RT-class work
 *
 * These are wakeup hints, not queue-depth counters. dispatch() clears a hint
 * before checking the real DSQ depth and re-marks it when work remains, so empty
 * priority levels stop adding scan overhead without losing concurrent enqueues.
 */
static __always_inline void mark_rt_dsq_hint(u8 rt_prio)
{
	u8 idx;
	u64 bit;

	idx = RT_PRIO_MAX - clamp_rt_prio(rt_prio);
	if (idx < 64) {
		bit = 1ULL << idx;
		__sync_fetch_and_or(&rt_dsq_hint_lo, bit);
	} else {
		bit = 1ULL << (idx - 64);
		__sync_fetch_and_or(&rt_dsq_hint_hi, bit);
	}
}

/**
 * rt_dsq_hinted() - Test whether an RT-priority DSQ is worth checking
 * @idx: RT DSQ index, where 0 maps to priority 99
 *
 * Return: %true if dispatch should check this DSQ's real depth.
 */
static __always_inline bool rt_dsq_hinted(int idx)
{
	if (idx < 64)
		return rt_dsq_hint_lo & (1ULL << idx);

	return rt_dsq_hint_hi & (1ULL << (idx - 64));
}

/**
 * clear_rt_dsq_hint() - Clear an RT-priority dispatch hint
 * @idx: RT DSQ index, where 0 maps to priority 99
 */
static __always_inline void clear_rt_dsq_hint(int idx)
{
	u64 bit;

	if (idx < 64) {
		bit = 1ULL << idx;
		__sync_fetch_and_and(&rt_dsq_hint_lo, ~bit);
	} else {
		bit = 1ULL << (idx - 64);
		__sync_fetch_and_and(&rt_dsq_hint_hi, ~bit);
	}
}

/**
 * mark_rt_dsq_hint_idx() - Mark an RT DSQ index for later dispatch checks
 * @idx: RT DSQ index, where 0 maps to priority 99
 */
static __always_inline void mark_rt_dsq_hint_idx(int idx)
{
	u64 bit;

	if (idx < 64) {
		bit = 1ULL << idx;
		__sync_fetch_and_or(&rt_dsq_hint_lo, bit);
	} else {
		bit = 1ULL << (idx - 64);
		__sync_fetch_and_or(&rt_dsq_hint_hi, bit);
	}
}

/**
 * task_get_named_rt_params() - Resolve scheduler-local named-RT parameters
 * @p: Task whose named-RT configuration should be resolved
 * @policy: Output scheduler-local policy
 * @rt_prio: Output scheduler-local RT priority
 *
 * Return: %true when @p matches an exact task-name RT rule.
 */
static __always_inline bool task_get_named_rt_params(
	const struct task_struct *p, u32 *policy, u8 *rt_prio)
{
	struct rt_name_config cfg;

	if (!task_lookup_named_rt_live(p, &cfg))
		return false;

	*policy = cfg.policy == LOCAL_RR_POLICY ? LOCAL_RR_POLICY : LOCAL_FIFO_POLICY;
	*rt_prio = clamp_rt_prio(cfg.rt_priority);
	return true;
}

/**
 * task_is_rt() - Test whether a task is latency critical
 * @p: Task whose effective scheduling class should be examined
 *
 * Return: %true for configured named-RT tasks and, defensively, for tasks whose
 * policy already carries a local FIFO/RR tag.
 */
static __always_inline bool task_is_rt(struct task_struct *p)
{
	u32 policy = p->policy & 0xff;
	u32 named_policy;
	u8 named_rt_prio;

	if (policy == LOCAL_FIFO_POLICY ||
	    policy == LOCAL_RR_POLICY)
		return true;

	return task_get_named_rt_params(p, &named_policy, &named_rt_prio);
}

/**
 * task_effective_sched_params() - Resolve a task's effective scheduling class
 * @p: Task whose current policy should be examined
 * @policy: Output effective scheduling policy
 * @rt_prio: Output effective RT priority
 *
 * Normal sched_ext tasks may use configured scheduler-local named-RT
 * parameters. Native kernel RT tasks should not generally enter sched_ext
 * callbacks; if they do, their numeric policy tags are treated defensively as
 * scheduler-local tags rather than as a promise of kernel RT semantics.
 */
static __always_inline void task_effective_sched_params(
	struct task_struct *p, u32 *policy, u8 *rt_prio)
{
	u32 effective_policy = p->policy & 0xff;
	u8 effective_rt_prio = clamp_rt_prio(p->rt_priority);

	if (effective_policy != LOCAL_FIFO_POLICY &&
	    effective_policy != LOCAL_RR_POLICY)
		(void)task_get_named_rt_params(p, &effective_policy,
					       &effective_rt_prio);

	*policy = effective_policy;
	*rt_prio = effective_rt_prio;
}

/**
 * task_target_dsq() - Map a task class and priority to a target DSQ
 * @policy: Effective scheduling policy for the task
 * @rt_prio: Effective RT priority for the task
 *
 * Selects the RT-priority DSQ or best-effort DSQ based on the task's effective
 * scheduling class.
 *
 * Return: The DSQ id that should hold the task.
 */
static __always_inline u64 task_target_dsq(u32 policy, u8 rt_prio)
{
	if (policy == LOCAL_FIFO_POLICY || policy == LOCAL_RR_POLICY) {
		u8 prio = clamp_rt_prio(rt_prio);
		/* 99 -> 0 (highest), 1 -> 98 (lowest). */
		return DSQ_RT_BASE + (RT_PRIO_MAX - prio);
	}

	return DSQ_BE;
}

/**
 * task_slice_ns() - Compute the runtime slice for a task class
 * @policy: Effective scheduling policy for the task
 *
 * Return: The runtime slice, in nanoseconds, that should be assigned to the
 * effective task class.
 */
static __always_inline u64 task_slice_ns(u32 policy)
{
	if (policy == LOCAL_FIFO_POLICY)
		return SCX_SLICE_INF;
	if (policy == LOCAL_RR_POLICY)
		return rr_slice_ns;
	return be_slice_ns;
}

/**
 * account_class() - Account one enqueue to the task's effective class
 * @policy: Effective scheduling policy for the task
 *
 * Updates the optional verbose counters used by the userspace metrics output.
 */
static __always_inline void account_class(u32 policy)
{
	if (policy == LOCAL_FIFO_POLICY)
		stat_inc(&nr_fifo);
	else if (policy == LOCAL_RR_POLICY)
		stat_inc(&nr_rr);
	else
		stat_inc(&nr_be);
}

/**
 * real_time_select_cpu() - Select a CPU for a waking task
 * @p: Task being selected for execution
 * @prev_cpu: CPU the task last ran on
 * @wake_flags: Wakeup flags provided by sched_ext
 *
 * Uses the low-latency picker for RT-class work and delegates best-effort
 * placement to the default sched_ext picker.
 *
 * Return: The selected CPU id.
 */
s32 BPF_STRUCT_OPS(real_time_select_cpu, struct task_struct *p, s32 prev_cpu,
		   u64 wake_flags)
{
	bool is_idle = false;

	if (task_is_rt(p))
		return rt_pick_cpu(p, prev_cpu, wake_flags, &is_idle);

	return scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
}

/**
 * real_time_enqueue() - Enqueue a task into the scheduler's DSQs
 * @p: Task being enqueued
 * @enq_flags: sched_ext enqueue flags for this enqueue event
 *
 * Places RT work into its priority DSQ, keeps migration-disabled work on the
 * current CPU's local queue, keeps protected pinned best-effort work on a
 * protected CPU local DSQ, and routes the remaining best-effort work to the
 * global BE DSQ.
 */
void BPF_STRUCT_OPS(real_time_enqueue, struct task_struct *p, u64 enq_flags)
{
	u32 policy;
	u8 rt_prio;
	s32 cpu = scx_bpf_task_cpu(p);
	u64 dsq_id;
	u64 slice;
	u64 flags = enq_flags;

	task_effective_sched_params(p, &policy, &rt_prio);
	dsq_id = task_target_dsq(policy, rt_prio);
	slice = task_slice_ns(policy);

	account_class(policy);
	stat_inc(&nr_enqueued);

	/*
	 * Migration-disabled tasks must not be inserted into a migratable global
	 * DSQ. Use SCX_DSQ_LOCAL, not
	 * SCX_DSQ_LOCAL_ON, because the task is constrained to its current CPU.
	 */
	if (is_migration_disabled(p)) {
		if (policy == LOCAL_FIFO_POLICY ||
		    policy == LOCAL_RR_POLICY) {
			flags |= SCX_ENQ_PREEMPT | SCX_ENQ_HEAD;
			scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, slice, flags);
			scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT);
			return;
		}

		if (is_protected_cpu(cpu))
			slice = protected_be_slice_ns;

		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, slice, flags);
		return;
	}

	/*
	 * RT classes are globally ordered by class and priority in dispatch().
	 * Request preemption on the selected CPU so it can drain the highest
	 * runnable class immediately.
	 */
	if (policy == LOCAL_FIFO_POLICY || policy == LOCAL_RR_POLICY) {
		flags |= SCX_ENQ_PREEMPT | SCX_ENQ_HEAD;

		if (p->nr_cpus_allowed == 1 ||
		    task_confined_to_protected_cpus(p)) {
			s32 local_cpu = protected_local_cpu(p, cpu);
			u64 local_dsq = SCX_DSQ_LOCAL_ON | (u64)local_cpu;

			scx_bpf_dsq_insert(p, local_dsq, slice, flags);
			scx_bpf_kick_cpu(local_cpu, SCX_KICK_PREEMPT);
			return;
		}

		scx_bpf_dsq_insert(p, dsq_id, slice, flags);
		mark_rt_dsq_hint(rt_prio);
		scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT);
		return;
	}

	/*
	 * Keep best-effort work that cannot run outside the protected pair on a
	 * protected CPU's local DSQ with a shorter slice so it can still make
	 * forward progress without sharing the generic BE queue.
	 */
	if (task_confined_to_protected_cpus(p)) {
		s32 local_cpu = protected_local_cpu(p, cpu);
		u64 local_dsq = SCX_DSQ_LOCAL_ON | (u64)local_cpu;

		flags |= SCX_ENQ_HEAD;
		scx_bpf_dsq_insert(p, local_dsq, protected_be_slice_ns,
				    flags);
		scx_bpf_kick_cpu(local_cpu, SCX_KICK_IDLE);
		return;
	}

	scx_bpf_dsq_insert(p, dsq_id, slice, flags);
}

/**
 * real_time_dispatch() - Dispatch runnable work to a CPU
 * @cpu: CPU requesting runnable work
 * @prev: Previously running task on @cpu, if any
 *
 * Drains the RT-priority queues in strict priority order, then best-effort work
 * on non-protected CPUs.
 */
void BPF_STRUCT_OPS(real_time_dispatch, s32 cpu, struct task_struct *prev)
{
	int i;

	/* Strict fixed-priority RT ordering: priority 99 -> 1. */
	if (rt_dsq_hint_lo || rt_dsq_hint_hi) {
		for (i = 0; i < RT_PRIO_CNT; i++) {
			u64 dsq_id = DSQ_RT_BASE + i;

			if (!rt_dsq_hinted(i))
				continue;

			clear_rt_dsq_hint(i);
			if (scx_bpf_dsq_nr_queued(dsq_id) > 0) {
				if (scx_bpf_dsq_move_to_local(dsq_id, 0)) {
					if (scx_bpf_dsq_nr_queued(dsq_id) > 0)
						mark_rt_dsq_hint_idx(i);
					stat_inc(&nr_dispatched);
					return;
				}

				mark_rt_dsq_hint_idx(i);
			}
		}
	}

	if (!is_protected_cpu(cpu)) {
		if (scx_bpf_dsq_move_to_local(DSQ_BE, 0)) {
			stat_inc(&nr_dispatched);
			return;
		}
	}

	if (prev && (prev->scx.flags & SCX_TASK_QUEUED))
		stat_inc(&nr_keep_running);
}

/**
 * real_time_sched_switch() - Requeue local DSQ work from released CPUs
 *
 * sched_ext has deprecated ops.cpu_release() for local-DSQ rescue. The
 * sched_switch tracepoint runs on the released CPU when higher-priority kernel
 * classes take over, so use it to move queued local work back through enqueue()
 * when the kernel exposes a safe reenqueue helper for this context.
 */
SEC("tp_btf/sched_switch")
int BPF_PROG(real_time_sched_switch, bool preempt, struct task_struct *prev,
	     struct task_struct *next, unsigned int prev_state)
{
	struct rq *rq;
	s32 cpu;

	(void)preempt;
	(void)prev;
	(void)next;
	(void)prev_state;

	cpu = bpf_get_smp_processor_id();
	rq = scx_bpf_cpu_rq(cpu);

	if (!rq->scx.cpu_released ||
	    scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL) <= 0)
		return 0;

	if (__COMPAT_has_generic_reenq())
		scx_bpf_dsq_reenq(SCX_DSQ_LOCAL, 0);
	else if (__COMPAT_scx_bpf_reenqueue_local_from_anywhere())
		scx_bpf_reenqueue_local();

	return 0;
}

/**
 * real_time_enable() - Enable scheduler state for a task
 * @p: Task entering sched_ext control
 *
 * Resets the task's vtime bookkeeping before it starts running under this
 * scheduler.
 */
void BPF_STRUCT_OPS(real_time_enable, struct task_struct *p)
{
	p->scx.dsq_vtime = 0;
}

/**
 * real_time_init() - Initialize the scheduler's DSQ topology
 *
 * Initializes shared scx BPF library state, creates the best-effort DSQ, and
 * creates one DSQ per RT priority.
 *
 * Return: 0 on success or a negative initialization error.
 */
s32 BPF_STRUCT_OPS_SLEEPABLE(real_time_init)
{
	int i;
	s32 ret;

	ret = scx_lib_init();
	if (ret)
		return ret;

	ret = scx_bpf_create_dsq(DSQ_BE, -1);
	if (ret < 0)
		return ret;

	for (i = 0; i < RT_PRIO_CNT; i++) {
		ret = scx_bpf_create_dsq(DSQ_RT_BASE + i, -1);
		if (ret < 0)
			return ret;
	}

	return 0;
}

/**
 * real_time_exit() - Record scheduler exit information
 * @ei: Exit information supplied by sched_ext
 *
 * Saves the exit record so userspace can report why the scheduler stopped.
 */
void BPF_STRUCT_OPS(real_time_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

/*
 * sched_ext rejects hyphens in ops names, so keep the public CLI/docs name as
 * scx_real-time and use the matching kernel-safe spelling here.
 */
SCX_OPS_DEFINE(real_time_ops,
	       .select_cpu		= (void *)real_time_select_cpu,
	       .enqueue			= (void *)real_time_enqueue,
	       .dispatch		= (void *)real_time_dispatch,
	       .enable			= (void *)real_time_enable,
	       .init			= (void *)real_time_init,
	       .exit			= (void *)real_time_exit,
	       .timeout_ms		= 5000,
	       .name			= "scx_real_time");
