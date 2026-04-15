// SPDX-License-Identifier: GPL-2.0
//
// Copyright (c) 2026, Oracle and/or its affiliates.
// Copyright (c) 2026, Joseph Salisbury <joseph.salisbury@oracle.com>
//
// This software may be used and distributed according to the terms of the
// GNU General Public License version 2.

/**
 * main() - Generate bindings and the BPF skeleton for scx_real-time
 *
 * Configures the extra BPF CFLAGS used during code generation and then builds
 * the generated Rust interface and skeleton files for the scheduler.
 */
fn main() {
    // Suppress noisy warnings from generated vmlinux.h declarations while keeping
    // regular scheduler/BPF warnings visible.
    let mut extra_cflags = std::env::var("BPF_EXTRA_CFLAGS_PRE_INCL").unwrap_or_default();
    if !extra_cflags.is_empty() {
        extra_cflags.push(' ');
    }
    extra_cflags.push_str("-Wno-missing-declarations");
    std::env::set_var("BPF_EXTRA_CFLAGS_PRE_INCL", extra_cflags);

    scx_cargo::BpfBuilder::new()
        .unwrap()
        .enable_intf("src/bpf/intf.h", "bpf_intf.rs")
        .enable_skel("src/bpf/main.bpf.c", "bpf")
        .build()
        .unwrap();
}
