/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Interpreter throughput on small loops shaped like compiled guest code.
//! The checks run as a normal test; for timings run
//! `cargo test --release --no-default-features --features static --lib
//! interp_bench -- --ignored --nocapture`.

use super::{Exit, Interp};
use crate::mem::{Mem, Ptr};

const CODE: u32 = 0x10000;
const SRC: u32 = 0x40000;
const DST: u32 = 0x80000;
const STACK: u32 = 0xc0000;

struct Case {
    name: &'static str,
    thumb: bool,
    code: Vec<u8>,
    /// r0, r1, r2 at entry.
    args: [u32; 3],
    check: fn(&Interp, &Mem),
}

fn arm(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}
fn thumb(halves: &[u16]) -> Vec<u8> {
    halves.iter().flat_map(|h| h.to_le_bytes()).collect()
}

fn source_byte(i: u32) -> u8 {
    (i.wrapping_mul(2_654_435_761) >> 24) as u8
}

/// The call loops' function, on r0 and the loop counter r1.
fn call_model(count: u32) -> u32 {
    let mut r0 = 0u32;
    for r1 in (1..=count).rev() {
        let r4 = r0.wrapping_add(r1);
        let r5 = r4 ^ (r4 << 3);
        if (r5 as i32) > (r0 as i32) {
            r0 = r5;
        }
    }
    r0
}

const BYTES: u32 = 4096;
const WORDS_X4: u32 = 256;
const CALLS: u32 = 2000;

fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "ARM byte sum (ldrb post-index, add, subs, bne)",
            thumb: false,
            code: arm(&[
                0xe4d03001, // loop: ldrb r3, [r0], #1
                0xe0822003, // add r2, r2, r3
                0xe2511001, // subs r1, r1, #1
                0x1afffffb, // bne loop
                0xef000000, // svc #0
            ]),
            args: [SRC, BYTES, 0],
            check: |cpu, _| {
                let sum: u32 = (0..BYTES).map(|i| u32::from(source_byte(i))).sum();
                assert_eq!(cpu.regs[2], sum);
            },
        },
        Case {
            name: "ARM call loop (bl, push, alu, cmp, movgt, pop pc)",
            thumb: false,
            code: arm(&[
                0xeb000002, // loop: bl func
                0xe2511001, // subs r1, r1, #1
                0x1afffffc, // bne loop
                0xef000000, // svc #0
                0xe92d4030, // func: push {r4, r5, lr}
                0xe0804001, // add r4, r0, r1
                0xe0245184, // eor r5, r4, r4, lsl #3
                0xe1550000, // cmp r5, r0
                0xc1a00005, // movgt r0, r5
                0xe8bd8030, // pop {r4, r5, pc}
            ]),
            args: [0, CALLS, 0],
            check: |cpu, _| assert_eq!(cpu.regs[0], call_model(CALLS)),
        },
        Case {
            name: "Thumb block copy (ldmia, stmia, subs, bne)",
            thumb: true,
            code: thumb(&[
                0xc978, // loop: ldmia r1!, {r3-r6}
                0xc078, // stmia r0!, {r3-r6}
                0x3a01, // subs r2, #1
                0xd1fb, // bne loop
                0xdf00, // svc #0
            ]),
            args: [DST, SRC, WORDS_X4],
            check: |_, mem| {
                let len = WORDS_X4 * 16;
                let src = mem.bytes_at(Ptr::<u8, false>::from_bits(SRC), len);
                let dst = mem.bytes_at(Ptr::<u8, false>::from_bits(DST), len);
                assert_eq!(src, dst);
            },
        },
        Case {
            name: "Thumb call loop (bl, push, alu, cmp, ble, pop pc)",
            thumb: true,
            code: thumb(&[
                0xf000, 0xf806, // loop: bl func
                0x3901, // subs r1, #1
                0xd1fb, // bne loop
                0xdf00, // svc #0
                0x46c0, 0x46c0, 0x46c0, // nop
                0xb530, // func: push {r4, r5, lr}
                0x1844, // adds r4, r0, r1
                0x00e5, // lsls r5, r4, #3
                0x4065, // eors r5, r4
                0x4285, // cmp r5, r0
                0xdd00, // ble skip
                0x0028, // movs r0, r5
                0xbd30, // skip: pop {r4, r5, pc}
            ]),
            args: [0, CALLS, 0],
            check: |cpu, _| assert_eq!(cpu.regs[0], call_model(CALLS)),
        },
    ]
}

fn setup(mem: &mut Mem, case: &Case) -> Interp {
    mem.bytes_at_mut(Ptr::from_bits(CODE), case.code.len() as u32)
        .copy_from_slice(&case.code);
    for (i, b) in mem
        .bytes_at_mut(Ptr::from_bits(SRC), BYTES)
        .iter_mut()
        .enumerate()
    {
        *b = source_byte(i as u32);
    }
    mem.bytes_at_mut(Ptr::from_bits(DST), BYTES).fill(0);
    let mut cpu = Interp::new();
    cpu.regs[..3].copy_from_slice(&case.args);
    cpu.regs[13] = STACK;
    cpu.regs[15] = CODE;
    cpu.thumb = case.thumb;
    cpu
}

/// Runs a case to its SVC and returns the guest instructions it took.
fn run(mem: &mut Mem, case: &Case) -> (Interp, u64) {
    let mut cpu = setup(mem, case);
    let start = u64::MAX / 2;
    let mut ticks = start;
    let exit = cpu.run(mem, Some(&mut ticks));
    assert!(matches!(exit, Some(Exit::Svc(0))), "{}", case.name);
    (case.check)(&cpu, mem);
    (cpu, start - ticks)
}

#[test]
fn interp_bench_cases_compute_their_models() {
    let mut mem = Mem::new();
    for case in &cases() {
        run(&mut mem, case);
    }
}

#[test]
#[ignore]
fn interp_bench() {
    let mut mem = Mem::new();
    for case in &cases() {
        let (_, per_run) = run(&mut mem, case);
        let reps = (50_000_000 / per_run).max(1);
        let mut best = f64::MAX;
        for _ in 0..5 {
            let mut elapsed = std::time::Duration::ZERO;
            for _ in 0..reps {
                let mut cpu = setup(&mut mem, case);
                let mut ticks = u64::MAX;
                let start = std::time::Instant::now();
                std::hint::black_box(cpu.run(&mut mem, Some(&mut ticks)));
                elapsed += start.elapsed();
            }
            let ns = elapsed.as_nanos() as f64 / (reps * per_run) as f64;
            best = best.min(ns);
        }
        println!(
            "{}: {per_run} instructions, best of 5: {best:.2} ns/instruction, {:.0} M/s",
            case.name,
            1e3 / best
        );
    }
}

/// LDM/STM ranges that fault partway must keep their word-by-word effects.
fn run_faulting_block_transfer(ins: u32) -> (Interp, Mem, Option<Exit>) {
    let mut mem = Mem::new();
    mem.set_null_segment_size(0x1000);
    mem.bytes_at_mut(Ptr::from_bits(CODE), 8)
        .copy_from_slice(&arm(&[ins, 0xef000000]));
    mem.bytes_at_mut(Ptr::from_bits(0xffff_fff8), 8).fill(0xaa);
    let mut cpu = Interp::new();
    cpu.regs[..5].copy_from_slice(&[0xffff_fff8, 1, 2, 3, 4]);
    cpu.regs[15] = CODE;
    let mut ticks = 100;
    let exit = cpu.run(&mut mem, Some(&mut ticks));
    (cpu, mem, exit)
}

#[test]
fn stm_wrapping_into_null_page_writes_words_before_the_fault() {
    let (cpu, mem, exit) = run_faulting_block_transfer(0xe8a0001e); // stmia r0!, {r1-r4}
    assert!(matches!(exit, Some(Exit::MemoryError)));
    assert_eq!(cpu.regs[0], 0xffff_fff8);
    let written = mem.bytes_at(Ptr::<u8, false>::from_bits(0xffff_fff8), 8);
    assert_eq!(written, arm(&[1, 2]));
}

#[test]
fn ldm_wrapping_into_null_page_leaves_registers_unchanged() {
    let (cpu, _, exit) = run_faulting_block_transfer(0xe8b0001e); // ldmia r0!, {r1-r4}
    assert!(matches!(exit, Some(Exit::MemoryError)));
    assert_eq!(cpu.regs[..5], [0xffff_fff8, 1, 2, 3, 4]);
}
