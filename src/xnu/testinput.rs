/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Scripted input for testing firmware boots without a window.
//!
//! `TOUCHHLE_XNU_INPUT` is a comma-separated list of `seconds:action`, timed
//! on the guest clock: `home`, `sleep`, `silent:on`, `silent:off`, `swipe`
//! (slide to unlock), `tap:x:y` (in 0..1 screen units) or `dump:path` (the
//! LCD's surface as a PPM).

use super::iokit::TouchPhase;
use super::{read_bytes, Kernel};

pub enum Action {
    Home,
    Sleep,
    Silent(bool),
    Touch(TouchPhase, (f32, f32)),
    Dump(String),
}

pub fn parse() -> Vec<(u64, Action)> {
    let Ok(script) = std::env::var("TOUCHHLE_XNU_INPUT") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for step in script.split(',') {
        let parts: Vec<&str> = step.split(':').collect();
        let Some(t) = parts.first().and_then(|t| t.parse::<f64>().ok()) else {
            continue;
        };
        let t = (t * 1e9) as u64;
        let f = |i: usize| {
            parts
                .get(i)
                .and_then(|v| v.parse::<f32>().ok())
                .unwrap_or(0.5)
        };
        match parts.get(1).copied() {
            Some("home") => out.push((t, Action::Home)),
            Some("sleep") => out.push((t, Action::Sleep)),
            Some("silent") => out.push((t, Action::Silent(parts.get(2).copied() == Some("on")))),
            Some("dump") => out.push((t, Action::Dump(parts[2..].join(":")))),
            Some("tap") => {
                out.push((t, Action::Touch(TouchPhase::Down, (f(2), f(3)))));
                out.push((t + 100_000_000, Action::Touch(TouchPhase::Up, (f(2), f(3)))));
            }
            Some("page") => {
                let n = 12;
                for i in 0..=n {
                    let x = 0.85 - 0.7 * i as f32 / n as f32;
                    let phase = match i {
                        0 => TouchPhase::Down,
                        i if i == n => TouchPhase::Up,
                        _ => TouchPhase::Move,
                    };
                    out.push((t + i as u64 * 20_000_000, Action::Touch(phase, (x, 0.45))));
                }
            }
            Some("swipe") => {
                let n = 27;
                for i in 0..=n {
                    let x = 0.19 + (0.94 - 0.19) * i as f32 / n as f32;
                    let phase = match i {
                        0 => TouchPhase::Down,
                        i if i == n => TouchPhase::Up,
                        _ => TouchPhase::Move,
                    };
                    out.push((t + i as u64 * 30_000_000, Action::Touch(phase, (x, 0.9))));
                }
            }
            _ => continue,
        }
    }
    out.sort_by_key(|s| s.0);
    out.reverse();
    out
}

/// Scripted input is timed from boot. Keeps a script's relative steps intact
/// when a restore begins after its first timestamp. `input` is in reverse
/// time order, as from [parse].
#[cfg_attr(not(target_os = "emscripten"), allow(dead_code))]
pub fn shift_past_script<T>(input: &mut [(u64, T)], now: u64) {
    if let Some(first) = input.last().map(|s| s.0).filter(|&t| t < now) {
        for step in input {
            step.0 += now - first;
        }
    }
}

impl Kernel {
    pub(super) fn run_test_input(&mut self) {
        let now = self.now_ns();
        while self.test_input.last().is_some_and(|s| s.0 <= now) {
            let (_, action) = self.test_input.pop().unwrap();
            match action {
                Action::Home => {
                    self.hid_button(0x0c, 0x40, true);
                    self.hid_button(0x0c, 0x40, false);
                }
                Action::Sleep => {
                    self.hid_button(0x0c, 0x30, true);
                    self.hid_button(0x0c, 0x30, false);
                }
                Action::Silent(silent) => self.graphics_silent_switch(silent),
                Action::Touch(phase, pos) => self.hid_touch(phase, pos),
                Action::Dump(path) => self.dump_screen(&path),
            }
            log!("xnu: test input at {:.1}s", now as f64 / 1e9);
        }
    }

    fn dump_screen(&self, path: &str) {
        let Some(s) = self
            .iokit
            .presented_surface
            .checked_sub(1)
            .and_then(|i| self.iokit.surfaces.get(i as usize))
        else {
            log!("xnu: no surface to dump");
            return;
        };
        let mem = match self.parked.get(&s.pid) {
            Some(p) if s.pid != self.pid => &p.mem,
            _ => &self.mem,
        };
        let mut out = format!("P6 {} {} 255\n", s.width, s.height).into_bytes();
        for y in 0..s.height {
            let row = read_bytes(mem, s.addr + y * s.bytes_per_row, s.width * 4);
            for b in row.chunks(4) {
                out.extend([b[2], b[1], b[0]]);
            }
        }
        std::fs::write(path, out).ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift64 so failures reproduce from the case number.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 32) as u32
        }
        fn below(&mut self, n: u32) -> u32 {
            self.next() % n
        }
    }

    #[test]
    fn restored_scripts_keep_their_relative_timing() {
        let mut rng = Rng(0x7e57_1290_75ee_d001);
        for case in 0..5000 {
            let mut times: Vec<u64> = (0..rng.below(8))
                .map(|_| u64::from(rng.next()) * 4)
                .collect();
            times.sort_unstable();
            times.reverse();
            let now = match rng.below(3) {
                0 => times.last().copied().unwrap_or(0),
                _ => u64::from(rng.next()) * 4,
            };
            let mut script: Vec<(u64, usize)> = times.iter().copied().zip(0..).collect();
            shift_past_script(&mut script, now);
            let shifted: Vec<u64> = script.iter().map(|s| s.0).collect();
            assert!(script.iter().map(|s| s.1).eq(0..times.len()), "case {case}");
            match times.last() {
                Some(&first) if first < now => {
                    assert_eq!(*shifted.last().unwrap(), now, "case {case}");
                    for (old, new) in times.iter().zip(&shifted) {
                        assert_eq!(new - old, now - first, "case {case}");
                    }
                }
                _ => assert_eq!(shifted, times, "case {case}"),
            }
        }
    }
}
