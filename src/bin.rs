/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
// Allow the crate to have a non-snake-case name (touchHLE).
// This also allows items in the crate to have non-snake-case names.
#![allow(non_snake_case)]

fn main() -> Result<(), String> {
    let run = || touchHLE::main(std::env::args());
    #[cfg(not(target_os = "emscripten"))]
    let result = run();
    #[cfg(target_os = "emscripten")]
    let result = match std::panic::catch_unwind(run) {
        Ok(result) => result,
        Err(payload) => {
            extern "C" {
                fn touchhle_report_panic(message: *const u8, len: usize);
            }
            // The exception reaching JavaScript may not carry the Rust message.
            let message = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("Rust panic");
            unsafe { touchhle_report_panic(message.as_ptr(), message.len()) };
            std::panic::resume_unwind(payload);
        }
    };
    // Let the web page know the emulator stopped, so it can offer to load
    // another app.
    #[cfg(target_os = "emscripten")]
    {
        extern "C" {
            fn emscripten_run_script(script: *const std::ffi::c_char);
        }
        let script = if result.is_ok() {
            c"globalThis.touchHLEExited?.(0)"
        } else {
            c"globalThis.touchHLEExited?.(1)"
        };
        unsafe { emscripten_run_script(script.as_ptr()) };
    }
    result
}
