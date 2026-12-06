/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! An XNU personality: runs Apple's own iPhone OS userland (dyld, the dyld
//! shared cache, SpringBoard) from a user-provided IPSW, emulating only the
//! kernel interface underneath it: BSD syscalls, Mach traps and Mach IPC.
//!
//! This is separate from the rest of touchHLE, which reimplements the
//! frameworks in Rust. Here, none of the guest code is reimplemented.

mod audio;
mod bsd;
mod installd;
mod iokit;
mod loader;
pub mod lockdown;
mod mach;
mod notifyd;
#[cfg(target_os = "emscripten")]
mod snapshot;
mod testinput;
mod vfs;
mod vm;

use crate::cpu::{Cpu, CpuContext, CpuState};
use crate::firmware::Firmware;
use crate::mem::{Mem, Ptr};
use std::path::{Path, PathBuf};
use vm::{Prot, VmMap};

/// Base of the dyld shared cache, where the kernel's shared region lives.
pub const SHARED_REGION_BASE: u32 = 0x30000000;
const SHARED_CACHE_PATH: &str = "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv6";
/// Main thread stack, just below dyld like on a device.
const STACK_TOP: u32 = 0x2fe00000;
const STACK_SIZE: u32 = 1024 * 1024;
#[cfg(target_os = "emscripten")]
const VM_TOP: u32 = (STACK_TOP - STACK_SIZE) & Mem::CPU_WINDOW_MASK;
#[cfg(not(target_os = "emscripten"))]
const VM_TOP: u32 = 0x2f000000;
/// The comm page: read-only kernel data mapped into every task.
pub const COMM_PAGE: u32 = 0xffff4000;

pub fn write_bytes(mem: &mut Mem, addr: u32, bytes: &[u8]) {
    if !bytes.is_empty() {
        mem.bytes_at_mut(Ptr::from_bits(addr), bytes.len() as u32)
            .copy_from_slice(bytes);
    }
}
pub fn read_bytes(mem: &Mem, addr: u32, len: u32) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    mem.bytes_at(Ptr::<u8, false>::from_bits(addr), len)
        .to_vec()
}
pub fn write_u32(mem: &mut Mem, addr: u32, v: u32) {
    write_bytes(mem, addr, &v.to_le_bytes())
}
pub fn read_u32(mem: &Mem, addr: u32) -> u32 {
    u32::from_le_bytes(
        mem.bytes_at(Ptr::<u8, false>::from_bits(addr), 4)
            .try_into()
            .unwrap(),
    )
}
pub fn read_cstr(mem: &Mem, addr: u32) -> String {
    let p: Ptr<u8, false> = Ptr::from_bits(addr);
    String::from_utf8_lossy(mem.cstr_at(p)).into_owned()
}

#[derive(Debug, Clone, PartialEq)]
pub enum Block {
    /// Waiting for a message on a port or port set (receive name).
    MachReceive {
        name: u32,
        deadline: Option<u64>,
    },
    Semaphore {
        port: u32,
        deadline: Option<u64>,
    },
    Sleep {
        deadline: u64,
    },
    /// __semwait_signal: a BSD syscall, so it reports through the carry
    /// flag. `port` 0 is a plain timed sleep.
    SemWait {
        port: u32,
        deadline: Option<u64>,
    },
}

pub struct Thread {
    pub id: u32,
    /// thread_selfid: unique for the task's lifetime, unlike `id`.
    pub tid: u64,
    pub port: u32,
    context: Option<Box<CpuContext>>,
    tls: u32,
    pub blocked: Option<Block>,
    pub exited: bool,
    pub pid: u32,
}

/// A process whose threads aren't running. The running process's state
/// lives in `Kernel` itself and is swapped with this on a switch.
struct Parked {
    mem: Mem,
    cpu: Cpu,
    vm: VmMap,
    fds: std::collections::HashMap<u32, vfs::OpenFile>,
    cwd: String,
    task_port: u32,
    bsdthread_start: u32,
    pthread_size: u32,
    mbx_command_buffer: u32,
}

pub struct Kernel {
    pub mem: Mem,
    pub cpu: Cpu,
    pub vm: VmMap,
    pub fw: Firmware,
    /// Pristine firmware bytes, copied into each process's private mappings.
    shared_cache: std::rc::Rc<Vec<u8>>,
    pub vfs: vfs::Vfs,
    pub ipc: mach::Ipc,
    pub audio: audio::SystemAudio,
    pub iokit: iokit::Registry,
    pub threads: Vec<Thread>,
    pub current: usize,
    pub start: std::time::Instant,
    /// Host time the emulator was not scheduled for (a hidden browser tab, a
    /// suspended process), which the guest's clock skips.
    stalled: std::time::Duration,
    /// Whether the LCD showed a surface at the last frame, for the web page.
    display_on: bool,
    last_tick: std::time::Instant,
    last_install_scan: std::time::Instant,
    lsd_rebuild_active: bool,
    lsd_rebuild_again: bool,
    lsd_refresh_pending: bool,
    lsd_refresh_due: Option<std::time::Instant>,
    /// The latest `now_ns()`, so a stall noticed late never rewinds the clock.
    last_now: std::cell::Cell<u64>,
    pub exit_status: Option<i32>,
    pub bsdthread_start: u32,
    pub pthread_size: u32,
    pub trace: bool,
    /// Set by thread_switch/swtch so another thread runs next.
    pub yield_requested: bool,
    /// Shows the LCD's surface, when booted with a window.
    pub window: Option<Box<crate::window::Window>>,
    pub last_present: std::time::Instant,
    /// The surface ID and bytes the window shows, so an unchanged frame is
    /// not drawn again.
    shown: Option<(u32, Vec<u8>)>,
    next_tid: u64,
    /// The running process. SpringBoard is 1.
    pub pid: u32,
    parked: std::collections::HashMap<u32, Parked>,
    test_input: Vec<(u64, testinput::Action)>,
    /// The GraphicsServices receive port and PID of the active guest.
    graphics_input_target: Option<(u32, u32)>,
}

impl Kernel {
    pub fn boot(
        fw: Firmware,
        overlay_dir: &Path,
        exe_path: &str,
        mut argv: Vec<String>,
    ) -> Result<Kernel, String> {
        let mut env = Vec::new();
        // Emulated apps start far slower than on a phone, so turn off
        // SpringBoard's launch watchdog, as when debugging on a device.
        if exe_path.ends_with("/SpringBoard") {
            argv.extend(["-SBNoWatchdogs".to_string(), "YES".to_string()]);
            env.push("CA_AUTO_ENABLE_OGL=0".to_string());
            if cfg!(target_os = "emscripten") {
                // On the web, loading an app blocks input and evicts the
                // previous app. Start Phone and Mail only when requested.
                argv.extend(
                    [
                        "-SBDisablePhoneAutoLaunch",
                        "YES",
                        "-SBDisableMailAutoLaunch",
                        "YES",
                    ]
                    .map(str::to_owned),
                );
            }
        }
        let vfs = vfs::Vfs::new(overlay_dir);
        let shared_cache = std::rc::Rc::new(Self::read_shared_cache(&fw)?);
        let (mem, vm, cpu) = Self::load_image(&fw, &vfs, &shared_cache, exe_path, &argv, env)?;

        let mut ipc = mach::Ipc::new();
        let messageui = ipc.new_kernel_port(mach::KObject::MessageUi);
        for service in [
            "com.apple.mobilemail",
            "com.apple.mobilemail.messageuiservices",
        ] {
            ipc.services.insert(service.into(), messageui);
        }
        let thread_port = ipc.new_kernel_port(mach::KObject::Thread(0));
        let iokit = iokit::Registry::new(&fw.info);
        Ok(Kernel {
            mem,
            cpu,
            vm,
            fw,
            shared_cache,
            vfs,
            iokit,
            ipc,
            audio: Default::default(),
            threads: vec![Thread {
                id: 0,
                tid: 0,
                port: thread_port,
                context: None,
                tls: 0,
                blocked: None,
                exited: false,
                pid: 1,
            }],
            current: 0,
            start: std::time::Instant::now(),
            stalled: std::time::Duration::ZERO,
            display_on: false,
            last_tick: std::time::Instant::now(),
            last_install_scan: std::time::Instant::now() - std::time::Duration::from_millis(500),
            lsd_rebuild_active: false,
            lsd_rebuild_again: false,
            lsd_refresh_pending: false,
            lsd_refresh_due: None,
            last_now: std::cell::Cell::new(0),
            exit_status: None,
            bsdthread_start: 0,
            pthread_size: 0,
            trace: std::env::var_os("TOUCHHLE_XNU_TRACE").is_some(),
            yield_requested: false,
            window: None,
            last_present: std::time::Instant::now(),
            shown: None,
            next_tid: 1,
            pid: 1,
            parked: Default::default(),
            test_input: testinput::parse(),
            graphics_input_target: None,
        })
    }

    /// Maps an executable, its dynamic linker, the shared cache, a stack and
    /// the comm page into a fresh address space, with a CPU at dyld's entry.
    fn load_image(
        fw: &Firmware,
        vfs: &vfs::Vfs,
        shared_cache: &std::rc::Rc<Vec<u8>>,
        exe_path: &str,
        argv: &[String],
        env: Vec<String>,
    ) -> Result<(Mem, VmMap, Cpu), String> {
        let mut mem = Mem::new();
        let mut vm = VmMap::new(0x1000, VM_TOP);

        // Installed apps live on the data partition, in the overlay.
        let exe = match vfs.resolve(fw, exe_path, true) {
            Some(vfs::Resolved::Host(p)) => {
                std::fs::read(p).map_err(|e| format!("{exe_path}: {e}"))?
            }
            _ => Self::read_fw_file(fw, exe_path)?,
        };
        let exe = thin_slice(exe)?;
        let main = loader::map_macho(&mut mem, &mut vm, &exe)?;
        let dylinker_path = main
            .dylinker
            .clone()
            .ok_or("Executable has no dynamic linker")?;
        let dyld = loader::map_macho(&mut mem, &mut vm, &Self::read_fw_file(fw, &dylinker_path)?)?;
        log!(
            "xnu: {exe_path} at {:#x}, dyld {dylinker_path} entry {:#x}",
            main.mach_header,
            dyld.entry
        );
        if main.page_zero != 0 {
            mem.set_null_segment_size(main.page_zero.min(0x1000));
        }

        // The shared region is set up by the kernel (as if launchd had already
        // mapped it), so dyld's shared_region_check_np finds it.
        Self::map_shared_cache(&mut mem, &mut vm, shared_cache)?;

        vm.map_fixed(STACK_TOP - STACK_SIZE, STACK_SIZE, Prot::RW, "stack".into())?;
        vm.map_fixed(COMM_PAGE, 0x1000, Prot(1), "commpage".into())?;
        Self::init_comm_page(&mut mem);

        let mut envp = vec![
            "HOME=/var/mobile".to_string(),
            "PATH=/usr/bin:/bin:/usr/sbin:/sbin".to_string(),
        ];
        envp.extend(env);
        let apple = vec![exe_path.to_string()];
        let sp = loader::build_stack(&mut mem, STACK_TOP, main.mach_header, argv, &envp, &apple);

        let mut cpu = Cpu::new(Some(&mut mem));
        cpu.set_shared_cache(shared_cache.as_slice());
        cpu.regs_mut()[Cpu::SP] = sp;
        let entry = dyld.entry;
        cpu.regs_mut()[Cpu::PC] = entry & !1;
        cpu.set_cpsr(Cpu::CPSR_USER_MODE | if entry & 1 != 0 { Cpu::CPSR_THUMB } else { 0 });
        Ok((mem, vm, cpu))
    }

    /// On the web, decrypting and inflating the shared cache takes seconds,
    /// so the page keeps the result in site storage and gives it back here.
    fn read_shared_cache(fw: &Firmware) -> Result<Vec<u8>, String> {
        #[cfg(target_os = "emscripten")]
        {
            let saved = Path::new(crate::firmware::WEB_ROOTFS_CACHE).join("shared_cache");
            let size = fw
                .volume
                .lookup(SHARED_CACHE_PATH, true)
                .map(|node| fw.volume.size(node));
            if let Ok(cache) = std::fs::read(&saved) {
                let _ = std::fs::remove_file(&saved);
                if size == Some(cache.len() as u64) {
                    return Ok(cache);
                }
            }
            let cache = Self::read_fw_file(fw, SHARED_CACHE_PATH)?;
            if std::fs::write(&saved, &cache).is_ok() {
                extern "C" {
                    fn emscripten_run_script(script: *const std::ffi::c_char);
                }
                unsafe {
                    emscripten_run_script(c"globalThis.touchHLESharedCacheReady?.()".as_ptr())
                };
            }
            Ok(cache)
        }
        #[cfg(not(target_os = "emscripten"))]
        Self::read_fw_file(fw, SHARED_CACHE_PATH)
    }

    fn read_fw_file(fw: &Firmware, path: &str) -> Result<Vec<u8>, String> {
        let node = fw
            .volume
            .lookup(path, true)
            .ok_or(format!("{path} not found in firmware"))?;
        fw.volume.read_all(node).map_err(|e| format!("{path}: {e}"))
    }

    fn map_shared_cache(
        mem: &mut Mem,
        vm: &mut VmMap,
        cache: &std::rc::Rc<Vec<u8>>,
    ) -> Result<(), String> {
        if !cache.starts_with(b"dyld_v1") {
            return Err("Bad dyld shared cache".to_string());
        }
        let le = |o: usize| u32::from_le_bytes(cache[o..o + 4].try_into().unwrap());
        let le64 = |o: usize| u64::from_le_bytes(cache[o..o + 8].try_into().unwrap());
        let (off, count) = (le(16) as usize, le(20) as usize);
        #[cfg(target_os = "emscripten")]
        let mut lazy = Vec::new();
        for i in 0..count {
            let m = off + i * 32;
            let (addr, size, file_off, init_prot) = (
                le64(m) as u32,
                le64(m + 8) as u32,
                le64(m + 16) as usize,
                le(m + 28),
            );
            vm.map_fixed(
                addr,
                size,
                Prot::from_bits(init_prot),
                "shared cache".into(),
            )?;
            let bytes = cache
                .get(file_off..file_off + size as usize)
                .ok_or("Truncated shared cache")?;
            #[cfg(target_os = "emscripten")]
            lazy.push((
                (addr & Mem::CPU_WINDOW_MASK) as usize,
                bytes.len(),
                file_off,
            ));
            #[cfg(not(target_os = "emscripten"))]
            write_bytes(mem, addr, bytes);
        }
        #[cfg(target_os = "emscripten")]
        mem.set_shared_cache(cache.clone(), lazy);
        Ok(())
    }

    fn init_comm_page(mem: &mut Mem) {
        // _COMM_PAGE_SIGNATURE, _COMM_PAGE_VERSION
        write_bytes(mem, COMM_PAGE, b"commpage 32-bit\0");
        write_bytes(mem, COMM_PAGE + 0x1e, &3u16.to_le_bytes());
        // _COMM_PAGE_NCPUS
        write_bytes(mem, COMM_PAGE + 0x22, &[1]);
    }

    pub fn now_ns(&self) -> u64 {
        let now = self.start.elapsed().saturating_sub(self.stalled).as_nanos() as u64;
        let now = now.max(self.last_now.get());
        self.last_now.set(now);
        now
    }

    /// mach_absolute_time ticks: we use a 24 MHz timebase like the device.
    pub fn absolute_time(&self) -> u64 {
        self.now_ns() * 3 / 125
    }

    fn switch_to(&mut self, idx: usize) {
        if idx == self.current {
            return;
        }
        let tls = self.cpu.tls();
        let cur = &mut self.threads[self.current];
        cur.tls = tls;
        let mut ctx = cur
            .context
            .take()
            .unwrap_or_else(|| Box::new(CpuContext::new()));
        self.cpu.swap_context(&mut ctx);
        // ctx now holds the old thread's state
        let next_pid = self.threads[idx].pid;
        if next_pid != self.pid {
            self.swap_process(next_pid);
        }
        let next_ctx = self.threads[idx].context.take();
        let cur = &mut self.threads[self.current];
        if cur.exited {
            // A finished thread's context and port are freed; its slot is
            // reused by the next spawn_thread.
            let port = cur.port;
            self.ipc.ports.remove(&port);
        } else {
            cur.context = Some(ctx);
        }
        if let Some(mut next_ctx) = next_ctx {
            self.cpu.swap_context(&mut next_ctx);
        }
        self.cpu.set_tls(self.threads[idx].tls);
        self.current = idx;
    }

    /// Creates a runnable thread starting at `pc` with stack `sp` and TLS
    /// `tls`. `regs` gets the new thread's port and returns r0-r5.
    pub fn spawn_thread(
        &mut self,
        pc: u32,
        sp: u32,
        tls: u32,
        regs: impl FnOnce(u32) -> [u32; 6],
    ) -> u32 {
        let reuse = (0..self.threads.len()).find(|&i| {
            i != self.current && self.threads[i].exited && self.threads[i].context.is_none()
        });
        let id = reuse.unwrap_or(self.threads.len()) as u32;
        let port = self.ipc.new_kernel_port(mach::KObject::Thread(id));
        let mut ctx = Box::new(CpuContext::new());
        // Build the context on the CPU, then swap the current thread back.
        self.cpu.swap_context(&mut ctx);
        for (i, v) in regs(port).into_iter().enumerate() {
            self.cpu.regs_mut()[i] = v;
        }
        self.cpu.regs_mut()[Cpu::SP] = sp;
        self.cpu.regs_mut()[Cpu::LR] = 0;
        self.cpu.regs_mut()[Cpu::PC] = pc & !1;
        self.cpu
            .set_cpsr(Cpu::CPSR_USER_MODE | if pc & 1 != 0 { Cpu::CPSR_THUMB } else { 0 });
        self.cpu.swap_context(&mut ctx);
        let tid = self.next_tid;
        self.next_tid += 1;
        let thread = Thread {
            id,
            tid,
            port,
            context: Some(ctx),
            tls,
            blocked: None,
            exited: false,
            pid: self.pid,
        };
        match reuse {
            Some(i) => self.threads[i] = thread,
            None => self.threads.push(thread),
        }
        port
    }

    fn swap_process(&mut self, pid: u32) {
        let Some(mut p) = self.parked.remove(&pid) else {
            return;
        };
        std::mem::swap(&mut self.mem, &mut p.mem);
        std::mem::swap(&mut self.cpu, &mut p.cpu);
        std::mem::swap(&mut self.vm, &mut p.vm);
        std::mem::swap(&mut self.vfs.fds, &mut p.fds);
        std::mem::swap(&mut self.vfs.cwd, &mut p.cwd);
        std::mem::swap(&mut self.ipc.task_port, &mut p.task_port);
        std::mem::swap(&mut self.bsdthread_start, &mut p.bsdthread_start);
        std::mem::swap(&mut self.pthread_size, &mut p.pthread_size);
        std::mem::swap(
            &mut self.iokit.mbx_command_buffer,
            &mut p.mbx_command_buffer,
        );
        let old = std::mem::replace(&mut self.pid, pid);
        // A process with no threads left is gone, memory and all.
        if self.threads.iter().any(|t| t.pid == old && !t.exited) {
            self.parked.insert(old, p);
        }
    }

    /// Starts `exe_path` as process `pid` with one thread, as launchd does.
    pub fn spawn_process(
        &mut self,
        pid: u32,
        exe_path: &str,
        argv: Vec<String>,
        env: Vec<String>,
    ) -> Result<(), String> {
        #[cfg(target_os = "emscripten")]
        {
            // Fast yields past initial startup can miss the first swipe.
            extern "C" {
                fn touchhle_end_fast_start();
            }
            unsafe { touchhle_end_fast_start() };
        }
        let (mem, vm, cpu) = Self::load_image(
            &self.fw,
            &self.vfs,
            &self.shared_cache,
            exe_path,
            &argv,
            env,
        )?;
        let task_port = self.ipc.new_kernel_port(mach::KObject::Task(pid));
        let id = self.threads.len() as u32;
        let port = self.ipc.new_kernel_port(mach::KObject::Thread(id));
        self.parked.insert(
            pid,
            Parked {
                mem,
                cpu,
                vm,
                fds: vfs::Vfs::stdio(),
                cwd: "/".into(),
                task_port,
                bsdthread_start: 0,
                pthread_size: 0,
                mbx_command_buffer: 0,
            },
        );
        let tid = self.next_tid;
        self.next_tid += 1;
        // No saved context: the parked CPU already holds the entry state.
        self.threads.push(Thread {
            id,
            tid,
            port,
            context: None,
            tls: 0,
            blocked: None,
            exited: false,
            pid,
        });
        log!("xnu: started {exe_path} as pid {pid}");
        self.note_proc_event(pid, vfs::NOTE_EXEC, 0);
        Ok(())
    }

    /// Ends the running process (not SpringBoard, whose exit stops the boot).
    pub fn exit_process(&mut self, status: i32) {
        let pid = self.pid;
        for t in self.threads.iter_mut().filter(|t| t.pid == pid) {
            t.exited = true;
        }
        let app_bundle_id = lockdown::running_app_bundle_id(pid);
        self.retire_process_services(pid);
        self.retire_process_ipc(pid);
        for port in self.process_ports(pid) {
            self.port_died(port);
        }
        lockdown::job_exited(pid, status);
        self.note_proc_event(pid, vfs::NOTE_EXIT, 0);
        if let Some(bundle_id) = app_bundle_id {
            self.graphics_application_exit(pid, &bundle_id);
        }
        log!("xnu: pid {pid} exited with status {status}");
    }

    /// Ends a parked process and frees its memory, as jetsam does.
    fn kill_process(&mut self, pid: u32) {
        if pid == self.pid {
            // Its memory goes once the scheduler switches away from it.
            self.exit_process(9);
            return;
        }
        for t in self.threads.iter_mut().filter(|t| t.pid == pid) {
            t.exited = true;
        }
        self.retire_process_services(pid);
        self.retire_process_ipc(pid);
        for port in self.process_ports(pid) {
            self.port_died(port);
        }
        self.parked.remove(&pid);
        let app_bundle_id = lockdown::running_app_bundle_id(pid);
        lockdown::job_exited(pid, 9);
        self.note_proc_event(pid, vfs::NOTE_EXIT, 0);
        if let Some(bundle_id) = app_bundle_id {
            self.graphics_application_exit(pid, &bundle_id);
        }
        log!("xnu: killed pid {pid} to free memory");
    }

    /// Reports a process event to every kqueue registered for it.
    fn note_proc_event(&mut self, pid: u32, fflags: u32, data: u32) {
        let mut queues = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut collect = |fds: &std::collections::HashMap<u32, vfs::OpenFile>| {
            for file in fds.values() {
                if let vfs::FileKind::Kqueue(kq) = &file.kind {
                    let ptr = std::rc::Rc::as_ptr(kq) as usize;
                    if seen.insert(ptr) {
                        queues.push(kq.clone());
                    }
                }
            }
        };
        collect(&self.vfs.fds);
        for parked in self.parked.values() {
            collect(&parked.fds);
        }
        for kq in queues {
            kq.borrow_mut().note_proc(pid, fflags, data);
        }
    }

    /// A process's memory, whether or not it is the running one.
    pub fn mem_for(&mut self, pid: u32) -> Option<&mut Mem> {
        if pid == self.pid {
            Some(&mut self.mem)
        } else {
            self.parked.get_mut(&pid).map(|p| &mut p.mem)
        }
    }

    pub fn task_port_for(&self, pid: u32) -> Option<u32> {
        if pid == self.pid {
            Some(self.ipc.task_port)
        } else {
            self.parked.get(&pid).map(|p| p.task_port)
        }
    }

    /// Ends Mach receive rights and notification registrations owned by a
    /// process.
    fn retire_process_ipc(&mut self, pid: u32) {
        self.audio.retire_process(pid);
        let empty: Vec<u32> = self
            .ipc
            .notifications
            .iter_mut()
            .filter_map(|(port, watches)| {
                watches.retain(|watch| watch.owner != pid);
                watches.is_empty().then_some(*port)
            })
            .collect();
        for port in empty {
            self.ipc.notifications.remove(&port);
        }

        let ports: Vec<u32> = self
            .ipc
            .ports
            .iter()
            .filter_map(|(&port, p)| (p.owner == Some(pid)).then_some(port))
            .collect();
        for port in ports {
            self.port_died(port);
            self.ipc.ports.remove(&port);
            self.ipc.timers.remove(&port);
        }
    }

    /// Removes bootstrap services whose binding or receive owner exited.
    fn retire_process_services(&mut self, pid: u32) {
        let names: Vec<String> = self
            .ipc
            .services
            .iter()
            .filter(|(name, port)| {
                self.ipc.service_owners.get(*name) == Some(&pid)
                    || self.ipc.ports.get(*port).and_then(|port| port.owner) == Some(pid)
            })
            .map(|(name, _)| name.clone())
            .collect();
        for name in names {
            self.ipc.service_owners.remove(&name);
            if let Some(port) = self.ipc.services.remove(&name) {
                let receive_owner_died =
                    self.ipc.ports.get(&port).and_then(|port| port.owner) == Some(pid);
                if receive_owner_died {
                    self.port_died(port);
                    self.ipc.ports.remove(&port);
                }
            }
        }
    }

    /// Kernel object ports whose lifetime is tied to a process.
    fn process_ports(&self, pid: u32) -> Vec<u32> {
        self.ipc
            .ports
            .iter()
            .filter_map(|(&port, p)| match p.kobject {
                Some(mach::KObject::Task(p)) if p == pid => Some(port),
                Some(mach::KObject::Thread(idx))
                    if self.threads.get(idx as usize).is_some_and(|t| t.pid == pid) =>
                {
                    Some(port)
                }
                _ => None,
            })
            .collect()
    }

    /// Starts the jobs submitted to launchd since the last call, creating
    /// their Mach services first so clients can look them up right away.
    fn start_jobs(&mut self) {
        for pid in lockdown::take_kills() {
            self.kill_process(pid);
        }
        for job in lockdown::take_spawns() {
            // Each process gets its own 512MiB memory window on the web, so
            // only one app runs at a time there.
            if cfg!(target_os = "emscripten") && job.label.starts_with("UIKitApplication:") {
                for pid in lockdown::running_apps() {
                    if pid != job.pid {
                        self.kill_process(pid);
                    }
                }
            }
            for name in job.mach_services {
                let port = self.ipc.new_port();
                self.ipc.ports.get_mut(&port).unwrap().owner = Some(job.pid);
                self.ipc.services.insert(name.clone(), port);
                self.ipc.service_owners.insert(name, job.pid);
            }
            if let Err(e) = self.spawn_process(job.pid, &job.program, job.args, job.env) {
                log!("xnu: couldn't start {}: {e}", job.label);
                lockdown::job_exited(job.pid, 1);
            }
        }
    }

    /// Starts the daemon behind a service on its first look-up, as launchd
    /// does for its jobs' MachServices. Only daemons known to work are run.
    pub fn start_on_demand(&mut self, service: &str) -> Option<u32> {
        const ON_DEMAND: &[&str] = &["com.apple.lsd", "com.apple.calaccessd"];
        if !ON_DEMAND.contains(&service) {
            return None;
        }
        let path = format!("/System/Library/LaunchDaemons/{service}.plist");
        let bytes = Self::read_fw_file(&self.fw, &path).ok()?;
        let job = plist::Value::from_reader(std::io::Cursor::new(bytes)).ok()?;
        let job = job.as_dictionary()?;
        let args: Vec<String> = job
            .get("ProgramArguments")?
            .as_array()?
            .iter()
            .filter_map(|v| v.as_string().map(str::to_string))
            .collect();
        let program = job
            .get("Program")
            .and_then(plist::Value::as_string)
            .map(str::to_string)
            .or_else(|| args.first().cloned())?;
        for name in job
            .get("MachServices")
            .and_then(plist::Value::as_dictionary)
            .into_iter()
            .flat_map(|d| d.keys())
        {
            let port = self.ipc.new_port();
            self.ipc.services.insert(name.clone(), port);
        }
        let pid = lockdown::submit_job(service);
        if let Some(names) = job
            .get("MachServices")
            .and_then(plist::Value::as_dictionary)
        {
            for name in names.keys() {
                self.ipc.service_owners.insert(name.clone(), pid);
                if let Some(port) = self
                    .ipc
                    .services
                    .get(name)
                    .and_then(|port| self.ipc.ports.get_mut(port))
                {
                    port.owner = Some(pid);
                }
            }
        }
        if let Err(e) = self.spawn_process(pid, &program, args, Vec::new()) {
            log!("xnu: couldn't start {service}: {e}");
            lockdown::job_exited(pid, 1);
            return None;
        }
        self.ipc.services.get(service).copied()
    }

    pub fn current_thread(&mut self) -> &mut Thread {
        &mut self.threads[self.current]
    }

    /// Re-checks blocked threads, returning the next runnable one.
    fn pick_thread(&mut self) -> Option<usize> {
        let now = self.absolute_time();
        let n = self.threads.len();
        for i in 1..=n {
            let idx = (self.current + i) % n;
            if self.threads[idx].exited {
                continue;
            }
            if let Some(block) = self.threads[idx].blocked.clone() {
                if !self.try_unblock(idx, &block, now) {
                    continue;
                }
            }
            return Some(idx);
        }
        None
    }

    fn try_unblock(&mut self, idx: usize, block: &Block, now: u64) -> bool {
        let saved = self.current;
        self.switch_to(idx);
        let done = match *block {
            Block::Sleep { deadline } => {
                if now >= deadline {
                    self.set_result(0);
                    true
                } else {
                    false
                }
            }
            Block::MachReceive { deadline, .. }
            | Block::Semaphore { deadline, .. }
            | Block::SemWait { deadline, .. } => {
                if mach::retry_blocked(self, block) {
                    true
                } else if deadline.is_some_and(|d| now >= d) {
                    mach::timeout_blocked(self, block);
                    true
                } else {
                    false
                }
            }
        };
        if done {
            self.threads[idx].blocked = None;
        } else {
            self.switch_to(saved);
        }
        done
    }

    /// Sets the syscall return value in r0 (the caller handles carry).
    fn set_result(&mut self, r0: u32) {
        self.cpu.regs_mut()[0] = r0;
    }

    /// Copies the surface the LCD shows to the window and handles its
    /// events.
    fn present(&mut self) {
        self.last_present = std::time::Instant::now();
        let on = self.iokit.presented_surface != 0;
        if on != self.display_on {
            self.display_on = on;
            // The page says when the screen is still booting or has gone dark.
            #[cfg(target_os = "emscripten")]
            {
                extern "C" {
                    fn emscripten_run_script(script: *const std::ffi::c_char);
                }
                let script = if on {
                    c"globalThis.touchHLEDisplay?.(true)"
                } else {
                    c"globalThis.touchHLEDisplay?.(false)"
                };
                unsafe { emscripten_run_script(script.as_ptr()) };
            }
        }
        let options = crate::options::Options::default();
        let Some(acceleration) = self
            .window
            .as_ref()
            .map(|window| window.get_acceleration(&options))
        else {
            return;
        };
        let Some(window) = self.window.as_mut() else {
            return;
        };
        window.poll_for_events(&options);
        let (width, height) = self
            .iokit
            .presented_surface
            .checked_sub(1)
            .and_then(|i| self.iokit.surfaces.get(i as usize))
            .map_or((320, 480), |s| (s.width, s.height));
        let mut touches = Vec::new();
        let mut text = Vec::new();
        let mut home = false;
        #[cfg(target_os = "emscripten")]
        let mut buttons = Vec::new();
        while let Some(event) = window.pop_event() {
            use crate::window::Event;
            use iokit::TouchPhase;
            let (phase, map) = match event {
                Event::Quit => {
                    self.exit_status.get_or_insert(0);
                    continue;
                }
                Event::TouchesDown(map) => (TouchPhase::Down, map),
                Event::TouchesMove(map) => (TouchPhase::Move, map),
                Event::TouchesUp(map) => (TouchPhase::Up, map),
                Event::TextInput(event) => {
                    text.push(event);
                    continue;
                }
                Event::HomeButton => {
                    home = true;
                    continue;
                }
                #[cfg(target_os = "emscripten")]
                Event::FirmwareButton(button) => {
                    buttons.push(button);
                    continue;
                }
                _ => continue,
            };
            // With the display off (the LCD shows no surface) a tap presses
            // Home, which wakes it, instead of going to a dark lock screen.
            if self.iokit.presented_surface == 0 {
                home |= phase == TouchPhase::Down;
                continue;
            }
            if let Some(&(x, y)) = map.values().next() {
                touches.push((phase, (x / width as f32, y / height as f32)));
            }
        }
        // The digitizer reports at most one move per frame, so moves queued
        // since the last frame collapse into the latest.
        touches.dedup_by(|next, prev| {
            next.0 == iokit::TouchPhase::Move && prev.0 == iokit::TouchPhase::Move && {
                prev.1 = next.1;
                true
            }
        });
        // Input polling may yield long enough for the browser to suspend us.
        // Fold that into the guest clock before timestamping the sample.
        self.skip_stall();
        self.hid_accelerometer(acceleration);
        for (phase, pos) in touches {
            self.hid_touch(phase, pos);
        }
        if home {
            self.graphics_input_target = None;
            // The Home button is the Consumer page's Menu usage.
            self.hid_button(0x0c, 0x40, true);
            self.hid_button(0x0c, 0x40, false);
        } else {
            for event in text {
                self.graphics_text_input(event);
            }
        }
        #[cfg(target_os = "emscripten")]
        for button in buttons {
            use crate::window::FirmwareButton;
            match button {
                FirmwareButton::Sleep => {
                    self.hid_button(0x0c, 0x30, true);
                    self.hid_button(0x0c, 0x30, false);
                }
                FirmwareButton::Silent(silent) => {
                    self.graphics_silent_switch(silent);
                }
            }
        }
        let Some(window) = self.window.as_mut() else {
            return;
        };
        let id = self.iokit.presented_surface;
        let Some(s) = id
            .checked_sub(1)
            .and_then(|i| self.iokit.surfaces.get(i as usize))
        else {
            if self.shown.as_ref().is_some_and(|(shown, _)| *shown == 0) {
                return;
            }
            // With no surface the LCD shows its black background.
            let black = crate::image::Image::from_pixel_vec(vec![0, 0, 0, 255], (1, 1));
            window.display_image(black);
            self.shown = Some((0, Vec::new()));
            return;
        };
        if s.bytes_per_element != 4 {
            return;
        }
        let mem = if s.pid == self.pid {
            &self.mem
        } else if let Some(p) = self.parked.get(&s.pid) {
            &p.mem
        } else {
            return;
        };
        let bytes = mem.bytes_at(
            Ptr::<u8, false>::from_bits(s.addr),
            s.height * s.bytes_per_row,
        );
        let shown = self.shown.get_or_insert_with(|| (0, Vec::new()));
        if shown.0 == id && shown.1 == bytes {
            return;
        }
        shown.0 = id;
        shown.1.clear();
        shown.1.extend_from_slice(bytes);
        let mut pixels = Vec::with_capacity((s.width * s.height * 4) as usize);
        for y in 0..s.height {
            let row = mem.bytes_at(
                Ptr::<u8, false>::from_bits(s.addr + y * s.bytes_per_row),
                s.width * 4,
            );
            for bgra in row.as_chunks::<4>().0 {
                pixels.extend([bgra[2], bgra[1], bgra[0], 255]);
            }
        }
        let image = crate::image::Image::from_pixel_vec(pixels, (s.width, s.height));
        window.display_image(image);
    }

    /// A long gap since the last call means the host stopped running us
    /// (browsers throttle hidden tabs to about one timer a minute). The
    /// guest's clock skips it, so SpringBoard doesn't wake up to find its
    /// auto-lock long overdue.
    fn skip_stall(&mut self) {
        let now = std::time::Instant::now();
        let gap = now - self.last_tick;
        self.last_tick = now;
        if gap > std::time::Duration::from_millis(250) {
            self.stalled += gap - std::time::Duration::from_millis(16);
        }
    }

    /// iOS 4 SpringBoard answers installation notifications by enqueueing
    /// SBApplicationDataLookupOperation. That path depends on libdispatch's
    /// pthread workqueues, which this kernel does not yet implement. Redirect
    /// the callback to loadApplicationsAndIcons:reveal:popIn: with nil/false
    /// arguments; that method performs the same lookup synchronously and then
    /// reloads the icon model. These addresses are for the iOS 4.2.1 armv6
    /// SpringBoard shipped with the supported firmware.
    fn patch_springboard_live_install(&mut self) {
        const CALLBACK: u32 = 0xb1f80;
        // movs r2, #0; movs r3, #0; ldr r1, [pc]; bx r1;
        // .word loadApplicationsAndIcons:reveal:popIn: | thumb
        const TRAMPOLINE: [u8; 12] = [
            0x00, 0x22, 0x00, 0x23, 0x00, 0x49, 0x08, 0x47, 0x01, 0x4f, 0x0b, 0x00,
        ];
        const ORIGINAL: [u8; 8] = [0xb0, 0xb5, 0x02, 0xaf, 0x1a, 0x49, 0x04, 0x1c];
        if let Some(mem) = self.mem_for(1) {
            // Never patch an unknown SpringBoard build: twelve bytes in the
            // middle of a method would corrupt it if these addresses moved.
            if read_bytes(mem, CALLBACK, ORIGINAL.len() as u32) == ORIGINAL
                || read_bytes(mem, CALLBACK, TRAMPOLINE.len() as u32) == TRAMPOLINE
            {
                write_bytes(mem, CALLBACK, &TRAMPOLINE);
            }
        }
    }

    fn lsd_csstore_path(&self) -> std::path::PathBuf {
        self.vfs.host_path(&self.vfs.canonical(
            &self.fw,
            "/var/mobile/Library/Caches/com.apple.LaunchServices-032.csstore",
        ))
    }

    /// Rebuilds LaunchServices' application database. The firmware importer
    /// only enumerates MobileInstallationLookup results while creating that
    /// database; it does not rescan user applications on every lsd launch.
    fn rebuild_launchservices(&mut self) {
        if let Some(pid) = self.ipc.service_owners.get("com.apple.lsd").copied() {
            self.kill_process(pid);
        }
        let _ = std::fs::remove_file(self.lsd_csstore_path());
        self.start_on_demand("com.apple.lsd");
        self.lsd_rebuild_active = true;
        self.lsd_refresh_pending = true;
        self.lsd_refresh_due = None;
    }

    /// Watches the rebuild and refreshes SpringBoard once registration and
    /// icon-cache generation have had time to finish. An install during an
    /// active rebuild is not guaranteed to be in that scan, so it queues one
    /// more rebuild instead of killing lsd halfway through the database write.
    fn service_launchservices_rebuild(&mut self) {
        if self.lsd_rebuild_active && self.lsd_csstore_path().exists() {
            self.lsd_rebuild_active = false;
            if self.lsd_rebuild_again {
                self.lsd_rebuild_again = false;
                self.rebuild_launchservices();
                return;
            }
            if self.lsd_refresh_pending && self.lsd_refresh_due.is_none() {
                self.lsd_refresh_due =
                    Some(std::time::Instant::now() + std::time::Duration::from_millis(1500));
            }
        }
        if self.lsd_refresh_pending
            && self
                .lsd_refresh_due
                .is_some_and(|due| std::time::Instant::now() >= due)
        {
            self.patch_springboard_live_install();
            notifyd::post(self, "com.apple.mobile.application_installed");
            self.lsd_refresh_pending = false;
            self.lsd_refresh_due = None;
        }
    }

    /// Installs IPAs the host page has dropped into `/touchHLE_install`.
    /// JavaScript writes there synchronously, so the scan is a polling hook
    /// rather than a filesystem notification.
    fn install_pending_ipas(&mut self) {
        self.service_launchservices_rebuild();
        if self.last_install_scan.elapsed() < std::time::Duration::from_millis(500) {
            return;
        }
        self.last_install_scan = std::time::Instant::now();
        let dir = std::path::Path::new("/touchHLE_install");
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut installed_any = false;
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file()
                || !path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("ipa") || e.eq_ignore_ascii_case("zip"))
            {
                continue;
            }
            let installed = match installd::install_ipa(self, &path) {
                Ok(app) => {
                    log!("xnu: installed {app}");
                    true
                }
                Err(e) => {
                    log!("xnu: couldn't install {}: {e}", path.display());
                    false
                }
            };
            let _ = std::fs::remove_file(&path);
            installed_any |= installed;
        }
        if installed_any {
            // Show the new entries immediately. Artwork depends on the
            // LaunchServices rebuild and is refreshed when that finishes.
            self.patch_springboard_live_install();
            notifyd::post(self, "com.apple.mobile.application_installed");
            if self.lsd_rebuild_active {
                self.lsd_rebuild_again = true;
                self.lsd_refresh_pending = true;
            } else {
                self.rebuild_launchservices();
            }
        }
    }

    pub fn run(&mut self) -> Result<i32, String> {
        let mut ticks_left: u64;
        loop {
            if lockdown::spawns_pending() {
                self.start_jobs();
                #[cfg(target_os = "emscripten")]
                {
                    // Process load time is not browser suspension.
                    self.last_tick = std::time::Instant::now();
                }
            }
            self.skip_stall();
            if self.last_present.elapsed() >= std::time::Duration::from_millis(16) {
                self.present();
                // Presenting yields to the browser, which may not come back
                // for a while.
                self.skip_stall();
            }
            if !self.test_input.is_empty() {
                self.run_test_input();
            }
            self.install_pending_ipas();
            self.pump_app_audio();
            if let Some(status) = self.exit_status {
                return Ok(status);
            }
            if self.threads[self.current].blocked.is_some() || self.threads[self.current].exited {
                match self.pick_thread() {
                    Some(idx) => self.switch_to(idx),
                    None => {
                        #[cfg(target_os = "emscripten")]
                        snapshot::idle(self);
                        crate::sleep(std::time::Duration::from_millis(1));
                        continue;
                    }
                }
            }
            ticks_left = 100_000;
            match self.cpu.run_or_step(&mut self.mem, Some(&mut ticks_left)) {
                CpuState::Normal => {
                    if let Some(idx) = self.pick_thread() {
                        self.switch_to(idx);
                    }
                }
                CpuState::Svc(0x80) => {
                    self.syscall();
                    #[cfg(target_os = "emscripten")]
                    {
                        // Keep synchronous I/O in the guest clock.
                        self.last_tick = std::time::Instant::now();
                    }
                    if std::mem::take(&mut self.yield_requested) {
                        if let Some(idx) = self.pick_thread() {
                            self.switch_to(idx);
                        }
                    }
                }
                CpuState::Svc(other) => {
                    return Err(format!(
                        "Unexpected svc {other:#x} at {:#x}",
                        self.cpu.regs()[Cpu::PC]
                    ))
                }
                CpuState::Error(e) => {
                    self.cpu.dump_regs();
                    self.backtrace();
                    // A crashing app dies on its own, as on the device; only a
                    // fault in SpringBoard ends the run.
                    if self.pid != 1 {
                        log!("xnu: pid {} crashed: CPU error {e:?}", self.pid);
                        self.exit_process(match e {
                            crate::cpu::CpuError::MemoryError => 11,         // SIGSEGV
                            crate::cpu::CpuError::UndefinedInstruction => 4, // SIGILL
                            crate::cpu::CpuError::Breakpoint => 5,           // SIGTRAP
                        });
                        if let Some(idx) = self.pick_thread() {
                            self.switch_to(idx);
                        }
                        continue;
                    }
                    return Err(format!(
                        "CPU error {e:?} in thread {}",
                        self.threads[self.current].id
                    ));
                }
            }
        }
    }

    /// A thread's r0-r15 and CPSR, whether or not it is running.
    fn thread_regs(&mut self, idx: usize) -> Option<[u32; 17]> {
        let read = |cpu: &Cpu| {
            let mut state = [0; 17];
            state[..16].copy_from_slice(cpu.regs());
            state[16] = cpu.cpsr();
            state
        };
        if idx == self.current {
            return Some(read(&self.cpu));
        }
        let ctx = self.threads.get_mut(idx)?.context.as_mut()?;
        self.cpu.swap_context(ctx);
        let state = read(&self.cpu);
        self.cpu.swap_context(ctx);
        Some(state)
    }

    /// Walks the r7 frame chain, which Apple's ABI always maintains.
    fn backtrace(&self) {
        let mut fp = self.cpu.regs()[7];
        let mut frames = vec![format!("{:#x}", self.cpu.regs()[14])];
        for _ in 0..32 {
            if fp == 0 || fp & 3 != 0 || self.vm.region_at(fp).is_none() {
                break;
            }
            frames.push(format!("{:#x}", read_u32(&self.mem, fp + 4)));
            fp = read_u32(&self.mem, fp);
        }
        echo!("xnu: backtrace: {}", frames.join(" "));
        let pc = self.cpu.regs()[Cpu::PC];
        if let Some((base, r)) = self.vm.region_at(pc) {
            echo!("xnu: pc {pc:#x} is in {} (+{:#x})", r.tag, pc - base);
        }
    }

    fn syscall(&mut self) {
        let num = self.cpu.regs()[12] as i32;
        if self.trace {
            let r = self.cpu.regs();
            echo!(
                "xnu: [{}] svc {num} ({:#x}, {:#x}, {:#x}, {:#x}) lr {:#x}",
                self.current,
                r[0],
                r[1],
                r[2],
                r[3],
                r[14]
            );
        }
        if num as u32 == 0x80000000 {
            // Platform calls: r3 selects.
            match self.cpu.regs()[3] {
                0 | 1 => {
                    let (addr, len) = (self.cpu.regs()[0], self.cpu.regs()[1]);
                    self.cpu.invalidate_cache_range(addr, len);
                }
                2 => {
                    let tls = self.cpu.regs()[0];
                    self.cpu.set_tls(tls);
                }
                3 => {
                    let tls = self.cpu.tls();
                    self.cpu.regs_mut()[0] = tls;
                }
                other => {
                    log!("xnu: unknown platform call {other}");
                }
            }
        } else if num < 0 {
            let r0 = mach::trap(self, -num as u32);
            if self.trace {
                echo!("xnu:   = {r0:x?}");
            }
            if let Some(r0) = r0 {
                self.cpu.regs_mut()[0] = r0;
            }
        } else {
            let (num, args_from) = if num == 0 {
                (self.cpu.regs()[0], 1)
            } else {
                (num as u32, 0)
            };
            match bsd::syscall(self, num, args_from) {
                bsd::Ret::Ok(r0, r1) => {
                    if self.trace {
                        echo!("xnu:   = {r0:#x}");
                    }
                    self.cpu.regs_mut()[0] = r0;
                    self.cpu.regs_mut()[1] = r1;
                    let cpsr = self.cpu.cpsr() & !(1 << 29);
                    self.cpu.set_cpsr(cpsr);
                }
                bsd::Ret::Blocked => {
                    if self.trace {
                        echo!("xnu:   blocked");
                    }
                }
                bsd::Ret::Err(errno) => {
                    if self.trace {
                        echo!("xnu:   = errno {errno}");
                    }
                    self.cpu.regs_mut()[0] = errno;
                    let cpsr = self.cpu.cpsr() | (1 << 29);
                    self.cpu.set_cpsr(cpsr);
                }
            }
        }
    }

    /// Syscall argument `i`: r0-r6, then the stack (as saved by the wrapper).
    /// The guest's wall clock in Unix nanoseconds. It starts in late 2010,
    /// around when iOS 4.2 shipped, and advances with `now_ns`.
    pub fn guest_unix_ns(&self) -> u64 {
        self.now_ns() + 1_290_000_000_000_000_000
    }

    pub fn arg(&self, i: usize) -> u32 {
        if i < 7 {
            self.cpu.regs()[i]
        } else {
            read_u32(&self.mem, self.cpu.regs()[Cpu::SP] + 4 * (i as u32 - 7))
        }
    }
}

/// The slice of a universal (fat) binary this ARMv6 device runs: armv6 if
/// present, else the first ARM slice. Thin binaries are returned unchanged.
fn thin_slice(exe: Vec<u8>) -> Result<Vec<u8>, String> {
    const FAT_MAGIC: u32 = 0xcafe_babe;
    const CPU_TYPE_ARM: u32 = 12;
    const CPU_SUBTYPE_ARM_V6: u32 = 6;
    let be = |at: usize| {
        exe.get(at..at + 4)
            .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
    };
    if be(0) != Some(FAT_MAGIC) {
        return Ok(exe);
    }
    let count = be(4).ok_or("truncated fat header")? as usize;
    let mut chosen = None;
    for i in 0..count.min(16) {
        let at = 8 + 20 * i;
        let (Some(cpu), Some(sub), Some(offset), Some(size)) =
            (be(at), be(at + 4), be(at + 8), be(at + 12))
        else {
            return Err("truncated fat header".into());
        };
        if cpu != CPU_TYPE_ARM {
            continue;
        }
        if chosen.is_none() || sub == CPU_SUBTYPE_ARM_V6 {
            chosen = Some((offset as usize, size as usize));
        }
    }
    let (offset, size) = chosen.ok_or("no ARM slice in the universal binary")?;
    exe.get(offset..offset.checked_add(size).ok_or("bad fat slice")?)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| "fat slice out of range".to_string())
}

pub fn boot_firmware(
    ipsw_path: &Path,
    key: Option<&str>,
    exe_path: &str,
    headless: bool,
    ipas: &[PathBuf],
) -> Result<(), String> {
    let base = crate::paths::user_data_base_path().join(crate::paths::FIRMWARE_DIR);
    #[cfg(target_os = "emscripten")]
    let cache = Path::new(crate::firmware::WEB_ROOTFS_CACHE);
    #[cfg(not(target_os = "emscripten"))]
    let cache = &base;
    let fw = Firmware::open(ipsw_path, cache, key)?;
    let overlay = base.join(format!("{}_{}_data", fw.info.product_type, fw.info.build));
    #[cfg(target_os = "emscripten")]
    let mut kernel = snapshot::boot(fw, &overlay, exe_path)?;
    #[cfg(not(target_os = "emscripten"))]
    let mut kernel = Kernel::boot(fw, &overlay, exe_path, vec![exe_path.to_string()])?;
    for ipa in ipas {
        match installd::install_ipa(&kernel, ipa) {
            Ok(app) => {
                log!("xnu: installed {app}");
            }
            Err(e) => {
                log!("xnu: couldn't install {}: {e}", ipa.display());
            }
        }
        if ipa.starts_with("/touchHLE_install") {
            let _ = std::fs::remove_file(ipa);
        }
    }
    if !headless {
        #[cfg(target_os = "emscripten")]
        sdl2::hint::set("SDL_EMSCRIPTEN_KEYBOARD_ELEMENT", "#canvas");
        let window = crate::window::Window::new(
            "touchHLE (iPhone OS firmware)",
            None,
            None,
            &crate::options::Options::default(),
        );
        // On mobile this opens the host's on-screen keyboard at boot.
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        window.start_text_input();
        kernel.window = Some(Box::new(window));
    }
    let status = kernel.run()?;
    log!("xnu: process exited with status {status}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_cache_mappings_start_with_pristine_data() {
        let addr = 0x3e00_0000u32;
        let mut cache = vec![0; 68];
        cache[..7].copy_from_slice(b"dyld_v1");
        cache[16..20].copy_from_slice(&32u32.to_le_bytes());
        cache[20..24].copy_from_slice(&1u32.to_le_bytes());
        cache[32..40].copy_from_slice(&u64::from(addr).to_le_bytes());
        cache[40..48].copy_from_slice(&4u64.to_le_bytes());
        cache[48..56].copy_from_slice(&64u64.to_le_bytes());
        cache[60..64].copy_from_slice(&3u32.to_le_bytes());
        cache[64..].copy_from_slice(b"data");

        let mut mem = Mem::new();
        let mut vm = VmMap::new(0x1000, 0x2f00_0000);
        Kernel::map_shared_cache(&mut mem, &mut vm, &std::rc::Rc::new(cache.clone())).unwrap();
        assert_eq!(read_bytes(&mem, addr, 4), b"data");

        write_bytes(&mut mem, addr, b"edit");
        drop(mem);
        let mut mem = Mem::new();
        let mut vm = VmMap::new(0x1000, 0x2f00_0000);
        Kernel::map_shared_cache(&mut mem, &mut vm, &std::rc::Rc::new(cache.clone())).unwrap();
        assert_eq!(read_bytes(&mem, addr, 4), b"data");
    }
}
