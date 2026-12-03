/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Reading of Mach-O files, the executable and library format on iPhone OS.
//!
//! Implemented using the mach_object crate. All usage of that crate should be
//! confined to this module. The goal is to read the Mach-O binary exactly once,
//! storing any information we'll need later.
//!
//! Useful resources:
//! - Apple's [Overview of the Mach-O Executable Format](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CodeFootprint/Articles/MachOOverview.html) explains what "segments" and "sections" are, and provides short descriptions of the purposes of some common sections.
//! - Apple's old "OS X ABI Mach-O File Format Reference", which is mirrored in [various](https://github.com/aidansteele/osx-abi-macho-file-format-reference) [places](https://www.symbolcrash.com/wp-content/uploads/2019/02/ABI_MachOFormat.pdf) online.
//! - Alex Drummond's [Inside a Hello World executable on OS X](https://adrummond.net/posts/macho) is about macOS circa 2017 rather than iPhone OS circa 2008, so not all of what it says applies, but the sections up to and including "9. The indirect symbol table" are helpful.
//! - The LLVM functions [`RuntimeDyldMachO::populateIndirectSymbolPointersSection`](https://github.com/llvm/llvm-project/blob/2e999b7dd1934a44d38c3a753460f1e5a217e9a5/llvm/lib/ExecutionEngine/RuntimeDyld/RuntimeDyldMachO.cpp#L179-L220) and [`MachOObjectFile::getIndirectSymbolTableEntry`](https://github.com/llvm/llvm-project/blob/3c09ed006ab35dd8faac03311b14f0857b01949c/llvm/lib/Object/MachOObjectFile.cpp#L4803-L4808) are references for how to read the indirect symbol table.
//! - `/usr/include/mach-o/reloc.h` in the macOS SDK was the reference for the
//!   format of relocation entries.
//! - The [source code of the mach_object crate](https://docs.rs/mach_object/latest/src/mach_object/commands.rs.html) has useful comments that don't show up in the generated documentation, e.g. around `DySymTab`.

use crate::abi::GuestFunction;
use crate::fs::{Fs, GuestPath};
use crate::mem::{GuestUSize, Mem, Ptr};
use mach_object::{
    cpu_subtype_t, vm_prot_t, Bind, BindSymbolType, DyLib, LoadCommand, MachCommand, OFile, Rebase,
    Symbol, SymbolIter, ThreadState, N_ARM_THUMB_DEF, S_LAZY_SYMBOL_POINTERS,
    S_MOD_INIT_FUNC_POINTERS, S_NON_LAZY_SYMBOL_POINTERS, S_SYMBOL_STUBS,
};
use std::collections::HashMap;
use std::io::{Cursor, Seek, SeekFrom};

const VM_PROT_READ: vm_prot_t = 1;
const VM_PROT_WRITE: vm_prot_t = 2;
#[allow(dead_code)]
const VM_PROT_EXECUTE: vm_prot_t = 4;

#[derive(Debug)]
pub struct MachO {
    /// Name (for debugging purposes and sorting)
    pub name: String,
    /// Paths of dynamic libraries referenced by the binary.
    pub dynamic_libraries: Vec<String>,
    /// Metadata related to sections.
    pub sections: Vec<Section>,
    /// Defined symbols in the binary (both external and local). This is a
    /// hashmap so the dynamic linker can look things up quickly. Thumb function
    /// symbols always have the Thumb bit set.
    pub exported_symbols: HashMap<String, u32>,
    /// List of addresses and names of external relocations for the dynamic
    /// linker to resolve.
    pub external_relocations: Vec<(u32, String)>,
    /// Address/program counter value for the entry point.
    pub entry_point_pc: Option<u32>,
    /// End address of the highest-addressed segment.
    /// This is used by get_end() to return the first address after the last
    /// segment in the executable.
    pub last_segment_end: u32,
}

#[derive(Debug)]
pub struct Section {
    /// Section name.
    pub name: String,
    /// Section address in memory.
    pub addr: u32,
    /// Section size in bytes.
    pub size: u32,
    /// What type of section is this?
    pub type_: SectionType,
    /// Information specific to special dynamic linker sections, if this is one.
    pub dyld_indirect_symbol_info: Option<DyldIndirectSymbolInfo>,
}

impl Section {
    /// Returns address of the next section.
    pub fn next_section_addr(&self) -> u32 {
        self.addr + self.size
    }
}

/// Various kinds of sections. We're only interested in the ones used by the
/// dynamic linker for now (see also [DyldIndirectSymbolInfo]).
#[derive(Debug, PartialEq, Eq)]
pub enum SectionType {
    /// Normal section, or some section type we don't care about.
    Normal,
    /// Symbol stub section, usually called `__symbol_stub4` or
    /// `__picsymbolstub4`.
    SymbolStubs,
    /// Lazy symbol pointer section, usually called `__la_symbol_ptr`.
    LazySymbolPointers,
    /// Non-lazy symbol pointer section, usually called `__nl_symbol_ptr`.
    NonLazySymbolPointers,
    /// Initialization function pointer section, usually called
    /// `__mod_init_func`.
    ModInitFuncPointers,
}

/// Information relevant to certain special sections which contain a series of
/// pointers or stub functions for indirectly referencing dynamically-linked
/// symbols (see also [SectionType]).
#[derive(Debug)]
pub struct DyldIndirectSymbolInfo {
    /// The size in bytes of an entry (pointer or stub function) in the section.
    pub entry_size: u32,
    /// A list of symbol names corresponding to the entries.
    pub indirect_undef_symbols: Vec<Option<String>>,
}

/// Helper trait that makes [MachO::get_section] work. Yes, this is overkill. :)
pub trait SectionPredicate {
    fn test(&self, section: &Section) -> bool;
}
impl SectionPredicate for &str {
    fn test(&self, section: &Section) -> bool {
        section.name == *self
    }
}
impl SectionPredicate for SectionType {
    fn test(&self, section: &Section) -> bool {
        section.type_ == *self
    }
}

fn get_sym_by_idx<'a>(
    idx: u32,
    (symoff, nsyms, stroff, strsize): (u32, u32, u32, u32),
    is_bigend: bool,
    is_64bit: bool,
    cursor: &'a mut Cursor<&'a [u8]>,
) -> Option<mach_object::Symbol<'a>> {
    if idx >= nsyms {
        return None;
    }

    let symoff = u64::from(symoff) + u64::from(idx) * 12;

    cursor.seek(SeekFrom::Start(symoff)).ok()?;

    // This is not how you're supposed to use SymbolIter but the parse_symbol()
    // method on it requires the bytestring crate, so...
    let mut iter = SymbolIter::new(cursor, Vec::new(), 1, stroff, strsize, is_bigend, is_64bit);
    iter.next()
}

/// Parsed relocation entry
#[derive(Debug)]
enum Reloc {
    External {
        addr: u32,
        sym_idx: u32,
        is_pc_relative: bool,
        size: u32,
        type_: u32,
    },
    #[allow(dead_code)]
    Local {
        addr: u32,
        section_idx: u32,
        is_pc_relative: bool,
        size: u32,
        type_: u32,
    },
    #[allow(dead_code)]
    Scattered {
        offset: u32,
        value: u32,
        is_pc_relative: bool,
        size: u32,
        type_: u32,
    },
}
impl Reloc {
    fn parse(is_bigend: bool, entry: [u8; 8]) -> Self {
        assert!(!is_bigend);

        let word1 = u32::from_le_bytes(entry[..4].try_into().unwrap());
        let word2 = u32::from_le_bytes(entry[4..8].try_into().unwrap());

        if (word1 & 0x80000000) != 0 {
            let bitfield = word1;
            let value = word2;

            let offset = bitfield & 0xffffff;
            let type_ = (bitfield >> 24) & 0xf;
            let size = 1 << ((bitfield >> 28) & 3); // log2-encoded pointer size
            let is_pc_relative = ((bitfield >> 30) & 1) == 1;

            Reloc::Scattered {
                offset,
                value,
                is_pc_relative,
                size,
                type_,
            }
        } else {
            let addr = word1;
            let bitfield = word2;

            let sym_or_section_idx = bitfield & 0xffffff;
            let is_pc_relative = ((bitfield >> 24) & 1) == 1;
            let size = 1 << ((bitfield >> 25) & 3); // log2-encoded pointer size
            let is_external = (bitfield >> 27) & 1;
            let type_ = (bitfield >> 28) & 0xf;

            if is_external == 1 {
                Reloc::External {
                    addr,
                    sym_idx: sym_or_section_idx,
                    is_pc_relative,
                    size,
                    type_,
                }
            } else {
                Reloc::Local {
                    addr,
                    section_idx: sym_or_section_idx,
                    is_pc_relative,
                    size,
                    type_,
                }
            }
        }
    }
}

/// The `count` entries of `entry_size` bytes at `offset` in `bytes`, or an
/// error if a load command points them outside the file.
fn file_range(
    bytes: &[u8],
    offset: u32,
    count: u32,
    entry_size: u32,
) -> Result<&[u8], &'static str> {
    let len = u64::from(count) * u64::from(entry_size);
    let start = usize::try_from(offset).map_err(|_| OUT_OF_FILE)?;
    let len = usize::try_from(len).map_err(|_| OUT_OF_FILE)?;
    let end = start.checked_add(len).ok_or(OUT_OF_FILE)?;
    bytes.get(start..end).ok_or(OUT_OF_FILE)
}

const OUT_OF_FILE: &str = "Mach-O load command data extends beyond the end of the file";
const OUTSIDE_SEGMENTS: &str = "Mach-O relocation targets memory outside its loaded segments";

/// Whether `[addr, addr + 4)` lies inside one of the `loaded` segment ranges.
fn in_segments(loaded: &[(u32, u32)], addr: u32) -> bool {
    loaded
        .iter()
        .any(|&(start, end)| addr >= start && u64::from(addr) + 4 <= u64::from(end))
}

fn cpu_subtype_to_str(ty: cpu_subtype_t) -> &'static str {
    match ty {
        mach_object::CPU_SUBTYPE_ARM_ALL => "armv???",
        mach_object::CPU_SUBTYPE_ARM_V4T => "armv4t",
        mach_object::CPU_SUBTYPE_ARM_V5TEJ => "armv5tej",
        mach_object::CPU_SUBTYPE_ARM_V6 => "armv6",
        mach_object::CPU_SUBTYPE_ARM_XSCALE => "armxscale",
        mach_object::CPU_SUBTYPE_ARM_V7 => "armv7",
        mach_object::CPU_SUBTYPE_ARM_V7F => "armv7f",
        mach_object::CPU_SUBTYPE_ARM_V7S => "armv7s",
        mach_object::CPU_SUBTYPE_ARM_V7K => "armv7k",
        mach_object::CPU_SUBTYPE_ARM_V8 => "armv8",
        _ => panic!("Unexpected cpu subtype: {ty:?}"),
    }
}

impl MachO {
    /// Load the all the sections from a Mach-O binary (provided as `bytes`)
    /// into the guest memory (`into_mem`), and return a struct containing
    /// metadata (e.g. symbols).
    pub fn load_from_bytes(
        bytes: &[u8],
        into_mem: &mut Mem,
        name: String,
        slide_to_address: u32,
    ) -> Result<MachO, &'static str> {
        log_dbg!("Reading {:?}", name);

        let mut cursor = Cursor::new(bytes);

        let file = OFile::parse(&mut cursor).map_err(|_| "Could not parse Mach-O file")?;

        let (header, commands) = match file {
            OFile::MachFile { header, commands } => (header, commands),
            OFile::FatFile { files, .. } => {
                let mut best_subslice = None;
                let mut best_type = None;
                for (arch, _) in files {
                    if arch.cputype != mach_object::CPU_TYPE_ARM {
                        continue;
                    }
                    // The interpreter only implements ARMv6 (ARM, Thumb-1,
                    // VFPv2), so it prefers ARMv6 slices.
                    let (preferred, fallback) = if cfg!(feature = "dynarmic") {
                        (
                            mach_object::CPU_SUBTYPE_ARM_V7,
                            mach_object::CPU_SUBTYPE_ARM_V6,
                        )
                    } else {
                        (
                            mach_object::CPU_SUBTYPE_ARM_V6,
                            mach_object::CPU_SUBTYPE_ARM_V7,
                        )
                    };
                    if arch.cpusubtype == preferred
                        || (arch.cpusubtype == fallback && best_type != Some(preferred))
                        || best_type.is_none()
                    {
                        let start = arch.offset as usize;
                        let Some(end) = start.checked_add(arch.size as usize) else {
                            continue;
                        };
                        if end > bytes.len() {
                            continue;
                        }
                        best_subslice = Some(&bytes[start..end]);
                        best_type = Some(arch.cpusubtype);
                    }
                }
                return if let Some(subslice) = best_subslice {
                    MachO::load_from_bytes(subslice, into_mem, name, slide_to_address)
                } else {
                    Err("No supported architecture in the fat binary")
                };
            }
            OFile::ArFile { .. } | OFile::SymDef { .. } => {
                return Err("Unexpected Mach-O file kind: not an executable");
            }
        };

        if header.cputype != mach_object::CPU_TYPE_ARM {
            return Err("Executable is not for an ARM CPU!");
        }
        log!(
            "Loading {} slice for {:?}",
            cpu_subtype_to_str(header.cpusubtype),
            name
        );

        let is_bigend = header.is_bigend();
        if is_bigend {
            return Err("Executable is not little-endian!");
        }
        let is_64bit = header.is_64bit();
        if is_64bit {
            return Err("Executable is not 32-bit!");
        }
        // TODO: Check cpusubtype (should be some flavour of ARMv6/ARMv7)

        let split_segs = (header.flags & mach_object::MH_SPLIT_SEGS) != 0;

        // Info used while parsing file
        let mut first_segment_base: Option<u32> = None;
        let mut first_read_write_segment_base: Option<u32> = None;
        let mut text_segment_base: Option<u32> = None;
        let mut text_segment_size: Option<u32> = None;
        let mut text_segment_fileoff: Option<u32> = None;
        let mut all_sections = Vec::new();
        let mut sym_tab_info: Option<(u32, u32, u32, u32)> = None;
        let mut segment_offsets = Vec::new();
        let mut last_segment_end: u32 = 0;
        // Guest address ranges of the segments copied into memory.
        let mut loaded_segments: Vec<(u32, u32)> = Vec::new();

        // Info used for the result
        let mut dynamic_libraries = Vec::new();
        let mut exported_symbols = HashMap::new();
        let mut indirect_undef_symbols: Vec<Option<String>> = Vec::new();
        let mut external_relocations: Vec<(u32, String)> = Vec::new();
        let mut entry_point_pc: Option<u32> = None;

        let slide = slide_to_address;

        for MachCommand(command, _size) in commands {
            match command {
                LoadCommand::Segment {
                    segname,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    initprot,
                    sections,
                    ..
                } => {
                    const OUT_OF_SPACE: &str =
                        "Mach-O segment extends beyond the 32-bit address space";
                    let vmaddr: u32 = vmaddr.try_into().map_err(|_| OUT_OF_SPACE)?;
                    let vmsize: u32 = vmsize.try_into().map_err(|_| OUT_OF_SPACE)?;
                    let filesize: u32 = filesize.try_into().map_err(|_| OUT_OF_SPACE)?;
                    // Every address derived from the segment below is in
                    // [base, end], so none of that arithmetic can overflow.
                    let base = vmaddr.checked_add(slide).ok_or(OUT_OF_SPACE)?;
                    let end = base.checked_add(vmsize).ok_or(OUT_OF_SPACE)?;

                    if first_segment_base.is_none() {
                        first_segment_base = Some(base);
                    }
                    if first_read_write_segment_base.is_none()
                        && (initprot & VM_PROT_READ) != 0
                        && (initprot & VM_PROT_WRITE) != 0
                    {
                        first_read_write_segment_base = Some(base);
                    }

                    let load_me = match &*segname {
                        // Special linker data section, not meant to be loaded.
                        "__LINKEDIT" => false,
                        // Zero page needs to be handled seperately.
                        "__PAGEZERO" => {
                            if vmaddr != 0
                                || filesize != 0
                                || !vmsize.is_multiple_of(crate::mem::PAGE_SIZE)
                                || into_mem.null_segment_size() != 0
                                || !loaded_segments.is_empty()
                            {
                                return Err("Malformed Mach-O __PAGEZERO segment");
                            }
                            if vmsize != 0 && !into_mem.try_set_null_segment_size(vmsize) {
                                return Err("Mach-O __PAGEZERO segment does not fit in memory");
                            }
                            false
                        }
                        "__TEXT" => {
                            if text_segment_base.is_some() {
                                return Err("Mach-O file has more than one __TEXT segment");
                            }
                            text_segment_base = Some(base);
                            text_segment_size = Some(vmsize);
                            text_segment_fileoff =
                                Some(fileoff.try_into().map_err(|_| OUT_OF_SPACE)?);
                            true
                        }
                        "__DATA" => true,
                        _ => {
                            log!("Warning: Unexpected segment name: {}", segname);
                            true
                        }
                    };

                    if load_me {
                        log_dbg!("reserve {} addr {:#x} size {}", segname, base, vmsize);
                        if vmsize != 0 && base < into_mem.null_segment_size() {
                            return Err("Mach-O segment overlaps the null page");
                        }
                        if !into_mem.try_reserve(base, vmsize) {
                            return Err("Mach-O segment overlaps memory already in use");
                        }
                        loaded_segments.push((base, end));

                        // If filesize is less than vmsize, the rest of the
                        // segment should be filled with zeroes. We are assuming
                        // the memory is already zeroed!
                        if filesize > 0 {
                            if filesize > vmsize {
                                return Err("Mach-O segment file size exceeds its memory size");
                            }
                            let start = fileoff;
                            let Some(end) = start.checked_add(filesize as usize) else {
                                return Err("Mach-O segment extends beyond the end of the file");
                            };
                            if end > bytes.len() {
                                return Err("Mach-O segment extends beyond the end of the file");
                            }

                            let src = &bytes[start..end];
                            let dst = into_mem.bytes_at_mut(Ptr::from_bits(base), filesize);
                            dst.copy_from_slice(src);
                        }
                    }

                    all_sections.extend_from_slice(&sections);
                    segment_offsets.push(vmaddr);
                    last_segment_end = last_segment_end.max(end);
                }
                LoadCommand::SymTab {
                    symoff,
                    nsyms,
                    stroff,
                    strsize,
                } => {
                    sym_tab_info = Some((symoff, nsyms, stroff, strsize));
                    if cursor.seek(SeekFrom::Start(symoff.into())).is_ok() {
                        let mut cursor = cursor.clone();
                        let symbols = SymbolIter::new(
                            &mut cursor,
                            all_sections.clone(),
                            nsyms,
                            stroff,
                            strsize,
                            is_bigend,
                            is_64bit,
                        );
                        for symbol in symbols {
                            if let Symbol::Debug { .. } = symbol {
                                continue;
                            }
                            if let Symbol::Defined {
                                name: Some(name),
                                entry,
                                desc,
                                ..
                            } = symbol
                            {
                                let entry: u32 = entry
                                    .try_into()
                                    .map_err(|_| "Mach-O symbol address is not 32-bit")?;
                                let entry = if desc & N_ARM_THUMB_DEF != 0 {
                                    entry | GuestFunction::THUMB_BIT
                                } else {
                                    entry
                                };
                                exported_symbols
                                    .insert(name.to_string(), entry.wrapping_add(slide));
                            };
                        }
                    }
                }
                LoadCommand::DySymTab {
                    indirectsymoff,
                    nindirectsyms,
                    extreloff,
                    nextrel,
                    ..
                } => {
                    let indirectsyms = file_range(bytes, indirectsymoff, nindirectsyms, 4)?;
                    let extrels = file_range(bytes, extreloff, nextrel, 8)?;
                    let sym_tab_info =
                        sym_tab_info.ok_or("Mach-O LC_DYSYMTAB comes before LC_SYMTAB")?;
                    for idx in indirectsyms.chunks(4) {
                        assert!(!is_bigend);
                        let idx = u32::from_le_bytes(idx.try_into().unwrap());

                        let mut cursor = cursor.clone();
                        let sym =
                            get_sym_by_idx(idx, sym_tab_info, is_bigend, is_64bit, &mut cursor);
                        indirect_undef_symbols.push(match sym {
                            // apparently used in apps?
                            Some(Symbol::Undefined { name: Some(n), .. }) => Some(String::from(n)),
                            // apparently used in libraries?
                            Some(Symbol::Prebound { name: Some(n), .. }) => Some(String::from(n)),
                            // apparently used within libstdc++ for linking to
                            // itself, e.g. to "__Znwm". might be a PIC thing
                            Some(Symbol::Defined { name: Some(n), .. }) => Some(String::from(n)),
                            None => None,
                            _ => panic!("Unexpected symbol kind {sym:?}"),
                        })
                    }

                    for entry in extrels.chunks(8) {
                        let reloc = Reloc::parse(is_bigend, entry.try_into().unwrap());
                        let Reloc::External {
                            addr,
                            sym_idx,
                            is_pc_relative: false,
                            size: 4,
                            type_: 0, // generic
                        } = reloc
                        else {
                            panic!("Unhandled extrel: {reloc:?}")
                        };
                        let base = if split_segs {
                            first_read_write_segment_base
                        } else {
                            first_segment_base
                        };
                        let addr = base
                            .and_then(|base| base.checked_add(addr))
                            .filter(|&addr| in_segments(&loaded_segments, addr))
                            .ok_or(OUTSIDE_SEGMENTS)?;

                        let mut cursor = cursor.clone();
                        let sym =
                            get_sym_by_idx(sym_idx, sym_tab_info, is_bigend, is_64bit, &mut cursor);
                        assert_eq!(slide, 0); // TODO
                        match sym {
                            Some(Symbol::Undefined { name: Some(n), .. }) => {
                                external_relocations.push((addr, String::from(n)));
                            }
                            Some(Symbol::Defined { entry, desc, .. }) => {
                                // Apparently these are used for internal
                                // (intra-binary) relocations, despite being
                                // in the external section?
                                //
                                // Resolve them immediately, there is no value
                                // in passing these on to Dyld.
                                let addr = Ptr::from_bits(addr);
                                let addend: u32 = into_mem.read(addr);
                                let entry = entry as u32;
                                let entry = if desc & N_ARM_THUMB_DEF != 0 {
                                    entry | GuestFunction::THUMB_BIT
                                } else {
                                    entry
                                };
                                into_mem.write(addr, entry.wrapping_add(addend));
                            }
                            Some(Symbol::Prebound { name: Some(n), .. }) => {
                                let ptr_ptr = Ptr::<u32, true>::from_bits(addr);
                                into_mem.write(ptr_ptr, 0); // Clear prebinding.
                                external_relocations.push((addr, String::from(n)));
                            }
                            _ => panic!("Unexpected symbol kind {sym:?}"),
                        };
                    }
                }
                LoadCommand::EncryptionInfo { id, .. } if id != 0 => {
                    return Err("The executable is encrypted. touchHLE can't run encrypted apps!");
                }
                LoadCommand::LoadDyLib(DyLib { name, .. }) => {
                    dynamic_libraries.push(String::from(&*name));
                }
                // Old-style entry point PC command
                LoadCommand::UnixThread { state, .. } => {
                    let ThreadState::Arm {
                        __r: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        __sp: 0,
                        __lr: 0,
                        __pc: pc,
                        __cpsr: 0,
                    } = state
                    else {
                        panic!("Unexpected initial thread state in {name:?}: {state:?}");
                    };
                    if entry_point_pc.is_some() {
                        return Err("Mach-O file has more than one entry point");
                    }
                    entry_point_pc = Some(pc);
                }
                // New-style entry point PC command
                LoadCommand::EntryPoint {
                    entryoff,
                    stacksize,
                } => {
                    if stacksize != 0 {
                        log!("TODO: stack size of {:#x} bytes requested", stacksize);
                    }
                    // There should only be a single entry point.
                    // (Presumably an executable won't use both commands?)
                    if entry_point_pc.is_some() {
                        return Err("Mach-O file has more than one entry point");
                    }
                    const BAD_ENTRY: &str = "Mach-O entry point is outside the __TEXT segment";
                    let entryoff: u32 = entryoff.try_into().map_err(|_| BAD_ENTRY)?;
                    let text_offset = entryoff
                        .checked_sub(text_segment_fileoff.ok_or(BAD_ENTRY)?)
                        .filter(|offset| text_segment_size.is_some_and(|size| *offset < size))
                        .ok_or(BAD_ENTRY)?;
                    entry_point_pc = Some(
                        text_segment_base
                            .and_then(|base| base.checked_add(text_offset))
                            .ok_or(BAD_ENTRY)?,
                    );
                }
                // Used in iOS 3.1+ apps. Also contains info about
                // weak and lazy binds, but we already handle those.
                LoadCommand::DyldInfo {
                    rebase_off,
                    rebase_size,
                    bind_off,
                    bind_size,
                    ..
                } => {
                    let rebase_opcodes = Rebase::parse(
                        file_range(bytes, rebase_off, rebase_size, 1)?,
                        size_of::<GuestUSize>(),
                    );
                    let bind_bytes = file_range(bytes, bind_off, bind_size, 1)?;
                    // A segment index and offset from the opcodes, as a slid
                    // address that must lie in a loaded segment.
                    let target = |segment_index: usize, offset: u64| {
                        let vmaddr = *segment_offsets.get(segment_index)?;
                        let addr = u64::from(vmaddr)
                            .checked_add(offset)?
                            .checked_add(u64::from(slide))?;
                        u32::try_from(addr)
                            .ok()
                            .filter(|&addr| in_segments(&loaded_segments, addr))
                    };

                    for symb in rebase_opcodes {
                        match symb.symbol_type {
                            BindSymbolType::Pointer => {
                                let addr = target(symb.segment_index, symb.symbol_offset as u64)
                                    .ok_or(OUTSIDE_SEGMENTS)?;
                                let original_location = Ptr::from_bits(addr);
                                let old: u32 = into_mem.read(original_location);
                                log_dbg!(
                                    "Pointer rebase at {:#x} from {:#x} to {:#x}",
                                    addr,
                                    old,
                                    old.wrapping_add(slide)
                                );
                                into_mem.write(original_location, old.wrapping_add(slide));
                            }
                            _ => unimplemented!(
                                "Unhandled DyldInfo rebase symbol type: {:?}",
                                symb.symbol_type
                            ),
                        }
                    }

                    let bind_opcodes = Bind::parse(bind_bytes, size_of::<GuestUSize>());
                    for symb in bind_opcodes {
                        match symb.symbol_type {
                            BindSymbolType::Pointer => {
                                let addr = target(symb.segment_index, symb.symbol_offset as u64)
                                    .ok_or(OUTSIDE_SEGMENTS)?;
                                log_dbg!("Pointer bind: {:#x} -> {}", addr, symb.name);
                                external_relocations.push((addr, symb.name));
                            }
                            _ => unimplemented!(
                                "Unhandled DyldInfo bind symbol type: {:?}",
                                symb.symbol_type
                            ),
                        }
                    }
                }
                _ => (),
            }
        }

        let sections = all_sections
            .iter()
            .map(|section| {
                let section = &**section;

                const BAD_SECTION: &str = "Mach-O section extends beyond the 32-bit address space";
                let name = section.sectname.clone();
                let addr: u32 = u32::try_from(section.addr)
                    .ok()
                    .and_then(|addr| addr.checked_add(slide))
                    .ok_or(BAD_SECTION)?;
                let size: u32 = section.size.try_into().map_err(|_| BAD_SECTION)?;
                if addr.checked_add(size).is_none() {
                    return Err(BAD_SECTION);
                }
                let type_ = section.flags.sect_type();

                log_dbg!(
                    "Section: {:?} {:#x} ({:#x} bytes), type {}",
                    name,
                    addr,
                    size,
                    type_,
                );

                use SectionType as ST;
                let (type_, dyld_entry_size) = match type_ {
                    S_MOD_INIT_FUNC_POINTERS => (ST::ModInitFuncPointers, None),
                    // Symbol stub sections have a variable size depending on
                    // whether PIC is in use.
                    S_SYMBOL_STUBS => (ST::SymbolStubs, Some(section.reserved2)),
                    // 4 bytes per pointer
                    S_LAZY_SYMBOL_POINTERS => (ST::LazySymbolPointers, Some(4)),
                    S_NON_LAZY_SYMBOL_POINTERS => (ST::NonLazySymbolPointers, Some(4)),
                    _ => (ST::Normal, None),
                };
                let dyld_indirect_symbol_info = dyld_entry_size
                    .map(|entry_size| {
                        const BAD_INDIRECT: &str =
                            "Mach-O indirect symbol section does not match the symbol table";
                        if entry_size == 0 || !size.is_multiple_of(entry_size) {
                            return Err(BAD_INDIRECT);
                        }
                        let indirect_start = section.reserved1 as usize;
                        let indirect_count = (size / entry_size) as usize;
                        let indirects = indirect_start
                            .checked_add(indirect_count)
                            .and_then(|end| indirect_undef_symbols.get_mut(indirect_start..end))
                            .ok_or(BAD_INDIRECT)?;
                        let syms = indirects.iter_mut().map(|sym| sym.take()).collect();
                        Ok(DyldIndirectSymbolInfo {
                            entry_size,
                            indirect_undef_symbols: syms,
                        })
                    })
                    .transpose()?;

                Ok(Section {
                    name,
                    addr,
                    size,
                    type_,
                    dyld_indirect_symbol_info,
                })
            })
            .collect::<Result<Vec<_>, &'static str>>()?;

        Ok(MachO {
            name,
            dynamic_libraries,
            sections,
            exported_symbols,
            external_relocations,
            entry_point_pc,
            last_segment_end,
        })
    }

    /// Load the all the sections from a Mach-O binary (from `path`) into the
    /// guest memory (`into_mem`), and return a struct containing metadata
    /// (e.g. symbols).
    pub fn load_from_file<P: AsRef<GuestPath>>(
        path: P,
        fs: &Fs,
        into_mem: &mut Mem,
        slide_to_address: u32,
    ) -> Result<MachO, &'static str> {
        let name = path.as_ref().file_name().unwrap().to_string();
        Self::load_from_bytes(
            &fs.read(path.as_ref())
                .map_err(|_| "Could not read executable file")?,
            into_mem,
            name,
            slide_to_address,
        )
    }

    /// Get a section by its name (`&str`) or type ([SectionType]).
    pub fn get_section<P: SectionPredicate>(&self, by: P) -> Option<&Section> {
        self.sections.iter().find(|section| by.test(section))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn macho_with_segment(fileoff: u32, filesize: u32, len: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; len.max(28 + 56)];
        let put = |bytes: &mut [u8], at: usize, value: u32| {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(&mut bytes, 0, 0xfeedface); // MH_MAGIC
        put(&mut bytes, 4, mach_object::CPU_TYPE_ARM as u32);
        put(&mut bytes, 8, mach_object::CPU_SUBTYPE_ARM_V6 as u32);
        put(&mut bytes, 12, mach_object::MH_EXECUTE);
        put(&mut bytes, 16, 1); // one load command
        put(&mut bytes, 20, 56); // sizeofcmds
        put(&mut bytes, 28, mach_object::LC_SEGMENT);
        put(&mut bytes, 32, 56);
        bytes[36..42].copy_from_slice(b"__TEXT");
        put(&mut bytes, 52, 0x1000); // vmaddr
        put(&mut bytes, 56, filesize.max(1)); // vmsize
        put(&mut bytes, 60, fileoff);
        put(&mut bytes, 64, filesize);
        put(&mut bytes, 68, 5); // maxprot
        put(&mut bytes, 72, 5); // initprot
        bytes
    }

    /// A Mach-O file with one `LC_SEGMENT` per entry: name, vmaddr, vmsize,
    /// fileoff and filesize.
    fn macho_with_segments(segments: &[(&str, u32, u32, u32, u32)], len: usize) -> Vec<u8> {
        let commands = 56 * segments.len();
        let mut bytes = vec![0u8; len.max(28 + commands)];
        let put = |bytes: &mut [u8], at: usize, value: u32| {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(&mut bytes, 0, 0xfeedface); // MH_MAGIC
        put(&mut bytes, 4, mach_object::CPU_TYPE_ARM as u32);
        put(&mut bytes, 8, mach_object::CPU_SUBTYPE_ARM_V6 as u32);
        put(&mut bytes, 12, mach_object::MH_EXECUTE);
        put(&mut bytes, 16, segments.len() as u32);
        put(&mut bytes, 20, commands as u32);
        for (i, &(name, vmaddr, vmsize, fileoff, filesize)) in segments.iter().enumerate() {
            let at = 28 + 56 * i;
            put(&mut bytes, at, mach_object::LC_SEGMENT);
            put(&mut bytes, at + 4, 56);
            bytes[at + 8..at + 8 + name.len()].copy_from_slice(name.as_bytes());
            put(&mut bytes, at + 24, vmaddr);
            put(&mut bytes, at + 28, vmsize);
            put(&mut bytes, at + 32, fileoff);
            put(&mut bytes, at + 36, filesize);
            put(&mut bytes, at + 40, 3); // maxprot
            put(&mut bytes, at + 44, 3); // initprot
        }
        bytes
    }

    fn load(bytes: &[u8]) -> Result<MachO, &'static str> {
        MachO::load_from_bytes(bytes, &mut Mem::new(), "test".into(), 0)
    }

    #[test]
    fn overlapping_segments_are_an_error_not_a_panic() {
        // Used to panic when reserving the second segment's pages. The
        // overlap is a single byte that only page rounding of the second
        // segment's start reveals.
        let bytes = macho_with_segments(
            &[
                ("__TEXT", 0x4000, 0x1001, 0, 0),
                ("__DATA", 0x5800, 0x100, 0, 0),
            ],
            0,
        );
        assert!(matches!(
            load(&bytes),
            Err("Mach-O segment overlaps memory already in use")
        ));
        let bytes = macho_with_segments(
            &[
                ("__TEXT", 0x4000, 0x1000, 0, 0),
                ("__DATA", 0x5000, 0x100, 0, 0),
            ],
            0,
        );
        assert!(load(&bytes).is_ok());
    }

    #[test]
    fn segment_wrapping_the_address_space_is_an_error_not_a_panic() {
        let bytes = macho_with_segments(&[("__DATA", 0xffff_f000, 0x2000, 0, 0)], 0);
        assert!(matches!(
            load(&bytes),
            Err("Mach-O segment extends beyond the 32-bit address space")
        ));
    }

    #[test]
    fn duplicate_text_and_bad_pagezero_are_errors_not_panics() {
        let bytes = macho_with_segments(
            &[
                ("__TEXT", 0x4000, 0x1000, 0, 0),
                ("__TEXT", 0x8000, 0x1000, 0, 0),
            ],
            0,
        );
        assert!(matches!(
            load(&bytes),
            Err("Mach-O file has more than one __TEXT segment")
        ));
        for segments in [
            &[("__PAGEZERO", 0x1000, 0x1000, 0, 0)][..],
            &[("__PAGEZERO", 0, 0x1234, 0, 0)],
            &[
                ("__PAGEZERO", 0, 0x1000, 0, 0),
                ("__PAGEZERO", 0, 0x1000, 0, 0),
            ],
            // Used to panic reserving a null page that __TEXT already holds.
            &[("__TEXT", 0, 0x1000, 0, 0), ("__PAGEZERO", 0, 0x1000, 0, 0)],
        ] {
            let bytes = macho_with_segments(segments, 0);
            assert!(matches!(
                load(&bytes),
                Err("Malformed Mach-O __PAGEZERO segment")
            ));
        }
        let bytes = macho_with_segments(
            &[
                ("__PAGEZERO", 0, 0x4000, 0, 0),
                ("__DATA", 0x3000, 0x1000, 0, 0),
            ],
            0,
        );
        assert!(matches!(
            load(&bytes),
            Err("Mach-O segment overlaps the null page")
        ));

        let bytes = macho_with_segments(&[("__PAGEZERO", 0, 0xffff_f000, 0, 0)], 0);
        assert!(matches!(
            load(&bytes),
            Err("Mach-O __PAGEZERO segment does not fit in memory")
        ));
    }

    #[test]
    fn file_range_stays_inside_the_file() {
        let bytes = [0u8; 64];
        assert_eq!(file_range(&bytes, 16, 4, 12).unwrap().len(), 48);
        assert_eq!(file_range(&bytes, 64, 0, 8).unwrap().len(), 0);
        assert!(file_range(&bytes, 16, 5, 12).is_err());
        assert!(file_range(&bytes, 65, 0, 1).is_err());
        assert!(file_range(&bytes, u32::MAX, u32::MAX, u32::MAX).is_err());
    }

    /// Property: whatever the segment fields say, loading never panics, and
    /// a successful load maps segments that are disjoint, inside the address
    /// space, and copied from inside the file.
    #[test]
    fn arbitrary_segment_fields_load_or_fail_cleanly() {
        let mut state = 0x853c_49e6_748f_ea9bu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let r = (state >> 32) as u32;
            match r % 8 {
                0 => 0,
                1 => u32::MAX - (r >> 28),
                2 => 0x1000 * (r >> 24),
                3 => r >> 20,
                _ => 0x4000 + (r >> 16),
            }
        };
        let names = ["__TEXT", "__DATA", "__PAGEZERO", "__LINKEDIT"];
        let mut loaded = 0;
        for case in 0..20_000u32 {
            let segments: Vec<_> = (0..2 + case % 3)
                .map(|i| {
                    let name = names[((case >> (2 * i)) % 4) as usize];
                    (name, next(), next(), next() % 0x400, next() % 0x400)
                })
                .collect();
            let bytes = macho_with_segments(&segments, 0x300);
            let Ok(macho) = load(&bytes) else {
                continue;
            };
            loaded += 1;
            let mut ranges: Vec<(u64, u64)> = segments
                .iter()
                .filter(|s| s.0 == "__TEXT" || s.0 == "__DATA")
                .map(|&(_, addr, size, offset, file_size)| {
                    assert!(
                        file_size == 0
                            || u64::from(offset) + u64::from(file_size) <= bytes.len() as u64
                    );
                    assert!(file_size <= size);
                    (u64::from(addr), u64::from(addr) + u64::from(size))
                })
                .filter(|r| r.0 != r.1)
                .collect();
            ranges.sort();
            for pair in ranges.windows(2) {
                assert!(pair[0].1 <= pair[1].0, "{segments:x?}");
            }
            assert!(ranges.iter().all(|r| r.1 <= 1 << 32));
            drop(macho);
        }
        assert!(loaded > 1000, "only {loaded} loads succeeded");
    }

    #[test]
    fn segment_extending_past_file_end_is_an_error_not_a_panic() {
        let bytes = macho_with_segment(100, 200, 150);
        let mut mem = Mem::new();
        assert!(matches!(
            MachO::load_from_bytes(&bytes, &mut mem, "test".into(), 0),
            Err("Mach-O segment extends beyond the end of the file")
        ));
    }

    #[test]
    fn segment_file_size_larger_than_vm_size_is_an_error_not_a_panic() {
        let bytes = macho_with_segment(100, 200, 300);
        let mut bytes = bytes;
        bytes[56..60].copy_from_slice(&100u32.to_le_bytes());
        let mut mem = Mem::new();
        assert!(matches!(
            MachO::load_from_bytes(&bytes, &mut mem, "test".into(), 0),
            Err("Mach-O segment file size exceeds its memory size")
        ));
    }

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
    fn segment_ranges_are_checked_for_arbitrary_extents() {
        let mut rng = Rng(0x0dd5_eed5_1167_0001);
        for case in 0..400 {
            let len = 84 + rng.below(320) as usize;
            let fileoff = rng.below(if case % 8 == 0 { u32::MAX } else { 420 });
            let filesize = rng.below(420);
            let vmsize = 1 + rng.below(420);
            let mut bytes = macho_with_segment(fileoff, filesize, len);
            bytes[56..60].copy_from_slice(&vmsize.to_le_bytes());
            let result = MachO::load_from_bytes(&bytes, &mut Mem::new(), "test".into(), 0);
            let end = u64::from(fileoff) + u64::from(filesize);
            let want = if filesize == 0 {
                None
            } else if filesize > vmsize {
                Some("Mach-O segment file size exceeds its memory size")
            } else if end > len as u64 {
                Some("Mach-O segment extends beyond the end of the file")
            } else {
                None
            };
            match (want, result) {
                (Some(want), Err(got)) => assert_eq!(got, want, "case {case}"),
                (Some(want), Ok(_)) => panic!("case {case}: loaded, expected {want:?}"),
                (None, Err(got)) => assert!(
                    !got.starts_with("Mach-O segment"),
                    "case {case}: in-range segment rejected with {got:?}"
                ),
                (None, Ok(_)) => (),
            }
        }
    }

    fn fat_with_slice(inner: &[u8], offset: u32, size: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; offset as usize];
        for (at, value) in [
            (0, 0xcafebabe), // FAT_MAGIC, big-endian like the rest of the header
            (4, 1),
            (8, mach_object::CPU_TYPE_ARM as u32),
            (12, mach_object::CPU_SUBTYPE_ARM_V6 as u32),
            (16, offset),
            (20, size),
            (24, 2),
        ] {
            bytes[at..at + 4].copy_from_slice(&u32::to_be_bytes(value));
        }
        bytes.extend_from_slice(inner);
        bytes
    }

    #[test]
    fn fat_slices_past_the_file_end_are_skipped() {
        let inner = macho_with_segment(84, 16, 100);
        let offset = 64;
        let mut rng = Rng(0x0dd5_eed5_1167_0002);
        for case in 0..200 {
            let size = match case % 4 {
                0 => inner.len() as u32 + 1 + rng.below(4096),
                1 => u32::MAX - rng.below(64),
                _ => rng.below(inner.len() as u32 + 1),
            };
            let bytes = fat_with_slice(&inner, offset, size);
            let result = MachO::load_from_bytes(&bytes, &mut Mem::new(), "test".into(), 0);
            if offset as u64 + size as u64 > bytes.len() as u64 {
                assert!(
                    matches!(
                        result,
                        Err("No supported architecture in the fat binary"
                            | "Could not parse Mach-O file")
                    ),
                    "case {case}: size {size:#x}"
                );
            }
        }
    }
}
