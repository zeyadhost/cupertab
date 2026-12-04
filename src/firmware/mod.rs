/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Reading the iPhone OS root filesystem out of a user-provided IPSW.
//!
//! An IPSW is a zip archive. Its `Restore.plist` names the root filesystem
//! image, which is an `encrcdsa`-encrypted UDIF disk image containing an
//! HFSX volume. Nothing from the firmware, and no decryption key, is bundled
//! with touchHLE: the user supplies the IPSW and its root filesystem key, and
//! the root filesystem is extracted from it into the user data directory on
//! first use.

mod crypt;
pub mod hfs;
mod udif;

use std::cell::RefCell;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[cfg(target_os = "emscripten")]
pub const WEB_ROOTFS_CACHE: &str = "/touchHLE-web-rootfs-v1";

pub fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes(b[..2].try_into().unwrap())
}
pub fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}
pub fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().unwrap())
}

/// Random-access reads, implemented by each layer of the image stack.
pub trait ReadAt {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize>;

    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        if self.read_at(buf, offset)? == buf.len() {
            Ok(())
        } else {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }
}

impl<T: ReadAt + ?Sized> ReadAt for Box<T> {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        (**self).read_at(buf, offset)
    }
}

pub struct FileReadAt(RefCell<std::fs::File>);

impl ReadAt for FileReadAt {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        let mut file = self.0.borrow_mut();
        file.seek(SeekFrom::Start(offset))?;
        let mut done = 0;
        while done < buf.len() {
            match file.read(&mut buf[done..])? {
                0 => break,
                n => done += n,
            }
        }
        Ok(done)
    }
}

/// Cache-storage-backed root filesystem bytes on the web. Large Cache API
/// blobs are file-backed in the browser, so reading slices through blob URLs
/// avoids keeping the whole compressed image in renderer memory.
#[cfg(target_os = "emscripten")]
struct WebBlobReadAt {
    len: u64,
    /// Synchronous blob reads have high per-request cost, while firmware
    /// access is mostly local. Keep a small readahead window; unlike the
    /// whole-image MEMFS copy, this costs at most one megabyte.
    cache: RefCell<Option<(u64, Vec<u8>)>>,
}

#[cfg(target_os = "emscripten")]
impl WebBlobReadAt {
    const WINDOW: u64 = 1 << 20;

    fn read_blob(start: u64, buf: &mut [u8]) -> io::Result<usize> {
        extern "C" {
            fn touchhle_rootfs_blob_read(offset: u32, len: u32, dest: *mut u8) -> i32;
        }
        if buf.len() > u32::MAX as usize || start > u32::MAX as u64 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let result =
            unsafe { touchhle_rootfs_blob_read(start as u32, buf.len() as u32, buf.as_mut_ptr()) };
        if result < 0 {
            Err(io::ErrorKind::NotFound.into())
        } else {
            Ok(result as usize)
        }
    }
}

#[cfg(target_os = "emscripten")]
impl ReadAt for WebBlobReadAt {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let len = buf.len().min((self.len - offset) as usize);
        let mut done = 0;
        while done < len {
            let pos = offset + done as u64;
            let mut cache = self.cache.borrow_mut();
            let hit = cache
                .as_ref()
                .is_some_and(|(start, data)| pos >= *start && pos < start + data.len() as u64);
            if !hit {
                let start = pos / Self::WINDOW * Self::WINDOW;
                let size = (self.len - start).min(Self::WINDOW) as usize;
                let mut data = vec![0; size];
                let n = Self::read_blob(start, &mut data)?;
                data.truncate(n);
                if data.is_empty() {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                *cache = Some((start, data));
            }
            let (start, data) = cache.as_ref().unwrap();
            if pos < *start || pos >= start + data.len() as u64 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let at = (pos - start) as usize;
            let n = (data.len() - at).min(len - done);
            buf[done..done + n].copy_from_slice(&data[at..at + n]);
            done += n;
        }
        Ok(len)
    }
}

fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Key must be an even number of hex digits".to_string());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

#[derive(Debug, Clone)]
pub struct IpswInfo {
    pub product_type: String,
    pub product_version: String,
    pub build: String,
    pub rootfs_name: String,
    /// The board (`n82ap`) and SoC (`s5l8900x`) from the first DeviceMap
    /// entry; empty if Restore.plist has none.
    pub board_config: String,
    pub platform: String,
}

pub fn read_ipsw_info(ipsw_path: &Path) -> Result<IpswInfo, String> {
    let file = std::fs::File::open(ipsw_path).map_err(|e| format!("{ipsw_path:?}: {e}"))?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| format!("Not an IPSW: {e}"))?;
    let mut restore = Vec::new();
    zip.by_name("Restore.plist")
        .map_err(|_| "IPSW has no Restore.plist".to_string())?
        .read_to_end(&mut restore)
        .map_err(|e| e.to_string())?;
    let plist = plist::Value::from_reader(io::Cursor::new(restore)).map_err(|e| e.to_string())?;
    let dict = plist.as_dictionary().ok_or("Bad Restore.plist")?;
    let get = |key: &str| {
        dict.get(key)
            .and_then(|v| v.as_string())
            .map(str::to_string)
            .ok_or(format!("Restore.plist has no {key}"))
    };
    let rootfs_name = dict
        .get("SystemRestoreImages")
        .and_then(|d| d.as_dictionary())
        .and_then(|d| d.get("User"))
        .and_then(|v| v.as_string())
        .ok_or("Restore.plist does not name a root filesystem")?
        .to_string();
    if rootfs_name.is_empty() || rootfs_name.contains(['/', '\\']) || rootfs_name.starts_with('.') {
        return Err(format!("Bad root filesystem name {rootfs_name:?}"));
    }
    let device = dict
        .get("DeviceMap")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_dictionary());
    let device_str = |key: &str| {
        device
            .and_then(|d| d.get(key))
            .and_then(|v| v.as_string())
            .unwrap_or("")
            .to_string()
    };
    Ok(IpswInfo {
        board_config: device_str("BoardConfig"),
        platform: device_str("Platform"),
        product_type: get("ProductType")?,
        product_version: get("ProductVersion")?,
        build: get("ProductBuildVersion")?,
        rootfs_name,
    })
}

enum RootfsImage {
    Path(PathBuf),
    #[cfg(target_os = "emscripten")]
    Blob(u64),
}

/// The iPhone OS root filesystem of an IPSW.
pub struct Firmware {
    pub info: IpswInfo,
    pub volume: hfs::Volume<Box<dyn ReadAt>>,
}

impl Firmware {
    /// Opens the root filesystem of an IPSW, extracting the image into
    /// `cache_dir` the first time. `key` is the root filesystem key, which
    /// encrypted images need.
    pub fn open(ipsw_path: &Path, cache_dir: &Path, key: Option<&str>) -> Result<Self, String> {
        let info = read_ipsw_info(ipsw_path)?;
        log!(
            "Firmware: {} iOS {} ({}), root filesystem {}",
            info.product_type,
            info.product_version,
            info.build,
            info.rootfs_name
        );
        let (image, extracted) = Self::extract_rootfs(ipsw_path, cache_dir, &info)?;
        if !extracted {
            log!("Using cached root filesystem image");
        }
        let (image, len): (Box<dyn ReadAt>, u64) = match image {
            RootfsImage::Path(path) => {
                let file = std::fs::File::open(&path).map_err(|e| e.to_string())?;
                let len = file.metadata().map_err(|e| e.to_string())?.len();
                (Box::new(FileReadAt(RefCell::new(file))), len)
            }
            #[cfg(target_os = "emscripten")]
            RootfsImage::Blob(len) => (
                Box::new(WebBlobReadAt {
                    len,
                    cache: RefCell::new(None),
                }),
                len,
            ),
        };

        let mut magic = [0u8; 8];
        image
            .read_exact_at(&mut magic, 0)
            .map_err(|e| e.to_string())?;
        let encrypted = &magic == b"encrcdsa";
        let (image, len): (Box<dyn ReadAt>, u64) = if encrypted {
            let key = key.ok_or(format!(
                "The root filesystem of {} {} is encrypted, and touchHLE ships no Apple \
                 decryption keys. Provide the root filesystem key for your own firmware \
                 (72 hex digits) with --rootfs-key=KEY, or in the key field of the web page.",
                info.product_type, info.build
            ))?;
            let image = crypt::EncryptedImage::new(image, &parse_hex(key)?)?;
            let len = image.len();
            (Box::new(image), len)
        } else {
            (image, len)
        };
        let udif = udif::UdifImage::new(image, len).map_err(|e| {
            if encrypted {
                format!(
                    "The root filesystem key does not fit {} {} ({e})",
                    info.product_type, info.build
                )
            } else {
                e
            }
        })?;
        let partition = udif
            .partitions
            .iter()
            .find(|p| p.name.contains("Apple_HFS"))
            .ok_or("Disk image has no HFS partition")?;
        let base = partition.first_sector * 512;
        let volume = hfs::Volume::new(Box::new(udif) as Box<dyn ReadAt>, base)?;
        #[cfg(target_os = "emscripten")]
        if cache_dir == Path::new(WEB_ROOTFS_CACHE) {
            extern "C" {
                fn emscripten_run_script(script: *const std::ffi::c_char);
            }
            let script = if extracted {
                c"globalThis.touchHLEFirmwareReady?.(true)"
            } else {
                c"globalThis.touchHLEFirmwareReady?.(false)"
            };
            unsafe { emscripten_run_script(script.as_ptr()) };
            crate::web_yield(true);
        }
        Ok(Firmware { info, volume })
    }

    fn extract_rootfs(
        ipsw_path: &Path,
        cache_dir: &Path,
        info: &IpswInfo,
    ) -> Result<(RootfsImage, bool), String> {
        let file = std::fs::File::open(ipsw_path).map_err(|e| e.to_string())?;
        let mut zip = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
        let mut entry = zip
            .by_name(&info.rootfs_name)
            .map_err(|_| format!("IPSW has no {}", info.rootfs_name))?;
        let out_path = cache_dir.join(format!(
            "{}_{}_{}",
            info.product_type, info.build, info.rootfs_name
        ));
        // The page only supplies this file when the IPSW's digest matches.
        #[cfg(target_os = "emscripten")]
        let out_path = if cache_dir == Path::new(WEB_ROOTFS_CACHE) {
            cache_dir.join("rootfs.dmg")
        } else {
            out_path
        };
        #[cfg(target_os = "emscripten")]
        if cache_dir == Path::new(WEB_ROOTFS_CACHE) {
            extern "C" {
                fn touchhle_rootfs_blob_size() -> u32;
            }
            let size = unsafe { touchhle_rootfs_blob_size() } as u64;
            if size == entry.size() {
                return Ok((RootfsImage::Blob(size), false));
            }
        }
        if std::fs::metadata(&out_path).is_ok_and(|m| m.len() == entry.size()) {
            return Ok((RootfsImage::Path(out_path), false));
        }
        log!("Extracting root filesystem image to {}", out_path.display());
        std::fs::create_dir_all(cache_dir).map_err(|e| e.to_string())?;
        let tmp_path = out_path.with_extension("part");
        let mut out = std::fs::File::create(&tmp_path).map_err(|e| e.to_string())?;
        #[cfg(not(target_os = "emscripten"))]
        io::copy(&mut entry, &mut out).map_err(|e| e.to_string())?;
        #[cfg(target_os = "emscripten")]
        {
            use std::io::Write;
            let mut buf = vec![0; 256 * 1024];
            loop {
                let n = entry.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                crate::web_yield(false);
            }
        }
        drop(out);
        std::fs::rename(&tmp_path, &out_path).map_err(|e| e.to_string())?;
        Ok((RootfsImage::Path(out_path), true))
    }
}

/// `--firmware-info`: prints what touchHLE can see of an IPSW.
pub fn print_info(ipsw_path: &Path, key: Option<&str>) -> Result<(), String> {
    let cache_dir = crate::paths::user_data_base_path().join(crate::paths::FIRMWARE_DIR);
    let fw = Firmware::open(ipsw_path, &cache_dir, key)?;
    echo!(
        "{} iOS {} ({})",
        fw.info.product_type,
        fw.info.product_version,
        fw.info.build
    );
    echo!("Root directory:");
    let mut root: Vec<_> = fw.volume.children(hfs::ROOT_FOLDER_ID).collect();
    root.sort_by(|a, b| a.name.cmp(&b.name));
    for node in root {
        let target = if node.is_symlink() {
            let target = fw.volume.read_all(node).map_err(|e| e.to_string())?;
            format!(" -> {}", String::from_utf8_lossy(&target))
        } else {
            String::new()
        };
        echo!(
            "  {:o} {}:{} {} {}{}",
            node.mode,
            node.uid,
            node.gid,
            node.mtime,
            fw.volume.path_of(node.id),
            target
        );
    }
    for path in [
        "/usr/lib/dyld",
        "/usr/lib/libSystem.B.dylib",
        "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv6",
        "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7",
        "/System/Library/CoreServices/SpringBoard.app/SpringBoard",
        "/sbin/launchd",
    ] {
        match fw.volume.lookup(path, true) {
            Some(node) => {
                let size = fw.volume.size(node);
                let mut magic = [0u8; 8];
                fw.volume
                    .read(node, &mut magic, 0)
                    .map_err(|e| e.to_string())?;
                echo!("{path}: {size} bytes, starts with {magic:02x?}");
            }
            None => echo!("{path}: not present"),
        }
    }
    Ok(())
}
