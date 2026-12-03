/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Host playback for the firmware's System Sound server.

use super::mach::{le, reply, MIG_BAD_ID};
use super::Kernel;
use crate::audio::openal as al;
use crate::audio::openal::al_types::*;
use crate::audio::openal::{OpenALContext, OpenALManager};
use crate::audio::{AudioFile, AudioFormat};
use std::collections::HashMap;

const PLAY: u32 = 24000;
const SET_ACTION_DATA: u32 = 24002;
const SET_ACTIVE: u32 = 24007;
const PLAY_ASYNC: u32 = 24010;
const SET_ACTION_DATA_ASYNC: u32 = 24011;
const DISPOSE_ASYNC: u32 = 24012;

fn body_offset(msg: &[u8]) -> Option<usize> {
    if msg.len() < 24 {
        return None;
    }
    let complex = le(msg, 0) & 0x80000000 != 0;
    let descriptors = if complex {
        if msg.len() < 28 {
            return None;
        }
        4 + 12 * le(msg, 24) as usize
    } else {
        0
    };
    Some(24 + descriptors)
}

fn arg(msg: &[u8], i: usize) -> Option<usize> {
    body_offset(msg).map(|offset| offset + 8 + 4 * i)
}

fn parse_action_data(msg: &[u8]) -> Option<(String, u32)> {
    let data_len = arg(msg, 0)?;
    let data = arg(msg, 1)?;
    if msg.len() < data + 4 {
        return None;
    }
    let len = le(msg, data_len) as usize;
    if len == 0 || len > 1024 || msg.len() < data + len {
        return None;
    }
    let aligned = (len + 3) & !3;
    if msg.len() < data + aligned + 8 {
        return None;
    }
    let bytes = &msg[data..data + len];
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let path = std::str::from_utf8(&bytes[..end]).ok()?.to_string();
    // The first trailing word is client state. The second is the sound ID,
    // also passed in play requests.
    let sound_id = le(msg, data + aligned + 4);
    Some((path, sound_id))
}

fn parse_scalar(msg: &[u8], index: usize) -> Option<u32> {
    let pos = arg(msg, index)?;
    (msg.len() >= pos + 4).then(|| le(msg, pos))
}

struct LoadedSound {
    source: ALuint,
    buffer: ALuint,
}

/// Process IDs are part of the key because each guest process has its own
/// AudioToolbox system-sound ID namespace.
type SoundKey = (u32, u32);

#[derive(Default)]
pub struct SystemAudio {
    /// System sound IDs and their action-data paths, registered by the guest.
    sounds: HashMap<SoundKey, String>,
    loaded: HashMap<SoundKey, LoadedSound>,
    manager: Option<OpenALManager>,
    context: Option<OpenALContext>,
    broken: bool,
    silent: bool,
}

impl SystemAudio {
    #[cfg(target_os = "emscripten")]
    pub fn with_sounds(sounds: HashMap<SoundKey, String>, silent: bool) -> Self {
        Self {
            sounds,
            silent,
            ..Default::default()
        }
    }

    #[cfg(target_os = "emscripten")]
    pub fn sounds(&self) -> &HashMap<SoundKey, String> {
        &self.sounds
    }

    #[cfg(target_os = "emscripten")]
    pub fn silent(&self) -> bool {
        self.silent
    }

    pub fn set_silent(&mut self, silent: bool) {
        self.silent = silent;
    }

    fn play(&mut self, key: SoundKey, bytes: Vec<u8>) {
        if self.silent {
            log!("xnu: system sound {key:?} muted by the silent switch");
            return;
        }
        if self.manager.is_none() && !self.broken {
            match OpenALManager::new().and_then(|mut manager| {
                let context = OpenALContext::new(&mut manager)?;
                Ok((manager, context))
            }) {
                Ok((manager, context)) => {
                    self.manager = Some(manager);
                    self.context = Some(context);
                }
                Err(e) => {
                    log!("xnu: system sound playback unavailable: {e}");
                    self.broken = true;
                }
            }
        }
        let (Some(manager), Some(context)) = (self.manager.as_mut(), self.context.as_mut()) else {
            return;
        };
        if let std::collections::hash_map::Entry::Vacant(entry) = self.loaded.entry(key) {
            let Ok(mut audio) = AudioFile::read_from_vec(bytes) else {
                log!("xnu: can't decode system sound {key:?}");
                return;
            };
            let desc = audio.audio_description();
            let format = match (desc.channels_per_frame, desc.bits_per_channel, &desc.format) {
                (1, 8, &AudioFormat::LinearPcm { .. }) => al::AL_FORMAT_MONO8,
                (1, 16, &AudioFormat::LinearPcm { .. }) => al::AL_FORMAT_MONO16,
                (2, 8, &AudioFormat::LinearPcm { .. }) => al::AL_FORMAT_STEREO8,
                (2, 16, &AudioFormat::LinearPcm { .. }) => al::AL_FORMAT_STEREO16,
                _ => {
                    log!("xnu: unsupported system sound format for {key:?}: {desc:?}");
                    return;
                }
            };
            let mut data = vec![0; audio.byte_count().try_into().unwrap()];
            let Ok(size) = audio.read_bytes(0, &mut data) else {
                log!("xnu: can't read system sound {key:?}");
                return;
            };
            data.truncate(size);
            let al_context = context.make_current(manager);
            let (mut source, mut buffer) = (0, 0);
            unsafe {
                al_context.GenSources(1, &mut source);
                al_context.GenBuffers(1, &mut buffer);
                al_context.BufferData(
                    buffer,
                    format,
                    data.as_ptr() as *const ALvoid,
                    data.len().try_into().unwrap(),
                    desc.sample_rate as ALsizei,
                );
                al_context.Sourcei(source, al::AL_BUFFER, buffer as ALint);
                if al_context.GetError() != 0 {
                    log!("xnu: OpenAL rejected system sound {key:?}");
                    al_context.DeleteSources(1, &source);
                    al_context.DeleteBuffers(1, &buffer);
                    return;
                }
            }
            entry.insert(LoadedSound { source, buffer });
        }
        let sound = &self.loaded[&key];
        let al_context = context.make_current(manager);
        unsafe {
            al_context.SourceRewind(sound.source);
            al_context.SourcePlay(sound.source);
        }
        log!("xnu: playing system sound {key:?}");
    }

    pub fn retire_process(&mut self, pid: u32) {
        let keys: Vec<_> = self
            .sounds
            .keys()
            .copied()
            .filter(|&(sound_pid, _)| sound_pid == pid)
            .collect();
        for key in keys {
            self.unload(key);
        }
    }

    fn unload(&mut self, key: SoundKey) {
        self.sounds.remove(&key);
        let Some(sound) = self.loaded.remove(&key) else {
            return;
        };
        let (Some(manager), Some(context)) = (self.manager.as_mut(), self.context.as_mut()) else {
            return;
        };
        let al_context = context.make_current(manager);
        unsafe {
            al_context.DeleteSources(1, &sound.source);
            al_context.DeleteBuffers(1, &sound.buffer);
        }
    }
}

impl Kernel {
    /// Handles AudioToolbox's SystemSound MIG messages. The firmware registers
    /// each sound's path as action data, then later plays it by sound ID.
    pub(super) fn system_sound_msg(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        if msg.len() < 24 {
            return None;
        }
        let id = le(msg, 20);
        let one_way = le(msg, 12) == 0;
        match id {
            SET_ACTIVE => {
                if one_way {
                    None
                } else {
                    Some(reply(msg, &[0], &[]))
                }
            }
            SET_ACTION_DATA | SET_ACTION_DATA_ASYNC => {
                self.register_system_sound(msg);
                if one_way {
                    None
                } else {
                    Some(reply(msg, &[0], &[]))
                }
            }
            DISPOSE_ASYNC => {
                self.dispose_system_sound(msg);
                if one_way {
                    None
                } else {
                    Some(reply(msg, &[0], &[]))
                }
            }
            PLAY | PLAY_ASYNC => {
                self.play_system_sound(msg);
                if one_way {
                    None
                } else {
                    Some(reply(msg, &[0], &[]))
                }
            }
            _ => Some(reply(msg, &[MIG_BAD_ID], &[])),
        }
    }

    fn register_system_sound(&mut self, msg: &[u8]) {
        let Some((path, sound_id)) = parse_action_data(msg) else {
            return;
        };
        let key = (self.pid, sound_id);
        if self.audio.sounds.get(&key).is_some_and(|old| *old != path) {
            self.audio.unload(key);
        }
        self.audio.sounds.insert(key, path.clone());
        log!("xnu: registered system sound {sound_id}: {path}");
    }

    fn dispose_system_sound(&mut self, msg: &[u8]) {
        let Some(sound_id) = parse_scalar(msg, 0) else {
            return;
        };
        self.audio.unload((self.pid, sound_id));
    }

    fn play_system_sound(&mut self, msg: &[u8]) {
        let Some(sound_id) = parse_scalar(msg, 2) else {
            return;
        };
        let key = (self.pid, sound_id);
        let Some(path) = self.audio.sounds.get(&key).cloned() else {
            log!("xnu: unknown system sound {sound_id}");
            return;
        };
        let resolved = self.vfs.resolve(&self.fw, &path, true);
        let bytes = match resolved {
            Some(super::vfs::Resolved::Host(path)) => match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(e) => {
                    log!("xnu: can't read {}: {e}", path.display());
                    return;
                }
            },
            Some(super::vfs::Resolved::Firmware(node)) => match self.fw.volume.read_all(node) {
                Ok(bytes) => bytes,
                Err(e) => {
                    log!("xnu: can't read {path}: {e}");
                    return;
                }
            },
            None => {
                log!("xnu: system sound file {path} does not exist");
                return;
            }
        };
        self.audio.play(key, bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn parse_observed_unlock_registration() {
        let msg = unhex(concat!(
            "1300008018d6df2f030600000000000000000000cb5d000002000000",
            "03f70100d8d5df2fd8f7130000a0fa03444501000001c401000000",
            "00010000002a0000002f53797374656d2f4c6962726172792f417564696f",
            "2f5549536f756e64732f756e6c6f636b2e636166000000444501004d040000"
        ));
        assert_eq!(msg.len(), 116);
        assert_eq!(
            parse_action_data(&msg),
            Some((
                "/System/Library/Audio/UISounds/unlock.caf".to_string(),
                1101
            ))
        );
    }

    #[test]
    fn parse_observed_unlock_play() {
        let msg = unhex(concat!(
            "1300008000000001030600000000000000000000ca5d000002000000",
            "03f7010000000000000013000000000000000000000013000000000001000000",
            "605ff32e000000004d040000000000000000000000000000"
        ));
        assert_eq!(msg.len(), 84);
        assert_eq!(parse_scalar(&msg, 2), Some(1101));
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

    const UNLOCK_REGISTRATION: &str = concat!(
        "1300008018d6df2f030600000000000000000000cb5d000002000000",
        "03f70100d8d5df2fd8f7130000a0fa03444501000001c401000000",
        "00010000002a0000002f53797374656d2f4c6962726172792f417564696f",
        "2f5549536f756e64732f756e6c6f636b2e636166000000444501004d040000"
    );

    #[test]
    fn truncated_registrations_parse_to_nothing() {
        let msg = unhex(UNLOCK_REGISTRATION);
        for len in 0..msg.len() {
            assert_eq!(parse_action_data(&msg[..len]), None, "length {len}");
        }
    }

    #[test]
    fn scalar_parsing_needs_the_whole_word() {
        let msg = unhex(concat!(
            "1300008000000001030600000000000000000000ca5d000002000000",
            "03f7010000000000000013000000000000000000000013000000000001000000",
            "605ff32e000000004d040000000000000000000000000000"
        ));
        let pos = arg(&msg, 2).unwrap();
        for len in 0..=msg.len() {
            let want = (len >= pos + 4).then_some(1101);
            assert_eq!(parse_scalar(&msg[..len], 2), want, "length {len}");
        }
    }

    #[test]
    fn parsers_never_panic_on_arbitrary_messages() {
        let mut rng = Rng(0x5157_e450_0d00_0001);
        let observed = unhex(UNLOCK_REGISTRATION);
        for case in 0..50_000 {
            let mut msg: Vec<u8> = if case % 2 == 0 {
                observed.clone()
            } else {
                (0..rng.below(160)).map(|_| rng.next() as u8).collect()
            };
            for _ in 0..rng.below(4) {
                if msg.is_empty() {
                    break;
                }
                let at = rng.below(msg.len() as u32) as usize;
                msg[at] = rng.next() as u8;
            }
            if rng.below(3) == 0 && msg.len() >= 28 {
                // Descriptor counts that point the body past the end.
                let count = [1, 7, 0x1000_0000, u32::MAX][rng.below(4) as usize];
                msg[0] |= 0x80;
                msg[3] |= 0x80;
                msg[24..28].copy_from_slice(&count.to_le_bytes());
            }
            msg.truncate(rng.below(msg.len() as u32 + 1) as usize);
            if let Some((path, _)) = parse_action_data(&msg) {
                assert!(path.len() <= 1024 && !path.contains('\0'), "case {case}");
            }
            for index in 0..4 {
                let _ = parse_scalar(&msg, index);
            }
        }
    }
}
