/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Host playback for the firmware's System Sound server.

use super::mach::{le, reply, KERN_INVALID_ARGUMENT, KERN_NO_SPACE, MIG_BAD_ID};
use super::{read_bytes, Kernel};
use crate::audio::openal as al;
use crate::audio::openal::al_types::*;
use crate::audio::openal::{OpenALContext, OpenALManager};
use crate::audio::{decode_ima4, AudioFile, AudioFormat};
use std::collections::{HashMap, VecDeque};
use symphonia::core::audio::{Channels, Position};
use symphonia::core::codecs::audio::well_known::CODEC_ID_MP3;
use symphonia::core::codecs::audio::{AudioCodecParameters, AudioDecoder};
use symphonia::core::packet::PacketRef;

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

struct PlayingAppBuffer {
    al_buffer: ALuint,
    token: u32,
    byte_size: u32,
}

struct AppPlayback {
    pid: u32,
    queue: u32,
    source: ALuint,
    buffers: VecDeque<PlayingAppBuffer>,
}

#[derive(Clone, Copy)]
struct AppPcm {
    sample_rate: u32,
    format: u32,
    channels: u32,
    bits: u32,
    volume: Option<f32>,
}

#[derive(Default)]
struct PendingAppBuffer {
    token: u32,
    byte_size: u32,
    format: Option<ALenum>,
    data: Vec<u8>,
}

#[derive(Default)]
struct AppQueue {
    sample_rate: f64,
    channels: u32,
    bits: u32,
    format: u32,
    volume: Option<f32>,
    callback_port: u32,
    buffers: VecDeque<PendingAppBuffer>,
    running: bool,
    mp3_decoder: Option<Box<dyn AudioDecoder>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AppPacketDescription {
    start: usize,
    frames: u32,
    byte_size: usize,
}

fn parse_packet_descriptions(data: &[u8], count: u32) -> Vec<AppPacketDescription> {
    let available = data.len() / 16;
    let count = if count == 0 {
        available
    } else {
        (count as usize).min(available)
    };
    (0..count)
        .map(|i| {
            let pos = i * 16;
            AppPacketDescription {
                start: u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()) as usize,
                frames: le(data, pos + 8),
                byte_size: le(data, pos + 12) as usize,
            }
        })
        .collect()
}

fn decode_mp3_app_audio(
    pcm: AppPcm,
    data: &[u8],
    packets: &[AppPacketDescription],
    decoder: &mut Option<Box<dyn AudioDecoder>>,
) -> Option<(ALenum, Vec<u8>)> {
    let format = match pcm.channels {
        1 => al::AL_FORMAT_MONO16,
        2 => al::AL_FORMAT_STEREO16,
        channels => {
            log!("xnu: unsupported application MP3 channel count {channels}");
            return None;
        }
    };
    if decoder.is_none() {
        let channels: Channels = if pcm.channels == 1 {
            Position::FRONT_CENTER.into()
        } else {
            (Position::FRONT_LEFT | Position::FRONT_RIGHT).into()
        };
        let mut params = AudioCodecParameters::new();
        params
            .for_codec(CODEC_ID_MP3)
            .with_sample_rate(pcm.sample_rate)
            .with_channels(channels);
        match symphonia::default::get_codecs().make_audio_decoder(&params, &Default::default()) {
            Ok(new_decoder) => *decoder = Some(new_decoder),
            Err(e) => {
                log!("xnu: can't create application MP3 decoder: {e}");
                return None;
            }
        }
    }
    let decoder = decoder.as_mut().unwrap();
    let mut out = Vec::new();
    for packet in packets {
        let end = packet.start.checked_add(packet.byte_size)?;
        if packet.byte_size == 0 || end > data.len() {
            log!(
                "xnu: invalid application MP3 packet range {}..{} of {} bytes",
                packet.start,
                end,
                data.len()
            );
            return None;
        }
        let packet_ref = PacketRef::new(
            0,
            0.into(),
            (packet.frames as u64).into(),
            &data[packet.start..end],
        );
        let decoded = match decoder.decode_ref(&packet_ref) {
            Ok(decoded) => decoded,
            Err(e) => {
                log!("xnu: application MP3 packet decode failed: {e}");
                continue;
            }
        };
        let mut bytes = Vec::with_capacity(decoded.capacity());
        decoded.copy_bytes_to_vec_interleaved_as::<i16>(&mut bytes);
        out.extend_from_slice(&bytes);
    }
    (!out.is_empty()).then_some((format, out))
}

fn decode_app_audio(pcm: AppPcm, data: Vec<u8>) -> Option<(ALenum, Vec<u8>)> {
    match pcm.format {
        // kAudioFormatLinearPCM
        0x6c70636d => {
            let format = match (pcm.channels, pcm.bits) {
                (1, 8) => al::AL_FORMAT_MONO8,
                (1, 16) => al::AL_FORMAT_MONO16,
                (2, 8) => al::AL_FORMAT_STEREO8,
                (2, 16) => al::AL_FORMAT_STEREO16,
                _ => {
                    log!(
                        "xnu: unsupported application PCM format: {} channels, {} bits",
                        pcm.channels,
                        pcm.bits
                    );
                    return None;
                }
            };
            Some((format, data))
        }
        // kAudioFormatAppleIMA4. IMA4 packets are fixed 34-byte mono
        // packets; stereo streams interleave left and right packets.
        0x696d6134 => {
            if !data.len().is_multiple_of(34) || !(1..=2).contains(&pcm.channels) {
                log!(
                    "xnu: invalid application IMA4 data: {} bytes, {} channels",
                    data.len(),
                    pcm.channels
                );
                return None;
            }
            let (packets, _) = data.as_chunks::<34>();
            let mut out = Vec::with_capacity((data.len() / 34) * 64 * 2);
            if pcm.channels == 1 {
                for packet in packets {
                    for sample in decode_ima4(packet) {
                        out.extend_from_slice(&sample.to_le_bytes());
                    }
                }
                Some((al::AL_FORMAT_MONO16, out))
            } else {
                let mut packets = packets.iter();
                while let (Some(left), Some(right)) = (packets.next(), packets.next()) {
                    let left = decode_ima4(left);
                    let right = decode_ima4(right);
                    for (left, right) in left.iter().zip(right.iter()) {
                        out.extend_from_slice(&left.to_le_bytes());
                        out.extend_from_slice(&right.to_le_bytes());
                    }
                }
                Some((al::AL_FORMAT_STEREO16, out))
            }
        }
        format => {
            log!("xnu: unsupported application audio format {format:#x}");
            None
        }
    }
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
    app_queues: HashMap<(u32, u32), AppQueue>,
    app_buffers: HashMap<(u32, u32), (u32, u32)>,
    app_playing: Vec<AppPlayback>,
    next_app_queue: u32,
    next_app_buffer: u32,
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

    fn ensure_context(&mut self) -> Option<(&mut OpenALManager, &mut OpenALContext)> {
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
                    log!("xnu: application audio playback unavailable: {e}");
                    self.broken = true;
                }
            }
        }
        match (self.manager.as_mut(), self.context.as_mut()) {
            (Some(manager), Some(context)) => Some((manager, context)),
            _ => None,
        }
    }

    fn play_app_pcm(&mut self, pid: u32, queue: u32, pcm: AppPcm, pending: PendingAppBuffer) {
        if pending.data.is_empty() {
            return;
        }
        let token = pending.token;
        let byte_size = pending.byte_size;
        let Some((format, data)) = (match pending.format {
            Some(format) => Some((format, pending.data)),
            None => decode_app_audio(pcm, pending.data),
        }) else {
            return;
        };
        if data.is_empty() {
            return;
        }
        let existing = self
            .app_playing
            .iter()
            .position(|playback| playback.pid == pid && playback.queue == queue)
            .map(|index| self.app_playing.remove(index));
        let Some((manager, context)) = self.ensure_context() else {
            if let Some(playback) = existing {
                self.app_playing.push(playback);
            }
            return;
        };
        let al_context = context.make_current(manager);
        if let Some(mut playback) = existing {
            let source = playback.source;
            let mut state = 0;
            unsafe {
                al_context.GetSourcei(source, al::AL_SOURCE_STATE, &mut state);
            }
            if state == al::AL_PLAYING as ALint || state == al::AL_PAUSED as ALint {
                let mut buffer = 0;
                unsafe {
                    al_context.GenBuffers(1, &mut buffer);
                    al_context.BufferData(
                        buffer,
                        format,
                        data.as_ptr() as *const ALvoid,
                        data.len().try_into().unwrap(),
                        pcm.sample_rate as ALsizei,
                    );
                    al_context.Sourcef(source, al::AL_GAIN, pcm.volume.unwrap_or(1.0));
                    al_context.SourceQueueBuffers(source, 1, &buffer);
                    if al_context.GetError() != 0 {
                        log!("xnu: OpenAL rejected queued application audio");
                        al_context.DeleteBuffers(1, &buffer);
                        self.app_playing.push(playback);
                        return;
                    }
                }
                playback.buffers.push_back(PlayingAppBuffer {
                    al_buffer: buffer,
                    token,
                    byte_size,
                });
                self.app_playing.push(playback);
                log!(
                    "xnu: queued application audio: {} bytes at {} Hz",
                    data.len(),
                    pcm.sample_rate
                );
                return;
            }
            unsafe {
                al_context.DeleteSources(1, &playback.source);
                for buffer in playback.buffers {
                    al_context.DeleteBuffers(1, &buffer.al_buffer);
                }
            }
        }
        let (mut source, mut buffer) = (0, 0);
        unsafe {
            al_context.GenSources(1, &mut source);
            al_context.GenBuffers(1, &mut buffer);
            al_context.BufferData(
                buffer,
                format,
                data.as_ptr() as *const ALvoid,
                data.len().try_into().unwrap(),
                pcm.sample_rate as ALsizei,
            );
            al_context.Sourcef(source, al::AL_GAIN, pcm.volume.unwrap_or(1.0));
            al_context.SourceQueueBuffers(source, 1, &buffer);
            if al_context.GetError() != 0 {
                log!("xnu: OpenAL rejected application audio");
                al_context.DeleteSources(1, &source);
                al_context.DeleteBuffers(1, &buffer);
                return;
            }
            al_context.SourcePlay(source);
        }
        self.app_playing.push(AppPlayback {
            pid,
            queue,
            source,
            buffers: VecDeque::from([PlayingAppBuffer {
                al_buffer: buffer,
                token,
                byte_size,
            }]),
        });
        log!(
            "xnu: playing application audio: {} bytes at {} Hz",
            data.len(),
            pcm.sample_rate
        );
    }

    fn stop_app_playback(&mut self, pid: u32, queue: u32) {
        let Some(index) = self
            .app_playing
            .iter()
            .position(|playback| playback.pid == pid && playback.queue == queue)
        else {
            return;
        };
        let playback = self.app_playing.remove(index);
        let Some((manager, context)) = self.ensure_context() else {
            return;
        };
        let al_context = context.make_current(manager);
        unsafe {
            al_context.SourceStop(playback.source);
            al_context.DeleteSources(1, &playback.source);
            for buffer in playback.buffers {
                al_context.DeleteBuffers(1, &buffer.al_buffer);
            }
        }
    }

    pub fn drain_finished_app_audio(&mut self) -> Vec<(u32, u32, u32, u32)> {
        if self.app_playing.is_empty() {
            return Vec::new();
        }
        let (Some(manager), Some(context)) = (self.manager.as_mut(), self.context.as_mut()) else {
            return Vec::new();
        };
        let al_context = context.make_current(manager);
        let mut finished = Vec::new();
        for playback in &mut self.app_playing {
            let mut processed = 0;
            unsafe {
                al_context.GetSourcei(playback.source, al::AL_BUFFERS_PROCESSED, &mut processed);
            }
            for _ in 0..processed.max(0) {
                let mut al_buffer = 0;
                unsafe {
                    al_context.SourceUnqueueBuffers(playback.source, 1, &mut al_buffer);
                }
                let Some(buffer) = playback.buffers.pop_front() else {
                    break;
                };
                if buffer.al_buffer != al_buffer {
                    log!("xnu: application audio buffer completion order mismatch");
                    playback.buffers.push_front(buffer);
                    break;
                }
                unsafe {
                    al_context.DeleteBuffers(1, &al_buffer);
                }
                finished.push((playback.pid, playback.queue, buffer.token, buffer.byte_size));
            }
        }
        finished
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
        self.app_queues
            .retain(|&(queue_pid, _), _| queue_pid != pid);
        self.app_buffers
            .retain(|&(buffer_pid, _), _| buffer_pid != pid);
        let playing: Vec<_> = self
            .app_playing
            .iter()
            .map(|playback| playback.queue)
            .zip(self.app_playing.iter().map(|playback| playback.pid))
            .filter(|&(_, playing_pid)| playing_pid == pid)
            .map(|(queue, _)| queue)
            .collect();
        for queue in playing {
            self.stop_app_playback(pid, queue);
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
    fn mp3_packet_descriptions_parse_wire_layout() {
        let mut data = Vec::new();
        data.extend(4u64.to_le_bytes());
        data.extend(1152u32.to_le_bytes());
        data.extend(418u32.to_le_bytes());
        assert_eq!(
            parse_packet_descriptions(&data, 1),
            [AppPacketDescription {
                start: 4,
                frames: 1152,
                byte_size: 418,
            }]
        );
    }

    #[test]
    fn mp3_application_audio_decodes_packets() {
        let data = include_bytes!("../../tests/resources/sine-440.mp3");
        let packets = [
            AppPacketDescription {
                start: 0,
                frames: 1152,
                byte_size: 417,
            },
            AppPacketDescription {
                start: 417,
                frames: 1152,
                byte_size: 418,
            },
            AppPacketDescription {
                start: 835,
                frames: 1152,
                byte_size: 418,
            },
        ];
        let pcm = AppPcm {
            sample_rate: 44100,
            format: 0x2e6d7033,
            channels: 2,
            bits: 0,
            volume: None,
        };
        let mut decoder = None;
        let (format, decoded) = decode_mp3_app_audio(pcm, data, &packets, &mut decoder).unwrap();
        assert_eq!(format, al::AL_FORMAT_STEREO16);
        assert!(!decoded.is_empty());
        assert_eq!(decoded.len() % 4, 0);
        assert!(decoder.is_some());
    }

    #[test]
    fn ima4_application_audio_decodes_before_playback() {
        let pcm = AppPcm {
            sample_rate: 44100,
            format: 0x696d6134,
            channels: 1,
            bits: 0,
            volume: None,
        };
        let (format, decoded) = decode_app_audio(pcm, vec![0; 34]).unwrap();
        assert_eq!(format, al::AL_FORMAT_MONO16);
        assert_eq!(decoded.len(), 128);
        assert!(decode_app_audio(pcm, vec![0; 33]).is_none());

        let stereo = AppPcm { channels: 2, ..pcm };
        let (format, decoded) = decode_app_audio(stereo, vec![0; 68]).unwrap();
        assert_eq!(format, al::AL_FORMAT_STEREO16);
        assert_eq!(decoded.len(), 256);
    }

    #[test]
    fn buffer_callback_uses_queue_object_and_buffer_token() {
        let msg = app_audio_callback_message(0x123, 7, 0x70001, 8192);
        assert_eq!(msg.len(), 0x60);
        assert_eq!(le(&msg, 0), 0x80001100);
        assert_eq!(le(&msg, 4), 0x60);
        assert_eq!(le(&msg, 12), 0x123);
        assert_eq!(le(&msg, 20), 9901);
        assert_eq!(le(&msg, 24), 1);
        assert_eq!(msg[39], 1);
        assert_eq!(le(&msg, 44), 1);
        assert_eq!(le(&msg, 48), 7);
        assert_eq!(le(&msg, 52), 0x70001);
        assert_eq!(le(&msg, 56), 8192);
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

fn app_audio_callback_message(port: u32, queue: u32, token: u32, byte_size: u32) -> Vec<u8> {
    let mut msg = vec![0u8; 0x60];
    for (offset, word) in [
        (0, 0x80001100), // complex message, remote send right as received
        (4, 0x60),
        (12, port),
        (20, 9901),
        (24, 1),
        (36, 0),
        (48, queue),
        (52, token),
        (56, byte_size),
    ] {
        msg[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    msg[37] = 1;
    msg[39] = 1; // MACH_MSG_OOL_DESCRIPTOR
    msg[40..48].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    msg
}

impl Kernel {
    pub(super) fn audio_queue_server_msg(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        if msg.len() < 24 {
            return None;
        }
        let id = le(msg, 20);
        let Some(body) = body_offset(msg) else {
            return Some(reply(msg, &[MIG_BAD_ID], &[]));
        };
        let scalar = |i: usize| {
            let pos = body + 8 + 4 * i;
            (msg.len() >= pos + 4).then(|| le(msg, pos))
        };
        match id {
            // QueryServer returns the server's process ID. Cupertab has no
            // mediaserverd process, but firmware clients only use this as an
            // identity/liveness value.
            9800 => Some(reply(msg, &[0, 1], &[])),
            9801 => self.new_app_audio_queue(msg, body),
            9802 => {
                if let Some(queue) = scalar(0) {
                    self.audio.app_queues.remove(&(self.pid, queue));
                    let buffers: Vec<_> = self
                        .audio
                        .app_buffers
                        .iter()
                        .filter(|(&(buffer_pid, _), &(buffer_queue, _))| {
                            buffer_pid == self.pid && buffer_queue == queue
                        })
                        .map(|(&key, _)| key)
                        .collect();
                    for key in buffers {
                        self.audio.app_buffers.remove(&key);
                        self.vfs
                            .shm
                            .remove(&format!("AppleAudioQueue.{}.{}", key.0, key.1));
                    }
                    self.audio.stop_app_playback(self.pid, queue);
                }
                Some(reply(msg, &[0], &[]))
            }
            9804 => self.allocate_app_audio_buffer(msg, scalar),
            9805 => {
                if let Some(token) = scalar(1) {
                    if self.audio.app_buffers.remove(&(self.pid, token)).is_some() {
                        self.vfs
                            .shm
                            .remove(&format!("AppleAudioQueue.{}.{token}", self.pid));
                    }
                }
                Some(reply(msg, &[0], &[]))
            }
            9806 => self.enqueue_app_audio_buffer(msg, scalar),
            9816 => {
                if let Some(queue) = scalar(0) {
                    log!(
                        "xnu: application audio queue {queue} set property {:#x} ({} bytes)",
                        scalar(1).unwrap_or(0),
                        scalar(2).unwrap_or(0)
                    );
                }
                // Most output properties are hints or decoder metadata. They
                // must not make playback fail before the queue reaches its
                // PCM enqueue/start path.
                Some(reply(msg, &[0], &[]))
            }
            9817 | 9818 => {
                if let Some(queue) = scalar(0) {
                    log!(
                        "xnu: application audio queue {queue} {} property listener {:#x}",
                        if id == 9817 { "add" } else { "remove" },
                        scalar(1).unwrap_or(0)
                    );
                }
                // Completion listeners are only needed by clients observing
                // state transitions. Accepting registration preserves the
                // startup path; playback callbacks are delivered separately.
                Some(reply(msg, &[0], &[]))
            }
            9819 => {
                let value = if let (Some(queue), Some(parameter)) = (scalar(0), scalar(1)) {
                    self.audio
                        .app_queues
                        .get(&(self.pid, queue))
                        .and_then(|state| (parameter == 1).then_some(state.volume.unwrap_or(1.0)))
                        .unwrap_or(0.0)
                } else {
                    0.0
                };
                Some(reply(msg, &[0, value.to_bits()], &[]))
            }
            9820 => {
                if let Some(queue) = scalar(0) {
                    if let Some(state) = self.audio.app_queues.get_mut(&(self.pid, queue)) {
                        // Parameter values are IEEE floats in
                        // little-endian order.
                        log!(
                            "xnu: application audio queue {queue} parameter {:#x} = {:#x}",
                            scalar(1).unwrap_or(0),
                            scalar(2).unwrap_or(0)
                        );
                        if scalar(1) == Some(1) {
                            state.volume = scalar(2).map(f32::from_bits);
                        }
                    }
                }
                Some(reply(msg, &[0], &[]))
            }
            9807 => {
                if let Some(queue) = scalar(0) {
                    self.start_app_audio_queue(queue);
                }
                Some(reply(msg, &[0], &[]))
            }
            9808 => Some(reply(msg, &[0], &[])),
            9809 | 9811 => {
                if let Some(queue) = scalar(0) {
                    if let Some(state) = self.audio.app_queues.get_mut(&(self.pid, queue)) {
                        state.running = false;
                    }
                    self.audio.stop_app_playback(self.pid, queue);
                }
                Some(reply(msg, &[0], &[]))
            }
            9812 | 9813 => {
                if let Some(queue) = scalar(0) {
                    if let Some(state) = self.audio.app_queues.get_mut(&(self.pid, queue)) {
                        state.buffers.clear();
                        // Flushing or resetting abandons the compressed packet
                        // stream, so the next MP3 enqueue starts a fresh
                        // decoder rather than depending on missing packets.
                        state.mp3_decoder = None;
                    }
                }
                Some(reply(msg, &[0], &[]))
            }
            _ => {
                log!(
                    "xnu: unhandled AudioQueueServer request {id} ({} bytes)",
                    msg.len()
                );
                Some(reply(msg, &[MIG_BAD_ID], &[]))
            }
        }
    }

    pub(super) fn pump_app_audio(&mut self) {
        let finished = self.audio.drain_finished_app_audio();
        for (pid, queue, token, byte_size) in finished {
            let Some(state) = self.audio.app_queues.get(&(pid, queue)) else {
                continue;
            };
            if state.callback_port == 0 {
                continue;
            }
            let msg = app_audio_callback_message(state.callback_port, queue, token, byte_size);
            if let Some(port) = self.ipc.ports.get_mut(&state.callback_port) {
                port.queue.push_back((msg, 0, Vec::new()));
            } else {
                log!(
                    "xnu: application audio callback port {:#x} is missing",
                    state.callback_port
                );
            }
        }
    }

    fn new_app_audio_queue(&mut self, msg: &[u8], body: usize) -> Option<Vec<u8>> {
        if msg.len() < body + 56 {
            return Some(reply(msg, &[MIG_BAD_ID], &[]));
        }
        if self.audio.next_app_queue == 0 {
            self.audio.next_app_queue = 1;
        }
        let id = self.audio.next_app_queue;
        self.audio.next_app_queue += 1;
        // body is the NDR header; queue creation arguments begin after it.
        let asbd = body + 20;
        let sample_rate = f64::from_le_bytes(msg[asbd..asbd + 8].try_into().unwrap());
        let format = le(msg, asbd + 8);
        let channels = le(msg, asbd + 28);
        let bits = le(msg, asbd + 32);
        let callback_port = if msg.len() >= 32 && le(msg, 0) & 0x80000000 != 0 {
            le(msg, 28)
        } else {
            0
        };
        self.audio.app_queues.insert(
            (self.pid, id),
            AppQueue {
                sample_rate,
                format,
                channels,
                bits,
                callback_port,
                ..Default::default()
            },
        );
        log!(
            "xnu: created application audio queue {id}: format {format:#x}, {channels} channels, {bits} bits, {sample_rate} Hz"
        );
        Some(reply(msg, &[0, id], &[]))
    }

    fn allocate_app_audio_buffer(
        &mut self,
        msg: &[u8],
        scalar: impl Fn(usize) -> Option<u32>,
    ) -> Option<Vec<u8>> {
        let (Some(queue), Some(capacity)) = (scalar(0), scalar(2)) else {
            return Some(reply(msg, &[MIG_BAD_ID], &[]));
        };
        if !self.audio.app_queues.contains_key(&(self.pid, queue)) || capacity == 0 {
            return Some(reply(msg, &[MIG_BAD_ID], &[]));
        }
        if self.audio.next_app_buffer == 0 {
            self.audio.next_app_buffer = 1;
        }
        let token = queue.wrapping_shl(16) | (self.audio.next_app_buffer & 0xffff);
        self.audio.next_app_buffer = self.audio.next_app_buffer.wrapping_add(1).max(1);
        // Firmware AudioToolbox shares AudioQueue memory through a POSIX shm
        // object named from the client pid and server buffer token. The client
        // mmaps that object itself; the address returned here is only a
        // placeholder in its initial buffer state.
        let shm_len = capacity.checked_add(15).map(|n| n & !15).unwrap_or(0);
        if shm_len == 0 {
            return Some(reply(msg, &[KERN_NO_SPACE], &[]));
        }
        let name = format!("AppleAudioQueue.{}.{token}", self.pid);
        let shm = self.vfs.shm.entry(name).or_default().clone();
        shm.borrow_mut().data.resize(shm_len as usize, 0);
        self.audio
            .app_buffers
            .insert((self.pid, token), (queue, capacity));
        log!("xnu: allocated application audio buffer {token} on queue {queue}: {capacity} bytes");
        Some(reply(msg, &[0, token, 0, capacity], &[]))
    }

    fn enqueue_app_audio_buffer(
        &mut self,
        msg: &[u8],
        scalar: impl Fn(usize) -> Option<u32>,
    ) -> Option<Vec<u8>> {
        let Some(queue) = scalar(0) else {
            return Some(reply(msg, &[MIG_BAD_ID], &[]));
        };
        let Some(state) = self.audio.app_queues.get_mut(&(self.pid, queue)) else {
            return Some(reply(msg, &[MIG_BAD_ID], &[]));
        };
        let Some(token) = scalar(1) else {
            return Some(reply(msg, &[KERN_INVALID_ARGUMENT], &[]));
        };
        let Some(&(buffer_queue, capacity)) = self.audio.app_buffers.get(&(self.pid, token)) else {
            return Some(reply(msg, &[KERN_INVALID_ARGUMENT], &[]));
        };
        if buffer_queue != queue {
            return Some(reply(msg, &[KERN_INVALID_ARGUMENT], &[]));
        }
        // The complex descriptor carries optional packet metadata. PCM
        // clients report their sample byte count as scalar 2 and share the
        // samples through the POSIX shm object named after the buffer token.
        let (descriptor_address, descriptor_size) = if msg.len() >= 36 {
            (le(msg, 28), le(msg, 32))
        } else {
            (0, 0)
        };
        let packet_descriptions = if state.format == 0x2e6d7033
            && descriptor_address != 0
            && descriptor_size != 0
            && descriptor_size <= 65536
        {
            parse_packet_descriptions(
                &read_bytes(&self.mem, descriptor_address, descriptor_size),
                scalar(3).unwrap_or(0),
            )
        } else {
            Vec::new()
        };
        let size = scalar(2).unwrap_or(0);
        let shm_name = format!("AppleAudioQueue.{}.{token}", self.pid);
        let shm_address = self.vfs.shm.get(&shm_name).and_then(|shm| {
            self.vfs
                .shm_maps
                .iter()
                .find(|map| map.pid == self.pid && std::rc::Rc::ptr_eq(&map.shm, shm))
                .map(|map| map.addr)
        });
        let Some(address) = shm_address else {
            return Some(reply(msg, &[KERN_INVALID_ARGUMENT], &[]));
        };
        if size == 0 {
            return Some(reply(msg, &[0], &[]));
        }
        if size > capacity {
            return Some(reply(msg, &[KERN_INVALID_ARGUMENT], &[]));
        }
        let data = read_bytes(&self.mem, address, size);
        if !data.is_empty() {
            let mut pending = PendingAppBuffer {
                token,
                byte_size: size,
                format: None,
                data,
            };
            let mut mp3_failed = false;
            if state.format == 0x2e6d7033 {
                let pcm = AppPcm {
                    sample_rate: state.sample_rate as u32,
                    format: state.format,
                    channels: state.channels,
                    bits: state.bits,
                    volume: state.volume,
                };
                if packet_descriptions.is_empty() {
                    log!("xnu: application MP3 enqueue has no packet descriptions");
                    mp3_failed = true;
                } else if let Some((format, decoded)) = decode_mp3_app_audio(
                    pcm,
                    &pending.data,
                    &packet_descriptions,
                    &mut state.mp3_decoder,
                ) {
                    pending.format = Some(format);
                    pending.data = decoded;
                } else {
                    mp3_failed = true;
                }
            }
            if mp3_failed {
                // Decode failures consume compressed input asynchronously;
                // they must not strand the client's buffer forever.
                let callback_port = state.callback_port;
                if callback_port != 0 {
                    let msg = app_audio_callback_message(callback_port, queue, token, size);
                    if let Some(port) = self.ipc.ports.get_mut(&callback_port) {
                        port.queue.push_back((msg, 0, Vec::new()));
                    }
                }
            } else {
                state.buffers.push_back(pending);
                if state.running {
                    if let Some(pending) = state.buffers.pop_front() {
                        let pcm = AppPcm {
                            sample_rate: state.sample_rate as u32,
                            format: state.format,
                            channels: state.channels,
                            bits: state.bits,
                            volume: state.volume,
                        };
                        self.audio.play_app_pcm(self.pid, queue, pcm, pending);
                    }
                }
            }
        }
        // Successful enqueue replies echo a seven-word XAudioTimeStamp.
        // PCM clients use zero timestamps when no explicit start time was
        // given.
        Some(reply(msg, &[0, 0, 0, 0, 0, 0, 0, 0], &[]))
    }

    fn start_app_audio_queue(&mut self, queue: u32) {
        let Some(state) = self.audio.app_queues.get_mut(&(self.pid, queue)) else {
            return;
        };
        state.running = true;
        let pcm = AppPcm {
            sample_rate: state.sample_rate as u32,
            format: state.format,
            channels: state.channels,
            bits: state.bits,
            volume: state.volume,
        };
        let pending: Vec<_> = state.buffers.drain(..).collect();
        for buffer in pending {
            self.audio.play_app_pcm(self.pid, queue, pcm, buffer);
        }
    }
}
