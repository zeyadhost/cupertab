/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Audio file decoding and OpenAL bindings.
//!
//! The audio file decoding support is an abstraction over various libraries
//! (currently [hound] and [symphonia]), usage of which should be
//! confined to this module.
//!
//! Resources:
//! - [Apple Core Audio Format Specification 1.0](https://developer.apple.com/library/archive/documentation/MusicAudio/Reference/CAFSpec/CAF_intro/CAF_intro.html)

mod ima4;
pub mod openal;
mod symphonia_formats;

pub use ima4::decode_ima4;

use crate::fs::{Fs, GuestPath};
use std::io::Cursor;

#[derive(Debug)]
pub enum AudioFileOpenError {
    FileReadError,
    FileDecodeError,
}

#[derive(Debug)]
pub enum AudioFormat {
    LinearPcm {
        is_float: bool,
        is_little_endian: bool,
    },
}
/// Fields have the same meanings as in the Core Audio Format's
/// Audio Description chunk, which is in turn similar to Core Audio Types'
/// `AudioStreamBasicDescription`.
#[derive(Debug)]
pub struct AudioDescription {
    /// Hz
    pub sample_rate: f64,
    pub format: AudioFormat,
    pub bytes_per_packet: u32,
    pub frames_per_packet: u32,
    pub channels_per_frame: u32,
    pub bits_per_channel: u32,
}

pub struct AudioFile(AudioFileInner);
enum AudioFileInner {
    Wave(hound::WavReader<Cursor<Vec<u8>>>),
    Symphonia(symphonia_formats::SymphoniaDecodedToPcm),
}

fn wav_data_is_complete(bytes: &[u8]) -> bool {
    if bytes.len() < 12 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return false;
    }
    let mut pos = 12usize;
    while pos + 8 <= bytes.len() {
        let size = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let data = pos + 8;
        if &bytes[pos..pos + 4] == b"data" {
            return size <= bytes.len() - data;
        }
        let Some(next) = data
            .checked_add(size)
            .and_then(|end| end.checked_add(size % 2))
        else {
            return false;
        };
        if next > bytes.len() {
            return false;
        }
        pos = next;
    }
    false
}

impl AudioFile {
    pub fn open_for_reading<P: AsRef<GuestPath>>(
        path: P,
        fs: &Fs,
    ) -> Result<Self, AudioFileOpenError> {
        // TODO: it would be better not to load the whole file at once
        let Ok(bytes) = fs.read(path.as_ref()) else {
            // TODO: Handle other FS related errors?
            return Err(AudioFileOpenError::FileReadError);
        };

        if let Ok(bytes) = Self::read_from_vec(bytes) {
            Ok(bytes)
        } else {
            log!(
                "Could not decode audio file at path {:?}, likely an unimplemented file format.",
                path.as_ref()
            );
            Err(AudioFileOpenError::FileReadError)
        }
    }

    pub fn read_from_vec(bytes: Vec<u8>) -> Result<Self, AudioFileOpenError> {
        // WavReader::new() consume the reader (in this case, a Cursor)
        // passed to it. This is a bit annoying considering we don't know
        // which is appropriate for the file. This is worked around here by
        // using temporary readers for checking if the file is the supported
        // format, then recreating the reader if that works.
        if let Ok(spec) = hound::WavReader::new(Cursor::new(&bytes)).map(|r| r.spec()) {
            if !wav_data_is_complete(&bytes) {
                return Err(AudioFileOpenError::FileDecodeError);
            }
            // Hound supports more linear PCM layouts than the rest of this
            // module. Reject them here rather than exposing metadata or sample
            // decoding paths that callers have not been written for.
            if !matches!(spec.bits_per_sample, 8 | 16)
                || spec.sample_format != hound::SampleFormat::Int
            {
                return Err(AudioFileOpenError::FileDecodeError);
            }
            let reader = hound::WavReader::new(Cursor::new(bytes)).unwrap();
            Ok(AudioFile(AudioFileInner::Wave(reader)))
        // TODO: Real MP3/MP4/Non-linear PCM container handling. Currently we
        // are immediately decoding the entire file to PCM and acting as if
        // it's a PCM file, simply because because this is easier. Full MP3
        // support would require a lot of changes in Audio Toolbox.
        } else if let Ok(pcm) = symphonia_formats::decode_symphonia_to_pcm(Cursor::new(bytes)) {
            Ok(AudioFile(AudioFileInner::Symphonia(pcm)))
        } else {
            Err(AudioFileOpenError::FileDecodeError)
        }
    }

    pub fn audio_description(&self) -> AudioDescription {
        match self.0 {
            AudioFileInner::Wave(ref wave_reader) => {
                let hound::WavSpec {
                    channels,
                    sample_rate,
                    bits_per_sample,
                    sample_format,
                } = wave_reader.spec();
                // `read_from_vec` rejects layouts outside this invariant.
                assert!(matches!(bits_per_sample, 8 | 16));
                assert!(sample_format == hound::SampleFormat::Int);

                AudioDescription {
                    sample_rate: sample_rate.into(),
                    format: AudioFormat::LinearPcm {
                        is_float: false,
                        is_little_endian: true,
                    },
                    bytes_per_packet: u32::from(channels * bits_per_sample / 8),
                    frames_per_packet: 1,
                    channels_per_frame: channels.into(),
                    bits_per_channel: bits_per_sample as u32,
                }
            }
            AudioFileInner::Symphonia(symphonia_formats::SymphoniaDecodedToPcm {
                sample_rate,
                channels,
                ..
            }) => AudioDescription {
                sample_rate: f64::from(sample_rate),
                format: AudioFormat::LinearPcm {
                    is_float: false,
                    is_little_endian: true,
                },
                bytes_per_packet: channels * 2,
                frames_per_packet: 1,
                channels_per_frame: channels,
                bits_per_channel: 16,
            },
        }
    }

    fn bytes_per_sample(&self) -> u64 {
        let AudioDescription {
            format,
            bytes_per_packet,
            frames_per_packet,
            channels_per_frame,
            ..
        } = self.audio_description();
        if !matches!(format, AudioFormat::LinearPcm { .. }) {
            panic!("{format:?} is a compressed format!");
        }
        ((bytes_per_packet / frames_per_packet) / channels_per_frame).into()
    }

    pub fn byte_count(&self) -> u64 {
        match self.0 {
            AudioFileInner::Wave(ref wave_reader) => {
                let sample_count = wave_reader.len(); // position-independent
                u64::from(sample_count) * self.bytes_per_sample()
            }
            AudioFileInner::Symphonia(symphonia_formats::SymphoniaDecodedToPcm {
                ref bytes,
                ..
            }) => bytes.len() as u64,
        }
    }

    pub fn packet_count(&self) -> u64 {
        match self.0 {
            AudioFileInner::Wave(_)
            | AudioFileInner::Symphonia(symphonia_formats::SymphoniaDecodedToPcm { .. }) => {
                // never variable-size
                self.byte_count() / u64::from(self.packet_size_fixed())
            }
        }
    }

    /// Returns the packet size if this audio format has a constant packet size,
    /// panics if not.
    pub fn packet_size_fixed(&self) -> u32 {
        let AudioDescription {
            bytes_per_packet, ..
        } = self.audio_description();
        assert!(bytes_per_packet != 0);
        bytes_per_packet
    }

    pub fn packet_size_upper_bound(&self) -> u32 {
        self.packet_size_fixed() // variable size not implemented
    }

    /// Read `buffer.len()` bytes of audio data from byte offset `offset`.
    /// Returns the number of bytes read.
    pub fn read_bytes(&mut self, offset: u64, buffer: &mut [u8]) -> Result<usize, ()> {
        match self.0 {
            AudioFileInner::Wave(_) => {
                let bytes_per_sample = self.bytes_per_sample();
                assert!(offset.is_multiple_of(bytes_per_sample));
                assert!(u64::try_from(buffer.len())
                    .unwrap()
                    .is_multiple_of(bytes_per_sample));

                let sample_count = u64::try_from(buffer.len()).unwrap() / bytes_per_sample;
                let sample_count: usize = sample_count.try_into().unwrap();

                let AudioFileInner::Wave(ref mut wave_reader) = self.0 else {
                    unreachable!()
                };

                let channels: u64 = wave_reader.spec().channels.into();
                // WavReader expects number of samples which are
                // independent of the number of channels here
                wave_reader
                    .seek((offset / (bytes_per_sample * channels)).try_into().unwrap())
                    .map_err(|_| ())?;

                let mut byte_offset = 0;
                for sample in wave_reader.samples().take(sample_count) {
                    let sample: i16 = sample.map_err(|_| ())?;
                    match bytes_per_sample {
                        // From the OpenAL docs: 8-bit PCM data is expressed as
                        // an unsigned value over the range 0 to 255, 128 being
                        // an audio output level of zero. Loaded wav samples
                        // must be converted to that from signed with 0 as
                        // output level 0.
                        1 => buffer[byte_offset] = (sample + 128) as u8,
                        2 => buffer[byte_offset..][..2].copy_from_slice(&sample.to_le_bytes()),
                        _ => todo!(),
                    }
                    byte_offset += bytes_per_sample as usize;
                }
                Ok(byte_offset)
            }
            AudioFileInner::Symphonia(symphonia_formats::SymphoniaDecodedToPcm {
                ref bytes,
                ..
            }) => {
                let bytes = bytes.get(offset as usize..).ok_or(())?;
                let bytes_to_read = buffer.len().min(bytes.len());
                let bytes = &bytes[..bytes_to_read];
                buffer[..bytes_to_read].copy_from_slice(bytes);
                Ok(bytes_to_read)
            }
        }
    }

    pub fn estimated_duration(&self) -> f64 {
        let AudioDescription {
            sample_rate,
            bytes_per_packet,
            frames_per_packet,
            ..
        } = self.audio_description();
        assert!(bytes_per_packet != 0); // TODO
        self.byte_count() as f64 * frames_per_packet as f64
            / (bytes_per_packet as f64 * sample_rate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wav_bytes(bits_per_sample: u16, sample_format: hound::SampleFormat) -> Vec<u8> {
        let spec = hound::WavSpec {
            channels: 1,
            sample_rate: 8000,
            bits_per_sample,
            sample_format,
        };
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = hound::WavWriter::new(&mut cursor, spec).unwrap();
            match sample_format {
                hound::SampleFormat::Int => writer.write_sample(0i32).unwrap(),
                hound::SampleFormat::Float => writer.write_sample(0.0f32).unwrap(),
            }
            writer.finalize().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn wav_reader_rejects_unsupported_formats_without_panicking() {
        for (bits, float) in [(24, false), (32, true)] {
            let format = if float {
                hound::SampleFormat::Float
            } else {
                hound::SampleFormat::Int
            };
            assert!(AudioFile::read_from_vec(wav_bytes(bits, format)).is_err());
        }
    }

    #[test]
    fn wav_reader_rejects_a_data_chunk_past_the_file_end() {
        let mut bytes = wav_bytes(16, hound::SampleFormat::Int);
        let data = bytes.windows(4).position(|w| w == b"data").unwrap();
        bytes[data + 4..data + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(AudioFile::read_from_vec(bytes).is_err());
    }

    #[test]
    fn wav_chunk_parser_rejects_an_out_of_file_chunk_end() {
        let mut bytes = wav_bytes(16, hound::SampleFormat::Int);
        let data = bytes.windows(4).position(|w| w == b"data").unwrap();
        let mut fact = Vec::new();
        fact.extend(b"fact");
        fact.extend(0xffffffd0u32.to_le_bytes());
        fact.extend([0; 4]);
        bytes.splice(data..data, fact);
        let riff_size = (bytes.len() - 8) as u32;
        bytes[4..8].copy_from_slice(&riff_size.to_le_bytes());
        assert!(!wav_data_is_complete(&bytes));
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

    /// Chunks as `(id, declared size, bytes actually present)`.
    fn riff(chunks: &[(&[u8; 4], u32, usize)]) -> Vec<u8> {
        let mut bytes = b"RIFF\0\0\0\0WAVE".to_vec();
        for &(id, size, present) in chunks {
            bytes.extend(id);
            bytes.extend(size.to_le_bytes());
            bytes.extend(std::iter::repeat_n(0x5a, present));
        }
        bytes
    }

    /// Whether a `data` chunk is reached through in-bounds, word-aligned
    /// chunks and is itself fully present, using 64-bit arithmetic.
    fn reference_data_is_complete(bytes: &[u8]) -> bool {
        if bytes.len() < 12 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
            return false;
        }
        let len = bytes.len() as u64;
        let mut pos = 12u64;
        while pos + 8 <= len {
            let p = pos as usize;
            let size = u64::from(u32::from_le_bytes(bytes[p + 4..p + 8].try_into().unwrap()));
            if &bytes[p..p + 4] == b"data" {
                return pos + 8 + size <= len;
            }
            pos += 8 + size + size % 2;
            if pos > len {
                return false;
            }
        }
        false
    }

    #[test]
    fn wav_chunk_walk_matches_reference_for_random_layouts() {
        let ids: [&[u8; 4]; 5] = [b"fmt ", b"fact", b"LIST", b"data", b"junk"];
        let mut rng = Rng(0xa0d1_0f11_e5ee_d001);
        for case in 0..20_000 {
            let mut chunks = Vec::new();
            for _ in 0..1 + rng.below(4) {
                let id = ids[rng.below(5) as usize];
                let present = rng.below(24) as usize;
                let size = match rng.below(6) {
                    0 => u32::MAX - rng.below(64),
                    1 => present as u32 + 1 + rng.below(8),
                    2 => present.saturating_sub(1 + rng.below(4) as usize) as u32,
                    _ => present as u32,
                };
                chunks.push((id, size, present));
            }
            let mut bytes = riff(&chunks);
            if rng.below(4) == 0 {
                bytes.truncate(rng.below(bytes.len() as u32 + 1) as usize);
            }
            assert_eq!(
                wav_data_is_complete(&bytes),
                reference_data_is_complete(&bytes),
                "case {case}: {chunks:?}"
            );
        }
    }

    fn wav_with(spec: hound::WavSpec, samples: u32) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = hound::WavWriter::new(&mut cursor, spec).unwrap();
            for i in 0..samples * u32::from(spec.channels) {
                match spec.sample_format {
                    hound::SampleFormat::Int => {
                        let max = (1i64 << (spec.bits_per_sample - 1)) - 1;
                        writer.write_sample((i as i64 * 37 % max) as i32).unwrap()
                    }
                    hound::SampleFormat::Float => writer.write_sample(i as f32 / 64.0).unwrap(),
                }
            }
            writer.finalize().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn wav_reader_accepts_exactly_the_supported_pcm_layouts() {
        let mut rng = Rng(0xa0d1_0f11_e5ee_d002);
        for case in 0..300 {
            let (bits, sample_format) = [
                (8, hound::SampleFormat::Int),
                (16, hound::SampleFormat::Int),
                (24, hound::SampleFormat::Int),
                (32, hound::SampleFormat::Int),
                (32, hound::SampleFormat::Float),
            ][rng.below(5) as usize];
            let spec = hound::WavSpec {
                channels: 1 + rng.below(2) as u16,
                sample_rate: [8000, 22050, 44100][rng.below(3) as usize],
                bits_per_sample: bits,
                sample_format,
            };
            let samples = rng.below(64);
            let result = AudioFile::read_from_vec(wav_with(spec, samples));
            let supported = sample_format == hound::SampleFormat::Int && bits <= 16;
            assert_eq!(result.is_ok(), supported, "case {case}: {spec:?}");
            let Ok(mut audio) = result else { continue };
            let expected = u64::from(samples) * u64::from(spec.channels) * u64::from(bits / 8);
            assert_eq!(audio.byte_count(), expected, "case {case}: {spec:?}");
            let mut buffer = vec![0; expected as usize];
            assert_eq!(audio.read_bytes(0, &mut buffer), Ok(expected as usize));
        }
    }

    #[test]
    fn wav_reader_survives_corrupted_chunk_headers() {
        let spec = hound::WavSpec {
            channels: 2,
            sample_rate: 8000,
            bits_per_sample: 16,
            sample_format: hound::SampleFormat::Int,
        };
        let pristine = wav_with(spec, 16);
        let data = pristine.windows(4).position(|w| w == b"data").unwrap();
        let mut rng = Rng(0xa0d1_0f11_e5ee_d003);
        for case in 0..3000 {
            let mut bytes = pristine.clone();
            for _ in 0..1 + rng.below(3) {
                // The RIFF, fmt and data chunk sizes. Format fields stay intact
                // because Symphonia, the fallback decoder, overflows on some.
                let at = [4, 16, data + 4][rng.below(3) as usize];
                let value = match rng.below(4) {
                    0 => u32::MAX - rng.below(16),
                    1 => rng.below(64),
                    _ => rng.next(),
                };
                bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
            if rng.below(3) == 0 {
                bytes.truncate(rng.below(bytes.len() as u32) as usize);
            }
            let Ok(mut audio) = AudioFile::read_from_vec(bytes.clone()) else {
                continue;
            };
            let count = audio.byte_count();
            assert!(count <= bytes.len() as u64, "case {case}: {count} bytes");
            let mut buffer = vec![0; count as usize];
            let _ = audio.read_bytes(0, &mut buffer);
        }
    }
}
