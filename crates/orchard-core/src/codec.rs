use crate::errors::{fail, ErrorCode, OrchardError, Result};
use std::io::{Read, Write};

pub const SQUEEZE_MIN_BYTES: usize = 40;
pub const SQUEEZE_PROBE_BYTES: usize = 65536;

pub const CODEC_RAW: u8 = 0;
pub const CODEC_BROTLI: u8 = 1;
pub const CODEC_ZSTD: u8 = 2;

const UNSTATED_LIMIT: usize = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effort {
    Quick,
    Normal,
    High,
}

fn brotli_compress(bytes: &[u8], quality: u32) -> Result<Vec<u8>> {
    let lgwin = ((bytes.len() as f64 + 1.0).log2().ceil() as u32 + 1).clamp(10, 24);
    let mut out = Vec::new();
    {
        let mut writer = brotli::CompressorWriter::new(&mut out, 4096, quality, lgwin);
        writer
            .write_all(bytes)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("brotli compress failed: {e}")))?;
    }
    Ok(out)
}

fn looks_incompressible(bytes: &[u8]) -> bool {
    let size = 16384usize;
    let probe = |from: usize| -> bool {
        let end = (from + size).min(bytes.len());
        let part = &bytes[from..end];
        match zstd::bulk::compress(part, 1) {
            Ok(out) => (out.len() as f64) >= (part.len() as f64) * 0.97,
            Err(_) => false,
        }
    };
    let mid = (bytes.len() >> 1).saturating_sub(size >> 1);
    probe(0) && probe(mid)
}

pub fn squeeze(bytes: &[u8], effort: Effort) -> (u8, Vec<u8>) {
    let n = bytes.len();
    if n < SQUEEZE_MIN_BYTES {
        return (CODEC_RAW, bytes.to_vec());
    }
    if n > SQUEEZE_PROBE_BYTES && looks_incompressible(bytes) {
        return (CODEC_RAW, bytes.to_vec());
    }
    let quality = match effort {
        Effort::High => {
            if n <= (4 << 20) {
                11
            } else {
                9
            }
        }
        Effort::Quick => 5,
        Effort::Normal => {
            if n <= 262_144 {
                9
            } else {
                5
            }
        }
    };
    match brotli_compress(bytes, quality) {
        Ok(out) if out.len() < n => (CODEC_BROTLI, out),
        _ => (CODEC_RAW, bytes.to_vec()),
    }
}

pub fn unsqueeze(codec: u8, data: &[u8], raw_len: Option<usize>) -> Result<Vec<u8>> {
    let limit = raw_len.map_or(UNSTATED_LIMIT, |r| r.max(1));
    let out = match codec {
        CODEC_RAW => data.to_vec(),
        CODEC_BROTLI => {
            let mut dec = brotli::Decompressor::new(data, 4096);
            let mut buf = Vec::with_capacity(raw_len.unwrap_or(1024).min(limit));
            let mut chunk = [0u8; 8192];
            loop {
                let n = dec.read(&mut chunk).map_err(|e| {
                    OrchardError::new(
                        ErrorCode::Damaged,
                        format!("a pack record cannot be unpacked: {e}"),
                    )
                })?;
                if n == 0 {
                    break;
                }
                if buf.len() + n > limit {
                    return fail(
                        ErrorCode::Damaged,
                        "a pack record unpacks larger than its limit",
                    );
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            buf
        }
        CODEC_ZSTD => {
            let mut dec = zstd::stream::read::Decoder::new(data).map_err(|e| {
                OrchardError::new(
                    ErrorCode::Damaged,
                    format!("a pack record cannot be unpacked: {e}"),
                )
            })?;
            let mut buf = Vec::with_capacity(raw_len.unwrap_or(1024).min(limit));
            let mut chunk = [0u8; 8192];
            loop {
                let n = dec.read(&mut chunk).map_err(|e| {
                    OrchardError::new(
                        ErrorCode::Damaged,
                        format!("a pack record cannot be unpacked: {e}"),
                    )
                })?;
                if n == 0 {
                    break;
                }
                if buf.len() + n > limit {
                    return fail(
                        ErrorCode::Damaged,
                        "a pack record unpacks larger than its limit",
                    );
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            buf
        }
        _ => {
            return fail(
                ErrorCode::BadFormat,
                format!("unknown codec {codec} in a pack record"),
            )
        }
    };
    if let Some(expected) = raw_len {
        if out.len() != expected {
            return fail(
                ErrorCode::Damaged,
                "a pack record does not unpack to its stated length",
            );
        }
    }
    Ok(out)
}
