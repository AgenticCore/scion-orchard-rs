use crate::types::{ExtractedFileWords, ExtractedSection};
use flate2::read::ZlibDecoder;
use crate::types::mask_text_str;
use std::io::Read;

const MAX_MEDIA_BYTES: usize = 64 * 1024 * 1024;

pub fn extract_media(path: &str, bytes: &[u8]) -> ExtractedFileWords {
    if bytes.len() > MAX_MEDIA_BYTES {
        return ExtractedFileWords {
            state: "refused".to_string(),
            refused: Some("media file exceeds maximum safe size".to_string()),
            masked: 0,
            sections: Vec::new(),
            problems: Vec::new(),
        };
    }

    let lower = path.to_ascii_lowercase();
    let res = if lower.ends_with(".png") {
        extract_png(bytes)
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        extract_jpeg(bytes)
    } else if lower.ends_with(".vtt") || lower.ends_with(".srt") {
        extract_subtitles(bytes)
    } else if lower.ends_with(".mp3") {
        extract_mp3(bytes)
    } else if lower.ends_with(".wav") {
        extract_wav(bytes)
    } else if lower.ends_with(".flac") || lower.ends_with(".ogg") {
        extract_vorbis_like(bytes)
    } else if lower.ends_with(".mp4") || lower.ends_with(".m4a") {
        extract_mp4(bytes)
    } else {
        Ok(Vec::new())
    };

    match res {
        Err(msg) => ExtractedFileWords {
            state: "refused".to_string(),
            refused: Some(msg),
            masked: 0,
            sections: Vec::new(),
            problems: Vec::new(),
        },
        Ok(raw_sections) => {
            let mut masked_total = 0usize;
            let mut sections = Vec::new();
            for sec in raw_sections {
                let mut lines = Vec::new();
                for l in sec.lines {
                    let (m, fc) = mask_text_str(&l);
                    masked_total += fc;
                    if !m.trim().is_empty() {
                        lines.push(m);
                    }
                }
                if !lines.is_empty() {
                    sections.push(ExtractedSection {
                        title: sec.title,
                        lines,
                    });
                }
            }
            ExtractedFileWords {
                state: "read".to_string(),
                refused: None,
                masked: masked_total,
                sections,
                problems: Vec::new(),
            }
        }
    }
}

fn extract_png(bytes: &[u8]) -> Result<Vec<ExtractedSection>, String> {
    if bytes.len() < 8 || &bytes[0..8] != b"\x89PNG\r\n\x1a\n" {
        return Err("not a valid PNG file".to_string());
    }
    let mut pos = 8usize;
    let mut lines = Vec::new();
    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let kind = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.saturating_add(len);
        if data_end + 4 > bytes.len() {
            break;
        }
        let data = &bytes[data_start..data_end];
        if kind == b"tEXt" {
            if let Some(nul) = data.iter().position(|&b| b == 0) {
                let k = String::from_utf8_lossy(&data[..nul]);
                let v = String::from_utf8_lossy(&data[nul + 1..]);
                lines.push(format!("{k}: {v}"));
            }
        } else if kind == b"zTXt" {
            if let Some(nul) = data.iter().position(|&b| b == 0) {
                if nul + 2 <= data.len() && data[nul + 1] == 0 {
                    let k = String::from_utf8_lossy(&data[..nul]);
                    let mut dec = ZlibDecoder::new(&data[nul + 2..]).take(256 * 1024);
                    let mut buf = Vec::new();
                    if dec.read_to_end(&mut buf).is_ok() {
                        let v = String::from_utf8_lossy(&buf);
                        lines.push(format!("{k}: {v}"));
                    }
                }
            }
        } else if kind == b"iTXt" {
            if let Some(nul) = data.iter().position(|&b| b == 0) {
                let k = String::from_utf8_lossy(&data[..nul]);
                if nul + 3 < data.len() {
                    let rest = &data[nul + 3..];
                    // skip language tag + translated keyword
                    let mut parts = rest.splitn(3, |&b| b == 0);
                    let _ = parts.next();
                    let _ = parts.next();
                    if let Some(text_bytes) = parts.next() {
                        let v = String::from_utf8_lossy(text_bytes);
                        lines.push(format!("{k}: {v}"));
                    }
                }
            }
        } else if kind == b"IEND" {
            break;
        }
        pos = data_end + 4;
    }
    if lines.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(vec![ExtractedSection {
            title: "PNG text".to_string(),
            lines,
        }])
    }
}

fn extract_jpeg(bytes: &[u8]) -> Result<Vec<ExtractedSection>, String> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err("not a valid JPEG file".to_string());
    }
    let mut pos = 2usize;
    let mut lines = Vec::new();
    while pos + 4 <= bytes.len() {
        if bytes[pos] != 0xFF {
            break;
        }
        let marker = bytes[pos + 1];
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        let len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        if len < 2 || pos + 2 + len > bytes.len() {
            break;
        }
        let payload = &bytes[pos + 4..pos + 2 + len];
        if marker == 0xFE {
            // COM comment
            lines.push(String::from_utf8_lossy(payload).trim().to_string());
        } else if marker == 0xE1 {
            // APP1 XMP or EXIF
            let s = String::from_utf8_lossy(payload);
            if s.contains("http://ns.adobe.com/xap") {
                for l in s.lines() {
                    let t = l.trim();
                    if !t.is_empty() && !t.starts_with("<?") {
                        lines.push(t.to_string());
                    }
                }
            }
        }
        pos += 2 + len;
    }
    if lines.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(vec![ExtractedSection {
            title: "JPEG metadata".to_string(),
            lines,
        }])
    }
}

fn extract_subtitles(bytes: &[u8]) -> Result<Vec<ExtractedSection>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "subtitles are not valid UTF-8")?;
    let mut lines = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        if t.is_empty()
            || t == "WEBVTT"
            || t.contains("-->")
            || t.chars().all(|c| c.is_ascii_digit())
        {
            continue;
        }
        lines.push(t.to_string());
    }
    if lines.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(vec![ExtractedSection {
            title: "Subtitles".to_string(),
            lines,
        }])
    }
}

fn extract_mp3(bytes: &[u8]) -> Result<Vec<ExtractedSection>, String> {
    let mut lines = Vec::new();
    if bytes.len() >= 10 && &bytes[0..3] == b"ID3" {
        let size = (((bytes[6] & 0x7f) as usize) << 21)
            | (((bytes[7] & 0x7f) as usize) << 14)
            | (((bytes[8] & 0x7f) as usize) << 7)
            | ((bytes[9] & 0x7f) as usize);
        let end = (10 + size).min(bytes.len());
        let mut pos = 10usize;
        while pos + 10 <= end {
            let fid = &bytes[pos..pos + 4];
            if fid[0] == 0 {
                break;
            }
            let fsize =
                u32::from_be_bytes([bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7]])
                    as usize;
            if fsize == 0 || pos + 10 + fsize > end {
                break;
            }
            if fid[0] == b'T' {
                let frame_data = &bytes[pos + 10..pos + 10 + fsize];
                if frame_data.len() > 1 {
                    let val = String::from_utf8_lossy(&frame_data[1..])
                        .trim_matches('\0')
                        .trim()
                        .to_string();
                    if !val.is_empty() {
                        lines.push(format!("{}: {}", String::from_utf8_lossy(fid), val));
                    }
                }
            }
            pos += 10 + fsize;
        }
    }
    if bytes.len() >= 128 && &bytes[bytes.len() - 128..bytes.len() - 125] == b"TAG" {
        let tail = &bytes[bytes.len() - 128..];
        let title = String::from_utf8_lossy(&tail[3..33])
            .trim_matches('\0')
            .trim()
            .to_string();
        let artist = String::from_utf8_lossy(&tail[33..63])
            .trim_matches('\0')
            .trim()
            .to_string();
        if !title.is_empty() {
            lines.push(format!("Title: {title}"));
        }
        if !artist.is_empty() {
            lines.push(format!("Artist: {artist}"));
        }
    }
    if lines.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(vec![ExtractedSection {
            title: "ID3 tags".to_string(),
            lines,
        }])
    }
}

fn extract_wav(bytes: &[u8]) -> Result<Vec<ExtractedSection>, String> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err("not a valid WAV file".to_string());
    }
    let mut pos = 12usize;
    let mut lines = Vec::new();
    while pos + 8 <= bytes.len() {
        let id = &bytes[pos..pos + 4];
        let sz = u32::from_le_bytes([bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7]])
            as usize;
        let data_end = (pos + 8 + sz).min(bytes.len());
        if id == b"LIST" && pos + 12 <= data_end && &bytes[pos + 8..pos + 12] == b"INFO" {
            let mut ipos = pos + 12;
            while ipos + 8 <= data_end {
                let tag = String::from_utf8_lossy(&bytes[ipos..ipos + 4]);
                let isz = u32::from_le_bytes([
                    bytes[ipos + 4],
                    bytes[ipos + 5],
                    bytes[ipos + 6],
                    bytes[ipos + 7],
                ]) as usize;
                let iend = (ipos + 8 + isz).min(data_end);
                let val = String::from_utf8_lossy(&bytes[ipos + 8..iend])
                    .trim_matches('\0')
                    .trim()
                    .to_string();
                if !val.is_empty() {
                    lines.push(format!("{tag}: {val}"));
                }
                ipos = iend + (isz % 2);
            }
        }
        pos = data_end + (sz % 2);
    }
    if lines.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(vec![ExtractedSection {
            title: "WAV INFO".to_string(),
            lines,
        }])
    }
}

fn extract_vorbis_like(bytes: &[u8]) -> Result<Vec<ExtractedSection>, String> {
    if bytes.len() < 4 || (&bytes[0..4] != b"fLaC" && &bytes[0..4] != b"OggS") {
        return Err("not a valid FLAC/Ogg file".to_string());
    }
    // Lightweight safe scan for Vorbis KEY=VALUE pairs in header block
    let scan_end = bytes.len().min(65536);
    let text = String::from_utf8_lossy(&bytes[..scan_end]);
    let mut lines = Vec::new();
    for key in ["TITLE=", "ARTIST=", "ALBUM=", "COMMENT=", "DESCRIPTION="] {
        if let Some(pos) = text.find(key) {
            let rest = &text[pos..];
            let val: String = rest
                .chars()
                .take(200)
                .take_while(|c| !c.is_control())
                .collect();
            if !val.is_empty() {
                lines.push(val);
            }
        }
    }
    if lines.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(vec![ExtractedSection {
            title: "Audio comments".to_string(),
            lines,
        }])
    }
}

fn extract_mp4(bytes: &[u8]) -> Result<Vec<ExtractedSection>, String> {
    if bytes.len() < 12 || &bytes[4..8] != b"ftyp" {
        return Err("not a valid MP4/M4A file".to_string());
    }
    let mut lines = Vec::new();
    for atom in [b"\xa9nam", b"\xa9ART", b"\xa9cmt", b"desc"] {
        if let Some(pos) = bytes.windows(4).position(|w| w == atom) {
            if let Some(dpos) = bytes[pos..bytes.len().min(pos + 64)]
                .windows(4)
                .position(|w| w == b"data")
            {
                let start = pos + dpos + 12;
                if start < bytes.len() {
                    let end = (start + 200).min(bytes.len());
                    let s: String = String::from_utf8_lossy(&bytes[start..end])
                        .chars()
                        .take_while(|c| !c.is_control())
                        .collect();
                    if !s.trim().is_empty() {
                        lines.push(s.trim().to_string());
                    }
                }
            }
        }
    }
    if lines.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(vec![ExtractedSection {
            title: "MP4 metadata".to_string(),
            lines,
        }])
    }
}
