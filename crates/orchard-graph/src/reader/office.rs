use crate::types::{ExtractedFileWords, ExtractedSection};
use flate2::read::DeflateDecoder;
use crate::types::mask_text_str;
use std::collections::BTreeMap;
use std::io::Read;

const MAX_OFFICE_BYTES: usize = 50 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 2000;
const MAX_UNCOMPRESSED_TOTAL: usize = 64 * 1024 * 1024;
const MAX_RATIO: usize = 100;

struct ZipEntry {
    name: String,
    data: Vec<u8>,
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Safe ZIP reader with zip-bomb and path-traversal guards.
fn parse_safe_zip(bytes: &[u8]) -> Result<Vec<ZipEntry>, String> {
    if bytes.len() > MAX_OFFICE_BYTES {
        return Err("office file exceeds maximum safe size".to_string());
    }
    if bytes.len() < 22 || &bytes[0..2] != b"PK" {
        return Err("not a valid zip/office archive".to_string());
    }
    // Locate EOCD
    let search_start = bytes.len().saturating_sub(65557);
    let mut eocd = None;
    for i in (search_start..=bytes.len() - 22).rev() {
        if &bytes[i..i + 4] == b"PK\x05\x06" {
            eocd = Some(i);
            break;
        }
    }
    let eocd_off = eocd.ok_or_else(|| "missing zip end-of-central-directory".to_string())?;
    let total_entries = read_u16(bytes, eocd_off + 10) as usize;
    let cd_size = read_u32(bytes, eocd_off + 12) as usize;
    let cd_off = read_u32(bytes, eocd_off + 16) as usize;

    if total_entries > MAX_ZIP_ENTRIES {
        return Err("zip archive has too many entries".to_string());
    }
    if cd_off + cd_size > bytes.len() {
        return Err("corrupt zip central directory".to_string());
    }

    let mut out = Vec::new();
    let mut pos = cd_off;
    let mut total_uncompressed = 0usize;

    for _ in 0..total_entries {
        if pos + 46 > bytes.len() || &bytes[pos..pos + 4] != b"PK\x01\x02" {
            return Err("corrupt zip central directory header".to_string());
        }
        let method = read_u16(bytes, pos + 10);
        let comp_size = read_u32(bytes, pos + 20) as usize;
        let uncomp_size = read_u32(bytes, pos + 24) as usize;
        let name_len = read_u16(bytes, pos + 28) as usize;
        let extra_len = read_u16(bytes, pos + 30) as usize;
        let comment_len = read_u16(bytes, pos + 32) as usize;
        let lfh_off = read_u32(bytes, pos + 42) as usize;

        if pos + 46 + name_len > bytes.len() {
            return Err("truncated zip entry name".to_string());
        }
        let name = String::from_utf8_lossy(&bytes[pos + 46..pos + 46 + name_len]).to_string();
        pos += 46 + name_len + extra_len + comment_len;

        if name.starts_with('/')
            || name.starts_with('\\')
            || name.contains("..")
            || name.contains('\0')
        {
            return Err(format!("unsafe archive path: {name}"));
        }
        if comp_size > 0 && uncomp_size / comp_size.max(1) > MAX_RATIO && uncomp_size > 1024 * 1024
        {
            return Err("zip bomb ratio limit exceeded".to_string());
        }
        total_uncompressed = total_uncompressed.saturating_add(uncomp_size);
        if total_uncompressed > MAX_UNCOMPRESSED_TOTAL {
            return Err("zip uncompressed size limit exceeded".to_string());
        }
        if !name.ends_with(".xml") {
            continue;
        }
        if lfh_off + 30 > bytes.len() || &bytes[lfh_off..lfh_off + 4] != b"PK\x03\x04" {
            return Err("corrupt zip local header".to_string());
        }
        let l_name_len = read_u16(bytes, lfh_off + 26) as usize;
        let l_extra_len = read_u16(bytes, lfh_off + 28) as usize;
        let data_off = lfh_off + 30 + l_name_len + l_extra_len;
        if data_off + comp_size > bytes.len() {
            return Err("truncated zip entry data".to_string());
        }
        let raw = &bytes[data_off..data_off + comp_size];
        let data = match method {
            0 => raw.to_vec(),
            8 => {
                let mut dec = DeflateDecoder::new(raw).take((MAX_UNCOMPRESSED_TOTAL + 1) as u64);
                let mut buf = Vec::new();
                dec.read_to_end(&mut buf)
                    .map_err(|_| "failed to deflate zip entry".to_string())?;
                if buf.len() > MAX_UNCOMPRESSED_TOTAL {
                    return Err("zip bomb detected during inflate".to_string());
                }
                buf
            }
            _ => continue,
        };
        out.push(ZipEntry { name, data });
    }
    Ok(out)
}

fn decode_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Extract text inside XML tags matching `<prefix:tag ...>text</prefix:tag>` or `<tag>text</tag>`.
fn extract_xml_tag_texts(xml: &str, tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let open_pat = format!("<{tag}");
    let close_pat = format!("</{tag}>");
    let mut rest = xml;
    while let Some(pos) = rest.find(&open_pat) {
        rest = &rest[pos + open_pat.len()..];
        let Some(gt) = rest.find('>') else { break };
        if rest[..gt].ends_with('/') {
            rest = &rest[gt + 1..];
            continue;
        }
        rest = &rest[gt + 1..];
        let Some(end) = rest.find(&close_pat) else {
            break;
        };
        let inner = decode_xml_entities(&rest[..end]).trim().to_string();
        if !inner.is_empty() {
            out.push(inner);
        }
        rest = &rest[end + close_pat.len()..];
    }
    out
}

pub fn extract_office(path: &str, bytes: &[u8]) -> ExtractedFileWords {
    let lower = path.to_ascii_lowercase();
    let entries = match parse_safe_zip(bytes) {
        Ok(e) => e,
        Err(msg) => {
            return ExtractedFileWords {
                state: "refused".to_string(),
                refused: Some(msg),
                masked: 0,
                sections: Vec::new(),
                problems: Vec::new(),
            };
        }
    };

    let mut sections = Vec::new();
    let mut masked_total = 0usize;

    if lower.ends_with(".pptx") {
        let mut slides: BTreeMap<usize, String> = BTreeMap::new();
        for e in entries {
            if let Some(rest) = e.name.strip_prefix("ppt/slides/slide") {
                if let Some(num_str) = rest.strip_suffix(".xml") {
                    if let Ok(num) = num_str.parse::<usize>() {
                        slides.insert(num, String::from_utf8_lossy(&e.data).to_string());
                    }
                }
            }
        }
        for (num, xml) in slides {
            let texts = extract_xml_tag_texts(&xml, "a:t");
            let mut lines = Vec::new();
            for t in texts {
                let (m, fc) = mask_text_str(&t);
                masked_total += fc;
                if !m.trim().is_empty() {
                    lines.push(m);
                }
            }
            if !lines.is_empty() {
                sections.push(ExtractedSection {
                    title: format!("Slide {num}"),
                    lines,
                });
            }
        }
    } else if lower.ends_with(".docx") {
        if let Some(doc) = entries.into_iter().find(|e| e.name == "word/document.xml") {
            let xml = String::from_utf8_lossy(&doc.data);
            let texts = extract_xml_tag_texts(&xml, "w:t");
            let mut lines = Vec::new();
            for t in texts {
                let (m, fc) = mask_text_str(&t);
                masked_total += fc;
                if !m.trim().is_empty() {
                    lines.push(m);
                }
            }
            if !lines.is_empty() {
                sections.push(ExtractedSection {
                    title: "Document".to_string(),
                    lines,
                });
            }
        }
    } else if lower.ends_with(".xlsx") {
        let shared_strings: Vec<String> = entries
            .iter()
            .find(|e| e.name == "xl/sharedStrings.xml")
            .map(|e| {
                let xml = String::from_utf8_lossy(&e.data);
                extract_xml_tag_texts(&xml, "t")
            })
            .unwrap_or_default();

        let mut sheets: BTreeMap<usize, String> = BTreeMap::new();
        for e in entries {
            if let Some(rest) = e.name.strip_prefix("xl/worksheets/sheet") {
                if let Some(num_str) = rest.strip_suffix(".xml") {
                    if let Ok(num) = num_str.parse::<usize>() {
                        sheets.insert(num, String::from_utf8_lossy(&e.data).to_string());
                    }
                }
            }
        }
        for (num, xml) in sheets {
            let mut lines = Vec::new();
            for raw in extract_xml_tag_texts(&xml, "t") {
                let (m, fc) = mask_text_str(&raw);
                masked_total += fc;
                lines.push(m);
            }
            for raw in extract_xml_tag_texts(&xml, "v") {
                let val = raw
                    .parse::<usize>()
                    .ok()
                    .and_then(|idx| shared_strings.get(idx))
                    .cloned()
                    .unwrap_or(raw);
                let (m, fc) = mask_text_str(&val);
                masked_total += fc;
                if !m.trim().is_empty() {
                    lines.push(m);
                }
            }
            if !lines.is_empty() {
                sections.push(ExtractedSection {
                    title: format!("Sheet {num}"),
                    lines,
                });
            }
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
