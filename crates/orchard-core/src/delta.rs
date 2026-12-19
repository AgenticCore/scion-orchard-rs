use crate::enc::{read_varint, write_varint};
use crate::errors::{fail, ErrorCode, Result};

pub const DELTA_FORMAT: u64 = 1;
const BLOCK: usize = 16;
const MAX_TARGET: usize = 64 * 1024 * 1024;

fn hash_at(b: &[u8], i: usize) -> u32 {
    let w0 = u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let w1 = u32::from_le_bytes([b[i + 4], b[i + 5], b[i + 6], b[i + 7]]);
    let w2 = u32::from_le_bytes([b[i + 8], b[i + 9], b[i + 10], b[i + 11]]);
    let w3 = u32::from_le_bytes([b[i + 12], b[i + 13], b[i + 14], b[i + 15]]);
    let mut h = w0.wrapping_mul(0x9e37_79b1) ^ w1.wrapping_mul(0x85eb_ca6b);
    h = (h ^ (h >> 15)).wrapping_mul(0xc2b2_ae35)
        ^ w2.wrapping_mul(0x27d4_eb2f)
        ^ w3.wrapping_mul(0x1656_67b1);
    h ^ (h >> 13)
}

pub fn make_delta(base: &[u8], target: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(target.len().min(4096) + 16);
    write_varint(&mut out, base.len() as u64);
    write_varint(&mut out, target.len() as u64);

    let push_literal = |out: &mut Vec<u8>, from: usize, to: usize| {
        if to > from {
            out.push(0);
            write_varint(out, (to - from) as u64);
            out.extend_from_slice(&target[from..to]);
        }
    };

    if base.len() < BLOCK || target.len() < BLOCK {
        push_literal(&mut out, 0, target.len());
        return out;
    }

    let mut bits = 8usize;
    while (1usize << bits) < (base.len() / BLOCK) * 2 && bits < 24 {
        bits += 1;
    }
    let mask = (1usize << bits) - 1;
    let mut table = vec![0i32; 1usize << bits];
    let mut i = (base.len() - BLOCK) - ((base.len() - BLOCK) % BLOCK);
    loop {
        table[(hash_at(base, i) as usize) & mask] = (i + 1) as i32;
        if i < BLOCK {
            break;
        }
        i -= BLOCK;
    }

    let mut pos = 0usize;
    let mut pending = 0usize;
    let last_start = target.len() - BLOCK;
    while pos <= last_start {
        let entry = table[(hash_at(target, pos) as usize) & mask];
        if entry <= 0 {
            pos += 1;
            continue;
        }
        let cand = (entry - 1) as usize;
        let max = (base.len() - cand).min(target.len() - pos);
        let mut len = 0usize;
        while len < max && base[cand + len] == target[pos + len] {
            len += 1;
        }
        if len < BLOCK {
            pos += 1;
            continue;
        }
        let mut back = 0usize;
        while back < cand
            && pos - back > pending
            && base[cand - back - 1] == target[pos - back - 1]
        {
            back += 1;
        }
        push_literal(&mut out, pending, pos - back);
        out.push(1);
        write_varint(&mut out, (cand - back) as u64);
        write_varint(&mut out, (len + back) as u64);
        pos += len;
        pending = pos;
    }
    push_literal(&mut out, pending, target.len());
    out
}

pub fn apply_delta(base: &[u8], delta: &[u8], expect_len: Option<usize>) -> Result<Vec<u8>> {
    let (base_len, mut pos) = read_varint(delta, 0)?;
    if base_len as usize != base.len() {
        return fail(ErrorCode::Damaged, "a delta does not fit its base");
    }
    let (target_len, next) = read_varint(delta, pos)?;
    pos = next;
    let target_len = target_len as usize;
    if let Some(exp) = expect_len {
        if target_len != exp {
            return fail(
                ErrorCode::Damaged,
                "a delta states another length than its record",
            );
        }
    }
    if target_len > MAX_TARGET {
        return fail(
            ErrorCode::Damaged,
            "a delta states a length that is too large",
        );
    }
    let mut out = Vec::with_capacity(target_len);
    while pos < delta.len() {
        let op = delta[pos];
        pos += 1;
        match op {
            0 => {
                let (len, next) = read_varint(delta, pos)?;
                pos = next;
                let len = len as usize;
                if pos.checked_add(len).is_none_or(|e| e > delta.len())
                    || out.len() + len > target_len
                {
                    return fail(ErrorCode::Damaged, "a delta runs past its end");
                }
                out.extend_from_slice(&delta[pos..pos + len]);
                pos += len;
            }
            1 => {
                let (off, next) = read_varint(delta, pos)?;
                let (len, next2) = read_varint(delta, next)?;
                pos = next2;
                let off = off as usize;
                let len = len as usize;
                if off.checked_add(len).is_none_or(|e| e > base.len())
                    || out.len() + len > target_len
                {
                    return fail(ErrorCode::Damaged, "a delta copies from outside its base");
                }
                out.extend_from_slice(&base[off..off + len]);
            }
            _ => {
                return fail(
                    ErrorCode::Damaged,
                    format!("unknown step {op} in a delta"),
                )
            }
        }
    }
    if out.len() != target_len {
        return fail(ErrorCode::Damaged, "a delta does not fill its target");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_roundtrip() {
        let base = b"The quick brown fox jumps over the lazy dog repeatedly in a long document.";
        let target = b"The quick brown fox leaps over the lazy dog repeatedly in a longer document!";
        let d = make_delta(base, target);
        let applied = apply_delta(base, &d, Some(target.len())).unwrap();
        assert_eq!(applied, target);
    }
}
