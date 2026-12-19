use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub const CHUNKER_FORMAT: u64 = 1;
pub const WHOLE_LIMIT: usize = 4 * 1024 * 1024;
const WINDOW: usize = 32;

pub fn gear_table() -> &'static [i32; 256] {
    static GEAR: OnceLock<[i32; 256]> = OnceLock::new();
    GEAR.get_or_init(|| {
        let mut t = [0i32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let digest = Sha256::digest(format!("orchard:gear:1:{i}").as_bytes());
            *slot = i32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
        }
        t
    })
}

pub fn chunk_params(total: usize) -> (usize, u32, usize) {
    if total <= 256 * 1024 * 1024 {
        (16 * 1024, 16, 256 * 1024)
    } else {
        (256 * 1024, 20, 4 * 1024 * 1024)
    }
}

pub struct Chunker {
    min: usize,
    max: usize,
    shift: u32,
    hash_from: usize,
    buf: Vec<u8>,
    len: usize,
    h: i32,
}

impl Chunker {
    pub fn new(total: usize) -> Self {
        let (min, bits, max) = chunk_params(total);
        Self {
            min,
            max,
            shift: 32 - bits,
            hash_from: min - WINDOW,
            buf: Vec::new(),
            len: 0,
            h: 0,
        }
    }

    pub fn update<F: FnMut(Vec<u8>)>(&mut self, block: &[u8], mut emit: F) {
        let gear = gear_table();
        let n = block.len();
        let mut start = 0usize;
        let mut i = 0usize;
        while i < n {
            if self.len < self.hash_from {
                let step = (self.hash_from - self.len).min(n - i);
                i += step;
                self.len += step;
                continue;
            }
            let mut h = self.h;
            let mut len = self.len;
            let limit = n.min(i + (self.max - len));
            let mut cut: Option<usize> = None;
            while i < limit {
                h = h.wrapping_shl(1).wrapping_add(gear[block[i] as usize]);
                i += 1;
                len += 1;
                if len >= self.min && ((h as u32) >> self.shift) == 0 {
                    cut = Some(i);
                    break;
                }
            }
            if cut.is_none() && len >= self.max {
                cut = Some(i);
            }
            self.h = h;
            self.len = len;
            if let Some(c) = cut {
                if self.buf.is_empty() {
                    emit(block[start..c].to_vec());
                } else {
                    self.buf.extend_from_slice(&block[start..c]);
                    emit(std::mem::take(&mut self.buf));
                }
                self.len = 0;
                self.h = 0;
                start = c;
            }
        }
        if start < n {
            self.buf.extend_from_slice(&block[start..]);
        }
    }

    pub fn end<F: FnMut(Vec<u8>)>(&mut self, mut emit: F) {
        if !self.buf.is_empty() {
            emit(std::mem::take(&mut self.buf));
        }
        self.len = 0;
        self.h = 0;
    }
}

pub fn chunks_of(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut c = Chunker::new(bytes.len());
    c.update(bytes, |p| out.push(p));
    c.end(|p| out.push(p));
    out
}

pub fn features(bytes: &[u8]) -> Vec<i64> {
    let n = bytes.len();
    if n < 64 {
        return Vec::new();
    }
    let gear = gear_table();
    let mut h: i32 = 0;
    let mut m0: i64 = -1;
    let mut m1: i64 = -1;
    let mut m2: i64 = -1;
    for (i, &byte) in bytes.iter().enumerate() {
        h = h.wrapping_shl(1).wrapping_add(gear[byte as usize]);
        if i < WINDOW - 1 {
            continue;
        }
        let hu = h as u32;
        let a = hu.wrapping_mul(0x9e37_79b1) as i64;
        if a > m0 {
            m0 = a;
        }
        let b = hu.wrapping_mul(0x85eb_ca6b).wrapping_add(0x27d4_eb2f) as i64;
        if b > m1 {
            m1 = b;
        }
        let c = (hu ^ (hu >> 15))
            .wrapping_mul(0xc2b2_ae35)
            .wrapping_add(0x1656_67b1) as i64;
        if c > m2 {
            m2 = c;
        }
    }
    vec![m0, 4_294_967_296 + m1, 8_589_934_592 + m2]
}
