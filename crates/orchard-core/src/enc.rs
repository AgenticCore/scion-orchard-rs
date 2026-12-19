use crate::errors::{fail, ErrorCode, Result};
use std::collections::BTreeMap;

pub const ENCODING_FORMAT: u64 = 1;

const T_NULL: u8 = 0;
const T_FALSE: u8 = 1;
const T_TRUE: u8 = 2;
const T_UINT: u8 = 3;
const T_NINT: u8 = 4;
const T_BYTES: u8 = 5;
const T_TEXT: u8 = 6;
const T_LIST: u8 = 7;
const T_MAP: u8 = 8;

const MAX_DEPTH: usize = 64;
const MAX_SAFE_INT: i64 = (1i64 << 53) - 1;
const MIN_SAFE_INT: i64 = -MAX_SAFE_INT;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    List(Vec<Value>),
    Map(BTreeMap<String, Value>),
}

impl Value {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(n) if *n >= 0 => Some(*n as u64),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Self::List(l) => Some(l.as_slice()),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }
}

pub fn write_varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(((n & 0x7f) as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

pub fn varint_bytes(n: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    write_varint(&mut out, n);
    out
}

pub fn read_varint(buf: &[u8], mut pos: usize) -> Result<(u64, usize)> {
    let mut n: u64 = 0;
    let mut shift: u32 = 0;
    for i in 0..8 {
        if pos >= buf.len() {
            return fail(ErrorCode::BadEncoding, "the bytes end too early");
        }
        let b = buf[pos];
        pos += 1;
        n += u64::from(b & 0x7f) << shift;
        if b < 0x80 {
            if i > 0 && b == 0 {
                return fail(ErrorCode::BadEncoding, "a number is not in its shortest form");
            }
            if n > MAX_SAFE_INT as u64 {
                return fail(ErrorCode::BadEncoding, "a number is too large");
            }
            return Ok((n, pos));
        }
        shift += 7;
    }
    fail(ErrorCode::BadEncoding, "a number is too long")
}

fn write_value(out: &mut Vec<u8>, v: &Value, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return fail(ErrorCode::BadEncoding, "value is nested too deep to encode");
    }
    match v {
        Value::Null => out.push(T_NULL),
        Value::Bool(false) => out.push(T_FALSE),
        Value::Bool(true) => out.push(T_TRUE),
        Value::Int(n) => {
            if *n < MIN_SAFE_INT || *n > MAX_SAFE_INT {
                return fail(
                    ErrorCode::BadEncoding,
                    format!("only safe whole numbers can be encoded, got {n}"),
                );
            }
            if *n >= 0 {
                out.push(T_UINT);
                write_varint(out, *n as u64);
            } else {
                out.push(T_NINT);
                write_varint(out, (-1 - *n) as u64);
            }
        }
        Value::Bytes(b) => {
            out.push(T_BYTES);
            write_varint(out, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            let b = s.as_bytes();
            out.push(T_TEXT);
            write_varint(out, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::List(items) => {
            out.push(T_LIST);
            write_varint(out, items.len() as u64);
            for item in items {
                write_value(out, item, depth + 1)?;
            }
        }
        Value::Map(map) => {
            // Rust String Ord compares UTF-8 bytes lexicographically — identical to Buffer.compare.
            out.push(T_MAP);
            write_varint(out, map.len() as u64);
            for (k, val) in map {
                let kb = k.as_bytes();
                write_varint(out, kb.len() as u64);
                out.extend_from_slice(kb);
                write_value(out, val, depth + 1)?;
            }
        }
    }
    Ok(())
}

pub fn encode(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    write_value(&mut out, value, 0)?;
    Ok(out)
}

fn take<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
    if pos.checked_add(n).is_none_or(|end| end > buf.len()) {
        return fail(ErrorCode::BadEncoding, "the bytes end too early");
    }
    let slice = &buf[*pos..*pos + n];
    *pos += n;
    Ok(slice)
}

fn read_value(buf: &[u8], pos: &mut usize, depth: usize) -> Result<Value> {
    if depth > MAX_DEPTH {
        return fail(ErrorCode::BadEncoding, "the bytes are nested too deep");
    }
    if *pos >= buf.len() {
        return fail(ErrorCode::BadEncoding, "the bytes end too early");
    }
    let t = buf[*pos];
    *pos += 1;
    match t {
        T_NULL => Ok(Value::Null),
        T_FALSE => Ok(Value::Bool(false)),
        T_TRUE => Ok(Value::Bool(true)),
        T_UINT => {
            let (n, next) = read_varint(buf, *pos)?;
            *pos = next;
            Ok(Value::Int(n as i64))
        }
        T_NINT => {
            let (raw, next) = read_varint(buf, *pos)?;
            *pos = next;
            let n = -1i64 - (raw as i64);
            if n < MIN_SAFE_INT {
                return fail(ErrorCode::BadEncoding, "a number is too large");
            }
            Ok(Value::Int(n))
        }
        T_BYTES => {
            let (len, next) = read_varint(buf, *pos)?;
            *pos = next;
            let raw = take(buf, pos, len as usize)?;
            Ok(Value::Bytes(raw.to_vec()))
        }
        T_TEXT => {
            let (len, next) = read_varint(buf, *pos)?;
            *pos = next;
            let raw = take(buf, pos, len as usize)?;
            let s = std::str::from_utf8(raw)
                .map_err(|_| crate::errors::OrchardError::new(ErrorCode::BadEncoding, "text is not valid UTF-8"))?;
            Ok(Value::Text(s.to_string()))
        }
        T_LIST => {
            let (n, next) = read_varint(buf, *pos)?;
            *pos = next;
            let count = n as usize;
            let mut out = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                out.push(read_value(buf, pos, depth + 1)?);
            }
            Ok(Value::List(out))
        }
        T_MAP => {
            let (n, next) = read_varint(buf, *pos)?;
            *pos = next;
            let count = n as usize;
            let mut out = BTreeMap::new();
            let mut last: Option<&[u8]> = None;
            for _ in 0..count {
                let (klen, next_k) = read_varint(buf, *pos)?;
                *pos = next_k;
                let kb = take(buf, pos, klen as usize)?;
                if let Some(prev) = last {
                    if prev >= kb {
                        return fail(
                            ErrorCode::BadEncoding,
                            "map keys are not sorted or a key is there twice",
                        );
                    }
                }
                last = Some(kb);
                let k = std::str::from_utf8(kb).map_err(|_| {
                    crate::errors::OrchardError::new(
                        ErrorCode::BadEncoding,
                        "a map key is not valid UTF-8",
                    )
                })?;
                let val = read_value(buf, pos, depth + 1)?;
                out.insert(k.to_string(), val);
            }
            Ok(Value::Map(out))
        }
        _ => fail(ErrorCode::BadEncoding, format!("unknown type byte {t}")),
    }
}

pub fn decode(bytes: &[u8]) -> Result<Value> {
    let mut pos = 0;
    let v = read_value(bytes, &mut pos, 0)?;
    if pos != bytes.len() {
        return fail(ErrorCode::BadEncoding, "there are extra bytes after the value");
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_types() {
        let mut m = BTreeMap::new();
        m.insert("b".to_string(), Value::Int(-1));
        m.insert("a".to_string(), Value::Int(0));
        m.insert("c".to_string(), Value::Bytes(vec![1, 2, 3]));
        m.insert("d".to_string(), Value::Text("hello".to_string()));
        m.insert(
            "e".to_string(),
            Value::List(vec![Value::Null, Value::Bool(false), Value::Bool(true), Value::Int(128)]),
        );
        let v = Value::Map(m);
        let bytes = encode(&v).unwrap();
        let decoded = decode(&bytes).unwrap();
        assert_eq!(v, decoded);
    }

    #[test]
    fn rejects_non_shortest_varint_and_trailing_bytes() {
        // T_UINT with non-shortest 0x80 0x00
        assert!(decode(&[T_UINT, 0x80, 0x00]).is_err());
        // Trailing byte after T_NULL
        assert!(decode(&[T_NULL, 0x00]).is_err());
    }
}
