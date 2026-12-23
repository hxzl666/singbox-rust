/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Protocol constants, wire formats, cryptographic derivations, and state-machine
 * semantics in this crate are derived from Psiphon Inc.'s `psiphon-tunnel-core`
 * (GPL-3.0-or-later) via clean-room specification analysis.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! Minimal RFC 8949 deterministic CBOR encoder/decoder for Psiphon integer-keyed
//! wire records (`fxamacker/cbor` `keyasint` compatibility) without external CBOR
//! crate dependencies.
//!
//! Supports major types 0 (unsigned int), 1 (negative int), 2 (byte string),
//! 3 (text string), 4 (array), 5 (map), and 7 (`false`, `true`, `null`, `f64`).

use std::collections::BTreeMap;
use thiserror::Error;

/// Maximum nesting depth permitted during CBOR decoding to prevent stack overflow.
pub const MAX_CBOR_DEPTH: usize = 32;

/// Errors returned while encoding or decoding CBOR payloads.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CborError {
    #[error("unexpected end of CBOR input")]
    UnexpectedEof,
    #[error("trailing bytes after CBOR value: {0} bytes")]
    TrailingBytes(usize),
    #[error("unsupported CBOR additional info {0} for major type {1}")]
    UnsupportedAdditionalInfo(u8, u8),
    #[error("unsupported CBOR simple value or float: 0x{0:02x}")]
    UnsupportedSimple(u8),
    #[error("invalid UTF-8 in CBOR text string: {0}")]
    InvalidUtf8(String),
    #[error("CBOR integer overflow")]
    IntegerOverflow,
    #[error("CBOR nesting depth exceeded")]
    MaxDepthExceeded,
    #[error("unexpected CBOR value type: expected {expected}")]
    TypeMismatch { expected: &'static str },
    #[error("duplicate integer map key {0}")]
    DuplicateIntKey(u64),
}

/// Generic CBOR data item supporting the subset used by Psiphon `inproxy`,
/// `osl`, and `tactics` wire formats.
#[derive(Debug, Clone, PartialEq)]
pub enum CborValue {
    Unsigned(u64),
    Negative(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Bool(bool),
    Null,
    Float(f64),
}

impl CborValue {
    /// Construct a CBOR signed integer (`Unsigned` if `>= 0`, `Negative` if `< 0`).
    pub fn from_i64(v: i64) -> Self {
        if v >= 0 {
            CborValue::Unsigned(v as u64)
        } else {
            CborValue::Negative(v)
        }
    }

    pub fn as_u64(&self) -> Result<u64, CborError> {
        match *self {
            CborValue::Unsigned(v) => Ok(v),
            _ => Err(CborError::TypeMismatch {
                expected: "unsigned integer",
            }),
        }
    }

    pub fn as_i64(&self) -> Result<i64, CborError> {
        match *self {
            CborValue::Unsigned(v) => i64::try_from(v).map_err(|_| CborError::IntegerOverflow),
            CborValue::Negative(v) => Ok(v),
            _ => Err(CborError::TypeMismatch {
                expected: "integer",
            }),
        }
    }

    pub fn as_i32(&self) -> Result<i32, CborError> {
        i32::try_from(self.as_i64()?).map_err(|_| CborError::IntegerOverflow)
    }

    pub fn as_bool(&self) -> Result<bool, CborError> {
        match *self {
            CborValue::Bool(b) => Ok(b),
            _ => Err(CborError::TypeMismatch { expected: "bool" }),
        }
    }

    pub fn as_f64(&self) -> Result<f64, CborError> {
        match *self {
            CborValue::Float(f) => Ok(f),
            CborValue::Unsigned(v) => Ok(v as f64),
            CborValue::Negative(v) => Ok(v as f64),
            _ => Err(CborError::TypeMismatch { expected: "float" }),
        }
    }

    pub fn as_bytes(&self) -> Result<&[u8], CborError> {
        match self {
            CborValue::Bytes(b) => Ok(b.as_slice()),
            _ => Err(CborError::TypeMismatch {
                expected: "byte string",
            }),
        }
    }

    pub fn as_text(&self) -> Result<&str, CborError> {
        match self {
            CborValue::Text(s) => Ok(s.as_str()),
            _ => Err(CborError::TypeMismatch {
                expected: "text string",
            }),
        }
    }

    pub fn as_array(&self) -> Result<&[CborValue], CborError> {
        match self {
            CborValue::Array(items) => Ok(items.as_slice()),
            _ => Err(CborError::TypeMismatch { expected: "array" }),
        }
    }

    /// Decode a CBOR map with non-negative integer keys (`keyasint`) into an ordered map.
    pub fn into_int_map(self) -> Result<BTreeMap<u64, CborValue>, CborError> {
        match self {
            CborValue::Map(entries) => {
                let mut map = BTreeMap::new();
                for (k, v) in entries {
                    let key = k.as_u64()?;
                    if map.insert(key, v).is_some() {
                        return Err(CborError::DuplicateIntKey(key));
                    }
                }
                Ok(map)
            }
            _ => Err(CborError::TypeMismatch {
                expected: "integer-keyed map",
            }),
        }
    }
}

/// Builder for integer-keyed CBOR maps matching `cbor:"N,keyasint,omitempty"`.
#[derive(Debug, Default)]
pub struct IntMapEncoder {
    entries: BTreeMap<u64, CborValue>,
}

impl IntMapEncoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: u64, value: CborValue) {
        self.entries.insert(key, value);
    }

    pub fn insert_bool_if_true(&mut self, key: u64, value: bool) {
        if value {
            self.entries.insert(key, CborValue::Bool(true));
        }
    }

    pub fn insert_i32_if_nonzero(&mut self, key: u64, value: i32) {
        if value != 0 {
            self.entries.insert(key, CborValue::from_i64(i64::from(value)));
        }
    }

    pub fn insert_i64_if_nonzero(&mut self, key: u64, value: i64) {
        if value != 0 {
            self.entries.insert(key, CborValue::from_i64(value));
        }
    }

    pub fn insert_u64_if_nonzero(&mut self, key: u64, value: u64) {
        if value != 0 {
            self.entries.insert(key, CborValue::Unsigned(value));
        }
    }

    pub fn insert_bytes_if_nonempty(&mut self, key: u64, value: &[u8]) {
        if !value.is_empty() {
            self.entries.insert(key, CborValue::Bytes(value.to_vec()));
        }
    }

    pub fn insert_text_if_nonempty(&mut self, key: u64, value: &str) {
        if !value.is_empty() {
            self.entries.insert(key, CborValue::Text(value.to_owned()));
        }
    }

    pub fn finish(self) -> CborValue {
        let pairs = self
            .entries
            .into_iter()
            .map(|(k, v)| (CborValue::Unsigned(k), v))
            .collect();
        CborValue::Map(pairs)
    }

    pub fn encode(self) -> Vec<u8> {
        encode(&self.finish())
    }
}

/// Encode a [`CborValue`] into canonical CBOR bytes.
pub fn encode(value: &CborValue) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

fn encode_header(major: u8, arg: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if arg < 24 {
        out.push(prefix | (arg as u8));
    } else if arg <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(arg as u8);
    } else if arg <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

fn encode_into(value: &CborValue, out: &mut Vec<u8>) {
    match value {
        CborValue::Unsigned(v) => encode_header(0, *v, out),
        CborValue::Negative(v) => {
            debug_assert!(*v < 0);
            // RFC 8949 major type 1 encodes (-1 - n) where n = (-1 - v) as u64.
            let n = (-1_i128 - i128::from(*v)) as u64;
            encode_header(1, n, out);
        }
        CborValue::Bytes(bytes) => {
            encode_header(2, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        CborValue::Text(text) => {
            encode_header(3, text.len() as u64, out);
            out.extend_from_slice(text.as_bytes());
        }
        CborValue::Array(items) => {
            encode_header(4, items.len() as u64, out);
            for item in items {
                encode_into(item, out);
            }
        }
        CborValue::Map(entries) => {
            encode_header(5, entries.len() as u64, out);
            for (k, v) in entries {
                encode_into(k, out);
                encode_into(v, out);
            }
        }
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Null => out.push(0xf6),
        CborValue::Float(f) => {
            out.push(0xfb);
            out.extend_from_slice(&f.to_bits().to_be_bytes());
        }
    }
}

/// Decode a single [`CborValue`] from `input`, rejecting trailing bytes.
pub fn decode(input: &[u8]) -> Result<CborValue, CborError> {
    let mut cursor = 0usize;
    let value = decode_item(input, &mut cursor, 0)?;
    if cursor != input.len() {
        return Err(CborError::TrailingBytes(input.len() - cursor));
    }
    Ok(value)
}

fn read_byte(input: &[u8], cursor: &mut usize) -> Result<u8, CborError> {
    let b = *input.get(*cursor).ok_or(CborError::UnexpectedEof)?;
    *cursor += 1;
    Ok(b)
}

fn read_exact<'a>(input: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], CborError> {
    let end = cursor.checked_add(len).ok_or(CborError::UnexpectedEof)?;
    if end > input.len() {
        return Err(CborError::UnexpectedEof);
    }
    let slice = &input[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn read_arg(major: u8, info: u8, input: &[u8], cursor: &mut usize) -> Result<u64, CborError> {
    match info {
        0..=23 => Ok(u64::from(info)),
        24 => Ok(u64::from(read_byte(input, cursor)?)),
        25 => {
            let b = read_exact(input, cursor, 2)?;
            Ok(u64::from(u16::from_be_bytes([b[0], b[1]])))
        }
        26 => {
            let b = read_exact(input, cursor, 4)?;
            Ok(u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])))
        }
        27 => {
            let b = read_exact(input, cursor, 8)?;
            Ok(u64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
        other => Err(CborError::UnsupportedAdditionalInfo(other, major)),
    }
}

fn decode_item(input: &[u8], cursor: &mut usize, depth: usize) -> Result<CborValue, CborError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(CborError::MaxDepthExceeded);
    }
    let head = read_byte(input, cursor)?;
    let major = head >> 5;
    let info = head & 0x1f;

    match major {
        0 => Ok(CborValue::Unsigned(read_arg(major, info, input, cursor)?)),
        1 => {
            let n = read_arg(major, info, input, cursor)?;
            let v = -1_i128 - i128::from(n);
            let v = i64::try_from(v).map_err(|_| CborError::IntegerOverflow)?;
            Ok(CborValue::Negative(v))
        }
        2 => {
            let len = usize::try_from(read_arg(major, info, input, cursor)?)
                .map_err(|_| CborError::IntegerOverflow)?;
            let slice = read_exact(input, cursor, len)?;
            Ok(CborValue::Bytes(slice.to_vec()))
        }
        3 => {
            let len = usize::try_from(read_arg(major, info, input, cursor)?)
                .map_err(|_| CborError::IntegerOverflow)?;
            let slice = read_exact(input, cursor, len)?;
            let text = String::from_utf8(slice.to_vec())
                .map_err(|e| CborError::InvalidUtf8(e.to_string()))?;
            Ok(CborValue::Text(text))
        }
        4 => {
            let len = usize::try_from(read_arg(major, info, input, cursor)?)
                .map_err(|_| CborError::IntegerOverflow)?;
            let mut items = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                items.push(decode_item(input, cursor, depth + 1)?);
            }
            Ok(CborValue::Array(items))
        }
        5 => {
            let len = usize::try_from(read_arg(major, info, input, cursor)?)
                .map_err(|_| CborError::IntegerOverflow)?;
            let mut entries = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                let k = decode_item(input, cursor, depth + 1)?;
                let v = decode_item(input, cursor, depth + 1)?;
                entries.push((k, v));
            }
            Ok(CborValue::Map(entries))
        }
        7 => match info {
            20 => Ok(CborValue::Bool(false)),
            21 => Ok(CborValue::Bool(true)),
            22 => Ok(CborValue::Null),
            26 => {
                let b = read_exact(input, cursor, 4)?;
                let bits = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                Ok(CborValue::Float(f64::from(f32::from_bits(bits))))
            }
            27 => {
                let b = read_exact(input, cursor, 8)?;
                let bits = u64::from_be_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ]);
                Ok(CborValue::Float(f64::from_bits(bits)))
            }
            _ => Err(CborError::UnsupportedSimple(head)),
        },
        _ => Err(CborError::UnsupportedAdditionalInfo(info, major)),
    }
}

/// Encode an unsigned integer using Go `encoding/binary.PutUvarint` (LEB128).
pub fn encode_uvarint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Decode an unsigned LEB128 varint matching Go `encoding/binary.Uvarint`.
pub fn decode_uvarint(input: &[u8]) -> Result<(u64, usize), CborError> {
    let mut x: u64 = 0;
    let mut s: u32 = 0;
    for (i, &b) in input.iter().enumerate() {
        if i == 10 || (i == 9 && b > 1) {
            return Err(CborError::IntegerOverflow);
        }
        if b < 0x80 {
            return Ok((x | (u64::from(b) << s), i + 1));
        }
        x |= u64::from(b & 0x7f) << s;
        s += 7;
    }
    Err(CborError::UnexpectedEof)
}

/// Encode a signed integer using Go `encoding/binary.AppendVarint` (ZigZag + LEB128).
pub fn encode_varint(v: i64, out: &mut Vec<u8>) {
    let ux = ((v as u64) << 1) ^ ((v >> 63) as u64);
    encode_uvarint(ux, out);
}

/// Decode a ZigZag-encoded signed varint matching Go `encoding/binary.Varint`.
pub fn decode_varint(input: &[u8]) -> Result<(i64, usize), CborError> {
    let (ux, n) = decode_uvarint(input)?;
    let mut x = (ux >> 1) as i64;
    if ux & 1 != 0 {
        x = !x;
    }
    Ok((x, n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_primitives_and_nested_int_map() {
        let mut inner = IntMapEncoder::new();
        inner.insert(1, CborValue::Text("hello".into()));
        inner.insert(2, CborValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]));
        inner.insert(3, CborValue::from_i64(-42));
        inner.insert(4, CborValue::Float(0.5));
        inner.insert(5, CborValue::Bool(true));

        let mut outer = IntMapEncoder::new();
        outer.insert(1, CborValue::Unsigned(100_000));
        outer.insert(2, inner.finish());
        outer.insert(
            3,
            CborValue::Array(vec![CborValue::Unsigned(1), CborValue::Null]),
        );

        let value = outer.finish();
        let encoded = encode(&value);
        let decoded = decode(&encoded).unwrap();
        assert_eq!(decoded, value);
    }

    #[test]
    fn rejects_trailing_bytes_and_truncated_input() {
        let mut encoded = encode(&CborValue::Text("abc".into()));
        encoded.push(0x00);
        assert_eq!(decode(&encoded).unwrap_err(), CborError::TrailingBytes(1));

        assert_eq!(
            decode(&encoded[..2]).unwrap_err(),
            CborError::UnexpectedEof
        );
    }

    #[test]
    fn varint_and_uvarint_round_trip() {
        for &n in &[0u64, 1, 127, 128, 300, 65535, u64::MAX] {
            let mut buf = Vec::new();
            encode_uvarint(n, &mut buf);
            let (dec, consumed) = decode_uvarint(&buf).unwrap();
            assert_eq!((dec, consumed), (n, buf.len()));
        }
        for &n in &[0i64, 1, -1, 63, -64, 1_700_000_000, i64::MIN, i64::MAX] {
            let mut buf = Vec::new();
            encode_varint(n, &mut buf);
            let (dec, consumed) = decode_varint(&buf).unwrap();
            assert_eq!((dec, consumed), (n, buf.len()));
        }
    }
}
