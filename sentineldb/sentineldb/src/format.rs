//! Khung dữ liệu trên đĩa: [len][crc(len)][crc(body)][body]
use crate::crypt::Cipher;
use std::io::{self, Read};

pub const HEADER: usize = 12;
pub const MAX_FRAME: usize = 128 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub key: Vec<u8>,
    /// `None` = đã xoá (tombstone)
    pub value: Option<Vec<u8>>,
    /// Thời điểm hết hạn (ms từ epoch), 0 = không hết hạn
    pub expire: u64,
}

pub fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

pub fn frame(body: &[u8]) -> io::Result<Vec<u8>> {
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "dữ liệu quá lớn"));
    }
    let len = (body.len() as u32).to_le_bytes();
    let mut out = Vec::with_capacity(HEADER + body.len());
    out.extend_from_slice(&len);
    out.extend_from_slice(&crc32(&len).to_le_bytes());
    out.extend_from_slice(&crc32(body).to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

pub fn seal_frame(c: Option<&Cipher>, body: &[u8]) -> io::Result<Vec<u8>> {
    match c {
        Some(c) => frame(&c.seal(body)?),
        None => frame(body),
    }
}

pub fn open_body(c: Option<&Cipher>, body: Vec<u8>) -> io::Result<Vec<u8>> {
    match c {
        Some(c) => c.unseal(&body),
        None => Ok(body),
    }
}

/// `Ok(None)` = khung bị ghi dở ở cuối file. `left` là số byte còn lại.
pub fn read_frame(r: &mut impl Read, left: u64) -> io::Result<Option<Vec<u8>>> {
    if left < HEADER as u64 {
        return Ok(None);
    }
    let mut h = [0u8; HEADER];
    r.read_exact(&mut h)?;
    let word = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    if crc32(&h[..4]) != word(4) || word(0) as usize > MAX_FRAME {
        return Err(invalid("header bị hỏng"));
    }
    let end = HEADER as u64 + word(0) as u64;
    if end > left {
        return Ok(None);
    }
    let mut body = vec![0; word(0) as usize];
    r.read_exact(&mut body)?;
    if crc32(&body) != word(8) {
        if end == left {
            return Ok(None);
        }
        return Err(invalid("checksum sai"));
    }
    Ok(Some(body))
}

pub fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

pub fn take<'a>(buf: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    if buf.len() < n {
        return Err(invalid("thiếu dữ liệu"));
    }
    let (a, b) = buf.split_at(n);
    *buf = b;
    Ok(a)
}

pub fn take_u64(buf: &mut &[u8]) -> io::Result<u64> {
    let mut a = [0; 8];
    a.copy_from_slice(take(buf, 8)?);
    Ok(u64::from_le_bytes(a))
}

pub fn take_bytes(buf: &mut &[u8]) -> io::Result<Vec<u8>> {
    let mut a = [0; 4];
    a.copy_from_slice(take(buf, 4)?);
    Ok(take(buf, u32::from_le_bytes(a) as usize)?.to_vec())
}

pub fn encode_entries(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        out.push(e.value.is_some() as u8);
        out.extend_from_slice(&e.expire.to_le_bytes());
        put_bytes(&mut out, &e.key);
        put_bytes(&mut out, e.value.as_deref().unwrap_or(&[]));
    }
    out
}

pub fn decode_entries(mut b: &[u8]) -> io::Result<Vec<Entry>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let live = take(&mut b, 1)?[0] == 1;
        let expire = take_u64(&mut b)?;
        let key = take_bytes(&mut b)?;
        let val = take_bytes(&mut b)?;
        out.push(Entry { key, value: live.then_some(val), expire });
    }
    Ok(out)
}
