//! SSTable: file bất biến, đã sắp xếp, có chỉ mục thưa và bloom filter.
use crate::crypt::Cipher;
use crate::format::*;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const BLOCK: usize = 16;

fn hash(key: &[u8]) -> u64 {
    // FNV-1a, ổn định giữa các phiên bản
    key.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3))
}

fn bloom_positions(h: u64, bits: u64) -> impl Iterator<Item = usize> {
    let step = (h >> 32) | 1;
    (0..7u64).map(move |i| (h.wrapping_add(i.wrapping_mul(step)) % bits) as usize)
}

pub struct SsTable {
    pub path: PathBuf,
    file: File,
    end: u64,
    index: Vec<(Vec<u8>, u64)>,
    bloom: Vec<u8>,
    cipher: Option<Cipher>,
}

impl SsTable {
    /// `entries` phải được sắp theo key, không trùng. Ghi dần từng block.
    pub fn write(path: &Path, cipher: Option<&Cipher>, entries: impl Iterator<Item = io::Result<Entry>>) -> io::Result<SsTable> {
        let tmp = path.with_extension("tmp");
        let mut f = File::create(&tmp)?;
        let mut hashes = Vec::new();
        let mut index: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut chunk = Vec::with_capacity(BLOCK);
        let mut off = 0u64;
        let mut entries = entries.peekable();
        while let Some(e) = entries.next() {
            let e = e?;
            hashes.push(hash(&e.key));
            chunk.push(e);
            if chunk.len() == BLOCK || entries.peek().is_none() {
                index.push((chunk[0].key.clone(), off));
                let block = seal_frame(cipher, &encode_entries(&chunk))?;
                f.write_all(&block)?;
                off += block.len() as u64;
                chunk.clear();
            }
        }
        let mut bloom = vec![0u8; (hashes.len() * 10 / 8).max(8)];
        let bits = bloom.len() as u64 * 8;
        for h in hashes {
            for p in bloom_positions(h, bits) {
                bloom[p / 8] |= 1 << (p % 8);
            }
        }
        let mut meta = Vec::new();
        put_bytes(&mut meta, &bloom);
        for (k, o) in &index {
            meta.extend_from_slice(&o.to_le_bytes());
            put_bytes(&mut meta, k);
        }
        f.write_all(&seal_frame(cipher, &meta)?)?;
        f.write_all(&off.to_le_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        sync_dir(path)?;
        Self::open(path, cipher)
    }

    pub fn open(path: &Path, cipher: Option<&Cipher>) -> io::Result<SsTable> {
        let mut file = OpenOptions::new().read(true).open(path)?;
        let total = file.metadata()?.len();
        if total < 8 {
            return Err(invalid("SSTable quá ngắn"));
        }
        file.seek(SeekFrom::End(-8))?;
        let mut tail = [0; 8];
        file.read_exact(&mut tail)?;
        let end = u64::from_le_bytes(tail);
        if end > total - 8 {
            return Err(invalid("footer sai"));
        }
        file.seek(SeekFrom::Start(end))?;
        let meta = read_frame(&mut file, total - 8 - end)?.ok_or_else(|| invalid("meta thiếu"))?;
        let meta = open_body(cipher, meta)?;
        let mut m = meta.as_slice();
        let bloom = take_bytes(&mut m)?;
        if bloom.is_empty() {
            return Err(invalid("bloom rỗng"));
        }
        let mut index = Vec::new();
        while !m.is_empty() {
            let off = take_u64(&mut m)?;
            index.push((take_bytes(&mut m)?, off));
        }
        Ok(SsTable { path: path.into(), file, end, index, bloom, cipher: cipher.cloned() })
    }

    fn block(&self, off: u64) -> io::Result<Vec<Entry>> {
        let mut f = &self.file;
        f.seek(SeekFrom::Start(off))?;
        let body = read_frame(&mut f, self.end.saturating_sub(off))?
            .ok_or_else(|| invalid("block hỏng"))?;
        decode_entries(&open_body(self.cipher.as_ref(), body)?)
    }

    pub fn get(&self, key: &[u8]) -> io::Result<Option<Entry>> {
        let bits = self.bloom.len() as u64 * 8;
        if !bloom_positions(hash(key), bits).all(|p| self.bloom[p / 8] & (1 << (p % 8)) != 0) {
            return Ok(None);
        }
        let i = self.index.partition_point(|(k, _)| k.as_slice() <= key);
        if i == 0 {
            return Ok(None);
        }
        Ok(self.block(self.index[i - 1].1)?.into_iter().find(|e| e.key == key))
    }

    /// Duyệt theo thứ tự key, mỗi lần chỉ giữ một block trong RAM.
    pub fn iter(&self) -> impl Iterator<Item = io::Result<Entry>> + '_ {
        self.index.iter().flat_map(move |(_, off)| match self.block(*off) {
            Ok(v) => v.into_iter().map(Ok).collect::<Vec<_>>(),
            Err(e) => vec![Err(e)],
        })
    }
}

pub fn sync_dir(_path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(dir) = _path.parent() {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}
