//! SentinelDB, lõi lưu trữ: LSM-tree nhỏ. Ghi: WAL -> memtable -> SSTable -> gộp (compaction).
mod format;
pub mod detect;
pub mod admin;
mod evidence;
pub mod filescan;
pub mod firewall;
mod ioc;
mod sha256;
mod merge;
mod sstable;
mod crypt;
mod users;
pub mod oidc;
pub mod scram;

pub use crypt::{client_seal, client_unseal, ldap_check, verify_password, hash_password};
pub use users::{Policy, Role};

pub use format::Entry;
pub use sha256::hex as digest;
pub use ioc::{ip_allowed, normalize, Indicator, Severity};
use format::*;
use sstable::{sync_dir, SsTable};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct Options {
    pub memtable_bytes: usize,
    pub max_tables: usize,
    /// Khoá mã hoá dữ liệu trên đĩa. `None` = không mã hoá.
    pub key: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Options { memtable_bytes: 4 << 20, max_tables: 4, key: None }
    }
}

/// Nhiều lệnh ghi được áp dụng nguyên tử (tất cả hoặc không gì cả).
#[derive(Default)]
pub struct Batch(Vec<Entry>);

impl Batch {
    pub fn set(&mut self, key: &[u8], value: &[u8], ttl: Option<Duration>) {
        let expire = ttl.map_or(0, |t| now().saturating_add(t.as_millis().min(u64::MAX as u128) as u64));
        self.0.push(Entry { key: key.to_vec(), value: Some(value.to_vec()), expire });
    }
    pub fn delete(&mut self, key: &[u8]) {
        self.0.push(Entry { key: key.to_vec(), value: None, expire: 0 });
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn alive(e: &Entry) -> bool {
    e.value.is_some() && (e.expire == 0 || e.expire > now())
}

#[cfg(unix)]
fn lock(path: &Path) -> io::Result<File> {
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn flock(fd: i32, op: i32) -> i32;
    }
    let f = OpenOptions::new().write(true).create(true).open(path)?;
    // LOCK_EX | LOCK_NB
    if unsafe { flock(f.as_raw_fd(), 2 | 4) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(f)
}

#[cfg(windows)]
fn lock(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    OpenOptions::new().write(true).create(true).share_mode(0).open(path)
}

pub struct Db {
    dir: PathBuf,
    opts: Options,
    wal: File,
    mem: BTreeMap<Vec<u8>, Entry>,
    mem_bytes: usize,
    tables: Vec<SsTable>, // cũ -> mới
    next_id: u64,
    broken: bool,
    cipher: Option<crypt::Cipher>,
    _lock: File,
}

impl Db {
    pub fn open(dir: impl AsRef<Path>) -> io::Result<Db> {
        Self::open_with(dir, Options::default())
    }

    pub fn open_with(dir: impl AsRef<Path>, opts: Options) -> io::Result<Db> {
        fs::create_dir_all(dir.as_ref())?;
        let dir = fs::canonicalize(dir.as_ref())?;
        let lock_file = lock(&dir.join("LOCK"))?;

        let cipher = match &opts.key {
            Some(k) => Some(crypt::Cipher::open(&dir, k)?),
            None if dir.join("KEYCHECK").exists() => return Err(invalid("dữ liệu đã mã hoá, cần khoá")),
            None => None,
        };

        let mut ids = Vec::new();
        for item in fs::read_dir(&dir)? {
            let p = item?.path();
            if p.extension().map_or(false, |x| x == "sst") {
                let id = p.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u64>().ok());
                ids.push(id.ok_or_else(|| invalid("tên SSTable lạ"))?);
            }
        }
        ids.sort_unstable();
        let tables = ids
            .iter()
            .map(|id| SsTable::open(&dir.join(format!("{id:020}.sst")), cipher.as_ref()))
            .collect::<io::Result<Vec<_>>>()?;

        let wal = OpenOptions::new().read(true).append(true).create(true).open(dir.join("wal.log"))?;
        sync_dir(&dir.join("wal.log"))?;
        let total = wal.metadata()?.len();
        let mut reader = BufReader::new(&wal);
        let mut pos = 0;
        let mut entries = Vec::new();
        while let Some(body) = read_frame(&mut reader, total - pos)? {
            pos += (HEADER + body.len()) as u64;
            entries.extend(decode_entries(&open_body(cipher.as_ref(), body)?)?);
        }
        drop(reader);
        if pos < total {
            wal.set_len(pos)?;
            wal.sync_all()?;
        }
        let next_id = ids.last().map_or(1, |i| i + 1);
        let mut db = Db {
            dir, opts, wal, tables, next_id,
            mem: BTreeMap::new(), mem_bytes: 0, broken: false, cipher, _lock: lock_file,
        };
        db.apply(entries);
        Ok(db)
    }

    fn apply(&mut self, entries: Vec<Entry>) {
        for e in entries {
            self.mem_bytes += e.key.len() + e.value.as_ref().map_or(0, Vec::len) + 32;
            self.mem.insert(e.key.clone(), e);
        }
    }

    pub fn write(&mut self, batch: Batch) -> io::Result<()> {
        if self.broken {
            return Err(invalid("lần ghi trước lỗi, hãy mở lại database"));
        }
        if batch.0.is_empty() {
            return Ok(());
        }
        // Flush TRƯỚC khi ghi: nếu flush lỗi thì batch này chắc chắn chưa được ghi.
        if self.mem_bytes >= self.opts.memtable_bytes {
            self.flush()?;
        }
        let rec = seal_frame(self.cipher.as_ref(), &encode_entries(&batch.0))?;
        if let Err(e) = self.wal.write_all(&rec).and_then(|_| self.wal.sync_data()) {
            self.broken = true;
            return Err(e);
        }
        self.apply(batch.0);
        Ok(())
    }

    pub fn set(&mut self, key: &[u8], value: &[u8], ttl: Option<Duration>) -> io::Result<()> {
        let mut b = Batch::default();
        b.set(key, value, ttl);
        self.write(b)
    }

    pub fn delete(&mut self, key: &[u8]) -> io::Result<bool> {
        let existed = self.entry(key)?.is_some();
        if existed {
            let mut b = Batch::default();
            b.delete(key);
            self.write(b)?;
        }
        Ok(existed)
    }

    fn entry(&self, key: &[u8]) -> io::Result<Option<Entry>> {
        if let Some(e) = self.mem.get(key) {
            return Ok(Some(e.clone()).filter(alive));
        }
        for t in self.tables.iter().rev() {
            if let Some(e) = t.get(key)? {
                return Ok(Some(e).filter(alive));
            }
        }
        Ok(None)
    }

    pub fn get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        Ok(self.entry(key)?.and_then(|e| e.value))
    }

    /// Số giây còn lại: None = không có key, Some(None) = không hết hạn.
    pub fn ttl(&self, key: &[u8]) -> io::Result<Option<Option<u64>>> {
        Ok(self.entry(key)?.map(|e| {
            (e.expire != 0).then(|| (e.expire.saturating_sub(now()) + 999) / 1000)
        }))
    }

    /// Trộn các SSTable (và memtable nếu cần), chỉ trả về dữ liệu còn sống.
    fn merged(&self, with_mem: bool) -> impl Iterator<Item = io::Result<Entry>> + '_ {
        let mut sources: Vec<merge::Source> = Vec::new();
        for t in &self.tables {
            sources.push(Box::new(t.iter()));
        }
        if with_mem {
            sources.push(Box::new(self.mem.values().cloned().map(Ok)));
        }
        merge::Merge::new(sources).filter(|r| r.as_ref().map_or(true, alive))
    }

    pub fn keys(&self, prefix: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        self.merged(true)
            .map(|r| r.map(|e| e.key))
            .filter(|r| r.as_ref().map_or(true, |k| k.starts_with(prefix)))
            .collect()
    }

    /// Chép mọi dữ liệu còn sống (giữ hạn dùng) sang database khác.
    pub fn copy_to(&self, dest: &mut Db) -> io::Result<usize> {
        let mut n = 0;
        for e in self.merged(true) {
            dest.write(Batch(vec![e?]))?;
            n += 1;
        }
        Ok(n)
    }

    fn table_path(&mut self) -> PathBuf {
        let p = self.dir.join(format!("{:020}.sst", self.next_id));
        self.next_id += 1;
        p
    }

    /// Đẩy memtable xuống SSTable rồi làm rỗng WAL.
    pub fn flush(&mut self) -> io::Result<()> {
        if !self.mem.is_empty() {
            let path = self.table_path();
            match SsTable::write(&path, self.cipher.as_ref(), self.mem.values().cloned().map(Ok)) {
                Ok(t) => self.tables.push(t),
                Err(e) => {
                    self.broken = true;
                    return Err(e);
                }
            }
            if let Err(e) = self.wal.set_len(0).and_then(|_| self.wal.sync_all()) {
                self.broken = true;
                return Err(e);
            }
            self.mem.clear();
            self.mem_bytes = 0;
        }
        if self.tables.len() > self.opts.max_tables {
            self.compact()?;
        }
        Ok(())
    }

    /// Gộp mọi SSTable thành một, bỏ dữ liệu đã xoá và hết hạn.
    pub fn compact(&mut self) -> io::Result<()> {
        if !self.mem.is_empty() {
            // tạm tắt tự gộp để flush không gọi đệ quy
            let max = std::mem::replace(&mut self.opts.max_tables, usize::MAX);
            let res = self.flush();
            self.opts.max_tables = max;
            res?;
        }
        if self.tables.is_empty() {
            return Ok(());
        }
        let path = self.table_path();
        let new = SsTable::write(&path, self.cipher.as_ref(), self.merged(false))?;
        let old = std::mem::replace(&mut self.tables, vec![new]);
        // Xoá từ cũ đến mới để crash giữa chừng không làm "sống lại" key đã xoá.
        for t in old {
            let path = t.path.clone();
            drop(t);
            fs::remove_file(&path)?;
            sync_dir(&path)?;
        }
        Ok(())
    }
}
