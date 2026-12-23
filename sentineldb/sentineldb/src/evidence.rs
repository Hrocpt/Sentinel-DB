//! Nhật ký chứng cứ: mỗi bản ghi băm cả hash của bản ghi trước.
use crate::ioc::clean;
use crate::{sha256, Batch, Db};
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

fn key(n: u64) -> Vec<u8> {
    format!("evt:{n:020}").into_bytes()
}

fn chain(prev: &str, n: u64, time: &str, text: &str) -> String {
    sha256::hex(format!("{prev}\t{n}\t{time}\t{text}").as_bytes())
}

impl Db {
    fn log_head(&self) -> io::Result<(u64, String)> {
        let Some(v) = self.get(b"meta:head")? else { return Ok((0, String::new())) };
        let v = String::from_utf8_lossy(&v);
        let (n, hash) = v.split_once('\t').unwrap_or(("", ""));
        let n = n.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "head hỏng"))?;
        Ok((n, hash.to_string()))
    }

    /// Ghi thêm một sự kiện, trả về hash của nó.
    pub fn log_add(&mut self, text: &str) -> io::Result<String> {
        let (last, prev) = self.log_head()?;
        let n = last + 1;
        let text = clean(text);
        let time = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()).to_string();
        let hash = chain(&prev, n, &time, &text);
        let mut b = Batch::default();
        b.set(&key(n), format!("{hash}\t{time}\t{text}").as_bytes(), None);
        b.set(b"meta:head", format!("{n}\t{hash}").as_bytes(), None);
        self.write(b)?;
        Ok(hash)
    }

    /// Ok(Ok((số bản ghi, hash cuối))) nếu chuỗi nguyên vẹn.
    pub fn log_verify(&self) -> io::Result<Result<(u64, String), String>> {
        let (count, head) = self.log_head()?;
        let mut prev = String::new();
        for n in 1..=count {
            let Some(v) = self.get(&key(n))? else { return Ok(Err(format!("mất bản ghi {n}"))) };
            let v = String::from_utf8_lossy(&v).into_owned();
            let mut p = v.splitn(3, '\t');
            let (hash, time, text) = (p.next().unwrap_or(""), p.next().unwrap_or(""), p.next().unwrap_or(""));
            if chain(&prev, n, time, text) != hash {
                return Ok(Err(format!("bản ghi {n} đã bị sửa")));
            }
            prev = hash.to_string();
        }
        if prev != head || self.keys(b"evt:")?.len() as u64 != count {
            return Ok(Err("đầu chuỗi không khớp".into()));
        }
        Ok(Ok((count, head)))
    }
}
