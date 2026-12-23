//! Người dùng và phân quyền theo vai trò.
use crate::{crypt, Db};
use std::io;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Reader,
    Writer,
    Admin,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "reader" => Some(Role::Reader),
            "writer" => Some(Role::Writer),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Role::Reader => "reader",
            Role::Writer => "writer",
            Role::Admin => "admin",
        }
    }
}

/// Giới hạn riêng cho một người dùng, dạng "deny=IOC.DEL,LOG.ADD;source=soc;mask=1;rate=60;conn=2".
#[derive(Default, Debug)]
pub struct Policy {
    /// lệnh bị cấm (ACL)
    pub deny: Vec<String>,
    /// chỉ thấy và sửa IOC của nguồn này (bảo mật theo dòng)
    pub source: Option<String>,
    /// che tên nguồn trong kết quả
    pub mask: bool,
    /// số lệnh tối đa mỗi phút
    pub rate: Option<u32>,
    /// số phiên đồng thời tối đa
    pub conn: Option<u32>,
}

impl Policy {
    /// None nếu có mục sai, để gõ nhầm không âm thầm bỏ mất giới hạn.
    pub fn parse(s: &str) -> Option<Policy> {
        let mut p = Policy::default();
        for part in s.split(';').filter(|x| !x.is_empty()) {
            let (k, v) = part.split_once('=')?;
            match k {
                "deny" => p.deny = v.split(',').map(str::to_uppercase).collect(),
                "source" if !v.is_empty() => p.source = Some(v.to_string()),
                "mask" if v == "0" || v == "1" => p.mask = v == "1",
                "rate" => p.rate = Some(v.parse().ok()?),
                "conn" => p.conn = Some(v.parse().ok()?),
                _ => return None,
            }
        }
        Some(p)
    }
}

fn key(name: &str) -> Vec<u8> {
    format!("user:{name}").into_bytes()
}

impl Db {
    /// Thêm hoặc đặt lại người dùng. Mật khẩu tối thiểu 12 ký tự.
    pub fn user_add(&mut self, name: &str, role: Role, password: &str) -> io::Result<()> {
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_string());
        if password.chars().count() < 12 {
            return Err(bad("mật khẩu cần ít nhất 12 ký tự"));
        }
        let hash = crypt::hash_password(password)?;
        self.user_put(name, role, &hash)
    }

    /// Người dùng mà mật khẩu do máy chủ LDAP kiểm tra; vai trò vẫn đặt tại đây.
    pub fn user_add_ldap(&mut self, name: &str, role: Role) -> io::Result<()> {
        self.user_put(name, role, "ldap")
    }

    /// Mật khẩu kiểm tra bằng SCRAM-SHA-256.
    pub fn user_add_scram(&mut self, name: &str, role: Role, password: &str) -> io::Result<()> {
        let record = crate::scram::new_record(password)?;
        self.user_put(name, role, &record)
    }

    /// Đăng nhập bằng token của nhà cung cấp SSO/IAM, gắn với đúng một subject.
    pub fn user_add_oidc(&mut self, name: &str, role: Role, issuer: &str, subject: &str) -> io::Result<()> {
        if issuer.is_empty() || subject.is_empty() || format!("{issuer}{subject}").contains(|c: char| c.is_whitespace()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "issuer hoặc subject không hợp lệ"));
        }
        self.user_put(name, role, &format!("oidc:{issuer} {subject}"))
    }

    fn user_put(&mut self, name: &str, role: Role, hash: &str) -> io::Result<()> {
        if name.is_empty() || name.len() > 32 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "tên người dùng không hợp lệ"));
        }
        self.set(&key(name), format!("{}\t{hash}", role.name()).as_bytes(), None)
    }

    /// (vai trò, hash mật khẩu)
    pub fn user_get(&self, name: &str) -> io::Result<Option<(Role, String)>> {
        Ok(self.get(&key(name))?.and_then(|v| {
            let v = String::from_utf8(v).ok()?;
            let (role, hash) = v.split_once('\t')?;
            Some((Role::parse(role)?, hash.to_string()))
        }))
    }

    pub fn user_delete(&mut self, name: &str) -> io::Result<bool> {
        self.delete(format!("policy:{name}").as_bytes())?;
        self.delete(&key(name))
    }

    /// Đặt chính sách; chuỗi rỗng = bỏ mọi giới hạn. false nếu sai người dùng hoặc cú pháp.
    pub fn policy_set(&mut self, name: &str, text: &str) -> io::Result<bool> {
        if Policy::parse(text).is_none() || self.user_get(name)?.is_none() {
            return Ok(false);
        }
        self.set(format!("policy:{name}").as_bytes(), text.as_bytes(), None)?;
        Ok(true)
    }

    pub fn policy_get(&self, name: &str) -> io::Result<Policy> {
        match self.get(format!("policy:{name}").as_bytes())? {
            None => Ok(Policy::default()),
            Some(v) => Policy::parse(&String::from_utf8_lossy(&v))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chính sách hỏng")),
        }
    }

    /// Các bản ghi nhật ký: (thời điểm epoch giây, nội dung).
    pub fn log_entries(&self) -> io::Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        for k in self.keys(b"evt:")? {
            if let Some(v) = self.get(&k)? {
                let v = String::from_utf8_lossy(&v).into_owned();
                let mut p = v.splitn(3, '\t').skip(1);
                out.push((p.next().unwrap_or("").into(), p.next().unwrap_or("").into()));
            }
        }
        Ok(out)
    }

    pub fn user_list(&self) -> io::Result<Vec<(String, Role)>> {
        let mut out = Vec::new();
        for k in self.keys(b"user:")? {
            let name = String::from_utf8_lossy(&k[5..]).into_owned();
            if let Some((role, _)) = self.user_get(&name)? {
                out.push((name, role));
            }
        }
        Ok(out)
    }
}
