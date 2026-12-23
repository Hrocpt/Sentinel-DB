//! Kiểm tra đăng nhập tài khoản quản trị có đến từ IP đã khai báo không.
use crate::{normalize, Db};
use std::io;
use std::net::IpAddr;

const ADMINS: &[&str] = &["root", "admin", "administrator"];

/// (đăng nhập thành công?, tên tài khoản, IP) từ một dòng log của sshd.
pub fn parse_ssh(line: &str) -> Option<(bool, &str, IpAddr)> {
    // chỉ đọc phần thông điệp ngay sau "sshd[pid]: ", để tên tài khoản giả không đánh lừa được
    let after = &line[line.find("sshd")?..];
    let msg = after.split_once(": ")?.1;
    let (ok, rest) = if let Some(r) = msg.strip_prefix("Accepted ") {
        (true, r.split_once(" for ")?.1)
    } else {
        (false, msg.strip_prefix("Failed password for ")?)
    };
    let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
    let (user, tail) = rest.rsplit_once(" from ")?;
    Some((ok, user, tail.split_whitespace().next()?.parse().ok()?))
}

impl Db {
    pub fn admin_add(&mut self, raw: &str) -> io::Result<bool> {
        let Some(id) = normalize(raw).filter(|i| i.starts_with("ip:") || i.starts_with("cidr:")) else {
            return Ok(false);
        };
        if id.ends_with("/0") {
            return Ok(false);
        }
        self.set(format!("admin:{id}").as_bytes(), b"", None)?;
        Ok(true)
    }

    pub fn is_admin_ip(&self, ip: IpAddr) -> io::Result<bool> {
        for c in crate::ioc::candidates(&format!("ip:{ip}")) {
            if self.get(format!("admin:{c}").as_bytes())?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Cảnh báo cho một dòng log, hoặc None nếu không có gì đáng ngờ.
    pub fn check_login(&self, line: &str) -> io::Result<Option<String>> {
        let Some((ok, user, ip)) = parse_ssh(line) else { return Ok(None) };
        if !ADMINS.contains(&user.to_ascii_lowercase().as_str()) {
            return Ok(None);
        }
        let known = self.is_admin_ip(ip)?;
        let bad = self.ioc_check(&ip.to_string())?;
        Ok(match (ok, known, bad) {
            (true, _, Some(i)) => Some(format!("[NGUY HIỂM] {user} đăng nhập THÀNH CÔNG từ IP độc {ip}: {i}")),
            (true, false, None) => Some(format!("[cảnh báo] {user} đăng nhập thành công từ IP lạ {ip}")),
            (false, false, _) => Some(format!("[chú ý] thử đăng nhập {user} thất bại từ IP lạ {ip}")),
            _ => None,
        })
    }
}
