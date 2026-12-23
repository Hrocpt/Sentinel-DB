//! Kho chỉ dấu tấn công (IOC): IP, dải mạng, tên miền, hash file.
use crate::{Batch, Db};
use std::io;
use std::net::IpAddr;
use std::time::Duration;

fn mask(ip: IpAddr, len: u8) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(a) if len <= 32 => {
            let m = u32::MAX.checked_shl(32 - len as u32).unwrap_or(0);
            Some(IpAddr::V4((u32::from(a) & m).into()))
        }
        IpAddr::V6(a) if len <= 128 => {
            let m = u128::MAX.checked_shl(128 - len as u32).unwrap_or(0);
            Some(IpAddr::V6((u128::from(a) & m).into()))
        }
        _ => None,
    }
}

/// Nhận dạng và chuẩn hoá một chỉ dấu thành "loại:giá-trị".
pub fn normalize(raw: &str) -> Option<String> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some((ip, len)) = s.split_once('/') {
        let len: u8 = len.parse().ok()?;
        return Some(format!("cidr:{}/{len}", mask(ip.parse().ok()?, len)?));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(format!("ip:{ip}"));
    }
    if matches!(s.len(), 32 | 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(format!("hash:{s}"));
    }
    let labels: Vec<&str> = s.split('.').collect();
    let tld = labels.last()?;
    let ok = labels.len() >= 2
        && s.len() <= 253
        && tld.len() >= 2
        && tld.bytes().any(|b| b.is_ascii_alphabetic())
        && labels.iter().all(|l| {
            !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    ok.then(|| format!("domain:{s}"))
}

/// Các key cần tra: chính nó, mọi dải chứa IP, mọi tên miền cha.
pub(crate) fn candidates(id: &str) -> Vec<String> {
    let mut out = vec![id.to_string()];
    if let Some(ip) = id.strip_prefix("ip:").and_then(|s| s.parse::<IpAddr>().ok()) {
        let max = if ip.is_ipv4() { 32 } else { 128 };
        out.extend((0..=max).rev().filter_map(|n| mask(ip, n).map(|m| format!("cidr:{m}/{n}"))));
    }
    if let Some(mut d) = id.strip_prefix("domain:") {
        while let Some((_, parent)) = d.split_once('.') {
            if parent.contains('.') {
                out.push(format!("domain:{parent}"));
            }
            d = parent;
        }
    }
    out
}

/// Bỏ ký tự điều khiển (feed bên ngoài có thể chèn mã điều khiển terminal).
pub(crate) fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(500).collect()
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Severity> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        ["low", "medium", "high", "critical"][self as usize]
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Indicator {
    pub id: String,
    pub severity: Severity,
    pub source: String,
}

impl std::fmt::Display for Indicator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {} (nguồn: {})", self.severity.name(), self.id, self.source)
    }
}

impl Db {
    fn ioc_entry(batch: &mut Batch, raw: &str, sev: Severity, source: &str, ttl: Option<Duration>) -> bool {
        let Some(id) = normalize(raw) else { return false };
        let value = format!("{}\t{}", sev.name(), clean(source));
        batch.set(format!("ioc:{id}").as_bytes(), value.as_bytes(), ttl);
        true
    }

    pub fn ioc_add(&mut self, raw: &str, sev: Severity, source: &str, ttl: Option<Duration>) -> io::Result<bool> {
        let mut b = Batch::default();
        let ok = Self::ioc_entry(&mut b, raw, sev, source, ttl);
        self.write(b)?;
        Ok(ok)
    }

    /// Nhập CSV: chỉ-dấu,mức-độ,nguồn[,số-giây]. Trả về (đã nhận, bỏ qua).
    pub fn ioc_import(&mut self, lines: impl Iterator<Item = io::Result<String>>) -> io::Result<(usize, usize)> {
        let (mut ok, mut bad) = (0, 0);
        let mut batch = Batch::default();
        for line in lines {
            let line = line?;
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let c: Vec<&str> = line.split(',').map(str::trim).collect();
            let ttl = match c.get(3) {
                None => Some(None),
                Some(s) => s.parse().ok().filter(|n| *n > 0).map(|n| Some(Duration::from_secs(n))),
            };
            let added = match (c.get(1).and_then(|s| Severity::parse(s)), c.get(2), ttl) {
                (Some(sev), Some(src), Some(ttl)) => Self::ioc_entry(&mut batch, c[0], sev, src, ttl),
                _ => false,
            };
            if added {
                ok += 1;
                if ok % 500 == 0 {
                    self.write(std::mem::take(&mut batch))?;
                }
            } else {
                bad += 1;
            }
        }
        self.write(batch)?;
        Ok((ok, bad))
    }

    /// Nguồn của đúng chỉ dấu này (không tính dải mạng hay miền cha).
    pub fn ioc_source(&self, raw: &str) -> io::Result<Option<String>> {
        let Some(id) = normalize(raw) else { return Ok(None) };
        let v = self.get(format!("ioc:{id}").as_bytes())?;
        Ok(v.and_then(|v| String::from_utf8_lossy(&v).split_once('\t').map(|p| p.1.to_string())))
    }

    pub fn ioc_delete(&mut self, raw: &str) -> io::Result<bool> {
        match normalize(raw) {
            Some(id) => self.delete(format!("ioc:{id}").as_bytes()),
            None => Ok(false),
        }
    }

    pub fn ioc_check(&self, raw: &str) -> io::Result<Option<Indicator>> {
        self.ioc_check_as(raw, None)
    }

    /// Như `ioc_check`, nhưng chỉ thấy chỉ dấu của một nguồn (nếu có giới hạn).
    pub fn ioc_check_as(&self, raw: &str, only: Option<&str>) -> io::Result<Option<Indicator>> {
        let Some(id) = normalize(raw) else { return Ok(None) };
        for c in candidates(&id) {
            if let Some(v) = self.get(format!("ioc:{c}").as_bytes())? {
                let v = String::from_utf8_lossy(&v);
                let (sev, source) = v.split_once('\t').unwrap_or(("", ""));
                if only.map_or(false, |o| o != source) {
                    continue;
                }
                return Ok(Some(Indicator {
                    id: c,
                    severity: Severity::parse(sev).unwrap_or(Severity::Medium),
                    source: source.to_string(),
                }));
            }
        }
        Ok(None)
    }

    /// Soi một dòng log, trả về mọi chỉ dấu khớp (không trùng).
    pub fn ioc_match(&self, line: &str) -> io::Result<Vec<Indicator>> {
        self.ioc_match_as(line, None)
    }

    pub fn ioc_match_as(&self, line: &str, only: Option<&str>) -> io::Result<Vec<Indicator>> {
        let mut hits: Vec<Indicator> = Vec::new();
        let tokens = line.split(|c: char| !(c.is_ascii_alphanumeric() || ".:-_".contains(c)));
        for t in tokens.filter(|t| t.len() >= 4) {
            let t = t.trim_matches(|c| c == '.' || c == '-');
            let t = t.trim_end_matches(':');
            // "1.2.3.4:443" hoặc "evil.com:80": bỏ cổng
            let host = match t.rsplit_once(':') {
                Some((h, p)) if h.contains('.') && !h.contains(':') && p.parse::<u16>().is_ok() => h,
                _ => t,
            };
            if let Some(hit) = self.ioc_check_as(host, only)? {
                if !hits.contains(&hit) {
                    hits.push(hit);
                }
            }
        }
        Ok(hits)
    }
}

/// IP có nằm trong một mục "ip:" hoặc "cidr:" đã chuẩn hoá không.
pub fn ip_allowed(ip: std::net::IpAddr, allow: &[String]) -> bool {
    candidates(&format!("ip:{ip}")).iter().any(|c| allow.contains(c))
}
