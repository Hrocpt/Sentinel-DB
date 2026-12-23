//! Phát hiện theo hành vi: bắt dấu hiệu tấn công chưa có trong danh sách IOC.
//! Là phỏng đoán: có thể báo nhầm và có thể bị né.

/// Giải mã %XX (hai lượt, vì kẻ tấn công hay mã hoá kép).
fn decode(line: &str) -> String {
    let mut s = line.as_bytes().to_vec();
    for _ in 0..2 {
        let mut out = Vec::with_capacity(s.len());
        let mut i = 0;
        while i < s.len() {
            let hex = |b: u8| (b as char).to_digit(16);
            if s[i] == b'%' && i + 2 < s.len() {
                if let (Some(a), Some(b)) = (hex(s[i + 1]), hex(s[i + 2])) {
                    out.push((a * 16 + b) as u8);
                    i += 3;
                    continue;
                }
            }
            out.push(s[i]);
            i += 1;
        }
        s = out;
    }
    String::from_utf8_lossy(&s).to_ascii_lowercase()
}

const RULES: &[(&str, &[&str])] = &[
    ("duyệt thư mục", &["../", "..\\", "/etc/passwd", "/etc/shadow"]),
    ("chèn lệnh hệ thống", &["/bin/sh", "/bin/bash", "cmd.exe", "powershell -enc", "| sh", "; wget ", "; curl "]),
    ("tra cứu JNDI", &["${jndi:", "${${"]),
    ("chèn SQL", &["union select", "union all select", "' or '1'='1", "information_schema"]),
    ("chèn script", &["<script", "javascript:", "onerror="]),
];

/// Trả về tên các quy tắc mà dòng log vi phạm.
pub fn inspect(line: &str) -> Vec<&'static str> {
    let d = decode(line);
    let mut hits: Vec<&'static str> = RULES
        .iter()
        .filter(|(_, patterns)| patterns.iter().any(|p| d.contains(p)))
        .map(|(name, _)| *name)
        .collect();
    if line.split_whitespace().any(|w| w.len() > 2000) {
        hits.push("chuỗi dài bất thường");
    }
    if d.chars().any(|c| c.is_control() && !"\t\r\n".contains(c)) {
        hits.push("ký tự điều khiển");
    }
    hits
}

/// Đếm lần đăng nhập thất bại theo IP để phát hiện dò mật khẩu.
#[derive(Default)]
pub struct BruteForce(std::collections::HashMap<std::net::IpAddr, u32>);

impl BruteForce {
    /// Trả về IP đúng một lần, khi nó chạm ngưỡng 10.
    pub fn observe(&mut self, line: &str) -> Option<std::net::IpAddr> {
        let l = line.to_ascii_lowercase();
        if !(l.contains("failed password") || l.contains("\" 401 ") || l.contains("login failed")) {
            return None;
        }
        let ip = l
            .split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':'))
            .find_map(|t| t.trim_end_matches(':').parse().ok())?;
        if self.0.len() >= 100_000 && !self.0.contains_key(&ip) {
            return None; // giới hạn bộ nhớ
        }
        let n = self.0.entry(ip).or_insert(0);
        *n = n.saturating_add(1);
        (*n == 10).then_some(ip)
    }
}
