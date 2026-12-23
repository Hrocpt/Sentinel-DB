//! Quét file: tra SHA-256 trong kho IOC, thêm vài quy tắc đơn giản.
use crate::{sha256, Db};
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

const MAX_FILE: u64 = 100 * 1024 * 1024;

pub struct Report {
    pub sha256: String,
    pub findings: Vec<String>,
}

impl Db {
    pub fn scan_file(&self, path: &Path) -> io::Result<Report> {
        let mut data = Vec::new();
        fs::File::open(path)?.take(MAX_FILE + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_FILE {
            return Err(io::Error::new(io::ErrorKind::Other, "file quá 100 MiB, chưa quét"));
        }
        let hash = sha256::hex(&data);
        let mut findings = Vec::new();
        if let Some(i) = self.ioc_check(&hash)? {
            findings.push(format!("[độc hại] {i}"));
        }
        // ghép chuỗi để chính mã nguồn này không bị antivirus báo
        let eicar = concat!("EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE").as_bytes();
        if data.len() < 1024 && data.windows(eicar.len()).any(|w| w == eicar) {
            findings.push("[thử nghiệm] file mẫu EICAR".into());
        }
        let name = path.file_name().map_or(String::new(), |n| n.to_string_lossy().to_lowercase());
        let parts: Vec<&str> = name.split('.').collect();
        let docs = ["pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"];
        let runs = ["exe", "scr", "bat", "cmd", "js", "vbs", "ps1", "com"];
        if parts.len() >= 3 && runs.contains(&parts[parts.len() - 1]) && docs.contains(&parts[parts.len() - 2]) {
            findings.push("[nghi vấn] đuôi file kép".into());
        }
        let program = data.starts_with(b"MZ") || data.starts_with(b"\x7fELF");
        if program && parts.len() >= 2 && docs.contains(&parts[parts.len() - 1]) {
            findings.push("[nghi vấn] file chương trình đội lốt tài liệu".into());
        }
        Ok(Report { sha256: hash, findings })
    }
}

/// Hỏi VirusTotal về một hash (không gửi nội dung file). Cần `curl`.
pub fn virustotal(hash: &str, api_key: &str) -> io::Result<String> {
    let fail = |m: &str| io::Error::new(io::ErrorKind::Other, m.to_string());
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(fail("hash không hợp lệ"));
    }
    if api_key.is_empty() || !api_key.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(fail("API key không hợp lệ"));
    }
    // đưa key qua stdin để không lộ trong danh sách tiến trình
    let mut child = Command::new("curl")
        .args(["-sS", "--max-time", "20", "--config", "-", "-w", "\n%{http_code}"])
        .arg(format!("https://www.virustotal.com/api/v3/files/{hash}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or_else(|| fail("không mở được stdin"))?
        .write_all(format!("header = \"x-apikey: {api_key}\"\n").as_bytes())?;
    let out = child.wait_with_output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, code) = text.rsplit_once('\n').unwrap_or(("", ""));
    match code {
        "200" => summary(body).ok_or_else(|| fail("không đọc được kết quả")),
        "404" => Ok("VirusTotal chưa từng thấy file này (không có nghĩa là an toàn)".into()),
        "401" => Err(fail("API key sai")),
        "429" => Err(fail("vượt hạn mức, thử lại sau")),
        _ => Err(fail("gọi VirusTotal thất bại")),
    }
}

fn summary(body: &str) -> Option<String> {
    let stats = &body[body.find("\"last_analysis_stats\"")?..];
    let stats = &stats[..stats.find('}')?];
    let number = |name: &str| -> Option<u32> {
        let rest = &stats[stats.find(&format!("\"{name}\""))?..];
        let digits = rest.split_once(':')?.1.trim_start();
        digits.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
    };
    Some(format!("VirusTotal: {} engine báo độc, {} báo nghi ngờ", number("malicious")?, number("suspicious")?))
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_stats() {
        let body = r#"{"x":{"last_analysis_stats": {"malicious": 12, "suspicious": 1, "undetected": 3}}}"#;
        assert_eq!(super::summary(body).unwrap(), "VirusTotal: 12 engine báo độc, 1 báo nghi ngờ");
    }
}
