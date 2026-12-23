//! Sinh luật tường lửa (chặn im lặng) từ IOC mức high/critical.
//! Chỉ sinh file để người quản trị xem rồi tự áp dụng.
use crate::{Db, Severity};
use std::io;
use std::net::IpAddr;

/// Không chặn mạng nội bộ, loopback hay dải quá rộng, tránh tự khoá mình.
fn safe_to_block(addr: &str) -> bool {
    let (ip, len) = addr.split_once('/').unwrap_or((addr, ""));
    let Ok(ip) = ip.parse::<IpAddr>() else { return false };
    let len: Option<u8> = len.parse().ok();
    match ip {
        IpAddr::V4(a) => {
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_multicast() || a.octets()[0] == 0)
                && len.map_or(true, |n| n >= 16)
        }
        IpAddr::V6(a) => {
            // chỉ địa chỉ công cộng 2000::/3
            (a.segments()[0] & 0xe000) == 0x2000 && len.map_or(true, |n| n >= 32)
        }
    }
}

impl Db {
    fn touches_admin(&self, addr: &str) -> io::Result<bool> {
        let parse = |s: &str| {
            let (ip, len) = s.split_once('/').unwrap_or((s, ""));
            ip.parse::<IpAddr>().ok().map(|ip| {
                let (n, width) = match ip {
                    IpAddr::V4(a) => (u32::from(a) as u128, 32u32),
                    IpAddr::V6(a) => (u128::from(a), 128),
                };
                (n, width, len.parse().unwrap_or(width))
            })
        };
        let Some((a, wa, la)) = parse(addr) else { return Ok(true) };
        for key in self.keys(b"admin:")? {
            let key = String::from_utf8_lossy(&key).into_owned();
            let Some((_, value)) = key["admin:".len()..].split_once(':').map(|(k, v)| (k, v)) else { continue };
            if let Some((b, wb, lb)) = parse(value) {
                let shift = wa.saturating_sub(la.min(lb));
                if wa == wb && a.checked_shr(shift).unwrap_or(0) == b.checked_shr(shift).unwrap_or(0) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub fn block_list(&self) -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        for prefix in ["ioc:ip:", "ioc:cidr:"] {
            for key in self.keys(prefix.as_bytes())? {
                let addr = String::from_utf8_lossy(&key[prefix.len()..]).into_owned();
                let high = self.ioc_check(&addr)?.map_or(false, |i| {
                    matches!(i.severity, Severity::High | Severity::Critical)
                });
                if high && safe_to_block(&addr) && !self.touches_admin(&addr)? {
                    out.push(addr);
                }
            }
        }
        Ok(out)
    }
}

pub fn nftables(list: &[String]) -> String {
    let mut s = String::from("# Áp dụng: sudo nft -f <file>   Gỡ: sudo nft delete table inet sentineldb\n");
    // tạo rồi xoá để áp dụng lại được nhiều lần
    s.push_str("table inet sentineldb\ndelete table inet sentineldb\ntable inet sentineldb {\n");
    for (chain, hook, field) in [("in", "input", "saddr"), ("out", "output", "daddr")] {
        s.push_str(&format!("  chain {chain} {{\n    type filter hook {hook} priority 0; policy accept;\n"));
        for a in list {
            let family = if a.contains(':') { "ip6" } else { "ip" };
            s.push_str(&format!("    {family} {field} {a} drop\n"));
        }
        s.push_str("  }\n");
    }
    s.push_str("}\n");
    s
}

pub fn windows(list: &[String]) -> String {
    let mut s = String::from("# Run in PowerShell (Administrator). Remove: Remove-NetFirewallRule -Group SentinelDB\n");
    s.push_str("Remove-NetFirewallRule -Group SentinelDB -ErrorAction SilentlyContinue\n");
    for chunk in list.chunks(500) {
        let ips = chunk.iter().map(|a| format!("'{a}'")).collect::<Vec<_>>().join(",");
        for dir in ["Inbound", "Outbound"] {
            s.push_str(&format!(
                "New-NetFirewallRule -DisplayName 'SentinelDB block' -Group SentinelDB -Direction {dir} -Action Block -RemoteAddress {ips}\n"
            ));
        }
    }
    s
}
