//! Server nói giao thức Redis (RESP), nên dùng được redis-cli.
use sentineldb::detect::inspect;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use sentineldb::{hash_password, ip_allowed, ldap_check, verify_password, Db, Policy, Role, Severity};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use sentineldb::{oidc, scram};

const MAX_CLIENTS: usize = 64;
const MAX_ARGS: usize = 1024;
const MAX_BYTES: usize = 16 << 20;
/// Phiên đăng nhập hết hạn sau khoảng này, phải AUTH lại.
const SESSION: Duration = Duration::from_secs(15 * 60);

fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "lệnh sai định dạng")
}

fn line(r: &mut impl BufRead) -> io::Result<Option<String>> {
    let mut s = String::new();
    if r.by_ref().take(65536).read_line(&mut s)? == 0 {
        return Ok(None);
    }
    if !s.ends_with('\n') {
        return Err(bad());
    }
    Ok(Some(s.trim_end().to_string()))
}

fn read_command(r: &mut impl BufRead, limit: usize) -> io::Result<Option<Vec<Vec<u8>>>> {
    let Some(first) = line(r)? else { return Ok(None) };
    let Some(n) = first.strip_prefix('*') else {
        // lệnh gõ tay (telnet/nc)
        return Ok(Some(first.split_whitespace().map(|s| s.as_bytes().to_vec()).collect()));
    };
    let n: usize = n.parse().map_err(|_| bad())?;
    if n > MAX_ARGS.min(limit) {
        return Err(bad());
    }
    let mut args = Vec::new();
    let mut total = 0;
    for _ in 0..n {
        let head = line(r)?.ok_or_else(bad)?;
        let len: usize = head.strip_prefix('$').and_then(|x| x.parse().ok()).ok_or_else(bad)?;
        if len > limit - total {
            return Err(bad());
        }
        total += len;
        let mut buf = vec![0; len + 2];
        r.read_exact(&mut buf)?;
        if !buf.ends_with(b"\r\n") {
            return Err(bad());
        }
        buf.truncate(len);
        args.push(buf);
    }
    Ok(Some(args))
}

fn bulk(v: &[u8]) -> Vec<u8> {
    let mut out = format!("${}\r\n", v.len()).into_bytes();
    out.extend_from_slice(v);
    out.extend_from_slice(b"\r\n");
    out
}

fn err(msg: &str) -> Vec<u8> {
    format!("-ERR {msg}\r\n").into_bytes()
}

fn execute(db: &mut Db, p: &Policy, cmd: &str, a: &[Vec<u8>]) -> io::Result<Vec<u8>> {
    let arg = |i: usize| String::from_utf8_lossy(&a[i]).into_owned();
    let only = p.source.as_deref();
    let show = |mut i: sentineldb::Indicator| {
        if p.mask {
            i.source = "***".into();
        }
        bulk(i.to_string().as_bytes())
    };
    // người bị giới hạn nguồn không được ghi đè hay xoá chỉ dấu của nguồn khác
    if matches!(cmd, "IOC.ADD" | "IOC.DEL") && a.len() > 1 {
        if let (Some(o), Some(src)) = (only, db.ioc_source(&arg(1))?) {
            if o != src {
                return Ok(err("chỉ dấu thuộc nguồn khác"));
            }
        }
        if cmd == "IOC.ADD" && a.len() > 3 && only.map_or(false, |o| o != arg(3)) {
            return Ok(err("không được ghi cho nguồn khác"));
        }
    }
    Ok(match (cmd, a.len()) {
        ("PING", 1) => b"+PONG\r\n".to_vec(),
        ("COMMAND", _) => b"*0\r\n".to_vec(),
        // IOC.ADD chỉ-dấu mức-độ nguồn [số-giây]
        ("IOC.ADD", 4 | 5) => {
            let ttl = a.get(4).map(|_| arg(4).parse::<u64>().ok().filter(|n| *n > 0));
            match (Severity::parse(&arg(2)), ttl) {
                (None, _) => err("mức độ: low, medium, high, critical"),
                (_, Some(None)) => err("số giây phải là số nguyên dương"),
                (Some(sev), t) => {
                    if db.ioc_add(&arg(1), sev, &arg(3), t.flatten().map(Duration::from_secs))? {
                        b"+OK\r\n".to_vec()
                    } else {
                        err("không nhận ra IP, dải mạng, tên miền hay hash")
                    }
                }
            }
        }
        ("IOC.DEL", 2) => format!(":{}\r\n", db.ioc_delete(&arg(1))? as u8).into_bytes(),
        ("IOC.CHECK", 2) => db
            .ioc_check_as(&arg(1), only)?
            .map_or_else(|| b"$-1\r\n".to_vec(), show),
        ("IOC.MATCH", 2) => {
            let hits = db.ioc_match_as(&arg(1), only)?;
            let mut out = format!("*{}\r\n", hits.len()).into_bytes();
            for i in hits {
                out.extend(show(i));
            }
            out
        }
        ("LINE.INSPECT", 2) => {
            let hits = inspect(&arg(1));
            let mut out = format!("*{}\r\n", hits.len()).into_bytes();
            for h in hits {
                out.extend(bulk(h.as_bytes()));
            }
            out
        }
        ("LOG.ADD", 2) => format!("+{}\r\n", db.log_add(&arg(1))?).into_bytes(),
        ("LOG.VERIFY", 1) => match db.log_verify()? {
            Ok((n, head)) => bulk(format!("OK {n} bản ghi, hash cuối {head}").as_bytes()),
            Err(msg) => err(&msg),
        },
        // USER.ADD tên vai-trò mật-khẩu
        ("USER.ADD", 4) => match Role::parse(&arg(2)) {
            Some(role) => {
                db.user_add(&arg(1), role, &arg(3))?;
                b"+OK\r\n".to_vec()
            }
            None => err("vai trò: reader, writer, admin"),
        },
        ("USER.DEL", 2) => format!(":{}\r\n", db.user_delete(&arg(1))? as u8).into_bytes(),
        // USER.POLICY tên "deny=..;source=..;mask=1;rate=60;conn=2"
        ("USER.POLICY", 3) => {
            if db.policy_set(&arg(1), &arg(2))? {
                b"+OK\r\n".to_vec()
            } else {
                err("không có người dùng hoặc chính sách sai cú pháp")
            }
        }
        _ => err("lệnh không hỗ trợ hoặc sai số tham số"),
    })
}

/// Quyền tối thiểu để chạy một lệnh. Lệnh lạ mặc định cần admin.
fn required(cmd: &str) -> Role {
    match cmd {
        "PING" | "COMMAND" | "IOC.CHECK" | "IOC.MATCH" | "LINE.INSPECT" | "LOG.VERIFY" => Role::Reader,
        "IOC.ADD" | "LOG.ADD" => Role::Writer,
        _ => Role::Admin,
    }
}

/// tên -> (đầu phút hiện tại, số lệnh trong phút, số phiên đang mở)
type Usage = Arc<Mutex<HashMap<String, (Instant, u32, u32)>>>;

/// Giữ một suất phiên của người dùng, tự trả khi phiên kết thúc.
struct Slot(Usage, String);

impl Slot {
    fn take(usage: &Usage, name: &str, max: Option<u32>) -> Option<Slot> {
        let mut u = usage.lock().ok()?;
        let e = u.entry(name.to_string()).or_insert((Instant::now(), 0, 0));
        if max.map_or(false, |m| e.2 >= m) {
            return None;
        }
        e.2 += 1;
        Some(Slot(usage.clone(), name.to_string()))
    }

    /// Đếm một lệnh; false nếu vượt hạn mức trong phút.
    fn hit(&self, rate: Option<u32>) -> bool {
        let Ok(mut u) = self.0.lock() else { return false };
        let Some(e) = u.get_mut(&self.1) else { return false };
        if e.0.elapsed() >= Duration::from_secs(60) {
            (e.0, e.1) = (Instant::now(), 0);
        }
        e.1 = e.1.saturating_add(1);
        rate.map_or(true, |r| e.1 <= r)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut u) = self.0.lock() {
            if let Some(e) = u.get_mut(&self.1) {
                e.2 -= 1;
            }
        }
    }
}

struct Session {
    slot: Slot,
    name: String,
    hash: String,
    until: Instant,
}

fn client(stream: TcpStream, db: Arc<Mutex<Db>>, tls: Arc<ServerConfig>, usage: Usage) -> io::Result<()> {
    let ip = stream.peer_addr()?.ip();
    let conn = ServerConnection::new(tls).map_err(|_| bad())?;
    let mut io = BufReader::new(StreamOwned::new(conn, stream));
    let dummy = hash_password("người dùng không tồn tại")?;
    let mut session: Option<Session> = None;
    let mut failures = 0;
    let mut pending: Option<scram::Exchange> = None;
    // bí mật để tạo salt giả ổn định cho tên không tồn tại
    static SECRET: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let secret = SECRET.get_or_init(|| hash_password("salt giả").unwrap_or_default());
    while let Some(a) = read_command(&mut io, if session.is_some() { MAX_BYTES } else { 8192 })? {
        let Some(first) = a.first() else { continue };
        let cmd = String::from_utf8_lossy(first).to_uppercase();
        // chặn trình duyệt gửi HTTP vào cổng này
        if cmd == "POST" || cmd == "HOST:" || cmd == "QUIT" {
            break;
        }
        let text = |i: usize| a.get(i).map_or_else(String::new, |v| String::from_utf8_lossy(v).into_owned());
        let reply = if cmd == "AUTH.SCRAM" {
            session = None;
            let first = text(1);
            let name = scram::username(&first).map_or("", |x| x.0).to_string();
            let record = db.lock().map_err(|_| bad())?.user_get(&name)?.map(|f| f.1);
            match scram::start(&first, record, secret.as_bytes()) {
                Some((exchange, server_first)) => {
                    pending = Some(exchange);
                    bulk(server_first.as_bytes())
                }
                None => err("thông điệp SCRAM không hợp lệ"),
            }
        } else if cmd == "AUTH" || cmd == "AUTH.SCRAM.FINAL" {
            session = None;
            // Ok = (tên, bản ghi, hạn phiên, câu trả lời); Err = tên bị từ chối
            let checked = if cmd == "AUTH" {
                pending = None;
                let name = text(1);
                let found = db.lock().map_err(|_| bad())?.user_get(&name)?;
                let hash = found.as_ref().map_or(&dummy, |f| &f.1).clone();
                // kiểm tra ngoài khoá database để không chặn các kết nối khác
                let life = match (&found, a.get(2)) {
                    (Some(_), Some(secret)) if a.len() == 3 => {
                        if let Some((issuer, subject)) = hash.strip_prefix("oidc:").and_then(|h| h.split_once(' ')) {
                            oidc::verify(secret, issuer, subject).map(|s| SESSION.min(Duration::from_secs(s)))
                        } else if hash == "ldap" {
                            ldap_check(&name, secret).then_some(SESSION)
                        } else {
                            verify_password(secret, &hash).then_some(SESSION)
                        }
                    }
                    _ => {
                        verify_password(b"", &dummy);
                        None
                    }
                };
                match life {
                    Some(life) => Ok((name, hash, life, b"+OK\r\n".to_vec())),
                    None => Err(name),
                }
            } else {
                match pending.take() {
                    Some(x) => match (x.finish(&text(1)), x.record.clone()) {
                        (Some(v), Some(hash)) => Ok((x.user.clone(), hash, SESSION, bulk(v.as_bytes()))),
                        _ => Err(x.user.clone()),
                    },
                    None => Err(String::new()),
                }
            };
            match checked {
                Ok((name, hash, life, answer)) => {
                    let mut db = db.lock().map_err(|_| bad())?;
                    match Slot::take(&usage, &name, db.policy_get(&name)?.conn) {
                        Some(slot) => {
                            db.log_add(&format!("audit {name} {ip} {cmd} ok"))?;
                            session = Some(Session { slot, name, hash, until: Instant::now() + life });
                            answer
                        }
                        None => err("đã đạt số phiên tối đa"),
                    }
                }
                Err(name) => {
                    thread::sleep(Duration::from_millis(500)); // làm chậm việc dò mật khẩu
                    failures += 1;
                    let who: String = name.chars().take(32).collect();
                    db.lock().map_err(|_| bad())?.log_add(&format!("đăng nhập sai: {who} từ {ip}"))?;
                    err("sai tên hoặc mật khẩu")
                }
            }
        } else if let Some(s) = &session {
            let mut db = db.lock().map_err(|_| bad())?;
            // xác thực liên tục: mỗi lệnh đều kiểm tra lại hạn phiên, người dùng và vai trò
            match db.user_get(&s.name)? {
                Some((role, hash)) if hash == s.hash && Instant::now() < s.until => {
                    let p = db.policy_get(&s.name)?;
                    let (reply, result) = if !s.slot.hit(p.rate) {
                        // không ghi nhật ký, để người bị chặn không làm đầy đĩa
                        (err("vượt hạn mức, thử lại sau"), "")
                    } else if matches!(cmd.as_str(), "USER.ADD" | "USER.DEL" | "USER.POLICY")
                        && a.get(1).map_or(false, |n| n.as_slice() == s.name.as_bytes())
                    {
                        // không ai tự nới quyền của mình, và admin đang dùng không tự xoá được
                        (err("không được tự sửa tài khoản của mình"), "từ chối")
                    } else if role < required(&cmd) || p.deny.contains(&cmd) {
                        ("-NOPERM không đủ quyền\r\n".into(), "từ chối")
                    } else {
                        let r = execute(&mut db, &p, &cmd, &a).unwrap_or_else(|e| err(&e.to_string()));
                        let result = if r.starts_with(b"-") { "lỗi" } else { "ok" };
                        (r, result)
                    };
                    // nhật ký kiểm toán: chỉ lệnh và tham số đầu, không bao giờ ghi mật khẩu
                    // SENTINEL_AUDIT=writes: bỏ qua lệnh đọc thành công để đỡ ghi đĩa
                    let skip = result == "ok"
                        && required(&cmd) == Role::Reader
                        && std::env::var("SENTINEL_AUDIT").map_or(false, |v| v == "writes");
                    if !skip && !result.is_empty() && cmd != "PING" && cmd != "COMMAND" {
                        let target = a.get(1).map_or_else(String::new, |v| String::from_utf8_lossy(v).chars().take(200).collect());
                        let cmd: String = cmd.chars().take(32).collect();
                        db.log_add(&format!("audit {} {ip} {cmd} {target} {result}", s.name))?;
                    }
                    reply
                }
                _ => {
                    drop(db);
                    session = None;
                    "-NOAUTH phiên đã hết hạn, hãy AUTH lại\r\n".into()
                }
            }
        } else {
            "-NOAUTH cần AUTH tên mật-khẩu trước\r\n".into()
        };
        io.get_mut().write_all(&reply)?;
        io.get_mut().flush()?;
        if failures >= 3 {
            break;
        }
    }
    Ok(())
}

pub fn serve(db: Db, listener: TcpListener, tls: Arc<ServerConfig>, allow: Vec<String>) -> io::Result<()> {
    let db = Arc::new(Mutex::new(db));
    let active = Arc::new(AtomicUsize::new(0));
    let usage = Usage::default();
    for stream in listener.incoming() {
        let stream = stream?;
        // cách ly mạng: IP ngoài danh sách bị đóng kết nối ngay
        if !stream.peer_addr().map_or(false, |a| ip_allowed(a.ip().to_canonical(), &allow)) {
            continue;
        }
        // tối đa 64 kết nối, kết nối im lặng quá 60 giây bị ngắt
        if active.load(Ordering::SeqCst) >= MAX_CLIENTS {
            continue;
        }
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        stream.set_write_timeout(Some(Duration::from_secs(60)))?;
        active.fetch_add(1, Ordering::SeqCst);
        let active = active.clone();
        let db = db.clone();
        let tls = tls.clone();
        let usage = usage.clone();
        thread::spawn(move || {
            if let Err(e) = client(stream, db, tls, usage) {
                eprintln!("client: {e}");
            }
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}
