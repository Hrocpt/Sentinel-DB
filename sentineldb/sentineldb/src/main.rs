mod server;
mod tls;

use sentineldb::detect::{inspect, BruteForce};
use sentineldb::filescan::virustotal;
use sentineldb::{client_seal, client_unseal, firewall, normalize, Db, Options, Role};
use std::io::{self, BufRead, BufReader};
use std::net::TcpListener;

const HELP: &str = "sentineldb [--data THƯ-MỤC] <lệnh>
  import <file.csv>   nhập IOC (chỉ-dấu,mức-độ,nguồn[,giây])
  check <chỉ-dấu>     tra một IP, tên miền hoặc hash
  scan                soi log từ stdin, lưu cảnh báo vào nhật ký chứng cứ
  scanfile <đường-dẫn> [--vt]  quét file/thư mục (--vt: hỏi VirusTotal, một file)
  firewall nft|windows  in luật chặn IP mức high/critical
  admin <IP|CIDR>     khai báo IP của quản trị viên
  watch <auth.log>    theo dõi log SSH liên tục, cảnh báo đăng nhập lạ
  verify              kiểm tra nhật ký chứng cứ
  serve [địa-chỉ]     chạy server TLS (mặc định 127.0.0.1:6380)
  user add <tên> <reader|writer|admin>   mật khẩu lấy từ SENTINEL_NEW_PASSWORD
  user del <tên> | user list
  user policy <tên> \"deny=IOC.DEL;source=soc;mask=1;rate=60;conn=2\"
  user add-ldap <tên> <vai-trò>   mật khẩu kiểm tra qua LDAP
  seal <văn-bản> | unseal <enc:...>   mã hoá phía client (SENTINEL_CLIENT_KEY)
  user add-scram <tên> <vai-trò>
  user add-oidc <tên> <vai-trò> <issuer> <subject>   (cần SENTINEL_OIDC khi serve)
  log                 xem nhật ký kiểm toán và chứng cứ
  migrate <thư-mục-mới> chép dữ liệu cũ chưa mã hoá sang thư mục mã hoá

Bắt buộc đặt SENTINEL_KEY (khoá mã hoá, từ 16 ký tự).
SENTINEL_ALLOW: các IP/CIDR được kết nối, cách nhau dấu phẩy (mặc định chỉ máy này).";

fn fail(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.to_string())
}

fn open(dir: &str) -> io::Result<Db> {
    let key = std::env::var("SENTINEL_KEY")
        .ok()
        .filter(|k| k.chars().count() >= 16)
        .ok_or_else(|| fail("hãy đặt SENTINEL_KEY (từ 16 ký tự)"))?;
    Db::open_with(dir, Options { key: Some(key), ..Options::default() })
}

fn main() -> io::Result<()> {
    // nhiều thư viện TLS cùng có mặt, nên chọn rõ một bộ mật mã
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut dir = "data".to_string();
    if args.len() >= 2 && args[0] == "--data" {
        dir = args.remove(1);
        args.remove(0);
    }
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["import", file] => {
            let lines = BufReader::new(std::fs::File::open(file)?).lines();
            let (ok, bad) = open(&dir)?.ioc_import(lines)?;
            println!("đã nhập {ok}, bỏ qua {bad}");
        }
        ["check", what] => match open(&dir)?.ioc_check(what)? {
            Some(i) => println!("KHỚP {i}"),
            None => println!("không có trong danh sách"),
        },
        ["scan"] => {
            let mut db = open(&dir)?;
            let mut alerts = 0;
            let mut brute = BruteForce::default();
            for (n, line) in io::stdin().lock().split(b'\n').enumerate() {
                let line = String::from_utf8_lossy(&line?).into_owned();
                let mut found: Vec<String> = db.ioc_match(&line)?.iter().map(|i| i.to_string()).collect();
                found.extend(inspect(&line).iter().map(|r| format!("[nghi vấn] {r}")));
                if let Some(ip) = brute.observe(&line) {
                    found.push(format!("[nghi vấn] dò mật khẩu từ {ip}"));
                }
                for f in found {
                    let excerpt: String = line.trim().chars().take(200).collect();
                    let msg = format!("dòng {}: {f} | {excerpt}", n + 1);
                    db.log_add(&msg)?;
                    let shown: String = msg.chars().filter(|c| !c.is_control()).collect();
                    println!("{shown}");
                    alerts += 1;
                }
            }
            println!("tổng: {alerts} cảnh báo");
        }
        ["scanfile", path, rest @ ..] if rest.is_empty() || rest == ["--vt"] => {
            let mut db = open(&dir)?;
            let mut stack = vec![std::path::PathBuf::from(path)];
            let (mut files, mut flagged) = (0, 0);
            while let Some(p) = stack.pop() {
                let meta = std::fs::symlink_metadata(&p)?;
                if meta.is_dir() {
                    match std::fs::read_dir(&p) {
                        Ok(items) => stack.extend(items.flatten().map(|e| e.path())),
                        Err(e) => eprintln!("bỏ qua {}: {e}", p.display()),
                    }
                    continue;
                }
                if !meta.is_file() {
                    continue; // không đi theo liên kết
                }
                let r = match db.scan_file(&p) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("bỏ qua {}: {e}", p.display());
                        continue;
                    }
                };
                files += 1;
                for f in &r.findings {
                    let msg = format!("{}: {f} | sha256 {}", p.display(), r.sha256);
                    println!("{}", msg.replace(|c: char| c.is_control(), " "));
                    db.log_add(&msg)?;
                }
                flagged += !r.findings.is_empty() as u32;
                // chỉ hỏi VirusTotal khi quét một file, để không đốt hạn mức
                if rest == ["--vt"] && p.as_os_str() == std::ffi::OsStr::new(path) {
                    let key = std::env::var("VT_API_KEY").unwrap_or_default();
                    match virustotal(&r.sha256, &key) {
                        Ok(s) => println!("{s}"),
                        Err(e) => eprintln!("VirusTotal: {e}"),
                    }
                }
            }
            println!("đã quét {files} file, {flagged} file bị cảnh báo");
        }
        ["firewall", kind @ ("nft" | "windows")] => {
            let list = open(&dir)?.block_list()?;
            eprintln!("{} địa chỉ sẽ bị chặn", list.len());
            if !list.is_empty() {
                let rules = if *kind == "nft" { firewall::nftables(&list) } else { firewall::windows(&list) };
                print!("{rules}");
            }
        }
        ["admin", ip] => {
            if open(&dir)?.admin_add(ip)? {
                println!("đã thêm IP quản trị {ip}");
            } else {
                println!("IP hoặc dải mạng không hợp lệ");
            }
        }
        ["watch", file] => watch(open(&dir)?, file)?,
        ["verify"] => match open(&dir)?.log_verify()? {
            Ok((n, head)) => println!("OK: {n} bản ghi, hash cuối {head}"),
            Err(msg) => {
                eprintln!("CẢNH BÁO: {msg}");
                std::process::exit(1);
            }
        },
        ["serve", rest @ ..] if rest.len() <= 1 => {
            let addr = rest.first().copied().unwrap_or("127.0.0.1:6380");
            let allow_raw = std::env::var("SENTINEL_ALLOW").unwrap_or_else(|_| "127.0.0.1,::1".into());
            let allow = allow_raw
                .split(',')
                .map(|s| normalize(s.trim()).filter(|i| i.starts_with("ip:") || i.starts_with("cidr:")))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| fail("SENTINEL_ALLOW có mục không hợp lệ"))?;
            let db = open(&dir)?;
            if db.user_list()?.is_empty() {
                return Err(fail("chưa có người dùng: chạy `user add <tên> admin` trước"));
            }
            let listener = TcpListener::bind(addr)?;
            let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
            let ip = listener.local_addr()?.ip();
            if !ip.is_unspecified() && !names.contains(&ip.to_string()) {
                names.push(ip.to_string());
            }
            // tên miền/IP thêm vào chứng chỉ (chỉ có tác dụng khi sinh chứng chỉ lần đầu)
            if let Ok(extra) = std::env::var("SENTINEL_TLS_NAMES") {
                names.extend(extra.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
            }
            let tls_dir = std::path::Path::new(&dir).join("tls");
            let tls = tls::config(&tls_dir, names, std::env::var("SENTINEL_CLIENT_CA").ok())?;
            println!("SentinelDB (TLS) đang chạy tại {addr}, chứng chỉ: {}", tls_dir.join("cert.pem").display());
            server::serve(db, listener, tls, allow)?;
        }
        ["user", "add", name, role] => {
            let role = Role::parse(role).ok_or_else(|| fail("vai trò: reader, writer, admin"))?;
            let password = std::env::var("SENTINEL_NEW_PASSWORD").map_err(|_| fail("hãy đặt SENTINEL_NEW_PASSWORD"))?;
            open(&dir)?.user_add(name, role, &password)?;
            println!("đã lưu người dùng {name}");
        }
        ["user", "del", name] => println!("{}", if open(&dir)?.user_delete(name)? { "đã xoá" } else { "không có" }),
        ["user", "add-ldap", name, role] => {
            let role = Role::parse(role).ok_or_else(|| fail("vai trò: reader, writer, admin"))?;
            open(&dir)?.user_add_ldap(name, role)?;
            println!("đã lưu người dùng LDAP {name}");
        }
        [cmd @ ("seal" | "unseal"), text] => {
            let key = std::env::var("SENTINEL_CLIENT_KEY")
                .ok()
                .filter(|k| k.chars().count() >= 16)
                .ok_or_else(|| fail("hãy đặt SENTINEL_CLIENT_KEY (từ 16 ký tự)"))?;
            let f = if *cmd == "seal" { client_seal } else { client_unseal };
            println!("{}", f(&key, text)?);
        }
        ["user", "add-scram", name, role] => {
            let role = Role::parse(role).ok_or_else(|| fail("vai trò: reader, writer, admin"))?;
            let password = std::env::var("SENTINEL_NEW_PASSWORD").map_err(|_| fail("hãy đặt SENTINEL_NEW_PASSWORD"))?;
            open(&dir)?.user_add_scram(name, role, &password)?;
            println!("đã lưu người dùng SCRAM {name}");
        }
        ["user", "add-oidc", name, role, issuer, subject] => {
            let role = Role::parse(role).ok_or_else(|| fail("vai trò: reader, writer, admin"))?;
            open(&dir)?.user_add_oidc(name, role, issuer, subject)?;
            println!("đã lưu người dùng SSO {name}");
        }
        ["user", "policy", name, text] => {
            if !open(&dir)?.policy_set(name, text)? {
                return Err(fail("không có người dùng hoặc chính sách sai cú pháp"));
            }
            println!("đã đặt chính sách cho {name}");
        }
        ["log"] => {
            for (time, text) in open(&dir)?.log_entries()? {
                println!("{time}\t{}", text.replace(|c: char| c.is_control(), " "));
            }
        }
        ["user", "list"] => {
            for (name, role) in open(&dir)?.user_list()? {
                println!("{name}\t{}", role.name());
            }
        }
        ["migrate", new] => {
            if !std::path::Path::new(&dir).is_dir() {
                return Err(fail("không thấy thư mục dữ liệu cũ"));
            }
            let old = Db::open(&dir)?;
            let mut dest = open(new)?;
            if !dest.keys(b"")?.is_empty() {
                return Err(fail("thư mục mới phải rỗng"));
            }
            println!("đã chép {} mục sang {new}; kiểm tra xong hãy xoá {dir}", old.copy_to(&mut dest)?);
        }
        _ => println!("{HELP}"),
    }
    Ok(())
}

fn watch(mut db: Db, path: &str) -> io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    // chỉ đọc những dòng mới từ lúc bắt đầu
    let mut pos = std::fs::metadata(path)?.len();
    println!("đang theo dõi {path}, Ctrl+C để dừng");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
        // log có thể vừa được xoay vòng: thử lại ở lượt sau
        let Ok(mut file) = std::fs::File::open(path) else { continue };
        if file.metadata()?.len() < pos {
            pos = 0;
        }
        file.seek(SeekFrom::Start(pos))?;
        let mut reader = BufReader::new(file).take(16 << 20);
        let mut line = Vec::new();
        while reader.read_until(b'\n', &mut line)? > 0 {
            if !line.ends_with(b"\n") {
                break; // dòng chưa ghi xong
            }
            pos += line.len() as u64;
            if let Some(alert) = db.check_login(String::from_utf8_lossy(&line).trim())? {
                let alert = alert.replace(|c: char| c.is_control(), " ");
                println!("{alert}");
                db.log_add(&alert)?;
            }
            line.clear();
        }
    }
}
