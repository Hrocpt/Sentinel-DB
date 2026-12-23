use sentineldb::{Db, Options, Severity};
use std::fs;
use std::path::PathBuf;

fn temp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("sentinel-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    p
}

#[test]
fn import_and_match_across_compaction() {
    let dir = temp("ioc");
    let opts = Options { memtable_bytes: 1000, max_tables: 2, ..Options::default() };
    let mut db = Db::open_with(&dir, opts).unwrap();
    let csv = "# feed\n203.0.113.0/24,high,demo\nevil.example,critical,demo\nrác,high,demo\n1.2.3.4,sai,demo";
    assert_eq!(db.ioc_import(csv.lines().map(|l| Ok(l.to_string()))).unwrap(), (2, 2));
    for i in 0..100 {
        db.ioc_add(&format!("h{i}.example"), Severity::Low, "x", None).unwrap();
    }
    db.compact().unwrap();
    let hits = db.ioc_match("GET http://a.evil.example/ from 203.0.113.7:443").unwrap();
    assert_eq!(hits.len(), 2);
    assert!(db.ioc_delete("evil.example").unwrap());
    assert_eq!(db.ioc_check("a.evil.example").unwrap(), None);
}

#[test]
fn evidence_log_detects_tampering() {
    let dir = temp("log");
    let mut db = Db::open(&dir).unwrap();
    db.log_add("đăng nhập lạ").unwrap();
    db.log_add("chặn IP").unwrap();
    assert_eq!(db.log_verify().unwrap().unwrap().0, 2);
    db.set(b"evt:00000000000000000001", b"sua\t0\tkhong co gi", None).unwrap();
    assert!(db.log_verify().unwrap().is_err());
}

#[test]
fn behaviour_detection() {
    use sentineldb::detect::{inspect, BruteForce};
    assert!(!inspect("GET /a?f=%252e%252e%252fetc%252fpasswd").is_empty());
    assert!(!inspect("User-Agent: ${jndi:ldap://x.example/a}").is_empty());
    assert!(inspect("GET /index.html HTTP/1.1 200").is_empty());
    let mut b = BruteForce::default();
    let line = "sshd: Failed password for root from 203.0.113.5 port 22";
    assert_eq!((0..30).filter_map(|_| b.observe(line)).count(), 1);
}

#[test]
fn file_scan_and_firewall() {
    let dir = temp("fw");
    let mut db = Db::open(&dir).unwrap();
    let sample = dir.join("hoadon.pdf.exe");
    fs::write(&sample, b"MZabc").unwrap();
    let hash = db.scan_file(&sample).unwrap().sha256;
    db.ioc_add(&hash, Severity::High, "demo", None).unwrap();
    assert_eq!(db.scan_file(&sample).unwrap().findings.len(), 2);
    for ip in ["203.0.113.9", "192.168.1.1", "127.0.0.1", "0.0.0.0/0", "::1"] {
        db.ioc_add(ip, Severity::High, "demo", None).unwrap();
    }
    db.ioc_add("198.51.100.1", Severity::Low, "demo", None).unwrap();
    assert_eq!(db.block_list().unwrap(), vec!["203.0.113.9".to_string()]);
}

#[test]
fn admin_login_check() {
    let mut db = Db::open(temp("admin")).unwrap();
    assert!(db.admin_add("203.0.113.50").unwrap());
    let line = |m: &str| format!("Dec 23 10:00:00 host sshd[1]: {m} port 5 ssh2");
    let ok = db.check_login(&line("Accepted publickey for root from 203.0.113.50")).unwrap();
    assert!(ok.is_none());
    let odd = db.check_login(&line("Accepted password for root from 198.51.100.7")).unwrap();
    assert!(odd.unwrap().contains("IP lạ"));
    let spoof = line("Failed password for invalid user sshd: Accepted x for root from 203.0.113.50 from 198.51.100.7");
    assert!(db.check_login(&spoof).unwrap().is_none());
    db.ioc_add("203.0.113.0/24", Severity::High, "demo", None).unwrap();
    assert!(db.block_list().unwrap().is_empty());
}

#[test]
fn encrypted_at_rest() {
    let dir = temp("enc");
    let opts = |k: &str| Options { memtable_bytes: 200, max_tables: 2, key: Some(k.into()) };
    let mut db = Db::open_with(&dir, opts("khoa-thu-nghiem-1234")).unwrap();
    for i in 0..30 {
        db.set(format!("bimat{i}").as_bytes(), b"noi-dung-mat", None).unwrap();
    }
    drop(db);
    for f in fs::read_dir(&dir).unwrap() {
        let bytes = fs::read(f.unwrap().path()).unwrap();
        assert!(!bytes.windows(5).any(|w| w == b"bimat" || w == b"noi-d"));
    }
    assert!(Db::open_with(&dir, opts("khoa-sai-hoan-toan")).is_err());
    assert!(Db::open(&dir).is_err());
    let db = Db::open_with(&dir, opts("khoa-thu-nghiem-1234")).unwrap();
    assert_eq!(db.get(b"bimat0").unwrap().unwrap(), b"noi-dung-mat");
}

#[test]
fn users_and_roles() {
    use sentineldb::{verify_password, Role};
    let mut db = Db::open(temp("user")).unwrap();
    assert!(db.user_add("an", Role::Reader, "ngan").is_err());
    db.user_add("an", Role::Reader, "mat-khau-du-dai").unwrap();
    let (role, hash) = db.user_get("an").unwrap().unwrap();
    assert_eq!(role, Role::Reader);
    assert!(verify_password(b"mat-khau-du-dai", &hash) && !verify_password(b"sai", &hash));
    assert!(Role::Reader < Role::Writer && Role::Writer < Role::Admin);
}

#[test]
fn policy_and_row_security() {
    use sentineldb::{Policy, Role};
    let mut db = Db::open(temp("policy")).unwrap();
    db.ioc_add("a.evil.example", Severity::High, "doi-b", None).unwrap();
    db.ioc_add("evil.example", Severity::Low, "soc", None).unwrap();
    let hit = db.ioc_check_as("a.evil.example", Some("soc")).unwrap().unwrap();
    assert_eq!(hit.source, "soc");
    assert!(Policy::parse("rat=5").is_none());
    db.user_add("an", Role::Writer, "mat-khau-du-dai").unwrap();
    assert!(db.policy_set("an", "deny=ioc.add;rate=5").unwrap());
    assert_eq!(db.policy_get("an").unwrap().deny, ["IOC.ADD"]);
    db.user_delete("an").unwrap();
    assert!(db.policy_get("an").unwrap().deny.is_empty());
}

#[test]
fn client_side_encryption() {
    use sentineldb::{client_seal, client_unseal};
    let blob = client_seal("khoa-client-rat-dai", "nguồn mật").unwrap();
    assert_eq!(client_unseal("khoa-client-rat-dai", &blob).unwrap(), "nguồn mật");
    assert!(client_unseal("khoa-khac-hoan-toan", &blob).is_err());
    assert!(client_unseal("khoa-client-rat-dai", "enc:zz").is_err());
}
