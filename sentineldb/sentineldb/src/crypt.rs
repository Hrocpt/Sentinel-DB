//! Mã hoá khi lưu (ChaCha20-Poly1305) và băm mật khẩu (Argon2id).
use crate::format::invalid;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use std::io::{self, Write};
use std::path::Path;

const NONCE: usize = 12;
const CHECK: &[u8] = b"sentineldb-key-v1";

#[derive(Clone)]
pub struct Cipher(ChaCha20Poly1305);

impl Cipher {
    pub fn seal(&self, plain: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
        let mut out = nonce.to_vec();
        out.extend(self.0.encrypt(&nonce, plain).map_err(|_| invalid("mã hoá thất bại"))?);
        Ok(out)
    }

    pub fn unseal(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        if data.len() < NONCE {
            return Err(invalid("dữ liệu mã hoá quá ngắn"));
        }
        let (nonce, body) = data.split_at(NONCE);
        self.0.decrypt(Nonce::from_slice(nonce), body).map_err(|_| invalid("không giải mã được"))
    }

    /// File KEYCHECK = salt 16 byte + chuỗi kiểm tra đã mã hoá, để phát hiện sai khoá.
    pub(crate) fn open(dir: &Path, secret: &str) -> io::Result<Cipher> {
        let path = dir.join("KEYCHECK");
        let old = match std::fs::read(&path) {
            Ok(v) => Some(v),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let mut salt = [0u8; 16];
        match &old {
            Some(v) => salt.copy_from_slice(v.get(..16).ok_or_else(|| invalid("KEYCHECK hỏng"))?),
            None => {
                let plain = std::fs::read_dir(dir)?.flatten().any(|e| {
                    let p = e.path();
                    p.extension().map_or(false, |x| x == "sst")
                        || (p.ends_with("wal.log") && e.metadata().map_or(true, |m| m.len() > 0))
                });
                if plain {
                    return Err(invalid("dữ liệu cũ chưa mã hoá: hãy dùng lệnh migrate"));
                }
                OsRng.fill_bytes(&mut salt);
            }
        }
        let mut key = [0u8; 32];
        Argon2::default()
            .hash_password_into(secret.as_bytes(), &salt, &mut key)
            .map_err(|_| invalid("không tạo được khoá"))?;
        let cipher = Cipher(ChaCha20Poly1305::new(Key::from_slice(&key)));
        match old {
            Some(v) => {
                if cipher.unseal(&v[16..]).map_or(true, |p| p != CHECK) {
                    return Err(invalid("sai khoá mã hoá"));
                }
            }
            None => {
                let tmp = dir.join("KEYCHECK.tmp");
                let mut f = std::fs::File::create(&tmp)?;
                f.write_all(&salt)?;
                f.write_all(&cipher.seal(CHECK)?)?;
                f.sync_all()?;
                std::fs::rename(&tmp, &path)?;
                crate::sstable::sync_dir(&path)?;
            }
        }
        Ok(cipher)
    }
}

pub fn hash_password(password: &str) -> io::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let h = Argon2::default().hash_password(password.as_bytes(), &salt);
    Ok(h.map_err(|_| invalid("không băm được mật khẩu"))?.to_string())
}

pub fn verify_password(password: &[u8], hash: &str) -> bool {
    PasswordHash::new(hash).map_or(false, |h| Argon2::default().verify_password(password, &h).is_ok())
}

/// Mã hoá phía client: server chỉ thấy chuỗi "enc:...", không có khoá để mở.
pub fn client_seal(secret: &str, text: &str) -> io::Result<String> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut out = salt.to_vec();
    out.extend(derive(secret, &salt)?.seal(text.as_bytes())?);
    Ok(format!("enc:{}", out.iter().map(|b| format!("{b:02x}")).collect::<String>()))
}

pub fn client_unseal(secret: &str, blob: &str) -> io::Result<String> {
    let hex = blob.strip_prefix("enc:").filter(|h| h.is_ascii() && h.len() % 2 == 0);
    let data = hex
        .and_then(|h| (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).ok()).collect::<Option<Vec<_>>>())
        .filter(|d| d.len() > 16)
        .ok_or_else(|| invalid("chuỗi mã hoá không hợp lệ"))?;
    let plain = derive(secret, &data[..16])?.unseal(&data[16..])?;
    String::from_utf8(plain).map_err(|_| invalid("nội dung không phải văn bản"))
}

fn derive(secret: &str, salt: &[u8]) -> io::Result<Cipher> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(secret.as_bytes(), salt, &mut key)
        .map_err(|_| invalid("không tạo được khoá"))?;
    Ok(Cipher(ChaCha20Poly1305::new(Key::from_slice(&key))))
}

/// Kiểm tra mật khẩu với máy chủ LDAP (simple bind).
/// SENTINEL_LDAP_URL=ldaps://..., SENTINEL_LDAP_DN="uid={},ou=people,dc=vd,dc=vn"
pub fn ldap_check(name: &str, password: &[u8]) -> bool {
    let (Ok(url), Ok(dn)) = (std::env::var("SENTINEL_LDAP_URL"), std::env::var("SENTINEL_LDAP_DN")) else {
        return false;
    };
    // mật khẩu rỗng được LDAP coi là bind ẩn danh và "thành công": phải chặn
    let Ok(password) = std::str::from_utf8(password) else { return false };
    let local = url.starts_with("ldap://127.0.0.1");
    if password.is_empty() || !(url.starts_with("ldaps://") || local) {
        return false;
    }
    let settings = ldap3::LdapConnSettings::new().set_conn_timeout(std::time::Duration::from_secs(5));
    let Ok(mut conn) = ldap3::LdapConn::with_settings(settings, &url) else { return false };
    conn.with_timeout(std::time::Duration::from_secs(5))
        .simple_bind(&dn.replace("{}", name), password)
        .and_then(|r| r.success())
        .is_ok()
}
