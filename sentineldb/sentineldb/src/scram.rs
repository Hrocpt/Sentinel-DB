//! SCRAM-SHA-256 (RFC 5802, 7677): mật khẩu không đi qua mạng.
use crate::format::invalid;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::aead::{rand_core::RngCore, OsRng};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::io;

const ITERATIONS: u32 = 600_000;

fn mac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC nhận mọi độ dài khoá");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    OsRng.fill_bytes(&mut b);
    b
}

/// Bản ghi lưu trên server: "scram:vòng:salt:StoredKey:ServerKey".
pub fn record(password: &str, salt: &[u8], iterations: u32) -> String {
    let mut salted = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut salted);
    let stored = Sha256::digest(mac(&salted, b"Client Key"));
    let server = mac(&salted, b"Server Key");
    format!("scram:{iterations}:{}:{}:{}", B64.encode(salt), B64.encode(stored), B64.encode(server))
}

pub fn new_record(password: &str) -> io::Result<String> {
    // chỉ ASCII, để client và server không chuẩn hoá Unicode khác nhau
    if password.len() < 12 || !password.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err(invalid("mật khẩu SCRAM cần từ 12 ký tự ASCII"));
    }
    Ok(record(password, &random::<16>(), ITERATIONS))
}

pub struct Exchange {
    pub user: String,
    /// bản ghi thật; None = người dùng không tồn tại (vẫn trả lời để không lộ tên)
    pub record: Option<String>,
    first_bare: String,
    server_first: String,
    nonce: String,
}

/// Tên người dùng trong thông điệp đầu "n,,n=tên,r=nonce".
pub fn username(client_first: &str) -> Option<(&str, &str)> {
    let (name, nonce) = client_first.strip_prefix("n,,n=")?.split_once(",r=")?;
    let ok = !nonce.is_empty() && nonce.len() <= 128 && nonce.bytes().all(|b| b.is_ascii_graphic() && b != b',');
    (ok && name.len() <= 32).then_some((name, nonce))
}

pub fn start(client_first: &str, record: Option<String>, secret: &[u8]) -> Option<(Exchange, String)> {
    start_with(client_first, record, secret, &B64.encode(random::<18>()))
}

fn start_with(client_first: &str, record: Option<String>, secret: &[u8], extra: &str) -> Option<(Exchange, String)> {
    let (user, client_nonce) = username(client_first)?;
    let record = record.filter(|r| r.starts_with("scram:"));
    let (iterations, salt) = match &record {
        Some(r) => {
            let p: Vec<&str> = r.split(':').collect();
            (p.get(1)?.to_string(), p.get(2)?.to_string())
        }
        None => (ITERATIONS.to_string(), B64.encode(&mac(secret, user.as_bytes())[..16])),
    };
    let nonce = format!("{client_nonce}{extra}");
    let server_first = format!("r={nonce},s={salt},i={iterations}");
    let first_bare = client_first[3..].to_string();
    Some((Exchange { user: user.into(), record, first_bare, server_first: server_first.clone(), nonce }, server_first))
}

impl Exchange {
    /// Đúng mật khẩu thì trả về "v=..." để client kiểm tra lại server.
    pub fn finish(&self, client_final: &str) -> Option<String> {
        let (bare, proof) = client_final.rsplit_once(",p=")?;
        if bare != format!("c=biws,r={}", self.nonce) {
            return None;
        }
        let record = self.record.as_ref()?;
        let p: Vec<&str> = record.split(':').collect();
        let stored = B64.decode(p.get(3)?).ok()?;
        let server = B64.decode(p.get(4)?).ok()?;
        let auth = format!("{},{},{bare}", self.first_bare, self.server_first);
        let proof = B64.decode(proof).ok()?;
        let signature = mac(&stored, auth.as_bytes());
        if proof.len() != signature.len() {
            return None;
        }
        let client_key: Vec<u8> = proof.iter().zip(&signature).map(|(a, b)| a ^ b).collect();
        let diff = Sha256::digest(&client_key).iter().zip(&stored).fold(0, |d, (a, b)| d | (a ^ b));
        (diff == 0).then(|| format!("v={}", B64.encode(mac(&server, auth.as_bytes()))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7677_vector() {
        let salt = B64.decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
        let rec = record("pencil", &salt, 4096);
        let (x, first) = start_with("n,,n=user,r=rOprNGfwEbeRWgbNEkqO", Some(rec), b"s", "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0").unwrap();
        assert!(first.ends_with(",s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"));
        let done = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
        assert_eq!(x.finish(done).unwrap(), "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=");
        assert!(x.finish(&done.replace("p=d", "p=e")).is_none());
    }
}
