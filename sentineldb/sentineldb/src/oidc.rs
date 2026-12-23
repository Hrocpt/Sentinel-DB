//! SSO/IAM: kiểm tra JWT của Google, Azure (Entra ID), AWS IAM hoặc nhà cung cấp OIDC khác.
//! SENTINEL_OIDC="issuer|audience|jwks_url" (nhiều mục cách nhau bằng ";").
use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use std::collections::HashMap;
use std::io::Read;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static CACHE: Mutex<Option<HashMap<String, (Instant, JwkSet)>>> = Mutex::new(None);

fn fetch(url: &str) -> Option<JwkSet> {
    if !(url.starts_with("https://") || url.starts_with("http://127.0.0.1")) {
        return None;
    }
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(5)).redirects(0).build();
    let mut body = String::new();
    agent.get(url).call().ok()?.into_reader().take(1 << 20).read_to_string(&mut body).ok()?;
    serde_json::from_str(&body).ok()
}

/// Bộ khoá công khai, nhớ 10 phút; gặp kid lạ thì tải lại, tối đa mỗi phút một lần.
fn keys(url: &str, kid: &str) -> Option<JwkSet> {
    let mut guard = CACHE.lock().ok()?;
    let cache = guard.get_or_insert_with(HashMap::new);
    if let Some((at, set)) = cache.get(url) {
        let age = at.elapsed().as_secs();
        if age < 60 || (age < 600 && set.find(kid).is_some()) {
            return Some(set.clone());
        }
    }
    let set = fetch(url)?;
    cache.insert(url.to_string(), (Instant::now(), set.clone()));
    Some(set)
}

/// Token hợp lệ cho đúng issuer và subject: trả về số giây còn hiệu lực.
pub fn verify(token: &[u8], issuer: &str, subject: &str) -> Option<u64> {
    let config = std::env::var("SENTINEL_OIDC").ok()?;
    let (audience, url) = config.split(';').find_map(|e| {
        let p: Vec<&str> = e.trim().split('|').collect();
        (p.len() == 3 && p[0] == issuer && !p[1].is_empty()).then(|| (p[1].to_string(), p[2].to_string()))
    })?;
    let token = std::str::from_utf8(token).ok()?;
    let header = decode_header(token).ok()?;
    // chỉ chấp nhận chữ ký bất đối xứng
    if !matches!(header.alg, Algorithm::RS256 | Algorithm::ES256 | Algorithm::ES384) {
        return None;
    }
    let kid = header.kid?;
    let key = DecodingKey::from_jwk(keys(&url, &kid)?.find(&kid)?).ok()?;
    let mut rules = Validation::new(header.alg);
    rules.set_issuer(&[issuer]);
    rules.set_audience(&[audience]);
    rules.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    rules.validate_nbf = true;
    let claims = decode::<serde_json::Value>(token, &key, &rules).ok()?.claims;
    if claims["sub"].as_str()? != subject {
        return None;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(claims["exp"].as_u64()?.saturating_sub(now))
}
