//! Chứng chỉ TLS: tự sinh ở lần chạy đầu, dùng lại về sau.
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::Other, e.to_string())
}

pub fn config(dir: &Path, names: Vec<String>, client_ca: Option<String>) -> io::Result<Arc<ServerConfig>> {
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    if !cert.exists() || !key.exists() {
        std::fs::create_dir_all(dir)?;
        let made = rcgen::generate_simple_self_signed(names).map_err(other)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        opts.open(&key)?.write_all(made.key_pair.serialize_pem().as_bytes())?;
        std::fs::write(&cert, made.cert.pem())?;
    }
    let certs = CertificateDer::pem_file_iter(&cert).map_err(other)?.collect::<Result<Vec<_>, _>>().map_err(other)?;
    let key = PrivateKeyDer::from_pem_file(&key).map_err(other)?;
    let builder = ServerConfig::builder();
    // mTLS: nếu có CA thì client bắt buộc trình chứng chỉ do CA đó ký
    let builder = match client_ca {
        Some(path) => {
            let mut roots = rustls::RootCertStore::empty();
            for c in CertificateDer::pem_file_iter(path).map_err(other)? {
                roots.add(c.map_err(other)?).map_err(other)?;
            }
            let v = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots)).build().map_err(other)?;
            builder.with_client_cert_verifier(v)
        }
        None => builder.with_no_client_auth(),
    };
    let cfg = builder.with_single_cert(certs, key).map_err(other)?;
    Ok(Arc::new(cfg))
}
