use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use haruka_pipeline::TlsConfig;
use haruka_upstream::install_crypto_provider;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::error::{ServerError, ServerResult};

/// Load a PEM certificate chain and private key into a `rustls::ServerConfig`
/// strictly backed by the `ring` crypto provider.
pub fn load_server_tls_config(
    tls: &TlsConfig,
    alpn_protocols: Vec<Vec<u8>>,
) -> ServerResult<Arc<ServerConfig>> {
    install_crypto_provider();
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let certs = load_certs(Path::new(&tls.cert_path))?;
    let key = load_private_key(Path::new(&tls.key_path))?;

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ServerError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| ServerError::Tls(format!("invalid TLS cert/key pair: {e}")))?;

    cfg.alpn_protocols = alpn_protocols;
    Ok(Arc::new(cfg))
}

fn load_certs(path: &Path) -> ServerResult<Vec<CertificateDer<'static>>> {
    let file = File::open(path).map_err(|e| {
        ServerError::Tls(format!("failed to open TLS cert '{}': {e}", path.display()))
    })?;
    let mut reader = BufReader::new(file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ServerError::Tls(format!("failed to parse PEM certs '{}': {e}", path.display())))?;

    if certs.is_empty() {
        return Err(ServerError::Tls(format!(
            "no certificates found in '{}'",
            path.display()
        )));
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> ServerResult<PrivateKeyDer<'static>> {
    let file = File::open(path).map_err(|e| {
        ServerError::Tls(format!("failed to open TLS key '{}': {e}", path.display()))
    })?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| ServerError::Tls(format!("failed to parse private key '{}': {e}", path.display())))?
        .ok_or_else(|| {
            ServerError::Tls(format!("no private key found in '{}'", path.display()))
        })
}
