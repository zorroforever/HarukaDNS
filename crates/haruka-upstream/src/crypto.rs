use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::{Arc, Once};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use tokio_rustls::TlsConnector;

use crate::error::{UpstreamError, UpstreamResult};

static CRYPTO_INIT: Once = Once::new();

/// Idempotently install the `ring` crypto provider as the process-wide `rustls 0.23` default.
/// Must be safe to call multiple times across crates and tests without panicking.
pub fn install_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Build a `rustls::ClientConfig` backed strictly by the `ring` crypto provider.
pub fn build_client_tls_config(
    alpn_protocols: Vec<Vec<u8>>,
    ca_cert_path: Option<&Path>,
    insecure_skip_verify: bool,
) -> UpstreamResult<Arc<ClientConfig>> {
    install_crypto_provider();
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut config = if insecure_skip_verify {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| UpstreamError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipVerifier))
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        if let Some(path) = ca_cert_path {
            let file = File::open(path).map_err(|e| {
                UpstreamError::Tls(format!("failed to open CA cert '{}': {e}", path.display()))
            })?;
            let mut reader = BufReader::new(file);
            for cert_res in rustls_pemfile::certs(&mut reader) {
                let cert = cert_res.map_err(|e| {
                    UpstreamError::Tls(format!("invalid PEM CA cert '{}': {e}", path.display()))
                })?;
                root_store.add(cert).map_err(|e| {
                    UpstreamError::Tls(format!("failed to add CA cert '{}': {e}", path.display()))
                })?;
            }
        }

        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| UpstreamError::Tls(e.to_string()))?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    config.alpn_protocols = alpn_protocols;
    Ok(Arc::new(config))
}

/// Build a `tokio_rustls::TlsConnector` backed by `ring`.
pub fn build_tls_connector(
    alpn_protocols: Vec<Vec<u8>>,
    ca_cert_path: Option<&Path>,
    insecure_skip_verify: bool,
) -> UpstreamResult<TlsConnector> {
    let cfg = build_client_tls_config(alpn_protocols, ca_cert_path, insecure_skip_verify)?;
    Ok(TlsConnector::from(cfg))
}

/// Convert a hostname or IP string into a `rustls::pki_types::ServerName<'static>`.
pub fn parse_server_name(host: &str) -> UpstreamResult<ServerName<'static>> {
    ServerName::try_from(host.to_string())
        .map_err(|_| UpstreamError::Tls(format!("invalid TLS server name '{host}'")))
}

#[derive(Debug)]
struct InsecureSkipVerifier;

impl ServerCertVerifier for InsecureSkipVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
