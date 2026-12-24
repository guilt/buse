//! Optional rustls transport for NBD (`tls` feature).
//!
//! The NBD server and client use rustls over the existing TCP stream. Clients
//! verify the server certificate and hostname against either system roots or a
//! PEM CA file; the server presents a PEM certificate chain and private key and
//! can optionally require client certificates signed by a supplied CA.

use crate::error::{Error, Result};
use crate::nbd::IoStream;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

// The ring provider is classical (non-post-quantum), which is appropriate for
// this optional NBD TLS transport; rustls' deprecation note only points at
// post-quantum providers.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn open_reader(path: &Path, what: &str) -> Result<BufReader<File>> {
    let file = File::open(path).map_err(|e| {
        Error::invalid(format!(
            "nbd tls: cannot open {what} {}: {e}",
            path.display()
        ))
    })?;
    Ok(BufReader::new(file))
}

fn load_certs(path: &Path, what: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut reader = open_reader(path, what)?;
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| {
            Error::invalid(format!(
                "nbd tls: cannot parse {what} {}: {e}",
                path.display()
            ))
        })?;
    if certs.is_empty() {
        return Err(Error::invalid(format!(
            "nbd tls: {} contains no certificates",
            path.display()
        )));
    }
    Ok(certs)
}

fn load_key(path: &Path, what: &str) -> Result<PrivateKeyDer<'static>> {
    let mut reader = open_reader(path, what)?;
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| {
            Error::invalid(format!(
                "nbd tls: cannot parse {what} {}: {e}",
                path.display()
            ))
        })?
        .ok_or_else(|| {
            Error::invalid(format!(
                "nbd tls: {} contains no private key",
                path.display()
            ))
        })
}

fn load_roots(path: &Path, what: &str) -> Result<RootCertStore> {
    let certs = load_certs(path, what)?;
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(Error::invalid(format!(
            "nbd tls: {} contains no usable CA certificates",
            path.display()
        )));
    }
    Ok(roots)
}

/// Server-side TLS configuration loaded from PEM files.
pub(crate) struct ServerTls {
    config: Arc<ServerConfig>,
}

impl ServerTls {
    pub(crate) fn from_pem_files(
        cert_path: &Path,
        key_path: &Path,
        client_ca: Option<&Path>,
    ) -> Result<Self> {
        let certs = load_certs(cert_path, "certificate")?;
        let key = load_key(key_path, "private key")?;
        let builder = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::invalid(format!("nbd tls: unsupported TLS versions: {e}")))?;
        let builder = if let Some(ca_path) = client_ca {
            let roots = Arc::new(load_roots(ca_path, "client CA file")?);
            let verifier =
                rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider())
                    .build()
                    .map_err(|e| {
                        Error::invalid(format!("nbd tls: invalid client CA configuration: {e}"))
                    })?;
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let config = builder
            .with_single_cert(certs, key)
            .map_err(|e| Error::invalid(format!("nbd tls: invalid certificate/key: {e}")))?;
        Ok(Self {
            config: Arc::new(config),
        })
    }

    pub(crate) fn accept(&self, mut stream: IoStream) -> Result<IoStream> {
        let mut conn = ServerConnection::new(Arc::clone(&self.config))
            .map_err(|e| Error::invalid(format!("nbd tls: server handshake setup failed: {e}")))?;
        conn.complete_io(&mut stream).map_err(|e| {
            Error::Io(std::io::Error::new(
                e.kind(),
                format!("nbd tls: handshake failed: {e}"),
            ))
        })?;
        Ok(Box::new(StreamOwned::new(conn, stream)))
    }
}

/// Client-side TLS configuration (roots, expected server name and optional
/// client certificate/key for mutual TLS).
pub(crate) struct ClientTls {
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
}

impl ClientTls {
    pub(crate) fn new(
        ca: Option<&Path>,
        server_name: &str,
        client_cert: Option<&Path>,
        client_key: Option<&Path>,
    ) -> Result<Self> {
        let roots = if let Some(ca_path) = ca {
            load_roots(ca_path, "CA file")?
        } else {
            let mut roots = RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for cert in native.certs {
                let _ = roots.add(cert);
            }
            if roots.is_empty() {
                return Err(Error::invalid(
                    "nbd tls: no system CA certificates available; pass ca=<PEM file>",
                ));
            }
            roots
        };
        let builder = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::invalid(format!("nbd tls: unsupported TLS versions: {e}")))?
            .with_root_certificates(roots);
        let config = match (client_cert, client_key) {
            (Some(cert_path), Some(key_path)) => {
                let certs = load_certs(cert_path, "client certificate")?;
                let key = load_key(key_path, "client key")?;
                builder.with_client_auth_cert(certs, key).map_err(|e| {
                    Error::invalid(format!("nbd tls: invalid client certificate/key: {e}"))
                })?
            }
            (None, None) => builder.with_no_client_auth(),
            _ => {
                return Err(Error::invalid(
                    "nbd tls: client certificate and key must be supplied together",
                ))
            }
        };
        let server_name = ServerName::try_from(server_name.to_owned()).map_err(|e| {
            Error::invalid(format!("nbd tls: invalid server name '{server_name}': {e}"))
        })?;
        Ok(Self {
            config: Arc::new(config),
            server_name,
        })
    }

    pub(crate) fn connect(&self, mut stream: IoStream) -> Result<IoStream> {
        let mut conn = ClientConnection::new(Arc::clone(&self.config), self.server_name.clone())
            .map_err(|e| Error::invalid(format!("nbd tls: client handshake setup failed: {e}")))?;
        conn.complete_io(&mut stream).map_err(|e| {
            Error::Io(std::io::Error::new(
                e.kind(),
                format!("nbd tls: handshake failed: {e}"),
            ))
        })?;
        Ok(Box::new(StreamOwned::new(conn, stream)))
    }
}
