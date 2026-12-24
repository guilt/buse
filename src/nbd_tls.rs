//! Optional rustls transport for NBD (`tls` feature).
//!
//! The NBD server and client use rustls over the existing TCP stream. Clients
//! verify the server certificate and hostname against either system roots or a
//! PEM CA file; the server presents a PEM certificate chain and private key.

use crate::error::{Error, Result};
use crate::nbd::IoStream;
use rustls::pki_types::{CertificateDer, ServerName};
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

/// Server-side TLS configuration loaded from PEM files.
pub(crate) struct ServerTls {
    config: Arc<ServerConfig>,
}

impl ServerTls {
    pub(crate) fn from_pem_files(cert_path: &Path, key_path: &Path) -> Result<Self> {
        let mut cert_reader = open_reader(cert_path, "certificate")?;
        let certs = rustls_pemfile::certs(&mut cert_reader)
            .collect::<std::result::Result<Vec<CertificateDer<'static>>, _>>()
            .map_err(|e| {
                Error::invalid(format!(
                    "nbd tls: cannot parse certificate {}: {e}",
                    cert_path.display()
                ))
            })?;
        if certs.is_empty() {
            return Err(Error::invalid(format!(
                "nbd tls: {} contains no certificates",
                cert_path.display()
            )));
        }
        let mut key_reader = open_reader(key_path, "private key")?;
        let key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| {
                Error::invalid(format!(
                    "nbd tls: cannot parse private key {}: {e}",
                    key_path.display()
                ))
            })?
            .ok_or_else(|| {
                Error::invalid(format!(
                    "nbd tls: {} contains no private key",
                    key_path.display()
                ))
            })?;
        let config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::invalid(format!("nbd tls: unsupported TLS versions: {e}")))?
            .with_no_client_auth()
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

/// Client-side TLS configuration (roots plus the expected server name).
pub(crate) struct ClientTls {
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
}

impl ClientTls {
    pub(crate) fn new(ca: Option<&Path>, server_name: &str) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        if let Some(ca_path) = ca {
            let mut reader = open_reader(ca_path, "CA file")?;
            let certs = rustls_pemfile::certs(&mut reader)
                .collect::<std::result::Result<Vec<CertificateDer<'static>>, _>>()
                .map_err(|e| {
                    Error::invalid(format!(
                        "nbd tls: cannot parse CA file {}: {e}",
                        ca_path.display()
                    ))
                })?;
            if certs.is_empty() {
                return Err(Error::invalid(format!(
                    "nbd tls: {} contains no CA certificates",
                    ca_path.display()
                )));
            }
            let (added, _ignored) = roots.add_parsable_certificates(certs);
            if added == 0 {
                return Err(Error::invalid(format!(
                    "nbd tls: {} contains no usable CA certificates",
                    ca_path.display()
                )));
            }
        } else {
            let native = rustls_native_certs::load_native_certs();
            for cert in native.certs {
                let _ = roots.add(cert);
            }
            if roots.is_empty() {
                return Err(Error::invalid(
                    "nbd tls: no system CA certificates available; pass ca=<PEM file>",
                ));
            }
        }
        let config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::invalid(format!("nbd tls: unsupported TLS versions: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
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
