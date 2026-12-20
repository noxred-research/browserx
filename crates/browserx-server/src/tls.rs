//! Optional TLS for the API listener.
//!
//! The worker speaks plaintext unless `[server] tls_cert_file` and `tls_key_file` name a PEM
//! certificate chain and private key. The material is read once, at startup, and any problem
//! stops the worker before a listener binds: a missing, unreadable, oversized, empty or
//! malformed file, a key that is group- or world-accessible or owned by another user, an
//! encrypted or unsupported key, or a key that does not match the leaf certificate. Nothing
//! falls back to plaintext.
//!
//! Protocol handling is rustls (TLS 1.2 and 1.3, rustls's safe defaults, no client
//! certificates, ALPN `http/1.1` because the listener speaks HTTP/1 only). A handshake that does
//! not finish within `tls_handshake_timeout_secs` is closed; the connection already counts
//! against `max_connections` while it handshakes, and the request-head timeout starts after it.
//! Rotation is a restart: the material is not re-read while the worker runs.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use browserx_core::{Error, Result};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::config::Config;

/// Largest certificate chain file read (a chain is a few KiB).
const CERT_FILE_MAX_BYTES: u64 = 256 * 1024;
/// Largest private key file read.
const KEY_FILE_MAX_BYTES: u64 = 64 * 1024;

/// A validated TLS identity and the handshake bound for the listener that serves it.
#[derive(Clone)]
pub struct TlsServer {
    acceptor: TlsAcceptor,
    handshake_timeout: Duration,
}

impl std::fmt::Debug for TlsServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServer")
            .field("handshake_timeout", &self.handshake_timeout)
            .finish_non_exhaustive()
    }
}

impl TlsServer {
    /// Loads the identity the configuration names; `None` when TLS is not configured.
    ///
    /// # Errors
    ///
    /// `Error::InvalidRequest` when only one of the two files is named; `Error::Crypto` when the
    /// material cannot be loaded (see the module documentation).
    pub fn from_config(cfg: &Config) -> Result<Option<Self>> {
        let server = &cfg.server;
        match (&server.tls_cert_file, &server.tls_key_file) {
            (None, None) => Ok(None),
            (Some(cert), Some(key)) => Self::from_pem_files(
                cert,
                key,
                Duration::from_secs(server.tls_handshake_timeout_secs),
            )
            .map(Some),
            _ => Err(Error::InvalidRequest(
                "configuration: tls_cert_file and tls_key_file must be set together".into(),
            )),
        }
    }

    /// Loads a PEM certificate chain (leaf first) and its private key.
    ///
    /// # Errors
    ///
    /// `Error::Crypto` as described in the module documentation.
    pub fn from_pem_files(cert: &Path, key: &Path, handshake_timeout: Duration) -> Result<Self> {
        let chain = read_chain(cert)?;
        let key = read_key(key)?;
        // The ring provider is deprecated since rustls 0.23.48 because it has no post-quantum
        // key exchange; it still works and is the provider the rest of the workspace uses.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| crypto(format!("TLS protocol configuration failed: {e}")))?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| {
                crypto(format!(
                    "TLS certificate and private key are not usable together: {e}"
                ))
            })?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            handshake_timeout,
        })
    }

    pub(crate) fn acceptor(&self) -> &TlsAcceptor {
        &self.acceptor
    }

    pub(crate) fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }
}

fn crypto(message: impl Into<String>) -> Error {
    Error::Crypto(message.into())
}

/// Opens `path` as a regular file and reads at most `max` bytes, refusing anything larger.
fn read_bounded(
    path: &Path,
    what: &str,
    max: u64,
) -> Result<(Zeroizing<Vec<u8>>, std::fs::Metadata)> {
    let file = std::fs::File::open(path)
        .map_err(|e| crypto(format!("cannot open {what} {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| crypto(format!("cannot stat {what} {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(crypto(format!(
            "{what} {} is not a regular file",
            path.display()
        )));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| crypto(format!("cannot read {what} {}: {e}", path.display())))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max {
        return Err(crypto(format!(
            "{what} {} is larger than {max} bytes",
            path.display()
        )));
    }
    Ok((bytes, meta))
}

fn read_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let (bytes, _) = read_bounded(path, "TLS certificate file", CERT_FILE_MAX_BYTES)?;
    let mut chain = Vec::new();
    for cert in CertificateDer::pem_slice_iter(&bytes) {
        let cert = cert.map_err(|e| {
            crypto(format!(
                "TLS certificate file {} is not valid PEM: {e}",
                path.display()
            ))
        })?;
        chain.push(cert.into_owned());
    }
    if chain.is_empty() {
        return Err(crypto(format!(
            "TLS certificate file {} contains no certificate",
            path.display()
        )));
    }
    Ok(chain)
}

fn read_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let (bytes, meta) = read_bounded(path, "TLS private key file", KEY_FILE_MAX_BYTES)?;
    check_key_file_access(&meta, path)?;
    PrivateKeyDer::from_pem_slice(&bytes).map_err(|e| {
        crypto(format!(
            "TLS private key file {} holds no usable unencrypted PEM private key \
             (PKCS#8, PKCS#1 or SEC1): {e}",
            path.display()
        ))
    })
}

/// A private key must belong to the process's user and grant nothing to group or other (mode
/// `0600`, or stricter such as `0400`), as the snapshot key file does.
fn check_key_file_access(meta: &std::fs::Metadata, path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(crypto(format!(
            "TLS private key file {} is not owned by the user running BrowserX",
            path.display()
        )));
    }
    if meta.mode() & 0o177 != 0 {
        return Err(crypto(format!(
            "TLS private key file {} must be private to its owner (mode 0600); chmod 600",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::*;

    struct Material {
        _dir: tempfile::TempDir,
        cert: PathBuf,
        key: PathBuf,
    }

    fn material() -> Material {
        let dir = tempfile::tempdir().unwrap();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, generated.cert.pem()).unwrap();
        std::fs::write(&key, generated.signing_key.serialize_pem()).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        Material {
            _dir: dir,
            cert,
            key,
        }
    }

    fn load(m: &Material) -> Result<TlsServer> {
        TlsServer::from_pem_files(&m.cert, &m.key, Duration::from_secs(5))
    }

    fn err(m: &Material) -> String {
        load(m).unwrap_err().to_string()
    }

    #[test]
    fn valid_material_loads_and_a_stricter_key_mode_is_accepted() {
        let m = material();
        load(&m).unwrap();
        std::fs::set_permissions(&m.key, std::fs::Permissions::from_mode(0o400)).unwrap();
        load(&m).unwrap();
    }

    #[test]
    fn missing_empty_and_malformed_files_are_refused() {
        let m = material();
        let missing = Material {
            cert: m.cert.with_file_name("absent.pem"),
            key: m.key.clone(),
            _dir: tempfile::tempdir().unwrap(),
        };
        assert!(err(&missing).contains("cannot open TLS certificate file"));
        let missing_key = Material {
            cert: m.cert.clone(),
            key: m.key.with_file_name("absent.pem"),
            _dir: tempfile::tempdir().unwrap(),
        };
        assert!(err(&missing_key).contains("cannot open TLS private key file"));

        std::fs::write(&m.cert, "").unwrap();
        assert!(err(&m).contains("contains no certificate"));
        std::fs::write(&m.cert, "this is not a certificate\n").unwrap();
        assert!(err(&m).contains("contains no certificate"));
        std::fs::write(
            &m.cert,
            "-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(err(&m).contains("not valid PEM"));
        std::fs::write(&m.cert, vec![b'A'; 300 * 1024]).unwrap();
        assert!(err(&m).contains("is larger than"));
        let m = material();
        std::fs::write(&m.key, "").unwrap();
        assert!(err(&m).contains("no usable unencrypted PEM private key"));
        std::fs::write(
            &m.key,
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        assert!(load(&m).is_err(), "a key block with garbage DER is refused");
        let m = material();
        assert!(
            err(&Material {
                cert: m._dir.path().to_path_buf(),
                key: m.key.clone(),
                _dir: tempfile::tempdir().unwrap(),
            })
            .contains("not a regular file")
        );
    }

    #[test]
    fn garbage_certificate_der_is_refused() {
        let m = material();
        std::fs::write(
            &m.cert,
            "-----BEGIN CERTIFICATE-----\nAAAAAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(load(&m).is_err());
    }

    #[test]
    fn a_key_that_does_not_match_the_certificate_is_refused() {
        let m = material();
        let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(&m.key, other.signing_key.serialize_pem()).unwrap();
        std::fs::set_permissions(&m.key, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(err(&m).contains("not usable together"));
    }

    #[test]
    fn a_shared_private_key_is_refused() {
        let m = material();
        for mode in [0o640, 0o604, 0o644, 0o660] {
            std::fs::set_permissions(&m.key, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(err(&m).contains("must be private to its owner"), "{mode:o}");
        }
    }

    #[test]
    fn half_configured_tls_is_refused() {
        let key = "[[auth.api_keys]]\nname = \"dev\"\nsha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n";
        for half in [
            "tls_cert_file = \"/x/c.pem\"",
            "tls_key_file = \"/x/k.pem\"",
        ] {
            assert!(
                Config::from_toml(&format!("{key}[server]\n{half}\n")).is_err(),
                "{half}"
            );
        }
    }
}
