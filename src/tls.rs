// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! TLS for relays without a certificate authority: pin the certificate itself.
//!
//! `chatty serve` makes a self-signed certificate on first use and keeps
//! reusing it. Clients remember the SHA-256 of that certificate (its
//! *fingerprint*, like an SSH host key) and refuse any other one inside the
//! TLS handshake itself: a relay with any other certificate never sees even
//! the login hello.
//!
//! TLS (rustls, TLS 1.3 only, on both ends) hides metadata (who talks to whom) from
//! the network. Messages are end-to-end encrypted either way, so the relay's
//! certificate only protects that metadata and your login, never message content.

use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use zeroize::Zeroizing;

use crate::crypto::{constant_time_eq, random_bytes, sha256};
use crate::keystore::{make_private_dir, write_private};

pub const CERT_FILE: &str = "relay.crt";
pub const KEY_FILE: &str = "relay.key";
/// A pin does not expire; see docs/connecting.md for renewal.
const VALIDITY_DAYS: i64 = 3650;

/// TLS 1.3 only, for relays and clients alike: every Chatty speaks it, and
/// older versions only add ways to get the handshake wrong.
const VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// The SHA-256 of a certificate in DER form.
pub fn fingerprint(der: &[u8]) -> [u8; 32] {
    sha256(der)
}

/// The certificates in a PEM file, in order.
fn load_certs(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let pem = fs::read(path)?;
    let invalid = |e: pem::Error| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display()));
    let certs = CertificateDer::pem_slice_iter(&pem).collect::<Result<Vec<_>, _>>().map_err(invalid)?;
    if certs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("no certificate in {}", path.display())));
    }
    Ok(certs)
}

/// The fingerprint of a PEM certificate file (its first certificate).
pub fn certificate_fingerprint(path: &Path) -> io::Result<[u8; 32]> {
    Ok(fingerprint(&load_certs(path)?[0]))
}

pub fn format_fingerprint(value: &[u8; 32]) -> String {
    hex::encode(value)
}

/// 64 hex characters; colons (as `openssl x509 -fingerprint` prints) are allowed.
pub fn parse_fingerprint(text: &str) -> Result<[u8; 32], String> {
    let compact = text.replace(':', "").to_lowercase();
    let message = || "a certificate fingerprint is 64 hex characters (SHA-256)".to_owned();
    if compact.len() != 64 || !compact.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(message());
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(&compact, &mut out).map_err(|_| message())?;
    Ok(out)
}

/// Return `(certificate, private key)` in `directory`, made on first use.
///
/// The key file is 0600 and the directory 0700. The certificate is written
/// after the key, so its presence means both are complete. The directory
/// must hold nothing else: it is made private, and a mistyped `--dir ~`
/// must not do that to your home directory.
pub fn ensure_certificate(directory: &Path, name: &str) -> io::Result<(PathBuf, PathBuf)> {
    let (cert_path, key_path) = (directory.join(CERT_FILE), directory.join(KEY_FILE));
    prepare_relay_directory(directory)?;
    if cert_path.exists() && key_path.exists() {
        return Ok((cert_path, key_path));
    }
    let (cert_pem, key_pem) = self_signed(name).map_err(|e| io::Error::other(format!("cannot make a certificate: {e}")))?;
    write_private(&key_path, key_pem.as_bytes())?;
    write_private(&cert_path, cert_pem.as_bytes())?;
    Ok((cert_path, key_path))
}

/// Make the relay's directory (private), refusing one that holds anything but
/// the relay's own files: its certificate and key, and for an onion service
/// the keys and data of its Tor (`onion/`, `tor/`).
pub fn prepare_relay_directory(directory: &Path) -> io::Result<()> {
    fs::create_dir_all(directory)?;
    let ours = [CERT_FILE, KEY_FILE, "relay.crt.tmp", "relay.key.tmp", "onion", "tor"];
    for entry in fs::read_dir(directory)? {
        if !ours.contains(&entry?.file_name().to_string_lossy().as_ref()) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{} holds other files; give the relay's certificate a directory of its own \
                     (Chatty makes it if it does not exist)",
                    directory.display()
                ),
            ));
        }
    }
    make_private_dir(directory)
}

/// A self-signed ECDSA P-256 certificate for `name` (a DNS name or an IP address), and its key, in PEM.
fn self_signed(name: &str) -> Result<(String, String), rcgen::Error> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, name);
    params.subject_alt_names = vec![match name.parse::<IpAddr>() {
        Ok(ip) => rcgen::SanType::IpAddress(ip),
        Err(_) => rcgen::SanType::DnsName(name.try_into()?),
    }];
    // A server certificate and nothing more: it cannot vouch for other
    // certificates (not a certificate authority) and is only good for a TLS
    // server. Friends pin it by fingerprint, so certificates made before this
    // (which said they were authorities) keep working.
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(VALIDITY_DAYS);
    let mut serial: [u8; 16] = random_bytes();
    serial[0] &= 0x7f; // positive
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    let cert = params.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// The relay's TLS configuration, from a PEM certificate chain and its private key.
pub fn server_config(cert: &Path, key: &Path) -> io::Result<Arc<ServerConfig>> {
    let certs = load_certs(cert)?;
    // Read whole into a buffer that is wiped when dropped: the PEM text is the private key too.
    let pem = Zeroizing::new(fs::read(key)?);
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(&pem)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("no usable private key in {}: {e}", key.display())))?;
    let config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(VERSIONS)
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("the certificate and key do not work together: {e}")))?;
    Ok(Arc::new(config))
}

/// A client configuration that trusts the system's certificate authorities.
pub fn system_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert); // an unusable system certificate is skipped, not fatal
    }
    Arc::new(
        ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(VERSIONS)
            .expect("TLS 1.3 is supported")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// A client configuration that accepts exactly one certificate: the pinned one.
/// `mismatch` is set when the relay showed any other.
pub fn pinned_config(pin: [u8; 32], mismatch: Arc<AtomicBool>) -> Arc<ClientConfig> {
    let provider = provider();
    let verifier = PinnedVerifier { pin, mismatch, algorithms: provider.signature_verification_algorithms };
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(VERSIONS)
            .expect("TLS 1.3 is supported")
            .dangerous() // a custom verifier: the pin replaces certificate authorities
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth(),
    )
}

/// The name TLS is told it connects to: an IP address, or a DNS name.
pub fn server_name(host: &str) -> io::Result<ServerName<'static>> {
    ServerName::try_from(host.to_owned()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("{host:?} is not a valid name")))
}

/// Accepts the pinned certificate and nothing else. The handshake's signatures
/// are still verified with the certificate's key, so a copy of the certificate
/// without its private key gets nowhere.
#[derive(Debug)]
struct PinnedVerifier {
    pin: [u8; 32],
    mismatch: Arc<AtomicBool>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if constant_time_eq(&fingerprint(end_entity), &self.pin) {
            return Ok(ServerCertVerified::assertion());
        }
        self.mismatch.store(true, Ordering::SeqCst);
        Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_is_made_once_then_reused_and_kept_private() {
        let dir = tempfile::tempdir().unwrap();
        let relay = dir.path().join("relay");
        let (cert, key) = ensure_certificate(&relay, "relay.example.org").unwrap();
        let first = certificate_fingerprint(&cert).unwrap();
        ensure_certificate(&relay, "relay.example.org").unwrap();
        assert_eq!(certificate_fingerprint(&cert).unwrap(), first);
        assert_eq!(first, fingerprint(&load_certs(&cert).unwrap()[0]));
        server_config(&cert, &key).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&relay).unwrap().permissions().mode() & 0o777, 0o700);
        }
        // A missing key makes a new certificate.
        fs::remove_file(&key).unwrap();
        ensure_certificate(&relay, "relay.example.org").unwrap();
        assert_ne!(certificate_fingerprint(&cert).unwrap(), first);
    }

    #[test]
    fn a_directory_with_other_files_is_refused_and_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("notes.txt"), "mine").unwrap();
        assert!(ensure_certificate(dir.path(), "x.org").unwrap_err().to_string().contains("other files"));
        assert!(!dir.path().join(CERT_FILE).exists());
    }

    #[test]
    fn ip_addresses_get_certificates_too() {
        let dir = tempfile::tempdir().unwrap();
        ensure_certificate(&dir.path().join("a"), "127.0.0.1").unwrap();
        ensure_certificate(&dir.path().join("b"), "::1").unwrap();
    }

    /// The value of the extension `oid` (its DER bytes, as they follow it), if the certificate has it.
    fn extension<'a>(der: &'a [u8], oid: &[u8]) -> Option<&'a [u8]> {
        let at = der.windows(oid.len()).position(|w| w == oid)?;
        Some(&der[at + oid.len()..])
    }

    #[test]
    fn the_relay_certificate_is_a_server_certificate_not_an_authority() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, _) = ensure_certificate(&dir.path().join("relay"), "relay.example.org").unwrap();
        let der = load_certs(&cert).unwrap().remove(0);
        // basicConstraints (2.5.29.19), marked critical or not, holding cA
        // FALSE, said or left out (a CA would carry the boolean TRUE: 01 01 ff).
        let basic = extension(&der, &[0x06, 0x03, 0x55, 0x1d, 0x13]).expect("basic constraints");
        let value = if basic.starts_with(&[0x01, 0x01, 0xff]) { &basic[3..] } else { basic };
        let not_ca = value.starts_with(&[0x04, 0x02, 0x30, 0x00]) || value.starts_with(&[0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0x00]);
        assert!(not_ca, "{:02x?}", &value[..8]);
        // keyUsage (2.5.29.15): digitalSignature only (bit 0, no keyCertSign).
        let usage = extension(&der, &[0x06, 0x03, 0x55, 0x1d, 0x0f]).expect("key usage");
        let usage = if usage.starts_with(&[0x01, 0x01, 0xff]) { &usage[3..] } else { usage };
        let digital_signature_only =
            usage.starts_with(&[0x04, 0x04, 0x03, 0x02, 0x07, 0x80]) || usage.starts_with(&[0x04, 0x05, 0x03, 0x03, 0x07, 0x80, 0x00]);
        assert!(digital_signature_only, "{:02x?}", &usage[..8]);
        // extKeyUsage (2.5.29.37) holding serverAuth (1.3.6.1.5.5.7.3.1).
        let eku = extension(&der, &[0x06, 0x03, 0x55, 0x1d, 0x25]).expect("extended key usage");
        assert!(eku[..16].windows(10).any(|w| w == [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]), "{:02x?}", &eku[..16]);
    }

    #[test]
    fn parse_fingerprint_accepts_hex_and_colons_only() {
        let hex64 = "ab".repeat(32);
        assert_eq!(parse_fingerprint(&hex64).unwrap(), [0xab; 32]);
        assert_eq!(parse_fingerprint(&hex64.to_uppercase()).unwrap(), [0xab; 32]);
        let colons = vec!["AB"; 32].join(":");
        assert_eq!(parse_fingerprint(&colons).unwrap(), [0xab; 32]);
        for bad in ["", "ab", &"zz".repeat(32), &"ab".repeat(33)] {
            assert!(parse_fingerprint(bad).is_err());
        }
    }
}
