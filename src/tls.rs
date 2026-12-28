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
use crate::tor::is_onion;

pub const CERT_FILE: &str = "relay.crt";
pub const KEY_FILE: &str = "relay.key";
/// The pair of an address that is not an onion one, where `CERT_FILE` holds a
/// certificate that an older Chatty made for an onion address.
const DIRECT: &str = "direct";
/// What every relay's certificate says it is for: nothing about the relay.
const NEUTRAL_NAME: &str = "localhost";

/// TLS 1.3 only, for relays and clients alike: every Chatty speaks it, and
/// older versions only add ways to get the handshake wrong.
const VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// For inboxes, on both ends: only the key exchange that a quantum computer cannot
/// undo later. Every Chatty that speaks TLS 1.3 to an inbox has it, so nobody on the
/// way can have a weaker one chosen: what a login says stays between the two.
fn inbox_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

const LOGIN_LABEL: &[u8] = b"EXPORTER-chatty-login-v4";

/// What ties a login to its TLS connection (RFC 8446, 7.5): the same on both ends,
/// and another on every other connection. An error only before the handshake is over.
pub fn login_binding<Side>(connection: &rustls::ConnectionCommon<Side>) -> Result<[u8; 32], rustls::Error> {
    connection.export_keying_material([0; 32], LOGIN_LABEL, None)
}

/// The SHA-256 of a certificate in DER form.
pub fn fingerprint(der: &[u8]) -> [u8; 32] {
    sha256(der)
}

/// The certificates in a PEM file, in order.
fn load_certs(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    parse_certs(&fs::read(path)?).map_err(|e| in_file(path, e))
}

fn parse_certs(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    let invalid = |e: pem::Error| io::Error::new(io::ErrorKind::InvalidData, e.to_string());
    let certs = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>().map_err(invalid)?;
    if certs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "no certificate in it"));
    }
    Ok(certs)
}

fn in_file(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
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

/// The files of the certificate and key for a relay reached at `host`.
///
/// Whoever connects sees the certificate, so one shown at two addresses says
/// that both are the same relay. An onion address, which is there to hide the
/// other one, therefore has a pair of its own (`onion-….crt`). All other
/// addresses share `relay.crt`: a home's IP address changes by itself, and
/// friends must not need a new pin each time.
///
/// Older versions of Chatty kept one pair for everything, and named its first
/// address in it. Friends have pinned those: such a certificate stays in use
/// at the onion address it names, or at an address that is not an onion one if
/// it names none.
fn certificate_files(directory: &Path, host: &str) -> (PathBuf, PathBuf) {
    let shared = (directory.join(CERT_FILE), directory.join(KEY_FILE));
    let pair = |stem: &str| (directory.join(format!("{stem}.crt")), directory.join(format!("{stem}.key")));
    if is_onion(host) {
        if shared.1.exists() && names(&shared.0, host) {
            return shared;
        }
        return pair(&format!("onion-{}", hex::encode(&sha256(host.as_bytes())[..8])));
    }
    if names(&shared.0, ".onion") {
        return pair(DIRECT);
    }
    shared
}

/// Whether the certificate in `path` has `text` in it (names stand in a certificate as they are).
fn names(path: &Path, text: &str) -> bool {
    load_certs(path).is_ok_and(|certs| certs[0].windows(text.len()).any(|part| part == text.as_bytes()))
}

/// Whether `directory` holds the certificate that friends pinned as `pin` for
/// the relay at `host`: then that relay is the one on this computer.
///
/// An error if it does, but the certificate was made for another address and
/// would give that one away: such a relay needs a new certificate.
pub fn holds_certificate(directory: &Path, host: &str, pin: &[u8; 32]) -> io::Result<bool> {
    let ours = certificate_files(directory, host).0;
    if ours.exists() && certificate_fingerprint(&ours)? == *pin {
        return Ok(true);
    }
    let shared = directory.join(CERT_FILE);
    if shared != ours && shared.exists() && certificate_fingerprint(&shared)? == *pin {
        let again = if is_onion(host) {
            "chatty host --onion (or for a relay with a --dir of its own: chatty serve --onion --dir DIR)".to_owned()
        } else if host.parse::<std::net::IpAddr>().is_ok() {
            "chatty host".to_owned()
        } else {
            format!("chatty serve --name {host}")
        };
        return Err(io::Error::other(format!(
            "your relay's certificate was made for the address it had before, and would show it to anyone who connects. \
             Make a new one with: {again}. Then send your friends the new invite code"
        )));
    }
    Ok(false)
}

/// Return `(certificate, private key)` in `directory` for a relay reached at
/// `host`, made on first use.
///
/// The key file is 0600 and the directory 0700. The certificate is written
/// after the key, so its presence means both are complete. The directory
/// must hold nothing else: it is made private, and a mistyped `--dir ~`
/// must not do that to your home directory.
pub fn ensure_certificate(directory: &Path, host: &str) -> io::Result<(PathBuf, PathBuf)> {
    prepare_relay_directory(directory)?;
    let (cert_path, key_path) = certificate_files(directory, host);
    if cert_path.exists() && key_path.exists() {
        return Ok((cert_path, key_path));
    }
    let (cert_pem, key_pem) = self_signed().map_err(|e| io::Error::other(format!("cannot make a certificate: {e}")))?;
    write_private(&key_path, key_pem.as_bytes())?;
    write_private(&cert_path, cert_pem.as_bytes())?;
    Ok((cert_path, key_path))
}

/// Make the relay's directory (private), refusing one that holds anything but
/// the relay's own files: its certificates and keys, and for an onion service
/// the keys and data of its Tor (`onion/`, `tor/`).
pub fn prepare_relay_directory(directory: &Path) -> io::Result<()> {
    fs::create_dir_all(directory)?;
    for entry in fs::read_dir(directory)? {
        if !is_relay_file(&entry?.file_name().to_string_lossy()) {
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

pub(crate) fn is_relay_file(name: &str) -> bool {
    let name = name.strip_suffix(".tmp").unwrap_or(name);
    let pair = name.strip_suffix(".crt").or_else(|| name.strip_suffix(".key"));
    match pair {
        Some(stem) => {
            let onion = stem.strip_prefix("onion-").is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()));
            stem == "relay" || stem == DIRECT || onion
        }
        None => name == "onion" || name == "tor",
    }
}

/// A self-signed ECDSA P-256 certificate, and its key, in PEM.
///
/// Anyone who connects can read it, so it says nothing about this relay: not
/// where it is reached, nor when it was made. Friends pin it by fingerprint,
/// and look at nothing else in it.
fn self_signed() -> Result<(String, String), rcgen::Error> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, NEUTRAL_NAME);
    params.subject_alt_names = vec![rcgen::SanType::DnsName(NEUTRAL_NAME.try_into()?)];
    // A server certificate and nothing more: it cannot vouch for other
    // certificates (not a certificate authority) and is only good for a TLS
    // server. Friends pin it by fingerprint, so certificates made before this
    // (which said they were authorities) keep working.
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    // The same for every relay. A pin does not expire; see docs/connecting.md for renewal.
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(9999, 12, 31);
    let mut serial: [u8; 16] = random_bytes();
    serial[0] &= 0x7f; // positive
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    let cert = params.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// The relay's TLS configuration, from a PEM certificate chain and its private key.
pub fn server_config(cert: &Path, key: &Path) -> io::Result<Arc<ServerConfig>> {
    // Read whole into a buffer that is wiped when dropped: the PEM text is the private key too.
    let pem = Zeroizing::new(fs::read(key)?);
    server_config_of(&fs::read(cert)?, &pem).map_err(|e| in_file(cert, e))
}

/// The same, from what is in the two files.
pub fn server_config_of(cert: &[u8], key: &[u8]) -> io::Result<Arc<ServerConfig>> {
    let certs = parse_certs(cert)?;
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("no usable private key: {e}")))?;
    let config = ServerConfig::builder_with_provider(inbox_provider())
        .with_protocol_versions(VERSIONS)
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("the certificate and key do not work together: {e}")))?;
    Ok(Arc::new(config))
}

/// A client configuration that trusts the system's certificate authorities, for downloads.
pub fn system_config() -> Arc<ClientConfig> {
    trusting_the_system(provider())
}

/// The same, for a relay with a certificate from one of them.
pub fn system_relay_config() -> Arc<ClientConfig> {
    trusting_the_system(inbox_provider())
}

fn trusting_the_system(provider: Arc<CryptoProvider>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert); // an unusable system certificate is skipped, not fatal
    }
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(VERSIONS)
            .expect("TLS 1.3 is supported")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// A client configuration that accepts exactly one certificate: the pinned one.
/// `mismatch` is set when the relay showed any other.
pub fn pinned_config(pin: [u8; 32], mismatch: Arc<AtomicBool>) -> Arc<ClientConfig> {
    let provider = inbox_provider();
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

    const ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
    const OTHER_ONION: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";

    /// A certificate as older versions made them, naming the relay's address: its fingerprint.
    fn older_certificate(directory: &Path, host: &str) -> [u8; 32] {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, host);
        let cert = params.self_signed(&key).unwrap();
        prepare_relay_directory(directory).unwrap();
        write_private(&directory.join(KEY_FILE), key.serialize_pem().as_bytes()).unwrap();
        write_private(&directory.join(CERT_FILE), cert.pem().as_bytes()).unwrap();
        fingerprint(cert.der())
    }

    fn pin_for(directory: &Path, host: &str) -> [u8; 32] {
        let (cert, key) = ensure_certificate(directory, host).unwrap();
        server_config(&cert, &key).unwrap(); // the two belong together
        certificate_fingerprint(&cert).unwrap()
    }

    #[test]
    fn a_certificate_says_neither_where_the_relay_is_nor_when_it_was_made() {
        let dir = tempfile::tempdir().unwrap();
        let mut validity = vec![];
        for (i, host) in ["84.15.1.2", "2a00:1450:4001:80b::200e", "relay.example.org", ONION].into_iter().enumerate() {
            let (cert, _) = ensure_certificate(&dir.path().join(i.to_string()), host).unwrap();
            assert!(names(&cert, NEUTRAL_NAME) && !names(&cert, host), "{host}");
            let der = load_certs(&cert).unwrap().remove(0);
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                let bytes = match ip {
                    std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
                    std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
                };
                // As an address in a certificate: tag 7, its length, its bytes.
                let field = [&[0x87, bytes.len() as u8], bytes.as_slice()].concat();
                assert!(!der.windows(field.len()).any(|part| part == field), "{host}");
            }
            // The two dates: UTCTime 200101000000Z, GeneralizedTime 99991231000000Z.
            let at = der.windows(15).position(|part| part == b"\x17\x0d200101000000Z").expect("the same start for all");
            validity.push(der[at..at + 32].to_vec());
        }
        assert!(validity.iter().all(|v| *v == validity[0] && v.ends_with(b"\x18\x0f99991231000000Z")), "{validity:?}");
    }

    #[test]
    fn an_onion_address_shares_its_certificate_with_no_other_address() {
        let dir = tempfile::tempdir().unwrap();
        let direct = pin_for(dir.path(), "84.15.1.2");
        let onion = pin_for(dir.path(), ONION);
        let other = pin_for(dir.path(), OTHER_ONION);
        assert!(direct != onion && onion != other && direct != other);
        // Each keeps its own, and a changed home address keeps the pin.
        assert_eq!(pin_for(dir.path(), "84.15.9.9"), direct);
        assert_eq!(pin_for(dir.path(), ONION), onion);
        for (host, pin) in [("84.15.9.9", &direct), (ONION, &onion), (OTHER_ONION, &other)] {
            assert!(holds_certificate(dir.path(), host, pin).unwrap(), "{host}");
        }
        assert!(!holds_certificate(dir.path(), ONION, &other).unwrap());
        assert!(!holds_certificate(dir.path(), "84.15.1.2", &[7; 32]).unwrap()); // a friend's relay
        assert!(!holds_certificate(&dir.path().join("none"), ONION, &onion).unwrap());
        // One that cannot be read may be anyone's: that is an error, not another relay.
        fs::write(dir.path().join(CERT_FILE), "").unwrap();
        assert!(holds_certificate(dir.path(), ONION, &[7; 32]).is_err());
    }

    #[test]
    fn an_older_certificate_stays_only_at_the_address_it_was_made_for() {
        for (first, then) in [("84.15.1.2", ONION), (ONION, "84.15.1.2"), (OTHER_ONION, ONION)] {
            let dir = tempfile::tempdir().unwrap();
            let pinned = older_certificate(dir.path(), first);
            assert!(holds_certificate(dir.path(), first, &pinned).unwrap());
            assert_eq!(pin_for(dir.path(), first), pinned, "friends' pins go on working");

            // Moved by an older version, which kept the pin: never shown at the new address.
            let error = holds_certificate(dir.path(), then, &pinned).unwrap_err().to_string();
            assert!(error.contains("chatty host") && error.contains("--onion") == is_onion(then), "{error}");
            let new = pin_for(dir.path(), then);
            assert_ne!(new, pinned);
            assert!(holds_certificate(dir.path(), then, &new).unwrap());
            assert_eq!(pin_for(dir.path(), first), pinned);
            assert_eq!(pin_for(dir.path(), then), new);
        }
    }

    #[test]
    fn an_older_certificate_without_its_key_is_not_made_again_in_its_place() {
        // Otherwise the shared pair would hold the onion address's new certificate.
        let dir = tempfile::tempdir().unwrap();
        older_certificate(dir.path(), ONION);
        fs::remove_file(dir.path().join(KEY_FILE)).unwrap();
        let onion = pin_for(dir.path(), ONION);
        assert_ne!(pin_for(dir.path(), "84.15.1.2"), onion);
        assert_eq!(pin_for(dir.path(), ONION), onion);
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
