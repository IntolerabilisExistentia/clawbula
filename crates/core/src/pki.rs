//! Sans-io PKI and PSK loading. The driver reads files into [`PkiMaterial`]
//! and builds an immutable [`PkiState`] once per node; at least one `[psk]`
//! key is required to start.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use ipnet::IpNet;

#[cfg(test)]
use crate::cert::CachedCertificate;
use crate::cert::{CaPool, CertError, Certificate};
use crate::config::{PkiConfig, PskConfig};
use crate::crypto::{Psk, PskError, PskSet};
use crate::overlay::Overlay;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PkiError {
    #[error("no pki.key path or PEM data provided")]
    NoKey,
    #[error("no pki.cert path or PEM data provided")]
    NoCert,
    #[error("no pki.ca path or PEM data provided")]
    NoCa,
    #[error("error while unmarshaling pki.key: {0}")]
    Key(CertError),
    #[error("error while unmarshaling pki.cert: {0}")]
    Cert(CertError),
    #[error("certificate for this host is expired")]
    CertExpired,
    #[error("no networks encoded in certificate")]
    NoNetworks,
    #[error("host certificate is a CA certificate")]
    CertIsCa,
    #[error("pki.cert contains more than one certificate")]
    DuplicateCertificate,
    #[error("private key is not a pair with public key in certificate: {0}")]
    KeyMismatch(CertError),
    #[error("error while adding CA certificate to CA trust store: {0}")]
    Ca(CertError),
    #[error("no valid CA certificates present")]
    NoValidCa,
    /// Malformed `[psk]` key; `key` identifies the config entry, never its secret.
    #[error("{key}: {error}")]
    Psk { key: String, error: PskError },
    #[error("psk.key_files lists {configured} files but {loaded} were loaded")]
    PskFilesNotLoaded { configured: usize, loaded: usize },
    #[error("{}", NO_PSK)]
    NoPsk,
    /// Config entry specifies a file path where only inline data is allowed
    /// (see [`PkiMaterial::inline`]).
    #[error("{0} names a file; put the PEM (or key) inline in the config")]
    NotInline(&'static str),
}

pub const NO_PSK: &str = "no pre-shared key configured: every node needs the network key in [psk]; \
create one with `clawbula-cert psk --out net.psk`, copy the file to every node \
and set `[psk] key_files = [\"/path/to/net.psk\"]` (or put the key inline in `psk.keys`)";

/// Non-fatal diagnostic emitted while loading PKI state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkiWarning {
    ExpiredCa { name: String, fingerprint: String },
}

impl fmt::Display for PkiWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PkiWarning::ExpiredCa { name, fingerprint } => {
                write!(
                    f,
                    "expired certificate present in CA pool: {name} ({fingerprint})"
                )
            }
        }
    }
}

/// Returns true if a `pki.*` config value is inline PEM rather than a file path.
pub fn is_inline_pem(value: &str) -> bool {
    value.contains("-----BEGIN")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkiSource {
    Inline(String),
    File(String),
}

impl PkiSource {
    fn classify(value: String) -> PkiSource {
        if is_inline_pem(&value) {
            PkiSource::Inline(value)
        } else {
            PkiSource::File(value)
        }
    }

    pub fn origin(&self) -> &str {
        match self {
            PkiSource::Inline(_) => "<inline>",
            PkiSource::File(p) => p,
        }
    }

    #[cfg(test)]
    pub fn inline_bytes(&self) -> Option<&[u8]> {
        match self {
            PkiSource::Inline(s) => Some(s.as_bytes()),
            PkiSource::File(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkiSources {
    pub cert: PkiSource,
    pub key: PkiSource,
    pub ca: PkiSource,
}

impl PkiSources {
    /// Reads `pki.key`, `pki.cert` and `pki.ca` (checked in that order).
    pub fn from_config(config: &PkiConfig) -> Result<PkiSources, PkiError> {
        let get = |v: &String, e: PkiError| {
            if v.is_empty() {
                Err(e)
            } else {
                Ok(PkiSource::classify(v.clone()))
            }
        };
        let key = get(&config.key, PkiError::NoKey)?;
        let cert = get(&config.cert, PkiError::NoCert)?;
        let ca = get(&config.ca, PkiError::NoCa)?;
        Ok(PkiSources { cert, key, ca })
    }
}

/// Raw PEM bytes loaded for `pki.cert`, `pki.key`, `pki.ca`, and `psk.key_files`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PkiMaterial {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub ca_pem: Vec<u8>,
    /// Contents of each path in `psk.key_files`, in config order.
    pub psk_files: Vec<Vec<u8>>,
}

impl PkiMaterial {
    /// Extracts inline-only PKI material without filesystem access (used on
    /// Android). Returns [`PkiError::NotInline`] if any entry references a file.
    pub fn inline(pki: &PkiConfig, psk: &PskConfig) -> Result<PkiMaterial, PkiError> {
        let src = PkiSources::from_config(pki)?;
        let pem = |key, s: PkiSource| match s {
            PkiSource::Inline(pem) => Ok(pem.into_bytes()),
            PkiSource::File(_) => Err(PkiError::NotInline(key)),
        };
        if !psk.key_files.is_empty() {
            return Err(PkiError::NotInline("psk.key_files"));
        }
        Ok(PkiMaterial {
            key_pem: pem("pki.key", src.key)?,
            cert_pem: pem("pki.cert", src.cert)?,
            ca_pem: pem("pki.ca", src.ca)?,
            psk_files: Vec::new(),
        })
    }
}

impl fmt::Debug for PkiMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkiMaterial")
            .field("cert_pem", &String::from_utf8_lossy(&self.cert_pem))
            .field("key_pem", &"<redacted>")
            .field("ca_pem", &String::from_utf8_lossy(&self.ca_pem))
            .field(
                "psk_files",
                &format_args!("<{} redacted>", self.psk_files.len()),
            )
            .finish()
    }
}

/// Builds a [`PskSet`] from inline `psk.keys` followed by loaded `psk.key_files`.
/// The first key is the primary. Returns [`PkiError::NoPsk`] if no keys are configured.
pub fn load_psks(config: &PskConfig, material: &PkiMaterial) -> Result<PskSet, PkiError> {
    let err = |key: String, error| PkiError::Psk { key, error };
    let mut keys = Vec::new();
    for (i, k) in config.keys.iter().enumerate() {
        keys.push(Psk::from_base64(k).map_err(|e| err(format!("psk.keys[{i}]"), e))?);
    }
    if material.psk_files.len() != config.key_files.len() {
        return Err(PkiError::PskFilesNotLoaded {
            configured: config.key_files.len(),
            loaded: material.psk_files.len(),
        });
    }
    for (path, data) in config.key_files.iter().zip(&material.psk_files) {
        let what = || format!("psk.key_files ({path})");
        let s = std::str::from_utf8(data).map_err(|_| err(what(), PskError::Base64))?;
        keys.push(Psk::from_base64(s).map_err(|e| err(what(), e))?);
    }
    if keys.is_empty() {
        return Err(PkiError::NoPsk);
    }
    PskSet::configured(keys).map_err(|e| err("psk".into(), e))
}

/// Private key wrapper whose `Debug` impl redacts the key bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateKey(Vec<u8>);

impl PrivateKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(<redacted>)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertState {
    cert: Arc<Certificate>,
    handshake_cert: Vec<u8>,
    private_key: PrivateKey,
    vpn_networks: Vec<IpNet>,
    vpn_addrs: Vec<IpAddr>,
    vpn_broadcast_addrs: Vec<Ipv4Addr>,
}

impl CertState {
    fn new(cert: Certificate, private_key: Vec<u8>) -> Result<CertState, PkiError> {
        cert.verify_private_key(&private_key)
            .map_err(PkiError::KeyMismatch)?;
        let handshake_cert = cert.marshal_for_handshakes();
        let vpn_networks = cert.networks().to_vec();
        let vpn_addrs = vpn_networks.iter().map(IpNet::addr).collect();
        let vpn_broadcast_addrs = vpn_networks
            .iter()
            .filter_map(|n| match n {
                IpNet::V4(n) => Some(n.broadcast()),
                IpNet::V6(_) => None,
            })
            .collect();
        Ok(CertState {
            cert: Arc::new(cert),
            handshake_cert,
            private_key: PrivateKey(private_key),
            vpn_networks,
            vpn_addrs,
            vpn_broadcast_addrs,
        })
    }
}

#[derive(Debug, Clone)]
pub struct PkiState {
    cert_state: Arc<CertState>,
    ca_pool: Arc<CaPool>,
    overlay: Overlay,
    disconnect_invalid: bool,
}

#[derive(Debug, Clone)]
pub struct PkiLoad {
    pub state: Arc<PkiState>,
    pub warnings: Vec<PkiWarning>,
}

/// Decodes the next certificate and checks that it can serve as our host
/// certificate: not expired, has networks, not a CA.
fn load_certificate(b: &[u8], now: u64) -> Result<(Certificate, &[u8]), PkiError> {
    let (c, rest) = crate::cert::unmarshal_certificate_from_pem(b).map_err(PkiError::Cert)?;
    if c.expired(now) {
        return Err(PkiError::CertExpired);
    }
    if c.networks().is_empty() {
        return Err(PkiError::NoNetworks);
    }
    if c.is_ca() {
        return Err(PkiError::CertIsCa);
    }
    Ok((c, rest))
}

/// Builds the host certificate state from the key and one certificate.
fn cert_state_from_material(material: &PkiMaterial, now: u64) -> Result<CertState, PkiError> {
    let key = crate::cert::unmarshal_private_key_from_pem(&material.key_pem)
        .map_err(PkiError::Key)?
        .key;

    let mut raw = material.cert_pem.as_slice();
    let mut cert: Option<Certificate> = None;
    loop {
        let (c, rest) = load_certificate(raw, now)?;
        if cert.is_some() {
            return Err(PkiError::DuplicateCertificate);
        }
        cert = Some(c);
        raw = rest;
        if crate::cert::is_blank(raw) {
            break;
        }
    }
    let cert = cert.expect("loop yields a certificate or an error");
    CertState::new(cert, key)
}

/// Loads the CA pool, warning about expired CAs (an error if none is valid),
/// and applies `pki.blocklist`.
fn ca_pool_from_config(
    config: &PkiConfig,
    ca_pem: &[u8],
    now: u64,
) -> Result<(CaPool, Vec<PkiWarning>), PkiError> {
    let load = CaPool::from_pem(ca_pem, now).map_err(PkiError::Ca)?;
    let mut warnings = Vec::new();
    if !load.expired.is_empty() {
        for cc in &load.expired {
            warnings.push(PkiWarning::ExpiredCa {
                name: cc.certificate.name().to_string(),
                fingerprint: cc.fingerprint.clone(),
            });
        }
        if load.expired.len() >= load.pool.cas().len() {
            return Err(PkiError::NoValidCa);
        }
    }

    let mut pool = load.pool;
    let bl = &config.blocklist;
    if !bl.is_empty() {
        for fp in bl {
            pool.blocklist_fingerprint(fp.clone());
        }
        tracing::debug!(count = bl.len(), "blocklisted certificates");
    }
    Ok((pool, warnings))
}

impl PkiState {
    /// Initial load: `config` supplies `pki.blocklist` and
    /// `pki.disconnect_invalid`, `material` the certificate, key and CA bytes.
    pub fn load(
        config: &PkiConfig,
        material: &PkiMaterial,
        now_unix_secs: u64,
    ) -> Result<PkiLoad, PkiError> {
        let cert_state = cert_state_from_material(material, now_unix_secs)?;
        tracing::trace!(cert = %cert_state.cert, "host certificate");
        let (pool, warnings) = ca_pool_from_config(config, &material.ca_pem, now_unix_secs)?;
        tracing::debug!(fingerprints = %crate::logging::List(&pool.fingerprints()), "trusted CAs");
        let overlay = pool.overlay();
        tracing::debug!(networks = %crate::logging::List(overlay.networks()), "overlay range");
        Ok(PkiLoad {
            state: Arc::new(PkiState {
                cert_state: Arc::new(cert_state),
                ca_pool: Arc::new(pool),
                overlay,
                disconnect_invalid: config.disconnect_invalid,
            }),
            warnings,
        })
    }

    #[cfg(test)]
    pub fn cert_state(&self) -> &Arc<CertState> {
        &self.cert_state
    }

    pub fn certificate(&self) -> &Arc<Certificate> {
        &self.cert_state.cert
    }

    /// Certificate encoded for handshake payloads (without the public key).
    pub fn handshake_cert(&self) -> &[u8] {
        &self.cert_state.handshake_cert
    }

    /// Static X25519 private key matching the host certificate.
    pub fn private_key(&self) -> &[u8] {
        self.cert_state.private_key.as_bytes()
    }

    pub fn ca_pool(&self) -> &Arc<CaPool> {
        &self.ca_pool
    }

    pub fn overlay(&self) -> &Overlay {
        &self.overlay
    }

    /// Whether to tear down tunnels when a peer's certificate becomes invalid
    /// (`pki.disconnect_invalid`, default true).
    pub fn disconnect_invalid(&self) -> bool {
        self.disconnect_invalid
    }

    /// Host certificate networks with host address bits preserved.
    pub fn vpn_networks(&self) -> &[IpNet] {
        &self.cert_state.vpn_networks
    }

    pub fn vpn_addrs(&self) -> &[IpAddr] {
        &self.cert_state.vpn_addrs
    }

    #[cfg(test)]
    pub fn vpn_broadcast_addrs(&self) -> &[Ipv4Addr] {
        &self.cert_state.vpn_broadcast_addrs
    }

    pub fn is_vpn_addr(&self, addr: IpAddr) -> bool {
        self.cert_state.vpn_addrs.contains(&addr)
    }

    pub fn in_vpn_networks(&self, addr: IpAddr) -> bool {
        self.cert_state
            .vpn_networks
            .iter()
            .any(|n| n.contains(&addr))
    }

    pub fn is_vpn_broadcast_addr(&self, addr: IpAddr) -> bool {
        matches!(addr, IpAddr::V4(a) if self.cert_state.vpn_broadcast_addrs.contains(&a))
    }

    #[cfg(test)]
    pub fn verify_peer(
        &self,
        now_unix_secs: u64,
        c: impl Into<Arc<Certificate>>,
    ) -> Result<CachedCertificate, CertError> {
        self.ca_pool.verify_certificate(now_unix_secs, c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::test_helpers::{TestCa, new_test_ca, new_test_cert};
    use crate::cert::{marshal_private_key_to_pem, x25519_keypair};

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    use crate::config::Config;

    fn cfg(toml: &str) -> Config {
        Config::from_toml_str(toml).unwrap()
    }

    fn load(c: &Config, m: &PkiMaterial, now: u64) -> Result<PkiLoad, PkiError> {
        PkiState::load(&c.pki, m, now)
    }

    struct Setup {
        ca: TestCa,
        material: PkiMaterial,
    }

    fn setup(nets: &[&str]) -> Setup {
        let n = now();
        let ca = new_test_ca(n - 60, n + 3600, &[], &[], &[]);
        let nets: Vec<IpNet> = nets.iter().map(|s| net(s)).collect();
        let h = new_test_cert(&ca, "host", n - 30, n + 1800, &nets, &[], &["g"]);
        let material = PkiMaterial {
            cert_pem: h.cert.marshal_pem(),
            key_pem: h.private_key_pem,
            ca_pem: ca.cert.marshal_pem(),
            psk_files: Vec::new(),
        };
        Setup { ca, material }
    }

    #[test]
    fn sources() {
        assert!(is_inline_pem("-----BEGIN CLAWBULA CERTIFICATE-----\n..."));
        assert!(!is_inline_pem("/etc/clawbula/host.crt"));
        let c = cfg(
            "[pki]\nca = \"/etc/ca.crt\"\ncert = \"\"\"\n-----BEGIN CLAWBULA CERTIFICATE-----\nx\n\"\"\"\nkey = \"host.key\"\n",
        );
        let s = PkiSources::from_config(&c.pki).unwrap();
        assert_eq!(s.ca, PkiSource::File("/etc/ca.crt".into()));
        assert_eq!(s.key.origin(), "host.key");
        assert_eq!(s.cert.origin(), "<inline>");
        assert!(s.cert.inline_bytes().unwrap().starts_with(b"-----BEGIN"));
        assert_eq!(
            PkiSources::from_config(&cfg("[pki]\ncert = \"a\"\nca = \"b\"\n").pki).unwrap_err(),
            PkiError::NoKey
        );
        assert_eq!(
            PkiSources::from_config(&cfg("[pki]\nkey = \"a\"\nca = \"b\"\n").pki).unwrap_err(),
            PkiError::NoCert
        );
        assert_eq!(
            PkiSources::from_config(&cfg("[pki]\nkey = \"a\"\ncert = \"b\"\n").pki).unwrap_err(),
            PkiError::NoCa
        );
    }

    #[test]
    fn initial_load() {
        let s = setup(&["10.1.2.3/16", "fd00::5/64"]);
        let ld = load(
            &cfg("[pki]\ndisconnect_invalid = false\n"),
            &s.material,
            now(),
        )
        .unwrap();
        let st = ld.state;
        assert!(ld.warnings.is_empty());
        assert!(!st.disconnect_invalid());
        assert_eq!(st.vpn_networks(), &[net("10.1.2.3/16"), net("fd00::5/64")]);
        assert_eq!(
            st.vpn_addrs(),
            &[
                "10.1.2.3".parse::<IpAddr>().unwrap(),
                "fd00::5".parse().unwrap()
            ]
        );
        assert_eq!(
            st.vpn_broadcast_addrs(),
            &["10.1.255.255".parse::<Ipv4Addr>().unwrap()]
        );
        assert!(st.is_vpn_addr("10.1.2.3".parse().unwrap()));
        assert!(st.in_vpn_networks("10.1.9.9".parse().unwrap()));
        assert!(st.is_vpn_broadcast_addr("10.1.255.255".parse().unwrap()));
        let c = Certificate::recombine(st.handshake_cert(), st.certificate().public_key()).unwrap();
        assert_eq!(&c, st.certificate().as_ref());
        st.certificate()
            .verify_private_key(st.private_key())
            .unwrap();
        assert_eq!(st.ca_pool().fingerprints(), vec![s.ca.cert.fingerprint()]);
        st.verify_peer(now(), st.certificate().clone()).unwrap();

        let st = load(&cfg(""), &s.material, now()).unwrap().state;
        assert!(st.disconnect_invalid());
    }

    #[test]
    fn initial_errors() {
        let s = setup(&["10.1.2.3/16"]);
        let c = cfg("");
        let e = |m: &PkiMaterial, c: &Config| load(c, m, now()).unwrap_err();

        let mut m = s.material.clone();
        m.key_pem = b"nope".to_vec();
        assert_eq!(e(&m, &c), PkiError::Key(CertError::InvalidPemBlock));

        let mut m = s.material.clone();
        let (_, other) = x25519_keypair();
        m.key_pem = marshal_private_key_to_pem(&other);
        assert_eq!(
            e(&m, &c),
            PkiError::KeyMismatch(CertError::PublicPrivateKeyMismatch)
        );

        let mut m = s.material.clone();
        m.cert_pem = s.material.ca_pem.clone();
        assert_eq!(e(&m, &c), PkiError::CertIsCa);

        let mut m = s.material.clone();
        m.cert_pem.extend(s.material.cert_pem.clone());
        assert_eq!(e(&m, &c), PkiError::DuplicateCertificate);

        let mut m = s.material.clone();
        m.cert_pem.extend(b"\n  \n");
        load(&c, &m, now()).unwrap();
        m.cert_pem.extend(b"garbage");
        assert_eq!(e(&m, &c), PkiError::Cert(CertError::InvalidPemBlock));

        assert_eq!(
            load(&c, &s.material, now() + 7200).unwrap_err(),
            PkiError::CertExpired
        );

        let mut m = s.material.clone();
        m.cert_pem = b"-----BEGIN CLAWBULA CERTIFICATE-----\nbm90IGEgZGVyIGNlcnQ=\n-----END CLAWBULA CERTIFICATE-----\n".to_vec();
        assert_eq!(e(&m, &c), PkiError::Cert(CertError::BadFormat));

        let mut m = s.material.clone();
        m.ca_pem = b"garbage".to_vec();
        assert_eq!(e(&m, &c), PkiError::Ca(CertError::InvalidPemBlock));
    }

    #[test]
    fn ca_pool_warnings_and_blocklist() {
        let s = setup(&["10.1.2.3/16"]);
        let n = now();
        let expired = new_test_ca(n - 100, n - 50, &[], &[], &[]);

        let mut m = s.material.clone();
        m.ca_pem = expired.cert.marshal_pem();
        assert_eq!(load(&cfg(""), &m, n).unwrap_err(), PkiError::NoValidCa);

        m.ca_pem.extend(&s.material.ca_pem);
        let fp = "deadbeef";
        let ld = load(&cfg(&format!("[pki]\nblocklist = [\"{fp}\"]\n")), &m, n).unwrap();
        assert_eq!(
            ld.warnings,
            vec![PkiWarning::ExpiredCa {
                name: "test ca".into(),
                fingerprint: expired.cert.fingerprint()
            }]
        );
        assert!(ld.state.ca_pool().is_blocklisted(fp));
        assert_eq!(ld.state.ca_pool().cas().len(), 2);
    }

    #[test]
    fn fixtures() {
        let m = PkiMaterial {
            cert_pem: include_bytes!("../testdata/certs/host-25519.crt").to_vec(),
            key_pem: include_bytes!("../testdata/certs/host-25519.key").to_vec(),
            ca_pem: [
                &include_bytes!("../testdata/certs/ca-25519.crt")[..],
                include_bytes!("../testdata/certs/ca-open.crt"),
            ]
            .concat(),
            psk_files: Vec::new(),
        };
        let st = load(&cfg(""), &m, now()).unwrap().state;
        assert_eq!(
            st.vpn_networks(),
            &[net("10.1.0.5/16"), net("fd00::1:5/64")]
        );
        // The overlay range is the union of both CAs' networks.
        assert_eq!(
            st.overlay().networks(),
            &[
                net("10.0.0.0/8"),
                net("100.64.0.0/10"),
                net("fd00::/16"),
                net("fd12:3456::/32")
            ]
        );
        let peer = Certificate::unmarshal(
            &crate::cert::pem_decode(include_bytes!("../testdata/certs/host-open-v6.crt"))
                .0
                .unwrap()
                .bytes,
        )
        .unwrap();
        st.verify_peer(now(), peer).unwrap();
    }

    #[test]
    fn psks_are_mandatory() {
        let none = PkiMaterial::default();
        for c in [cfg(""), cfg("[psk]\nkeys = []\n")] {
            let e = load_psks(&c.psk, &none).unwrap_err();
            assert_eq!(e, PkiError::NoPsk);
            assert!(
                e.to_string().contains("clawbula-cert psk --out net.psk"),
                "{e}"
            );
        }
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let set = load_psks(&cfg(&format!("[psk]\nkeys = [\"{key}\"]\n")).psk, &none).unwrap();
        assert_eq!(set.primary().id(), Psk::new([1; 32]).id());
        let c = cfg("[psk]\nkey_files = [\"/k\"]\n");
        let files = PkiMaterial {
            psk_files: vec![format!("{key}\n").into_bytes()],
            ..PkiMaterial::default()
        };
        assert_eq!(load_psks(&c.psk, &files).unwrap(), set);
        assert_eq!(
            load_psks(&c.psk, &none).unwrap_err(),
            PkiError::PskFilesNotLoaded {
                configured: 1,
                loaded: 0
            }
        );
    }
}
