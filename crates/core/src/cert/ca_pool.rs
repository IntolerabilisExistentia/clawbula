//! The trusted CA pool and certificate verification.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ipnet::IpNet;

use super::pem::{is_blank, unmarshal_certificate_from_pem};
use super::{CertError, Certificate, prefix_covers};
use crate::overlay::Overlay;

/// A verified certificate with values cached for fast re-verification and
/// firewall lookups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedCertificate {
    pub certificate: Arc<Certificate>,
    pub inverted_groups: HashSet<String>,
    pub fingerprint: String,
    /// Fingerprint of the CA that signed this certificate; empty for the
    /// CA entries of a pool.
    pub signer_fingerprint: String,
}

impl CachedCertificate {
    fn new(certificate: Arc<Certificate>, fingerprint: String) -> Self {
        let inverted_groups = certificate.groups().iter().cloned().collect();
        CachedCertificate {
            certificate,
            inverted_groups,
            fingerprint,
            signer_fingerprint: String::new(),
        }
    }
}

/// Result of loading a CA bundle.
#[derive(Debug, Clone)]
pub struct CaPoolLoad {
    pub pool: CaPool,
    /// CAs that were expired at load time. They are in the pool but fail
    /// verification with [`CertError::RootExpired`].
    pub expired: Vec<Arc<CachedCertificate>>,
}

/// Trusted CAs plus the certificate fingerprint blocklist.
#[derive(Debug, Clone, Default)]
pub struct CaPool {
    cas: HashMap<String, Arc<CachedCertificate>>,
    blocklist: HashSet<String>,
}

impl CaPool {
    pub fn new() -> Self {
        CaPool::default()
    }

    /// Loads every CA in a PEM bundle; any block that is not a CA is an error.
    /// Expired CAs are reported in [`CaPoolLoad::expired`] instead.
    pub fn from_pem(mut pem: &[u8], now_unix_secs: u64) -> Result<CaPoolLoad, CertError> {
        let mut pool = CaPool::new();
        while !is_blank(pem) {
            let (c, rest) = unmarshal_certificate_from_pem(pem)?;
            match pool.add_ca(c, now_unix_secs) {
                Ok(()) => {}
                Err(e) if *e.root() == CertError::Expired => {}
                Err(e) => return Err(e),
            }
            pem = rest;
        }
        let expired = pool
            .cas
            .values()
            .filter(|cc| cc.certificate.expired(now_unix_secs))
            .cloned()
            .collect();
        Ok(CaPoolLoad { pool, expired })
    }

    /// Adds the first certificate in `pem` and returns the
    /// unconsumed input.
    #[cfg(test)]
    pub fn add_ca_from_pem<'a>(
        &mut self,
        pem: &'a [u8],
        now_unix_secs: u64,
    ) -> Result<&'a [u8], CertError> {
        let (c, rest) = super::pem::unmarshal_certificate_from_pem(pem)?;
        self.add_ca(c, now_unix_secs)?;
        Ok(rest)
    }

    /// Adds a CA. The certificate must be a self-signed CA with networks
    /// (they define the overlay range). An expired CA is still added, and
    /// then reported as `"<name>: certificate is expired"`.
    pub fn add_ca(&mut self, c: Certificate, now_unix_secs: u64) -> Result<(), CertError> {
        if !c.is_ca() {
            return Err(CertError::named(c.name(), CertError::NotCa));
        }
        if c.networks().is_empty() {
            return Err(CertError::named(c.name(), CertError::CaWithoutNetworks));
        }
        if !c.check_signature(c.public_key()) {
            return Err(CertError::named(c.name(), CertError::NotSelfSigned));
        }
        let fp = c.fingerprint();
        let expired = c.expired(now_unix_secs);
        let name = c.name().to_string();
        self.cas.insert(
            fp.clone(),
            Arc::new(CachedCertificate::new(Arc::new(c), fp)),
        );
        if expired {
            return Err(CertError::named(&name, CertError::Expired));
        }
        Ok(())
    }

    pub fn blocklist_fingerprint(&mut self, fingerprint: impl Into<String>) {
        self.blocklist.insert(fingerprint.into());
    }

    #[cfg(test)]
    pub fn reset_cert_blocklist(&mut self) {
        self.blocklist.clear();
    }

    pub fn is_blocklisted(&self, fingerprint: &str) -> bool {
        self.blocklist.contains(fingerprint)
    }

    pub fn blocklist(&self) -> impl Iterator<Item = &str> {
        self.blocklist.iter().map(String::as_str)
    }

    pub fn cas(&self) -> &HashMap<String, Arc<CachedCertificate>> {
        &self.cas
    }

    /// The overlay range: the union of the trusted CAs' networks (expired
    /// CAs included).
    pub fn overlay(&self) -> Overlay {
        Overlay::new(
            self.cas
                .values()
                .flat_map(|cc| cc.certificate.networks().iter().copied()),
        )
    }

    /// Fingerprints of the trusted CAs, sorted for stable output.
    pub fn fingerprints(&self) -> Vec<String> {
        let mut v: Vec<String> = self.cas.keys().cloned().collect();
        v.sort();
        v
    }

    /// Looks up the issuer of `c` by fingerprint without verifying the signature.
    pub fn issuer_of(&self, c: &Certificate) -> Result<&Arc<CachedCertificate>, CertError> {
        if c.issuer().is_empty() {
            return Err(CertError::NoIssuer);
        }
        self.cas.get(c.issuer()).ok_or(CertError::CaNotFound)
    }

    /// Checks validity at `now`, the blocklist, and the signature and
    /// constraints of a trusted CA.
    pub fn verify_certificate(
        &self,
        now_unix_secs: u64,
        c: impl Into<Arc<Certificate>>,
    ) -> Result<CachedCertificate, CertError> {
        let c = c.into();
        let fp = c.fingerprint();
        let signer = self.verify(&c, now_unix_secs, &fp, None)?;
        let signer_fingerprint = signer.fingerprint.clone();
        let mut cc = CachedCertificate::new(c, fp);
        cc.signer_fingerprint = signer_fingerprint;
        Ok(cc)
    }

    /// Re-checks a certificate that passed [`CaPool::verify_certificate`]
    /// without the signature check: blocklist, expiry, signer still trusted.
    pub fn verify_cached_certificate(
        &self,
        now_unix_secs: u64,
        c: &CachedCertificate,
    ) -> Result<(), CertError> {
        let signer = (!c.signer_fingerprint.is_empty()).then_some(c.signer_fingerprint.as_str());
        self.verify(&c.certificate, now_unix_secs, &c.fingerprint, signer)
            .map(|_| ())
    }

    fn verify(
        &self,
        c: &Certificate,
        now: u64,
        cert_fp: &str,
        signer_fp: Option<&str>,
    ) -> Result<&Arc<CachedCertificate>, CertError> {
        if self.is_blocklisted(cert_fp) {
            return Err(CertError::BlockListed);
        }
        let signer = self.issuer_of(c)?;
        if signer.certificate.expired(now) {
            return Err(CertError::RootExpired);
        }
        if c.expired(now) {
            return Err(CertError::Expired);
        }
        if let Some(signer_fp) = signer_fp {
            if signer_fp != signer.fingerprint {
                return Err(CertError::FingerprintMismatch);
            }
            return Ok(signer);
        }
        if !c.check_signature(signer.certificate.public_key()) {
            return Err(CertError::SignatureMismatch);
        }
        check_ca_constraints(&signer.certificate, c)?;
        Ok(signer)
    }
}

/// Checks that `sub` is within `signer`'s limits: `sub` must not outlive `signer`, and must only
/// use groups, networks and unsafe networks the signer allows. A signer without groups or networks
/// does not limit them; a signer without unsafe networks allows none.
pub fn check_ca_constraints(signer: &Certificate, sub: &Certificate) -> Result<(), CertError> {
    check_constraints(
        signer,
        sub.not_before_raw(),
        sub.not_after_raw(),
        sub.groups(),
        sub.networks(),
        sub.unsafe_networks(),
    )
}

pub(crate) fn check_constraints(
    signer: &Certificate,
    not_before: i64,
    not_after: i64,
    groups: &[String],
    networks: &[IpNet],
    unsafe_networks: &[IpNet],
) -> Result<(), CertError> {
    if not_after > signer.not_after_raw() {
        return Err(CertError::ExpiresAfterSigner);
    }
    if not_before < signer.not_before_raw() {
        return Err(CertError::ValidBeforeSigner);
    }
    let signer_groups = signer.groups();
    if !signer_groups.is_empty() {
        for g in groups {
            if !signer_groups.contains(g) {
                return Err(CertError::GroupNotInSigner(g.clone()));
            }
        }
    }
    let signer_nets = signer.networks();
    if !signer_nets.is_empty() {
        for n in networks {
            if !signer_nets.iter().any(|s| prefix_covers(s, n)) {
                return Err(CertError::NetworkOutsideSigner(*n));
            }
        }
    }
    // Unlike networks and groups, an empty unsafe_networks list on the signer
    // permits none; routing for external prefixes (e.g., 0.0.0.0/0, ::/0 for
    // exit nodes) must be granted explicitly.
    let signer_unsafe = signer.unsafe_networks();
    for n in unsafe_networks {
        if !signer_unsafe.iter().any(|s| prefix_covers(s, n)) {
            return Err(CertError::UnsafeNetworkOutsideSigner(*n));
        }
    }
    Ok(())
}
