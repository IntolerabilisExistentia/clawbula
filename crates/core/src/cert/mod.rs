//! Certificates (ASN.1 DER).
//!
//! Wire format:
//!
//! ```text
//! Certificate ::= SEQUENCE {
//!     details   [0] Details,
//!     publicKey [1] OCTET STRING,
//!     signature [2] OCTET STRING   -- over details || publicKey
//! }
//! Details ::= SEQUENCE {
//!     name [0], networks [1], unsafeNetworks [2], groups [3], isCA [4],
//!     notBefore [5], notAfter [6], issuer [7], critical [8], ...
//! }
//! ```
//!
//! CAs sign with Ed25519, hosts use X25519 keys.
//!
//! Parsing is strict: minimal DER and valid UTF-8 names and groups, else
//! [`CertError::BadFormat`]. Unknown trailing `Details` fields are ignored
//! while remaining covered by the signature for forward compatibility. The
//! `critical` extension holds restrictions a node must understand to safely
//! use the certificate; because this version defines none, its presence
//! returns [`CertError::UnknownCritical`].

mod ca_pool;
mod der;
mod error;
mod pem;
mod sign;
pub mod test_helpers;

#[cfg(test)]
mod fixture_tests;

use std::cmp::Ordering;
use std::fmt;
use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

pub use ca_pool::{CaPool, CaPoolLoad, CachedCertificate, check_ca_constraints};
pub use error::CertError;
pub use pem::*;
pub use sign::{TbsCertificate, ed25519_keypair, x25519_keypair};

use der::{Reader, TAG_OCTET_STRING, TAG_SEQUENCE, TAG_UTF8_STRING, Writer};

const CLASS_CONSTRUCTED: u8 = 0x20;
const CLASS_CONTEXT_SPECIFIC: u8 = 0x80;

pub const TAG_CERT_DETAILS: u8 = CLASS_CONSTRUCTED | CLASS_CONTEXT_SPECIFIC;
pub const TAG_CERT_PUBLIC_KEY: u8 = 1 | CLASS_CONTEXT_SPECIFIC;
pub const TAG_CERT_SIGNATURE: u8 = 2 | CLASS_CONTEXT_SPECIFIC;

pub const TAG_DETAILS_NAME: u8 = CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_NETWORKS: u8 = 1 | CLASS_CONSTRUCTED | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_UNSAFE_NETWORKS: u8 = 2 | CLASS_CONSTRUCTED | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_GROUPS: u8 = 3 | CLASS_CONSTRUCTED | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_IS_CA: u8 = 4 | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_NOT_BEFORE: u8 = 5 | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_NOT_AFTER: u8 = 6 | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_ISSUER: u8 = 7 | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_CRITICAL: u8 = 8 | CLASS_CONSTRUCTED | CLASS_CONTEXT_SPECIFIC;

pub const MAX_CERTIFICATE_SIZE: usize = 65536;
/// Maximum length of the name (a realistic DNS name).
pub const MAX_NAME_LENGTH: usize = 253;
/// 16 address bytes plus one prefix length byte.
pub const MAX_NETWORK_LENGTH: usize = 17;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Details {
    name: String,
    /// Sorted, host bits kept.
    networks: Vec<IpNet>,
    /// Sorted, host bits kept.
    unsafe_networks: Vec<IpNet>,
    groups: Vec<String>,
    is_ca: bool,
    not_before: i64,
    not_after: i64,
    /// Hex encoded issuer fingerprint, empty for CAs.
    issuer: String,
}

/// A parsed, structurally valid certificate. Nothing about trust is
/// implied: use [`CaPool::verify_certificate`] for that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    details: Details,
    /// The DER encoded details element (tag and length included), kept
    /// verbatim so signatures and fingerprints cover unknown fields too.
    raw_details: Vec<u8>,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

/// A network as found on the wire: `None` is an invalid prefix (no
/// address, or a prefix length longer than the address).
type RawNet = Option<IpNet>;

fn cmp_prefix(a: &IpNet, b: &IpNet) -> Ordering {
    fn key(n: &IpNet) -> (u8, u128) {
        match n.addr() {
            IpAddr::V4(a) => (0, u32::from(a) as u128),
            IpAddr::V6(a) => (1, u128::from(a)),
        }
    }
    key(a)
        .cmp(&key(b))
        .then(a.prefix_len().cmp(&b.prefix_len()))
}

fn is_4in6(a: &IpAddr) -> bool {
    matches!(a, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

fn invalid(msg: String) -> CertError {
    CertError::InvalidProperties(msg)
}

fn find_duplicate(sorted: &[IpNet]) -> Result<(), CertError> {
    for w in sorted.windows(2) {
        if cmp_prefix(&w[0], &w[1]) == Ordering::Equal {
            return Err(invalid(format!("duplicate network detected: {}", w[1])));
        }
    }
    Ok(())
}

/// Whether `outer` contains `inner`'s address and is no more specific than
/// it: the CA network constraint.
pub(crate) fn prefix_covers(outer: &IpNet, inner: &IpNet) -> bool {
    let contains = match (outer, inner.addr()) {
        (IpNet::V4(o), IpAddr::V4(a)) => o.trunc().contains(&a),
        (IpNet::V6(o), IpAddr::V6(a)) => o.trunc().contains(&a),
        _ => false,
    };
    contains && outer.prefix_len() <= inner.prefix_len()
}

/// Checks the key and networks; returns the networks sorted.
fn validate(
    is_ca: bool,
    public_key: &[u8],
    networks: &[RawNet],
    unsafe_networks: &[RawNet],
) -> Result<(Vec<IpNet>, Vec<IpNet>), CertError> {
    if public_key.is_empty() {
        return Err(CertError::InvalidPublicKey);
    }
    if !is_ca && networks.is_empty() {
        return Err(invalid(
            "non-CA certificate must contain at least 1 network".into(),
        ));
    }

    let mut has_v4 = false;
    let mut has_v6 = false;
    let mut nets = Vec::with_capacity(networks.len());
    for n in networks {
        let Some(net) = n else {
            return Err(invalid("invalid network: malformed prefix".into()));
        };
        let addr = net.addr();
        if addr.is_unspecified() {
            return Err(invalid(format!(
                "non-CA certificates must not use the zero address as a network: {net}"
            )));
        }
        if is_4in6(&addr) {
            return Err(invalid(format!("4in6 networks are not allowed: {net}")));
        }
        has_v4 |= addr.is_ipv4();
        has_v6 |= addr.is_ipv6();
        nets.push(*net);
    }
    nets.sort_by(cmp_prefix);
    find_duplicate(&nets)?;

    let mut unsafe_nets = Vec::with_capacity(unsafe_networks.len());
    for n in unsafe_networks {
        let Some(net) = n else {
            return Err(invalid("invalid unsafe network: malformed prefix".into()));
        };
        if !is_ca {
            if net.addr().is_ipv6() {
                if !has_v6 {
                    return Err(invalid(format!(
                        "IPv6 unsafe networks require an IPv6 address assignment: {net}"
                    )));
                }
            } else if !has_v4 {
                return Err(invalid(format!(
                    "IPv4 unsafe networks require an IPv4 address assignment: {net}"
                )));
            }
        }
        unsafe_nets.push(*net);
    }
    unsafe_nets.sort_by(cmp_prefix);
    find_duplicate(&unsafe_nets)?;

    Ok((nets, unsafe_nets))
}

fn marshal_prefix(n: &IpNet) -> Vec<u8> {
    let mut v = match n.addr() {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    v.push(n.prefix_len());
    v
}

/// Decodes [`marshal_prefix`]'s encoding. `Err` is a hard decode error
/// (address neither 0, 4 nor 16 bytes), `Ok(None)` an invalid prefix (empty
/// address or prefix length longer than the address).
fn unmarshal_prefix(b: &[u8]) -> Result<RawNet, CertError> {
    let (addr, bits) = b.split_at(b.len() - 1);
    let bits = bits[0];
    Ok(match addr.len() {
        0 => None,
        4 => Ipv4Net::new(<[u8; 4]>::try_from(addr).unwrap().into(), bits)
            .ok()
            .map(IpNet::V4),
        16 => Ipv6Net::new(<[u8; 16]>::try_from(addr).unwrap().into(), bits)
            .ok()
            .map(IpNet::V6),
        _ => return Err(CertError::BadFormat),
    })
}

impl Details {
    /// Encodes the `[0]` details element including its header.
    fn marshal(&self) -> Result<Vec<u8>, CertError> {
        let issuer = if self.issuer.is_empty() {
            None
        } else {
            Some(
                hex::decode(&self.issuer)
                    .map_err(|e| invalid(format!("failed to decode issuer: {e}")))?,
            )
        };
        let mut w = Writer::new();
        w.add_asn1(TAG_CERT_DETAILS, |b| {
            b.add_element(TAG_DETAILS_NAME, self.name.as_bytes());
            if !self.networks.is_empty() {
                b.add_asn1(TAG_DETAILS_NETWORKS, |b| {
                    for n in &self.networks {
                        b.add_element(TAG_OCTET_STRING, &marshal_prefix(n));
                    }
                });
            }
            if !self.unsafe_networks.is_empty() {
                b.add_asn1(TAG_DETAILS_UNSAFE_NETWORKS, |b| {
                    for n in &self.unsafe_networks {
                        b.add_element(TAG_OCTET_STRING, &marshal_prefix(n));
                    }
                });
            }
            if !self.groups.is_empty() {
                b.add_asn1(TAG_DETAILS_GROUPS, |b| {
                    for g in &self.groups {
                        b.add_element(TAG_UTF8_STRING, g.as_bytes());
                    }
                });
            }
            if self.is_ca {
                b.add_element(TAG_DETAILS_IS_CA, &[0xff]);
            }
            b.add_int64_with_tag(self.not_before, TAG_DETAILS_NOT_BEFORE);
            b.add_int64_with_tag(self.not_after, TAG_DETAILS_NOT_AFTER);
            if let Some(i) = &issuer {
                b.add_element(TAG_DETAILS_ISSUER, i);
            }
        });
        Ok(w.into_bytes())
    }
}

struct RawDetails {
    name: String,
    networks: Vec<RawNet>,
    unsafe_networks: Vec<RawNet>,
    groups: Vec<String>,
    is_ca: bool,
    not_before: i64,
    not_after: i64,
    issuer: String,
}

fn read_networks(b: &mut Reader<'_>, tag: u8) -> Result<Vec<RawNet>, CertError> {
    let mut out = Vec::new();
    if let Some(sub) = b.read_optional(tag).ok_or(CertError::BadFormat)? {
        let mut sub = Reader::new(sub);
        while !sub.is_empty() {
            let val = sub
                .read(TAG_OCTET_STRING)
                .filter(|v| !v.is_empty() && v.len() <= MAX_NETWORK_LENGTH)
                .ok_or(CertError::BadFormat)?;
            out.push(unmarshal_prefix(val)?);
        }
    }
    Ok(out)
}

fn unmarshal_details(raw: &[u8]) -> Result<RawDetails, CertError> {
    let bad = CertError::BadFormat;
    let mut outer = Reader::new(raw);
    let inner = outer
        .read(TAG_CERT_DETAILS)
        .filter(|b| !b.is_empty())
        .ok_or(bad.clone())?;
    let mut b = Reader::new(inner);

    let name = b
        .read(TAG_DETAILS_NAME)
        .filter(|n| !n.is_empty() && n.len() <= MAX_NAME_LENGTH)
        .ok_or(bad.clone())?;
    let name = std::str::from_utf8(name)
        .map_err(|_| bad.clone())?
        .to_string();

    let networks = read_networks(&mut b, TAG_DETAILS_NETWORKS)?;
    let unsafe_networks = read_networks(&mut b, TAG_DETAILS_UNSAFE_NETWORKS)?;

    let mut groups = Vec::new();
    if let Some(sub) = b.read_optional(TAG_DETAILS_GROUPS).ok_or(bad.clone())? {
        let mut sub = Reader::new(sub);
        while !sub.is_empty() {
            let g = sub
                .read(TAG_UTF8_STRING)
                .filter(|v| !v.is_empty())
                .ok_or(bad.clone())?;
            groups.push(std::str::from_utf8(g).map_err(|_| bad.clone())?.to_string());
        }
    }

    let is_ca = match b.read_optional(TAG_DETAILS_IS_CA).ok_or(bad.clone())? {
        None => false,
        Some([0xff]) => true,
        Some(_) => return Err(bad),
    };

    let not_before = b
        .read_int64_with_tag(TAG_DETAILS_NOT_BEFORE)
        .ok_or(bad.clone())?;
    let not_after = b
        .read_int64_with_tag(TAG_DETAILS_NOT_AFTER)
        .ok_or(bad.clone())?;
    let issuer = b
        .read_optional(TAG_DETAILS_ISSUER)
        .ok_or(bad)?
        .map(hex::encode)
        .unwrap_or_default();
    if b.peek_tag(TAG_DETAILS_CRITICAL) {
        return Err(CertError::UnknownCritical);
    }

    Ok(RawDetails {
        name,
        networks,
        unsafe_networks,
        groups,
        is_ca,
        not_before,
        not_after,
        issuer,
    })
}

fn sha256_hex(parts: &[&[u8]]) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    for p in parts {
        ctx.update(p);
    }
    hex::encode(ctx.finish().as_ref())
}

fn secs(v: i64) -> u64 {
    v.max(0) as u64
}

impl Certificate {
    pub fn name(&self) -> &str {
        &self.details.name
    }

    /// Sorted, host bits kept (`10.1.0.5/16`).
    pub fn networks(&self) -> &[IpNet] {
        &self.details.networks
    }

    /// Networks this host may route for, sorted.
    pub fn unsafe_networks(&self) -> &[IpNet] {
        &self.details.unsafe_networks
    }

    pub fn groups(&self) -> &[String] {
        &self.details.groups
    }

    pub fn is_ca(&self) -> bool {
        self.details.is_ca
    }

    /// Start of validity, unix seconds (negative values read as 0).
    pub fn not_before(&self) -> u64 {
        secs(self.details.not_before)
    }

    /// End of validity, unix seconds (negative values read as 0).
    pub fn not_after(&self) -> u64 {
        secs(self.details.not_after)
    }

    /// Start of validity exactly as encoded.
    pub fn not_before_raw(&self) -> i64 {
        self.details.not_before
    }

    /// End of validity exactly as encoded.
    pub fn not_after_raw(&self) -> i64 {
        self.details.not_after
    }

    /// Hex fingerprint of the signing CA, empty for CA certificates.
    pub fn issuer(&self) -> &str {
        &self.details.issuer
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// The DER encoded details element the signature covers.
    pub fn raw_details(&self) -> &[u8] {
        &self.raw_details
    }

    /// Hex sha256 over details, public key and signature.
    pub fn fingerprint(&self) -> String {
        sha256_hex(&[&self.raw_details, &self.public_key, &self.signature])
    }

    #[cfg(test)]
    pub fn with_signature(&self, signature: Vec<u8>) -> Result<Certificate, CertError> {
        if signature.is_empty() {
            return Err(CertError::EmptySignature);
        }
        Ok(Certificate {
            signature,
            ..self.clone()
        })
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(self.raw_details.len() + self.public_key.len());
        b.extend_from_slice(&self.raw_details);
        b.extend_from_slice(&self.public_key);
        b
    }

    /// True if the signature was made by the Ed25519 key
    /// `signing_public_key`.
    pub fn check_signature(&self, signing_public_key: &[u8]) -> bool {
        if self.raw_details.is_empty() || signing_public_key.len() != 32 {
            return false;
        }
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, signing_public_key)
            .verify(&self.signed_bytes(), &self.signature)
            .is_ok()
    }

    /// True if `unix_secs` is outside `[not_before, not_after]`.
    pub fn expired(&self, unix_secs: u64) -> bool {
        let t = unix_secs as i128;
        (self.details.not_before as i128) > t || (self.details.not_after as i128) < t
    }

    /// Checks that `key` is the private key for this certificate's public
    /// key: the 64 byte Ed25519 signing key for a CA, the 32 byte X25519
    /// key for a host.
    pub fn verify_private_key(&self, key: &[u8]) -> Result<(), CertError> {
        let public = if self.details.is_ca {
            if key.len() != 64 {
                return Err(CertError::InvalidPrivateKey);
            }
            // The public key is the second half of the 64 byte signing key.
            key[32..].to_vec()
        } else {
            let k: [u8; 32] = key.try_into().map_err(|_| CertError::InvalidPrivateKey)?;
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(k))
                .as_bytes()
                .to_vec()
        };
        if public != self.public_key {
            return Err(CertError::PublicPrivateKeyMismatch);
        }
        Ok(())
    }

    /// The DER form, which PEM wraps.
    pub fn marshal(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.add_asn1(TAG_SEQUENCE, |b| {
            b.add_bytes(&self.raw_details);
            b.add_element(TAG_CERT_PUBLIC_KEY, &self.public_key);
            b.add_element(TAG_CERT_SIGNATURE, &self.signature);
        });
        w.into_bytes()
    }

    /// The handshake form: the public key is omitted because the peer
    /// learns it from the Noise handshake itself.
    pub fn marshal_for_handshakes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.add_asn1(TAG_SEQUENCE, |b| {
            b.add_bytes(&self.raw_details);
            b.add_element(TAG_CERT_SIGNATURE, &self.signature);
        });
        w.into_bytes()
    }

    pub fn marshal_pem(&self) -> Vec<u8> {
        pem_encode(CERTIFICATE_BANNER, &self.marshal())
    }

    /// The public key in PEM, with the signing banner for CAs.
    #[cfg(test)]
    pub fn marshal_public_key_pem(&self) -> Vec<u8> {
        if self.details.is_ca {
            marshal_signing_public_key_to_pem(&self.public_key)
        } else {
            marshal_public_key_to_pem(&self.public_key)
        }
    }

    /// Parses a full certificate (the PEM payload).
    pub fn unmarshal(b: &[u8]) -> Result<Certificate, CertError> {
        Self::unmarshal_inner(b, &[])
    }

    /// Parses a certificate received in a handshake, taking its public key
    /// from the Noise static key. Fails with [`CertError::CertPubkeyPresent`]
    /// if `raw` includes an inline public key.
    pub fn recombine(raw: &[u8], peer_static_public_key: &[u8]) -> Result<Certificate, CertError> {
        if peer_static_public_key.is_empty() {
            return Err(CertError::NoPeerStaticKey);
        }
        if raw.is_empty() {
            return Err(CertError::NoPayload);
        }
        Self::unmarshal_inner(raw, peer_static_public_key)
    }

    fn unmarshal_inner(b: &[u8], public_key: &[u8]) -> Result<Certificate, CertError> {
        let bad = CertError::BadFormat;
        if b.is_empty() || b.len() > MAX_CERTIFICATE_SIZE {
            return Err(bad);
        }
        let inner = Reader::new(b)
            .read(TAG_SEQUENCE)
            .filter(|i| !i.is_empty())
            .ok_or(bad.clone())?;
        let mut input = Reader::new(inner);

        let raw_details = input.read_element(TAG_CERT_DETAILS).ok_or(bad.clone())?;

        let raw_public_key: &[u8] = if !public_key.is_empty() {
            if input.peek_tag(TAG_CERT_PUBLIC_KEY) {
                return Err(CertError::CertPubkeyPresent);
            }
            public_key
        } else {
            input
                .read_optional(TAG_CERT_PUBLIC_KEY)
                .ok_or(bad.clone())?
                .unwrap_or_default()
        };
        if raw_public_key.is_empty() {
            return Err(bad);
        }

        let signature = input
            .read(TAG_CERT_SIGNATURE)
            .filter(|s| !s.is_empty())
            .ok_or(bad.clone())?;

        let d = unmarshal_details(raw_details)?;
        let (networks, unsafe_networks) =
            validate(d.is_ca, raw_public_key, &d.networks, &d.unsafe_networks)?;

        Ok(Certificate {
            details: Details {
                name: d.name,
                networks,
                unsafe_networks,
                groups: d.groups,
                is_ca: d.is_ca,
                not_before: d.not_before,
                not_after: d.not_after,
                issuer: d.issuer,
            },
            raw_details: raw_details.to_vec(),
            public_key: raw_public_key.to_vec(),
            signature: signature.to_vec(),
        })
    }

    /// The certificate as JSON with snake_case keys; times are RFC 3339 UTC.
    pub fn to_json(&self) -> String {
        fn list(items: Vec<String>) -> String {
            format!("[{}]", items.join(","))
        }
        let nets = |n: &[IpNet]| list(n.iter().map(|n| json_str(&n.to_string())).collect());
        let groups = list(self.details.groups.iter().map(|g| json_str(g)).collect());
        format!(
            "{{\"details\":{{\"name\":{},\"networks\":{},\"unsafe_networks\":{},\"groups\":{},\"is_ca\":{},\"not_before\":{},\"not_after\":{},\"issuer\":{}}},\"fingerprint\":{},\"public_key\":{},\"signature\":{}}}",
            json_str(&self.details.name),
            nets(&self.details.networks),
            nets(&self.details.unsafe_networks),
            groups,
            self.details.is_ca,
            json_str(&rfc3339(self.details.not_before)),
            json_str(&rfc3339(self.details.not_after)),
            json_str(&self.details.issuer),
            json_str(&self.fingerprint()),
            json_str(&hex::encode(&self.public_key)),
            json_str(&hex::encode(&self.signature)),
        )
    }
}

impl fmt::Display for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_json())
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Unix seconds as an RFC 3339 UTC timestamp (proleptic Gregorian).
fn rfc3339(t: i64) -> String {
    let days = t.div_euclid(86400);
    let rem = t.rem_euclid(86400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests;
