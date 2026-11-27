use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use clawbula_core::cert::{
    CaPool, CertError, Certificate, ENCRYPTED_ED25519_PRIVATE_KEY_BANNER, MAX_NAME_LENGTH,
    TbsCertificate, ed25519_keypair, marshal_private_key_to_pem, marshal_public_key_to_pem,
    marshal_signing_private_key_to_pem, pem_decode, unmarshal_certificate_from_pem,
    unmarshal_certificates_from_pem, unmarshal_public_key_from_pem,
    unmarshal_signing_private_key_from_pem, x25519_keypair,
};
use ipnet::IpNet;
use zeroize::Zeroizing;

use clawbula_core::overlay::{Overlay, Relation};

use crate::duration::{Duration, format_unix};
use crate::files::{self, Output, check_outputs, read_input, write_outputs};
use crate::{CaArgs, KeygenArgs, PrintArgs, PskArgs, SignArgs, VerifyArgs};
use crate::{encrypted_key, passphrase};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before 1970")
        .as_secs()
}

fn check_name(name: &str) -> Result<()> {
    ensure!(!name.is_empty(), "--name must not be empty");
    ensure!(
        name.len() <= MAX_NAME_LENGTH,
        "--name is longer than {MAX_NAME_LENGTH} bytes"
    );
    Ok(())
}

/// Parses non-empty CIDR entries, preserving host bits (e.g. `10.1.0.5/16`).
fn parse_networks(flag: &str, items: &[String]) -> Result<Vec<IpNet>> {
    items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<IpNet>().with_context(|| {
                format!("invalid --{flag} entry {s:?} (expected CIDR, e.g. 10.1.0.5/16)")
            })
        })
        .collect()
}

fn parse_groups(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn ca(a: CaArgs) -> Result<()> {
    check_name(&a.name)?;
    let networks = parse_networks("networks", &a.networks)?;
    ensure!(
        !networks.is_empty(),
        "--networks must contain at least one network (the overlay range)"
    );
    let unsafe_networks = parse_networks("unsafe-networks", &a.unsafe_networks)?;
    let groups = parse_groups(&a.groups);
    // Keep any existing PSK file even under --force so rotating a CA does not replace the network key.
    let psk_path = (!a.no_psk).then(|| {
        a.out_psk
            .clone()
            .unwrap_or_else(|| a.out_crt.with_file_name("net.psk"))
    });
    let kept_psk = psk_path
        .as_deref()
        .filter(|p| std::fs::symlink_metadata(p).is_ok());
    let new_psk = psk_path.as_deref().filter(|_| kept_psk.is_none());
    check_outputs(
        [("certificate", &*a.out_crt), ("key", &*a.out_key)]
            .into_iter()
            .chain(new_psk.map(|p| ("pre-shared key", p))),
        a.force,
    )?;
    let passphrase = a
        .encrypt
        .then(|| passphrase::new_passphrase(a.passphrase_file.as_deref(), &a.out_key))
        .transpose()?;
    let psk = match new_psk {
        Some(_) => {
            Some(clawbula_core::crypto::Psk::generate().context("generating a pre-shared key")?)
        }
        None => None,
    };

    let (public_key, private_key) = ed25519_keypair();
    let now = now();
    let not_after = now
        .checked_add(a.duration.0)
        .context("--duration is too large")?;
    let tbs = TbsCertificate {
        name: a.name,
        networks,
        unsafe_networks,
        groups,
        is_ca: true,
        not_before: now,
        not_after,
        public_key,
    };
    let cert = tbs
        .sign(None, &private_key)
        .context("creating the CA certificate")?;

    let mut outputs = vec![
        Output {
            what: "key",
            path: &a.out_key,
            data: match &passphrase {
                Some(p) => encrypted_key::encrypt(&private_key, p)?,
                None => marshal_signing_private_key_to_pem(&private_key),
            },
            mode: files::PRIVATE,
        },
        Output {
            what: "certificate",
            path: &a.out_crt,
            data: cert.marshal_pem(),
            mode: files::PUBLIC,
        },
    ];
    if let (Some(path), Some(key)) = (new_psk, &psk) {
        outputs.push(Output {
            what: "pre-shared key",
            path,
            data: format!("{}\n", *key.to_base64()).into_bytes(),
            mode: files::PRIVATE,
        });
    }
    write_outputs(&outputs, a.force)?;
    println!(
        "Created CA {:?}, valid until {}",
        cert.name(),
        format_unix(cert.not_after_raw())
    );
    println!("  certificate: {}", a.out_crt.display());
    println!(
        "  key:         {}{}",
        a.out_key.display(),
        if a.encrypt { " (encrypted)" } else { "" }
    );
    println!("  fingerprint: {}", cert.fingerprint());
    if let (Some(path), Some(key)) = (new_psk, &psk) {
        println!("  network key: {} (id {})", path.display(), key.id());
    }
    if let Some(path) = kept_psk {
        println!("  network key: {} exists, kept", path.display());
    }
    Ok(())
}

pub fn keygen(a: KeygenArgs) -> Result<()> {
    let (public_key, private_key) = x25519_keypair();
    write_outputs(
        &[
            Output {
                what: "key",
                path: &a.out_key,
                data: marshal_private_key_to_pem(&private_key),
                mode: files::PRIVATE,
            },
            Output {
                what: "public key",
                path: &a.out_pub,
                data: marshal_public_key_to_pem(&public_key),
                mode: files::PUBLIC,
            },
        ],
        a.force,
    )?;
    println!("Generated X25519 keypair");
    println!("  key:        {}", a.out_key.display());
    println!("  public key: {}", a.out_pub.display());
    Ok(())
}

fn load_ca(
    crt: &Path,
    key: &Path,
    passphrase_file: Option<&Path>,
    now: u64,
) -> Result<(Certificate, Zeroizing<Vec<u8>>)> {
    let pem = read_input("CA certificate", crt)?;
    let (ca, _) = unmarshal_certificate_from_pem(&pem)
        .with_context(|| format!("parsing CA certificate {}", crt.display()))?;
    ensure!(ca.is_ca(), "{} is not a CA certificate", crt.display());
    ensure!(
        !ca.networks().is_empty(),
        "CA certificate {} has no networks (required to define the overlay range)",
        crt.display()
    );
    ensure!(
        !ca.expired(now),
        "CA certificate {} is not valid now (valid {} to {})",
        crt.display(),
        format_unix(ca.not_before_raw()),
        format_unix(ca.not_after_raw())
    );

    let pem = Zeroizing::new(read_input("CA key", key)?);
    let parse = || format!("parsing CA key {}", key.display());
    let ca_key = match pem_decode(&pem).0 {
        Some(block) if block.kind == ENCRYPTED_ED25519_PRIVATE_KEY_BANNER => {
            let block = Zeroizing::new(block.bytes);
            let p = passphrase::passphrase(passphrase_file, key)?;
            encrypted_key::decrypt(&block, &p).with_context(parse)?
        }
        _ => Zeroizing::new(
            unmarshal_signing_private_key_from_pem(&pem)
                .with_context(parse)?
                .key,
        ),
    };
    ca.verify_private_key(&ca_key).with_context(|| {
        format!(
            "CA key {} does not belong to CA certificate {}",
            key.display(),
            crt.display()
        )
    })?;
    Ok((ca, ca_key))
}

pub fn sign(a: SignArgs) -> Result<()> {
    check_name(&a.name)?;
    let networks = parse_networks("networks", &a.networks)?;
    ensure!(
        !networks.is_empty(),
        "--networks must contain at least one network"
    );
    let unsafe_networks = parse_networks("unsafe-networks", &a.unsafe_networks)?;
    let groups = parse_groups(&a.groups);

    let out_crt = a
        .out_crt
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("{}.crt", a.name)));
    let out_key = match (&a.in_pub, &a.out_key) {
        (Some(_), _) => None,
        (None, Some(p)) => Some(p.clone()),
        (None, None) => Some(PathBuf::from(format!("{}.key", a.name))),
    };
    let mut planned = vec![("certificate", out_crt.as_path())];
    if let Some(k) = &out_key {
        planned.push(("key", k.as_path()));
    }
    check_outputs(planned, a.force)?;

    let now = now();
    let (ca, ca_key) = load_ca(&a.ca_crt, &a.ca_key, a.passphrase_file.as_deref(), now)?;
    check_unsafe_vs_overlay(&ca, &unsafe_networks)?;

    let (public_key, private_key) = match &a.in_pub {
        Some(path) => {
            let pem = read_input("public key", path)?;
            let key = unmarshal_public_key_from_pem(&pem)
                .with_context(|| format!("parsing public key {}", path.display()))?;
            (key.key, None)
        }
        None => {
            let (public, private) = x25519_keypair();
            (public, Some(private))
        }
    };

    let not_after = match a.duration {
        Some(d) => now.checked_add(d.0).context("--duration is too large")?,
        None => ca.not_after().saturating_sub(1),
    };
    ensure!(
        not_after <= ca.not_after(),
        "the certificate would expire at {}, after the CA ({}); use a shorter --duration \
         (at most {})",
        format_unix(not_after as i64),
        format_unix(ca.not_after_raw()),
        Duration(ca.not_after().saturating_sub(now))
    );

    let tbs = TbsCertificate {
        name: a.name,
        networks,
        unsafe_networks,
        groups,
        is_ca: false,
        not_before: now,
        not_after,
        public_key,
    };
    let cert = tbs.sign(Some(&ca), &ca_key).map_err(|e| match e {
        CertError::UnsafeNetworkOutsideSigner(_) if ca.unsafe_networks().is_empty() => {
            anyhow::Error::new(e).context(format!(
                "not allowed by CA {:?}, which allows no unsafe networks (a CA made with \
                 --unsafe-networks 0.0.0.0/0,::/0 allows any)",
                ca.name()
            ))
        }
        CertError::GroupNotInSigner(_)
        | CertError::NetworkOutsideSigner(_)
        | CertError::UnsafeNetworkOutsideSigner(_)
        | CertError::ExpiresAfterSigner
        | CertError::ValidBeforeSigner => {
            anyhow::Error::new(e).context(format!("not allowed by CA {:?}", ca.name()))
        }
        e => anyhow::Error::new(e).context("signing the certificate"),
    })?;

    let mut outputs = Vec::new();
    if let (Some(path), Some(private)) = (&out_key, &private_key) {
        outputs.push(Output {
            what: "key",
            path,
            data: marshal_private_key_to_pem(private),
            mode: files::PRIVATE,
        });
    }
    outputs.push(Output {
        what: "certificate",
        path: &out_crt,
        data: cert.marshal_pem(),
        mode: files::PUBLIC,
    });
    write_outputs(&outputs, a.force)?;

    println!(
        "Signed {:?} with CA {:?}, valid until {}",
        cert.name(),
        ca.name(),
        format_unix(cert.not_after_raw())
    );
    println!("  certificate: {}", out_crt.display());
    if let Some(k) = &out_key {
        println!("  key:         {}", k.display());
    }
    println!("  fingerprint: {}", cert.fingerprint());
    Ok(())
}

/// Validates `unsafe_networks` against the CA's overlay range.
///
/// The overlay range is always excluded from unsafe routes: an unsafe network
/// inside the overlay is rejected, and one that strictly contains it (other than
/// `0.0.0.0/0` or `::/0`) emits a warning.
fn check_unsafe_vs_overlay(ca: &Certificate, unsafe_networks: &[IpNet]) -> Result<()> {
    let overlay = Overlay::new(ca.networks().iter().copied());
    let range = || list(overlay.networks().iter().map(ToString::to_string));
    for n in unsafe_networks {
        match overlay.relation(n) {
            Relation::Inside => bail!(
                "--unsafe-networks {n} is inside the overlay range of CA {:?} ({}); \
                 overlay addresses belong to the certificates that carry them",
                ca.name(),
                range()
            ),
            Relation::Contains => eprintln!(
                "warning: --unsafe-networks {n} contains the overlay range of CA {:?} ({}), \
                 which is excluded from it",
                ca.name(),
                range()
            ),
            Relation::Disjoint | Relation::Everything => {}
        }
    }
    Ok(())
}

fn list(items: impl IntoIterator<Item = String>) -> String {
    let v: Vec<String> = items.into_iter().collect();
    if v.is_empty() {
        "-".into()
    } else {
        v.join(", ")
    }
}

fn describe(c: &Certificate, now: u64) -> String {
    let status = if (c.not_before_raw() as i128) > now as i128 {
        "not yet valid"
    } else if c.expired(now) {
        "expired"
    } else {
        "valid"
    };
    let mut s = String::new();
    let mut line = |k: &str, v: &str| s.push_str(&format!("  {k:<16} {v}\n"));
    line("Name:", c.name());
    line("Type:", if c.is_ca() { "CA" } else { "host" });
    line(
        "Networks:",
        &list(c.networks().iter().map(ToString::to_string)),
    );
    line(
        "Unsafe networks:",
        &list(c.unsafe_networks().iter().map(ToString::to_string)),
    );
    line("Groups:", &list(c.groups().iter().cloned()));
    line("Not before:", &format_unix(c.not_before_raw()));
    line("Not after:", &format_unix(c.not_after_raw()));
    line("Status:", status);
    line("Issuer:", if c.is_ca() { "-" } else { c.issuer() });
    line("Public key:", &hex::encode(c.public_key()));
    line("Fingerprint:", &c.fingerprint());
    line("Signature:", &hex::encode(c.signature()));
    s
}

fn load_certificates(what: &str, path: &Path) -> Result<Vec<Certificate>> {
    let pem = read_input(what, path)?;
    let certs = unmarshal_certificates_from_pem(&pem)
        .with_context(|| format!("parsing {what} {}", path.display()))?;
    ensure!(!certs.is_empty(), "no certificates in {}", path.display());
    Ok(certs)
}

pub fn print(a: PrintArgs) -> Result<()> {
    let certs = load_certificates("certificate", &a.file)?;
    if a.json {
        let items: Vec<String> = certs.iter().map(Certificate::to_json).collect();
        println!("[{}]", items.join(","));
        return Ok(());
    }
    let now = now();
    for (i, c) in certs.iter().enumerate() {
        if i > 0 {
            println!();
        }
        println!("Certificate {} of {}", i + 1, certs.len());
        print!("{}", describe(c, now));
    }
    Ok(())
}

pub fn verify(a: VerifyArgs) -> Result<ExitCode> {
    let now = now();
    let ca_pem = read_input("CA bundle", &a.ca)?;
    let load = CaPool::from_pem(&ca_pem, now)
        .with_context(|| format!("loading CA bundle {}", a.ca.display()))?;
    for cc in &load.expired {
        eprintln!(
            "warning: CA {:?} ({}) is expired",
            cc.certificate.name(),
            cc.fingerprint
        );
    }
    if load.pool.cas().is_empty() {
        bail!("no CA certificates in {}", a.ca.display());
    }

    let certs = load_certificates("certificate", &a.crt)?;
    let mut failed = 0;
    for c in certs {
        let name = c.name().to_string();
        let fingerprint = c.fingerprint();
        let issuer = c.issuer().to_string();
        match load.pool.verify_certificate(now, c) {
            Ok(_) => println!("ok: {name:?} ({fingerprint})"),
            Err(e) => {
                failed += 1;
                let reason = match e.root() {
                    CertError::CaNotFound => format!("{e} (issuer {issuer})"),
                    _ => e.to_string(),
                };
                println!("FAILED: {name:?} ({fingerprint}): {reason}");
            }
        }
    }
    Ok(if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

pub fn psk(a: PskArgs) -> Result<()> {
    let key = clawbula_core::crypto::Psk::generate().context("generating a key")?;
    let text = key.to_base64();
    match &a.out {
        None => println!("{}", *text),
        Some(path) => {
            write_outputs(
                &[Output {
                    what: "pre-shared key",
                    path,
                    data: format!("{}\n", *text).into_bytes(),
                    mode: files::PRIVATE,
                }],
                a.force,
            )?;
            // Print only the key ID, keeping the secret key material in the file.
            println!("Generated pre-shared key {}", key.id());
            println!("  file: {}", path.display());
        }
    }
    Ok(())
}
