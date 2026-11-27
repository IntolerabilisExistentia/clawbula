//! End-to-end CLI tests for `clawbula-cert`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use clawbula_core::cert::{
    CaPool, Certificate, unmarshal_certificate_from_pem, unmarshal_certificates_from_pem,
    unmarshal_private_key_from_pem, unmarshal_signing_private_key_from_pem,
};
use clawbula_core::config::PkiConfig;
use clawbula_core::pki::{PkiMaterial, PkiState};
use tempfile::TempDir;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Run {
    out: Output,
}

impl Run {
    fn ok(&self) -> bool {
        self.out.status.success()
    }
    fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.out.stdout).into_owned()
    }
    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.out.stderr).into_owned()
    }
    #[track_caller]
    fn success(self) -> Run {
        assert!(
            self.ok(),
            "command failed: {:?}\nstdout: {}\nstderr: {}",
            self.out.status,
            self.stdout(),
            self.stderr()
        );
        self
    }
    #[track_caller]
    fn failure(self, needle: &str) -> Run {
        assert_eq!(
            self.out.status.code(),
            Some(1),
            "expected exit 1\nstdout: {}\nstderr: {}",
            self.stdout(),
            self.stderr()
        );
        let all = format!("{}{}", self.stdout(), self.stderr());
        assert!(all.contains(needle), "{needle:?} not in output:\n{all}");
        self
    }
}

/// Runs `clawbula-cert` in a new session with no controlling terminal so
/// unexpected passphrase prompts fail immediately instead of hanging.
fn run(dir: &Path, args: &[&str]) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_clawbula-cert"));
    cmd.current_dir(dir).args(args);
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let out = cmd.output().expect("running clawbula-cert");
    Run { out }
}

fn read_cert(path: &Path) -> Certificate {
    let pem = fs::read(path).unwrap();
    unmarshal_certificate_from_pem(&pem).unwrap().0
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn make_ca(dir: &Path) {
    run(
        dir,
        &[
            "ca",
            "--name",
            "Test CA",
            "--duration",
            "30d",
            "--networks",
            "10.1.0.0/16,fd00::/48",
            "--unsafe-networks",
            "192.168.0.0/16",
            "--groups",
            "servers, laptops",
        ],
    )
    .success();
}

fn pki_load(dir: &Path, crt: &str, key: &str) -> clawbula_core::pki::PkiLoad {
    let material = PkiMaterial {
        cert_pem: fs::read(dir.join(crt)).unwrap(),
        key_pem: fs::read(dir.join(key)).unwrap(),
        ca_pem: fs::read(dir.join("ca.crt")).unwrap(),
        psk_files: Vec::new(),
    };
    PkiState::load(&PkiConfig::default(), &material, now()).expect("PkiState::load")
}

#[test]
fn ca_defaults() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let out = run(dir, &["ca", "--networks", "10.0.0.0/8", "--name", "Root"]).success();
    assert!(out.stdout().contains("fingerprint"));

    let ca = read_cert(&dir.join("ca.crt"));
    assert!(ca.is_ca());
    assert_eq!(ca.name(), "Root");
    assert_eq!(
        ca.networks(),
        &["10.0.0.0/8".parse::<ipnet::IpNet>().unwrap()]
    );
    assert!(ca.unsafe_networks().is_empty() && ca.groups().is_empty());
    assert_eq!(ca.not_after() - ca.not_before(), 365 * 86_400);
    assert!(ca.not_before().abs_diff(now()) <= 2);

    let key = fs::read(dir.join("ca.key")).unwrap();
    let key = unmarshal_signing_private_key_from_pem(&key).unwrap();
    ca.verify_private_key(&key.key).unwrap();
    assert_eq!(mode(&dir.join("ca.key")), 0o600);

    assert!(ca.check_signature(ca.public_key()));
    let load = CaPool::from_pem(&fs::read(dir.join("ca.crt")).unwrap(), now()).unwrap();
    assert_eq!(load.pool.cas().len(), 1);
}

#[test]
fn ca_networks_are_the_overlay_range() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let out = run(dir, &["ca", "--name", "Root"]);
    assert_eq!(out.out.status.code(), Some(2));
    assert!(out.stderr().contains("--networks"), "{}", out.stderr());
    run(dir, &["ca", "--name", "Root", "--networks", ","])
        .failure("--networks must contain at least one network");
    assert!(!dir.join("ca.crt").exists());

    make_ca(dir);
    let sign = |name: &str, unsafe_nets: &str| {
        run(
            dir,
            &[
                "sign",
                "--name",
                name,
                "--networks",
                "10.1.0.9/16",
                "--unsafe-networks",
                unsafe_nets,
            ],
        )
    };
    sign("in", "10.1.0.0/16").failure("is inside the overlay range of CA \"Test CA\"");
    sign("in", "10.1.5.0/24").failure("is inside the overlay range");
    assert!(!dir.join("in.crt").exists());
    let out = sign("lan", "192.168.0.0/16").success();
    assert!(out.stderr().is_empty(), "{}", out.stderr());
    let tmp2 = TempDir::new().unwrap();
    let wide = tmp2.path();
    run(
        wide,
        &[
            "ca",
            "--name",
            "Wide",
            "--networks",
            "10.1.0.0/16",
            "--unsafe-networks",
            "10.0.0.0/8",
        ],
    )
    .success();
    let out = run(
        wide,
        &[
            "sign",
            "--name",
            "gw",
            "--networks",
            "10.1.0.9/16",
            "--unsafe-networks",
            "10.0.0.0/8",
        ],
    )
    .success();
    assert!(
        out.stderr()
            .contains("warning: --unsafe-networks 10.0.0.0/8 contains the overlay range"),
        "{}",
        out.stderr()
    );
}

#[test]
fn ca_unsafe_networks_empty_allows_none() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    run(
        dir,
        &[
            "ca",
            "--name",
            "Plain",
            "--networks",
            "10.1.0.0/16,fd00::/48",
        ],
    )
    .success();
    let sign = |name: &str, unsafe_nets: &str| {
        run(
            dir,
            &[
                "sign",
                "--name",
                name,
                "--networks",
                "10.1.0.9/16,fd00::9/64",
                "--unsafe-networks",
                unsafe_nets,
            ],
        )
    };
    sign("gw", "192.168.1.0/24").failure("which allows no unsafe networks");
    run(
        dir,
        &[
            "ca",
            "--name",
            "Exits",
            "--networks",
            "10.1.0.0/16,fd00::/48",
            "--unsafe-networks",
            "0.0.0.0/0,::/0",
            "--force",
        ],
    )
    .success();
    sign("gw", "192.168.1.0/24").success();
    sign("exit", "0.0.0.0/0,::/0").success();
    let c = read_cert(&dir.join("exit.crt"));
    let nets: Vec<String> = c
        .unsafe_networks()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(nets, ["0.0.0.0/0", "::/0"]);
}

#[test]
fn ca_constraints_are_recorded() {
    let tmp = TempDir::new().unwrap();
    make_ca(tmp.path());
    let ca = read_cert(&tmp.path().join("ca.crt"));
    let nets: Vec<String> = ca.networks().iter().map(ToString::to_string).collect();
    assert_eq!(nets, ["10.1.0.0/16", "fd00::/48"]);
    assert_eq!(ca.unsafe_networks()[0].to_string(), "192.168.0.0/16");
    assert_eq!(ca.groups(), ["servers", "laptops"]);
    assert_eq!(ca.not_after() - ca.not_before(), 30 * 86_400);
}

#[test]
fn sign_with_generated_key() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    make_ca(dir);
    run(
        dir,
        &[
            "sign",
            "--name",
            "host1",
            "--networks",
            "10.1.0.5/16,fd00::5/64",
            "--unsafe-networks",
            "192.168.10.0/24",
            "--groups",
            "servers",
        ],
    )
    .success();

    let ca = read_cert(&dir.join("ca.crt"));
    let c = read_cert(&dir.join("host1.crt"));
    assert!(!c.is_ca());
    assert_eq!(c.name(), "host1");
    assert_eq!(c.issuer(), ca.fingerprint());
    let nets: Vec<String> = c.networks().iter().map(ToString::to_string).collect();
    assert_eq!(nets, ["10.1.0.5/16", "fd00::5/64"]);
    assert_eq!(c.groups(), ["servers"]);
    assert_eq!(c.not_after(), ca.not_after() - 1);

    assert_eq!(mode(&dir.join("host1.key")), 0o600);
    let key_pem = fs::read(dir.join("host1.key")).unwrap();
    let key = unmarshal_private_key_from_pem(&key_pem).unwrap();
    c.verify_private_key(&key.key).unwrap();

    let load = pki_load(dir, "host1.crt", "host1.key");
    assert_eq!(load.state.certificate().name(), "host1");
    load.state
        .ca_pool()
        .verify_certificate(now(), c.clone())
        .unwrap();

    run(dir, &["verify", "--ca", "ca.crt", "--crt", "host1.crt"]).success();
}

#[test]
fn sign_with_provided_key() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    make_ca(dir);
    run(dir, &["keygen", "--out-key", "h.key", "--out-pub", "h.pub"]).success();
    assert_eq!(mode(&dir.join("h.key")), 0o600);
    assert_eq!(mode(&dir.join("h.pub")), 0o644);
    let key_before = fs::read(dir.join("h.key")).unwrap();
    run(
        dir,
        &[
            "sign",
            "--name",
            "h",
            "--networks",
            "10.1.2.3/16",
            "--in-pub",
            "h.pub",
            "--out-crt",
            "out/h.crt",
            "--duration",
            "1d",
        ],
    )
    .failure("out/h.crt");
    fs::create_dir(dir.join("out")).unwrap();
    run(
        dir,
        &[
            "sign",
            "--name",
            "h",
            "--networks",
            "10.1.2.3/16",
            "--in-pub",
            "h.pub",
            "--out-crt",
            "out/h.crt",
            "--duration",
            "1d",
        ],
    )
    .success();
    assert_eq!(fs::read(dir.join("h.key")).unwrap(), key_before);
    assert!(!dir.join("h.crt").exists());

    let c = read_cert(&dir.join("out/h.crt"));
    assert_eq!(c.not_after() - c.not_before(), 86_400);
    let load = pki_load(dir, "out/h.crt", "h.key");
    load.state.ca_pool().verify_certificate(now(), c).unwrap();
}

#[test]
fn in_pub_conflicts_with_out_key() {
    let tmp = TempDir::new().unwrap();
    let out = run(
        tmp.path(),
        &[
            "sign",
            "--name",
            "h",
            "--networks",
            "10.1.0.9/16",
            "--in-pub",
            "p",
            "--out-key",
            "k",
        ],
    );
    assert_eq!(out.out.status.code(), Some(2), "{}", out.stderr());
}

#[test]
fn constraint_violations() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    make_ca(dir);
    let cases: &[(&[&str], &str)] = &[
        (
            &["--networks", "10.2.0.5/16"],
            "outside the limitations of the signing ca: 10.2.0.5/16",
        ),
        (&["--networks", "10.1.0.5/8"], "outside the limitations"),
        (&["--networks", "fd01::5/64"], "outside the limitations"),
        (
            &[
                "--networks",
                "10.1.0.5/16",
                "--unsafe-networks",
                "172.16.0.0/24",
            ],
            "unsafe network assignment outside",
        ),
        (
            &["--networks", "10.1.0.5/16", "--groups", "servers,admins"],
            "group not present on the signing ca: admins",
        ),
        (
            &["--networks", "10.1.0.5/16", "--duration", "31d"],
            "after the CA",
        ),
        (&["--networks", "bogus"], "invalid --networks entry"),
    ];
    for (extra, needle) in cases {
        let mut args = vec!["sign", "--name", "bad"];
        args.extend_from_slice(extra);
        run(dir, &args).failure(needle);
        assert!(
            !dir.join("bad.crt").exists(),
            "{extra:?} wrote a certificate"
        );
        assert!(!dir.join("bad.key").exists(), "{extra:?} wrote a key");
    }
}

#[test]
fn wrong_ca_key_is_rejected() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    make_ca(dir);
    run(
        dir,
        &[
            "ca",
            "--networks",
            "10.0.0.0/8",
            "--name",
            "Other",
            "--out-crt",
            "o.crt",
            "--out-key",
            "o.key",
        ],
    )
    .success();
    run(
        dir,
        &[
            "sign",
            "--name",
            "h",
            "--networks",
            "10.1.0.9/16",
            "--ca-key",
            "o.key",
        ],
    )
    .failure("does not belong to CA certificate");
    run(
        dir,
        &[
            "sign",
            "--name",
            "h",
            "--networks",
            "10.1.0.9/16",
            "--ca-crt",
            "h.crt",
        ],
    )
    .failure("reading CA certificate");
}

#[test]
fn encrypted_ca_key() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("pw"), "correct horse\nignored\n").unwrap();
    fs::write(dir.join("bad"), "correct hors\n").unwrap();
    fs::write(dir.join("empty"), "\nsecond line\n").unwrap();
    let ca = ["ca", "--name", "E", "--networks", "10.1.0.0/16", "--no-psk"];
    let out = run(dir, &[&ca[..], &["--passphrase-file", "pw"]].concat());
    assert_eq!(out.out.status.code(), Some(2), "{}", out.stderr());
    run(dir, &[&ca[..], &["--encrypt"]].concat()).failure("no terminal");
    run(
        dir,
        &[&ca[..], &["--encrypt", "--passphrase-file", "empty"]].concat(),
    )
    .failure("is empty, not a passphrase");
    let out = run(
        dir,
        &[&ca[..], &["--encrypt", "--passphrase-file", "pw"]].concat(),
    )
    .success();
    assert!(out.stdout().contains("ca.key (encrypted)"));
    let key = fs::read(dir.join("ca.key")).unwrap();
    assert!(key.starts_with(b"-----BEGIN CLAWBULA ED25519 ENCRYPTED PRIVATE KEY-----\n"));
    assert_eq!(mode(&dir.join("ca.key")), 0o600);

    let sign = |name: &str, extra: &[&str]| {
        let args = [
            &["sign", "--name", name, "--networks", "10.1.0.5/16"][..],
            extra,
        ]
        .concat();
        run(dir, &args)
    };
    sign("a", &[]).failure("no terminal");
    sign("a", &["--passphrase-file", "bad"]).failure("incorrect passphrase");
    sign("a", &["--passphrase-file", "pw"]).success();
    let ca_crt = read_cert(&dir.join("ca.crt"));
    assert!(read_cert(&dir.join("a.crt")).check_signature(ca_crt.public_key()));

    // Corrupted encrypted keys must fail decryption rather than falling back to plaintext parsing.
    let mut damaged = String::from_utf8(key).unwrap();
    let i = damaged.find('\n').unwrap() + 5;
    let c = if &damaged[i..=i] == "A" { "B" } else { "A" };
    damaged.replace_range(i..=i, c);
    fs::write(dir.join("damaged.key"), damaged).unwrap();
    sign("b", &["--ca-key", "damaged.key", "--passphrase-file", "pw"])
        .failure("incorrect passphrase, or the file is damaged");
}

#[test]
fn overwrite_protection() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    make_ca(dir);
    let before = fs::read(dir.join("ca.crt")).unwrap();
    run(dir, &["ca", "--networks", "10.0.0.0/8", "--name", "Again"])
        .failure("refusing to overwrite existing");
    assert_eq!(fs::read(dir.join("ca.crt")).unwrap(), before);

    let sign = ["sign", "--name", "h", "--networks", "10.1.0.9/16"];
    run(dir, &sign).success();
    let crt = fs::read(dir.join("h.crt")).unwrap();
    let key = fs::read(dir.join("h.key")).unwrap();

    fs::remove_file(dir.join("h.crt")).unwrap();
    run(dir, &sign).failure("refusing to overwrite existing key");
    assert!(!dir.join("h.crt").exists());
    fs::write(dir.join("h.crt"), &crt).unwrap();

    fs::set_permissions(dir.join("h.key"), fs::Permissions::from_mode(0o644)).unwrap();
    let mut forced = sign.to_vec();
    forced.push("--force");
    run(dir, &forced).success();
    assert_ne!(fs::read(dir.join("h.crt")).unwrap(), crt);
    assert_ne!(fs::read(dir.join("h.key")).unwrap(), key);
    assert_eq!(mode(&dir.join("h.key")), 0o600);
    pki_load(dir, "h.crt", "h.key");

    run(dir, &["keygen", "--out-key", "h.key", "--out-pub", "n.pub"]).failure("h.key");
    assert!(!dir.join("n.pub").exists());
    run(dir, &["keygen", "--out-key", "x", "--out-pub", "x"]).failure("more than one output");
}

#[test]
fn psk_generation() {
    use clawbula_core::crypto::{Psk, PskSet};
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let a = run(dir, &["psk"]).success().stdout();
    let b = run(dir, &["psk"]).success().stdout();
    assert_ne!(a, b);
    assert_eq!(a.trim().len(), 44);
    let ka = Psk::from_base64(&a).unwrap();

    let r = run(dir, &["psk", "--out", "net.psk"]).success();
    let text = fs::read_to_string(dir.join("net.psk")).unwrap();
    assert_eq!(mode(&dir.join("net.psk")), 0o600);
    let kf = Psk::from_base64(&text).unwrap();
    assert!(r.stdout().contains(&kf.id().to_string()));
    assert!(!r.stdout().contains(text.trim()));
    PskSet::configured(vec![ka, kf]).unwrap();

    run(dir, &["psk", "--out", "net.psk"]).failure("refusing to overwrite");
    assert_eq!(fs::read_to_string(dir.join("net.psk")).unwrap(), text);
    run(dir, &["psk", "--out", "net.psk", "--force"]).success();
    assert_ne!(fs::read_to_string(dir.join("net.psk")).unwrap(), text);
}

#[test]
fn ca_writes_a_network_key() {
    use clawbula_core::crypto::Psk;
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let out = run(dir, &["ca", "--networks", "10.0.0.0/8", "--name", "Root"])
        .success()
        .stdout();
    let text = fs::read_to_string(dir.join("net.psk")).unwrap();
    assert_eq!(mode(&dir.join("net.psk")), 0o600);
    let key = Psk::from_base64(&text).unwrap();
    assert!(out.contains(&key.id().to_string()), "{out}");
    assert!(!out.contains(text.trim()));

    let out = run(
        dir,
        &[
            "ca",
            "--networks",
            "10.0.0.0/8",
            "--name",
            "Root",
            "--force",
        ],
    )
    .success()
    .stdout();
    assert!(out.contains("exists, kept"), "{out}");
    assert_eq!(fs::read_to_string(dir.join("net.psk")).unwrap(), text);

    fs::create_dir(dir.join("sub")).unwrap();
    let crt = ["--out-crt", "sub/a.crt", "--out-key", "sub/a.key"];
    run(
        dir,
        &[
            &["ca", "--networks", "10.0.0.0/8", "--name", "A"][..],
            &crt[..],
        ]
        .concat(),
    )
    .success();
    Psk::from_base64(&fs::read_to_string(dir.join("sub/net.psk")).unwrap()).unwrap();
    let b = [
        "--out-crt",
        "b.crt",
        "--out-key",
        "b.key",
        "--out-psk",
        "b.psk",
    ];
    run(
        dir,
        &[
            &["ca", "--networks", "10.0.0.0/8", "--name", "B"][..],
            &b[..],
        ]
        .concat(),
    )
    .success();
    Psk::from_base64(&fs::read_to_string(dir.join("b.psk")).unwrap()).unwrap();
    let c = ["--out-crt", "c.crt", "--out-key", "c.key", "--no-psk"];
    let out = run(
        dir,
        &[
            &["ca", "--networks", "10.0.0.0/8", "--name", "C"][..],
            &c[..],
        ]
        .concat(),
    )
    .success()
    .stdout();
    assert!(!out.contains("network key"), "{out}");
    let out = run(
        dir,
        &[
            "ca",
            "--networks",
            "10.0.0.0/8",
            "--name",
            "D",
            "--no-psk",
            "--out-psk",
            "d.psk",
        ],
    );
    assert_eq!(out.out.status.code(), Some(2));
    assert!(!dir.join("d.psk").exists());
}

#[test]
fn print_text_and_json() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    make_ca(dir);
    run(
        dir,
        &[
            "sign",
            "--name",
            "web",
            "--networks",
            "10.1.0.7/16",
            "--groups",
            "servers",
        ],
    )
    .success();
    let bundle = [
        fs::read(dir.join("ca.crt")).unwrap(),
        fs::read(dir.join("web.crt")).unwrap(),
    ]
    .concat();
    fs::write(dir.join("bundle.pem"), bundle).unwrap();
    let certs =
        unmarshal_certificates_from_pem(&fs::read(dir.join("bundle.pem")).unwrap()).unwrap();

    let text = run(dir, &["print", "bundle.pem"]).success().stdout();
    assert!(text.contains("Certificate 1 of 2") && text.contains("Certificate 2 of 2"));
    assert!(text.contains("Test CA") && text.contains("web"));
    assert!(text.contains("10.1.0.7/16"));
    assert!(text.contains("Type:            CA"));
    assert!(text.contains("Type:            host"));
    assert!(text.contains("Status:          valid"));
    for c in &certs {
        assert!(text.contains(&c.fingerprint()));
    }
    assert!(text.contains(&certs[0].fingerprint()), "issuer shown");

    let json = run(dir, &["print", "--json", "bundle.pem"])
        .success()
        .stdout();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["details"]["is_ca"], true);
    assert_eq!(arr[0]["details"]["name"], "Test CA");
    assert!(arr[0]["details"]["not_before"].is_string());
    assert!(arr[0]["details"]["not_after"].is_string());
    assert!(arr[0]["details"]["unsafe_networks"].is_array());
    assert_eq!(arr[1]["details"]["name"], "web");
    assert_eq!(arr[1]["details"]["networks"][0], "10.1.0.7/16");
    assert_eq!(arr[1]["details"]["groups"][0], "servers");
    assert_eq!(arr[1]["details"]["issuer"], certs[0].fingerprint().as_str());
    assert_eq!(arr[1]["fingerprint"], certs[1].fingerprint().as_str());
    assert_eq!(arr[1]["public_key"], hex::encode(certs[1].public_key()));

    fs::write(dir.join("junk.pem"), "not a pem\n").unwrap();
    run(dir, &["print", "junk.pem"]).failure("parsing certificate");
    run(dir, &["print", "web.key"]).failure("parsing certificate");
}

#[test]
fn verify_results() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    make_ca(dir);
    run(dir, &["sign", "--name", "a", "--networks", "10.1.0.1/16"]).success();

    let other = dir.join("other");
    fs::create_dir(&other).unwrap();
    make_ca(&other);
    run(
        &other,
        &["sign", "--name", "b", "--networks", "10.1.0.2/16"],
    )
    .success();

    let ok = run(dir, &["verify", "--ca", "ca.crt", "--crt", "a.crt"]).success();
    assert!(ok.stdout().contains("ok: \"a\""));

    let bad = run(dir, &["verify", "--ca", "ca.crt", "--crt", "other/b.crt"])
        .failure("could not find ca for the certificate");
    assert!(bad.stdout().contains("FAILED: \"b\""));

    let both = [
        fs::read(dir.join("a.crt")).unwrap(),
        fs::read(other.join("b.crt")).unwrap(),
    ]
    .concat();
    fs::write(dir.join("both.crt"), both).unwrap();
    let mixed =
        run(dir, &["verify", "--ca", "ca.crt", "--crt", "both.crt"]).failure("FAILED: \"b\"");
    assert!(mixed.stdout().contains("ok: \"a\""));

    let cas = [
        fs::read(dir.join("ca.crt")).unwrap(),
        fs::read(other.join("ca.crt")).unwrap(),
    ]
    .concat();
    fs::write(dir.join("cas.crt"), cas).unwrap();
    run(dir, &["verify", "--ca", "cas.crt", "--crt", "both.crt"]).success();

    run(dir, &["verify", "--ca", "ca.crt", "--crt", "ca.crt"]).failure("no issuer");

    run(dir, &["verify", "--ca", "a.crt", "--crt", "a.crt"]).failure("loading CA bundle");
    run(dir, &["verify", "--ca", "missing.crt", "--crt", "a.crt"]).failure("missing.crt");
}

#[test]
fn bad_durations_and_names() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    for d in ["0s", "1x", "10", "-1d"] {
        let out = run(
            dir,
            &[
                "ca",
                "--networks",
                "10.0.0.0/8",
                "--name",
                "x",
                "--duration",
                d,
            ],
        );
        assert_eq!(out.out.status.code(), Some(2), "{d}: {}", out.stderr());
    }
    run(dir, &["ca", "--networks", "10.0.0.0/8", "--name", ""]).failure("--name must not be empty");
    let long = "a".repeat(254);
    run(dir, &["ca", "--networks", "10.0.0.0/8", "--name", &long]).failure("longer than 253");
    assert!(!dir.join("ca.crt").exists());

    run(
        dir,
        &[
            "ca",
            "--networks",
            "10.0.0.0/8",
            "--name",
            "x",
            "--duration",
            "720h",
        ],
    )
    .success();
    let ca = read_cert(&dir.join("ca.crt"));
    assert_eq!(ca.not_after() - ca.not_before(), 720 * 3600);
}
