//! Loads TOML configuration and referenced PKI/PSK files for `clawbula_net::Instance`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clawbula_core::config::{self, Config, PkiConfig};

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("no *.toml config files found in {0}")]
    NoFiles(String),
    #[error("problem while reading {path}: {source}")]
    Io { path: String, source: io::Error },
    #[error("{path}: {source}")]
    Parse {
        path: String,
        source: config::ConfigError,
    },
}

/// Loads configuration from a single TOML file or from all `*.toml` files directly
/// inside a directory.
///
/// Directory files are merged in sorted filename order: tables merge key by key
/// (later values override earlier ones), and arrays of tables such as
/// `[[firewall.inbound]]` are concatenated.
pub fn load(path: &Path) -> Result<Config, LoadError> {
    let io_err = |p: &Path| {
        let path = p.display().to_string();
        move |source| LoadError::Io { path, source }
    };
    let meta = fs::metadata(path).map_err(io_err(path))?;
    if !meta.is_dir() {
        let raw = fs::read_to_string(path).map_err(io_err(path))?;
        return Config::from_toml_str(&raw).map_err(|source| LoadError::Parse {
            path: path.display().to_string(),
            source,
        });
    }

    let mut files: Vec<PathBuf> = fs::read_dir(path)
        .map_err(io_err(path))?
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<_, _>>()
        .map_err(io_err(path))?;
    files.retain(|f| f.extension().is_some_and(|e| e == "toml") && f.is_file());
    files.sort();
    if files.is_empty() {
        return Err(LoadError::NoFiles(path.display().to_string()));
    }

    let mut merged = toml::Table::new();
    for f in &files {
        let raw = fs::read_to_string(f).map_err(io_err(f))?;
        let t = config::parse_table(&raw).map_err(|source| LoadError::Parse {
            path: f.display().to_string(),
            source,
        })?;
        config::merge_tables(&mut merged, t);
    }
    Config::from_table(merged).map_err(|source| LoadError::Parse {
        path: path.display().to_string(),
        source,
    })
}

#[derive(Debug, thiserror::Error)]
pub enum PkiLoadError {
    #[error(transparent)]
    Config(#[from] clawbula_core::pki::PkiError),
    #[error("unable to read pki.{key} file {path}: {source}")]
    Read {
        key: &'static str,
        path: String,
        source: io::Error,
    },
    #[error("unable to read psk.key_files entry {path}: {source}")]
    PskRead { path: String, source: io::Error },
}

/// Loads PKI material via [`load_pki_material`] along with any configured `psk.key_files` in order.
pub fn load_material(cfg: &Config) -> Result<clawbula_core::pki::PkiMaterial, PkiLoadError> {
    let mut m = load_pki_material(&cfg.pki)?;
    for path in &cfg.psk.key_files {
        let data = fs::read(path).map_err(|source| PkiLoadError::PskRead {
            path: path.clone(),
            source,
        })?;
        m.psk_files.push(data);
    }
    Ok(m)
}

/// Loads `pki.cert`, `pki.key`, and `pki.ca`, reading file paths from disk and keeping inline PEM as-is.
pub fn load_pki_material(cfg: &PkiConfig) -> Result<clawbula_core::pki::PkiMaterial, PkiLoadError> {
    use clawbula_core::pki::{PkiMaterial, PkiSource, PkiSources};
    let src = PkiSources::from_config(cfg)?;
    let read = |key: &'static str, s: &PkiSource| -> Result<Vec<u8>, PkiLoadError> {
        match s {
            PkiSource::Inline(pem) => Ok(pem.as_bytes().to_vec()),
            PkiSource::File(path) => fs::read(path).map_err(|source| PkiLoadError::Read {
                key,
                path: path.clone(),
                source,
            }),
        }
    };
    Ok(PkiMaterial {
        key_pem: read("key", &src.key)?,
        cert_pem: read("cert", &src.cert)?,
        ca_pem: read("ca", &src.ca)?,
        psk_files: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("clawbula-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn single_file() {
        let dir = tmpdir("confload-file");
        let f = dir.join("any-name.conf");
        fs::write(&f, "[listen]\nport = 4242\n").unwrap();
        assert_eq!(load(&f).unwrap().listen.port, 4242);

        fs::write(&f, "[listen]\nprot = 4242\n").unwrap();
        let e = load(&f).unwrap_err().to_string();
        assert!(e.starts_with(&format!("{}: listen", f.display())), "{e}");
        assert!(e.contains("unknown field `prot`"), "{e}");

        let e = load(&dir.join("missing.toml")).unwrap_err();
        assert!(matches!(e, LoadError::Io { .. }), "{e}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn example_config_parses() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config.toml");
        let c = load(&p).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.lighthouse.hosts.len(), 1);
        assert_eq!(c.firewall.inbound.len(), 3);
        assert!(c.listen.host.is_ipv6());
    }

    #[test]
    fn directory_merge() {
        let dir = tmpdir("confload-dir");
        assert!(matches!(load(&dir), Err(LoadError::NoFiles(_))));
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(
            dir.join("10-base.toml"),
            "[listen]\nport = 1\nhost = \"::\"\n[[firewall.inbound]]\nproto = \"icmp\"\nhost = \"any\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("20-override.toml"),
            "[listen]\nport = 2\n[[firewall.inbound]]\nproto = \"tcp\"\nport = 22\nhost = \"any\"\n",
        )
        .unwrap();
        fs::write(dir.join("sub/30-ignored.toml"), "[listen]\nport = 3\n").unwrap();
        fs::write(dir.join("ignored.yml"), "listen: {port: 3}\n").unwrap();

        let c = load(&dir).unwrap();
        assert_eq!(c.listen.port, 2);
        assert!(c.listen.host.is_ipv6());
        assert_eq!(c.firewall.inbound.len(), 2);
        assert_eq!(
            c.firewall.inbound[1].port,
            Some(config::PortRange::single(22))
        );

        fs::write(dir.join("15-bad.toml"), "[listen\n").unwrap();
        let e = load(&dir).unwrap_err().to_string();
        assert!(e.contains("15-bad.toml"), "{e}");
        fs::write(dir.join("15-bad.toml"), "[tun]\nmtu = \"x\"\n").unwrap();
        let e = load(&dir).unwrap_err().to_string();
        assert!(e.contains("tun.mtu"), "{e}");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pki_material_inline_and_files() {
        let dir = tmpdir("pki");
        fs::write(dir.join("ca.crt"), "CA").unwrap();
        let mut c = PkiConfig {
            cert: "-----BEGIN CERT-----".into(),
            key: format!("{}/missing.key", dir.display()),
            ca: format!("{}/ca.crt", dir.display()),
            ..Default::default()
        };
        let err = load_pki_material(&c).unwrap_err();
        assert!(err.to_string().contains("pki.key"), "{err}");
        fs::write(dir.join("missing.key"), "KEY").unwrap();
        let m = load_pki_material(&c).unwrap();
        assert_eq!(
            (&m.cert_pem[..], &m.key_pem[..], &m.ca_pem[..]),
            (&b"-----BEGIN CERT-----"[..], &b"KEY"[..], &b"CA"[..])
        );
        c.ca.clear();
        assert!(load_pki_material(&c).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn psk_key_files() {
        let dir = tmpdir("psk");
        fs::write(dir.join("ca.crt"), "CA").unwrap();
        fs::write(dir.join("k1"), "key one\n").unwrap();
        let cfg = Config {
            pki: PkiConfig {
                cert: "-----BEGIN CERT-----".into(),
                key: "-----BEGIN KEY-----".into(),
                ca: format!("{}/ca.crt", dir.display()),
                ..Default::default()
            },
            psk: config::PskConfig {
                keys: Vec::new(),
                key_files: vec![
                    format!("{}/k1", dir.display()),
                    format!("{}/k2", dir.display()),
                ],
            },
            ..Default::default()
        };
        let err = load_material(&cfg).unwrap_err().to_string();
        assert!(err.contains("psk.key_files") && err.contains("k2"), "{err}");
        fs::write(dir.join("k2"), "key two").unwrap();
        let m = load_material(&cfg).unwrap();
        assert_eq!(m.psk_files, [&b"key one\n"[..], &b"key two"[..]]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
