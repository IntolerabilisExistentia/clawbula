//! Input reading and permission-controlled output writing with overwrite protection.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

pub const PRIVATE: u32 = 0o600;
pub const PUBLIC: u32 = 0o644;

/// Reads bytes from `path`, or from stdin when `path` is `-`.
pub fn read_input(what: &str, path: &Path) -> Result<Vec<u8>> {
    if path == Path::new("-") {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .with_context(|| format!("reading {what} from stdin"))?;
        return Ok(buf);
    }
    fs::read(path).with_context(|| format!("reading {what} {}", path.display()))
}

pub struct Output<'a> {
    pub what: &'static str,
    pub path: &'a Path,
    pub data: Vec<u8>,
    pub mode: u32,
}

/// Writes all outputs, applying each output's file mode even when overwriting.
///
/// Fails before writing anything if outputs share a path or, unless `force` is
/// true, if any target path already exists.
pub fn write_outputs(outputs: &[Output<'_>], force: bool) -> Result<()> {
    check_outputs(outputs.iter().map(|o| (o.what, o.path)), force)?;
    for o in outputs {
        write_file(o, force)?;
    }
    Ok(())
}

/// Validates that output paths are unique and, unless `force` is true, do not already exist.
pub fn check_outputs<'a>(
    outputs: impl IntoIterator<Item = (&'static str, &'a Path)>,
    force: bool,
) -> Result<()> {
    let mut seen: Vec<PathBuf> = Vec::new();
    for (what, path) in outputs {
        if seen.iter().any(|p| p == path) {
            bail!(
                "{what} path {} is used for more than one output",
                path.display()
            );
        }
        seen.push(path.to_path_buf());
        if !force && fs::symlink_metadata(path).is_ok() {
            bail!(
                "refusing to overwrite existing {what} {} (use --force)",
                path.display()
            );
        }
    }
    Ok(())
}

fn write_file(o: &Output<'_>, force: bool) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).mode(o.mode);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let ctx = || format!("writing {} {}", o.what, o.path.display());
    let mut f = opts.open(o.path).with_context(ctx)?;
    // `OpenOptions::mode` only applies on creation and is masked by umask,
    // so explicitly enforce the target permissions here.
    f.set_permissions(fs::Permissions::from_mode(o.mode))
        .with_context(ctx)?;
    f.write_all(&o.data).with_context(ctx)?;
    f.sync_all().with_context(ctx)?;
    Ok(())
}
