//! DNS name rules: which certificate names are resolvable and how the zone
//! suffix is normalized.

pub const MAX_NAME_TEXT: usize = 253;

/// Whether `l` (already lowercase) is a label we serve: 1 to 63 bytes of
/// `a-z`, `0-9`, `-` and `_`, not starting or ending with `-`.
pub fn valid_label(l: &[u8]) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && l.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        && l[0] != b'-'
        && l[l.len() - 1] != b'-'
}

/// Splits a dotted name into lowercase labels, accepting one trailing dot.
/// The empty name gives no labels.
pub fn split_name(s: &str) -> Option<Vec<String>> {
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.is_empty() {
        return Some(Vec::new());
    }
    if s.len() > MAX_NAME_TEXT {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let labels: Vec<String> = lower.split('.').map(str::to_string).collect();
    labels
        .iter()
        .all(|l| valid_label(l.as_bytes()))
        .then_some(labels)
}

/// Parses `dns.suffix` into lowercase labels; empty means no suffix.
pub fn parse_zone(s: &str) -> Result<Vec<String>, String> {
    let t = s.trim();
    let t = t.strip_prefix('.').unwrap_or(t);
    let labels = split_name(t).ok_or_else(|| {
        format!(
            "{s:?} is not a valid DNS name (labels of a-z, 0-9, '-' and '_', at most 63 bytes each)"
        )
    })?;
    if labels.last().is_some_and(|l| l == "arpa") {
        return Err(format!("{s:?} is inside the reverse DNS tree (arpa)"));
    }
    Ok(labels)
}

/// A certificate name as a lowercase host name (`Laptop.Roam.` ->
/// `laptop.roam`), or `None` if it is not a valid DNS name.
pub fn host_name(cert_name: &str) -> Option<String> {
    match split_name(cert_name) {
        Some(l) if !l.is_empty() => Some(l.join(".")),
        _ => None,
    }
}

/// Yields `host` and every parent suffix label-by-label (`a.b.c`, `b.c`, `c`).
/// A certificate name covers all subdomains beneath it so one host can serve
/// multiple named services (e.g., behind a reverse proxy).
pub fn covering(host: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(host), |n| n.split_once('.').map(|(_, p)| p))
}

/// Whether the host name `name` covers the host name `host` (`covering`).
pub fn covers(name: &str, host: &str) -> bool {
    covering(host).any(|n| n == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_is_label_wise() {
        assert_eq!(covering("a.b.c").collect::<Vec<_>>(), ["a.b.c", "b.c", "c"]);
        assert!(covers("vm1", "vm1"));
        assert!(covers("vm1", "docker.vm1"));
        assert!(covers("vm1", "immich.docker.vm1"));
        assert!(covers("docker.vm1", "immich.docker.vm1"));
        assert!(!covers("m1", "docker.vm1"));
        assert!(!covers("docker.vm1", "vm1"));
        assert!(!covers("docker", "docker.vm1"));
    }

    #[test]
    fn labels() {
        assert!(valid_label(b"laptop"));
        assert!(valid_label(b"a-b_c9"));
        assert!(valid_label(b"_srv"));
        assert!(!valid_label(b""));
        assert!(!valid_label(b"-a"));
        assert!(!valid_label(b"a-"));
        assert!(!valid_label(b"A"));
        assert!(!valid_label(b"a b"));
        assert!(!valid_label(b"a.b"));
        assert!(!valid_label(&[b'a'; 64]));
        assert!(valid_label(&[b'a'; 63]));
    }

    #[test]
    fn hosts_and_zones() {
        assert_eq!(host_name("Laptop.Roam").as_deref(), Some("laptop.roam"));
        assert_eq!(host_name("laptop.roam.").as_deref(), Some("laptop.roam"));
        assert_eq!(host_name("lighthouse").as_deref(), Some("lighthouse"));
        for bad in ["", ".", "a..b", ".a", "a b", "héllo", "a.-b", "a/b", "*.x"] {
            assert_eq!(host_name(bad), None, "{bad:?}");
        }
        let long = vec!["a".repeat(63); 4].join(".");
        assert_eq!(long.len(), 255);
        assert_eq!(host_name(&long), None);

        assert_eq!(parse_zone("").unwrap(), Vec::<String>::new());
        assert_eq!(parse_zone(".").unwrap(), Vec::<String>::new());
        assert_eq!(
            parse_zone(" MyNet.Internal. ").unwrap(),
            vec!["mynet", "internal"]
        );
        assert_eq!(
            parse_zone(".mynet.internal").unwrap(),
            vec!["mynet", "internal"]
        );
        assert!(parse_zone("my net").is_err());
        assert!(parse_zone("a..b").is_err());
        assert!(parse_zone("in-addr.arpa").is_err());
    }
}
