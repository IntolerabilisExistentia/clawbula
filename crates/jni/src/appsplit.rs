//! Format-preserving TOML reader and editor for `[android]` split-tunneling app lists
//! (`included_apps` and `excluded_apps`).

use toml_edit::{Array, DocumentMut, Item, Table, TableLike, Value};

const INCLUDED: &str = "included_apps";
const EXCLUDED: &str = "excluded_apps";

/// Per-app VPN routing mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitMode {
    /// Route all apps (neither list set).
    All,
    /// Route only apps in `included_apps`.
    Include,
    /// Route all apps except those in `excluded_apps`.
    Exclude,
}

impl SplitMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SplitMode::All => "all",
            SplitMode::Include => "include",
            SplitMode::Exclude => "exclude",
        }
    }

    pub fn parse(s: &str) -> Result<SplitMode, String> {
        match s {
            "all" => Ok(SplitMode::All),
            "include" => Ok(SplitMode::Include),
            "exclude" => Ok(SplitMode::Exclude),
            _ => Err(format!("unknown split mode {s:?}")),
        }
    }
}

fn parse_doc(toml: &str) -> Result<DocumentMut, String> {
    toml.parse::<DocumentMut>()
        .map_err(|e| format!("failed to load config: {}", e.to_string().trim_end()))
}

fn strings(t: &dyn TableLike, key: &str) -> Result<Vec<String>, String> {
    let Some(item) = t.get(key) else {
        return Ok(Vec::new());
    };
    let arr = item
        .as_array()
        .ok_or_else(|| format!("android.{key}: expected an array of package names"))?;
    arr.iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("android.{key}: expected an array of package names"))
        })
        .collect()
}

/// Extracts the split mode and package list from `[android]`; unrelated tables are not validated.
pub fn split_apps(toml: &str) -> Result<(SplitMode, Vec<String>), String> {
    let doc = parse_doc(toml)?;
    let Some(t) = doc.get("android") else {
        return Ok((SplitMode::All, Vec::new()));
    };
    let t = t
        .as_table_like()
        .ok_or_else(|| "android: expected a table".to_string())?;
    let inc = strings(t, INCLUDED)?;
    let exc = strings(t, EXCLUDED)?;
    match (inc.is_empty(), exc.is_empty()) {
        (true, true) => Ok((SplitMode::All, Vec::new())),
        (false, true) => Ok((SplitMode::Include, inc)),
        (true, false) => Ok((SplitMode::Exclude, exc)),
        (false, false) => {
            Err("android: set either included_apps or excluded_apps, not both".into())
        }
    }
}

fn app_array(apps: &[String], multiline: bool) -> Array {
    let mut a: Array = apps.iter().map(String::as_str).collect();
    if multiline {
        for v in a.iter_mut() {
            v.decor_mut().set_prefix("\n    ");
        }
        a.set_trailing_comma(true);
        a.set_trailing("\n");
    }
    a
}

/// Updates `[android]` split-tunneling keys in `toml` while preserving unrelated
/// formatting and comments.
///
/// Deduplicates `apps` in order, writes `included_apps` or `excluded_apps`, and
/// removes the opposite key. [`SplitMode::All`] or an empty list clears both keys
/// and removes `[android]` if it becomes empty. Does not validate the full config.
pub fn with_split_apps(toml: &str, mode: SplitMode, apps: &[String]) -> Result<String, String> {
    let mut doc = parse_doc(toml)?;
    let mut uniq: Vec<String> = Vec::new();
    for a in apps {
        let a = a.trim();
        if !a.is_empty() && !uniq.iter().any(|u| u == a) {
            uniq.push(a.to_string());
        }
    }
    let key = match mode {
        _ if uniq.is_empty() => None,
        SplitMode::All => None,
        SplitMode::Include => Some(INCLUDED),
        SplitMode::Exclude => Some(EXCLUDED),
    };
    if key.is_some() && !doc.contains_key("android") {
        let mut t = Table::new();
        if !doc.to_string().ends_with("\n\n") && !doc.is_empty() {
            t.decor_mut().set_prefix("\n");
        }
        doc.insert("android", Item::Table(t));
    }
    let Some(item) = doc.get_mut("android") else {
        return Ok(doc.to_string());
    };
    let inline = item.is_inline_table();
    let t = item
        .as_table_like_mut()
        .ok_or_else(|| "android: expected a table".to_string())?;
    for k in [INCLUDED, EXCLUDED] {
        if Some(k) != key {
            t.remove(k);
        }
    }
    if let Some(k) = key {
        let arr = Value::Array(app_array(&uniq, !inline));
        match t.get_mut(k) {
            // Preserve existing comments and whitespace around the value.
            Some(Item::Value(v)) => {
                let decor = v.decor().clone();
                *v = arr;
                *v.decor_mut() = decor;
            }
            _ => {
                t.insert(k, Item::Value(arr));
            }
        }
    }
    if t.is_empty() && !inline {
        doc.remove("android");
    }
    let out = doc.to_string();
    // Removing the first table can leave a leading blank line from the following table.
    match toml.starts_with('\n') {
        true => Ok(out),
        false => Ok(out.trim_start_matches('\n').to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clawbula_core::config::Config;

    fn apps(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    const BASE: &str = "# my node\n[listen]\nport = 4242 # fixed\n\n[tun]\nmtu = 1300\n";

    #[test]
    fn add_switch_and_remove() {
        assert_eq!(split_apps(BASE), Ok((SplitMode::All, vec![])));
        let a = apps(&["org.mozilla.firefox", "com.termux", "com.termux"]);
        let inc = with_split_apps(BASE, SplitMode::Include, &a).unwrap();
        assert_eq!(
            inc,
            format!(
                "{BASE}\n[android]\nincluded_apps = [\n    \"org.mozilla.firefox\",\n    \"com.termux\",\n]\n"
            )
        );
        let c = Config::from_toml_str(&inc).unwrap();
        assert_eq!(
            c.android.included_apps,
            ["org.mozilla.firefox", "com.termux"]
        );
        assert_eq!(c.listen.port, 4242);
        assert_eq!(
            split_apps(&inc),
            Ok((
                SplitMode::Include,
                apps(&["org.mozilla.firefox", "com.termux"])
            ))
        );

        let exc = with_split_apps(&inc, SplitMode::Exclude, &apps(&["a.b"])).unwrap();
        assert!(exc.starts_with(BASE), "{exc}");
        assert!(!exc.contains(INCLUDED), "{exc}");
        assert_eq!(split_apps(&exc), Ok((SplitMode::Exclude, apps(&["a.b"]))));
        Config::from_toml_str(&exc).unwrap();

        assert_eq!(with_split_apps(&exc, SplitMode::All, &a).unwrap(), BASE);
        assert_eq!(
            with_split_apps(&exc, SplitMode::Include, &[]).unwrap(),
            BASE
        );
        assert_eq!(with_split_apps(BASE, SplitMode::All, &[]).unwrap(), BASE);
    }

    #[test]
    fn keeps_comments_and_other_keys() {
        let doc = "[android]\n# only the browser\nincluded_apps = [\"x.y\"] # tail\n\n[logging]\nlevel = \"debug\"\n";
        let out = with_split_apps(doc, SplitMode::Include, &apps(&["p.q"])).unwrap();
        assert_eq!(
            out,
            "[android]\n# only the browser\nincluded_apps = [\n    \"p.q\",\n] # tail\n\n[logging]\nlevel = \"debug\"\n"
        );
        let out = with_split_apps(doc, SplitMode::All, &[]).unwrap();
        assert_eq!(out, "[logging]\nlevel = \"debug\"\n");
    }

    #[test]
    fn inline_and_dotted_tables() {
        let doc = "android = { excluded_apps = [\"a.b\"] }\n";
        let out = with_split_apps(doc, SplitMode::Exclude, &apps(&["c.d", "e.f"])).unwrap();
        assert_eq!(out, "android = { excluded_apps = [\"c.d\", \"e.f\"] }\n");
        let out = with_split_apps(doc, SplitMode::All, &[]).unwrap();
        assert_eq!(
            Config::from_toml_str(&out).unwrap().android,
            Default::default()
        );

        let doc = "android.excluded_apps = [\"a.b\"]\n";
        assert_eq!(split_apps(doc), Ok((SplitMode::Exclude, apps(&["a.b"]))));
        let out = with_split_apps(doc, SplitMode::Include, &apps(&["c.d"])).unwrap();
        let c = Config::from_toml_str(&out).unwrap();
        assert_eq!(c.android.included_apps, ["c.d"]);
        assert!(c.android.excluded_apps.is_empty());
    }

    #[test]
    fn errors() {
        assert!(split_apps("[android\n").is_err());
        assert!(with_split_apps("[android\n", SplitMode::All, &[]).is_err());
        assert!(split_apps("android = 1\n").is_err());
        assert!(with_split_apps("android = 1\n", SplitMode::Include, &apps(&["a"])).is_err());
        assert!(split_apps("[android]\nincluded_apps = [1]\n").is_err());
        let both = "[android]\nincluded_apps = [\"a\"]\nexcluded_apps = [\"b\"]\n";
        assert!(split_apps(both).unwrap_err().contains("not both"));
        let fixed = with_split_apps(both, SplitMode::Exclude, &apps(&["b"])).unwrap();
        assert_eq!(split_apps(&fixed), Ok((SplitMode::Exclude, apps(&["b"]))));
        let odd = "[nonsense]\nx = 1\n";
        assert_eq!(split_apps(odd), Ok((SplitMode::All, vec![])));
        assert!(
            with_split_apps(odd, SplitMode::Include, &apps(&["a"]))
                .unwrap()
                .starts_with(odd)
        );
        assert_eq!(SplitMode::parse("exclude"), Ok(SplitMode::Exclude));
        assert!(SplitMode::parse("none").is_err());
    }
}
