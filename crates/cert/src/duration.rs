//! Parsing and formatting of certificate validity durations and UTC timestamps.

use std::fmt;
use std::str::FromStr;

/// A positive duration in whole seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Duration(pub u64);

impl FromStr for Duration {
    type Err = String;

    /// Parses one or more `<number><unit>` segments and sums them.
    ///
    /// Supported units: `s`, `m`, `h`, `d`, `w` (7 days), and `y` (365 days).
    fn from_str(s: &str) -> Result<Duration, String> {
        let bad = || format!("invalid duration {s:?} (expected e.g. 1y, 30d, 720h, 1h30m)");
        let mut rest = s.trim();
        if rest.is_empty() {
            return Err(bad());
        }
        let mut total: u64 = 0;
        while !rest.is_empty() {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return Err(bad());
            }
            let n: u64 = rest[..digits].parse().map_err(|_| bad())?;
            rest = &rest[digits..];
            let unit_len = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
            let unit = match &rest[..unit_len] {
                "s" => 1,
                "m" => 60,
                "h" => 3600,
                "d" => 86_400,
                "w" => 7 * 86_400,
                "y" => 365 * 86_400,
                _ => return Err(bad()),
            };
            rest = &rest[unit_len..];
            total = n
                .checked_mul(unit)
                .and_then(|v| total.checked_add(v))
                .ok_or_else(|| format!("duration {s:?} is too large"))?;
        }
        if total == 0 {
            return Err(format!("duration {s:?} must be positive"));
        }
        Ok(Duration(total))
    }
}

impl fmt::Display for Duration {
    /// Formats using the largest units first (e.g. `1y`, `29d23h59m59s`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut v = self.0;
        if v == 0 {
            return f.write_str("0s");
        }
        for (unit, len) in [
            ("y", 365 * 86_400),
            ("d", 86_400),
            ("h", 3600),
            ("m", 60),
            ("s", 1),
        ] {
            if v >= len {
                write!(f, "{}{unit}", v / len)?;
                v %= len;
            }
        }
        Ok(())
    }
}

/// Formats a Unix timestamp (seconds) as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn format_unix(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let rem = t.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<u64, String> {
        s.parse::<Duration>().map(|d| d.0)
    }

    #[test]
    fn parses_units_and_sums() {
        assert_eq!(p("90s"), Ok(90));
        assert_eq!(p("15m"), Ok(900));
        assert_eq!(p("720h"), Ok(720 * 3600));
        assert_eq!(p("30d"), Ok(30 * 86_400));
        assert_eq!(p("2w"), Ok(14 * 86_400));
        assert_eq!(p("1y"), Ok(365 * 86_400));
        assert_eq!(p("1h30m"), Ok(5400));
        assert_eq!(p("1y2d"), Ok(367 * 86_400));
        assert_eq!(p(" 10s "), Ok(10));
    }

    #[test]
    fn rejects_garbage() {
        for s in [
            "",
            "1",
            "h",
            "1x",
            "1.5h",
            "-1h",
            "0s",
            "1h 2m",
            "99999999999999999999s",
        ] {
            assert!(p(s).is_err(), "{s:?}");
        }
        assert!(p("999999999999y").is_err());
    }

    #[test]
    fn display_round_trips() {
        for s in ["1y", "29d23h59m59s", "1h30m", "5s"] {
            assert_eq!(s.parse::<Duration>().unwrap().to_string(), s);
        }
    }

    #[test]
    fn formats_timestamps() {
        assert_eq!(format_unix(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_unix(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(format_unix(1_790_000_000), "2026-09-21 14:13:20 UTC");
    }
}
