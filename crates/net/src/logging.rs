//! Logging setup for `[logging]`: text or JSON on stdout, or a custom sink
//! (such as Android logcat), with reloadable log levels.

use std::io;

use clawbula_core::config::{LogFormat, LogLevel, LoggingConfig};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::FmtSpan;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::reload;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Debug, thiserror::Error)]
#[error("a logger is already installed: {0}")]
pub struct AlreadyInstalled(#[from] tracing_subscriber::util::TryInitError);

fn filter(level: LogLevel) -> EnvFilter {
    EnvFilter::new(level.as_str())
}

/// UTC timestamps with millisecond precision: `2026-09-29T12:03:09.478Z`.
#[derive(Clone, Copy)]
struct Millis;

impl tracing_subscriber::fmt::time::FormatTime for Millis {
    fn format_time(&self, w: &mut tracing_subscriber::fmt::format::Writer<'_>) -> std::fmt::Result {
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let (days, secs) = ((d.as_secs() / 86400) as i64, d.as_secs() % 86400);
        let (y, m, day) = civil_from_days(days);
        write!(
            w,
            "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
            secs / 3600,
            secs % 3600 / 60,
            secs % 60,
            d.subsec_millis()
        )
    }
}

/// Converts days since 1970-01-01 to `(year, month, day)` (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Handle for changing the log level on a config reload.
pub struct Logging {
    handle: reload::Handle<EnvFilter, tracing_subscriber::Registry>,
}

impl Logging {
    /// Installs the global subscriber writing to stdout.
    ///
    /// ANSI colors are enabled only when stdout is a terminal and `NO_COLOR` is
    /// unset or empty. The format is fixed at startup; the level can be updated
    /// via [`Logging::reload`].
    pub fn init(cfg: &LoggingConfig) -> Result<Logging, AlreadyInstalled> {
        use std::io::IsTerminal;
        let ansi =
            io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
        Logging::install(cfg, io::stdout, ansi, false)
    }

    /// Installs the global subscriber with a custom sink that adds its own
    /// timestamps and levels (such as Android logcat via
    /// `MakeWriter::make_writer_for`). Disables ANSI colors, timestamps, and
    /// levels in text format.
    pub fn init_with<W>(cfg: &LoggingConfig, writer: W) -> Result<Logging, AlreadyInstalled>
    where
        W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Clone + Send + Sync + 'static,
    {
        Logging::install(cfg, writer, false, true)
    }

    fn install<W>(
        cfg: &LoggingConfig,
        writer: W,
        ansi: bool,
        plain: bool,
    ) -> Result<Logging, AlreadyInstalled>
    where
        W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Clone + Send + Sync + 'static,
    {
        let (filter, handle) = reload::Layer::new(filter(cfg.level));
        let registry = tracing_subscriber::registry().with(filter);
        let no_time = cfg.disable_timestamp;
        match cfg.format {
            LogFormat::Text => {
                let layer = tracing_subscriber::fmt::layer()
                    .with_target(false)
                    .with_ansi(ansi)
                    .with_timer(Millis)
                    .with_span_events(FmtSpan::NONE)
                    .with_writer(writer.clone());
                let layer = match plain {
                    true => layer.with_ansi(false).with_level(false),
                    false => layer,
                };
                if no_time || plain {
                    registry.with(layer.without_time()).try_init()?;
                } else {
                    registry.with(layer).try_init()?;
                }
            }
            LogFormat::Json => {
                let layer = tracing_subscriber::fmt::layer()
                    .json()
                    .flatten_event(true)
                    .with_target(false)
                    .with_ansi(false)
                    .with_timer(Millis)
                    .with_writer(writer.clone());
                if no_time {
                    registry.with(layer.without_time()).try_init()?;
                } else {
                    registry.with(layer).try_init()?;
                }
            }
        }
        Ok(Logging { handle })
    }

    pub fn reload(&self, cfg: &LoggingConfig) {
        let _ = self.handle.modify(|f| *f = filter(cfg.level));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(civil_from_days(20_725), (2026, 9, 29));
    }
}
