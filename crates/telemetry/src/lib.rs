//! Minimal tracing initialisation for DeskOmega binaries.
//!
//! Logs are plain text to stderr. No binary packers, no obfuscation.

use tracing_subscriber::EnvFilter;

pub mod audit;

/// Default filter used when `RUST_LOG` is unset.
pub const DEFAULT_FILTER: &str = "info";

/// Install the global tracing subscriber. Returns `false` if a subscriber was
/// already installed (calling twice is harmless).
pub fn init_tracing(default_filter: &str) -> bool {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(normalize_filter(default_filter)));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init()
        .is_ok()
}

/// Fall back to [`DEFAULT_FILTER`] when the supplied filter is empty.
pub fn normalize_filter(filter: &str) -> &str {
    let trimmed = filter.trim();
    if trimmed.is_empty() {
        DEFAULT_FILTER
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_filter_falls_back_to_info() {
        assert_eq!(normalize_filter(""), "info");
        assert_eq!(normalize_filter("   "), "info");
        assert_eq!(normalize_filter("debug"), "debug");
    }

    #[test]
    fn filter_strings_parse() {
        assert!(EnvFilter::try_new(DEFAULT_FILTER).is_ok());
        assert!(EnvFilter::try_new("deskomega=debug,info").is_ok());
    }
}
