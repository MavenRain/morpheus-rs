//! Log format auto-detection.
//!
//! Examines the prefix of a log line to determine which parser
//! should handle it.

/// The detected log format of a raw line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogFormat {
    /// Common Event Format.
    Cef,
    /// Log Event Extended Format.
    Leef,
    /// RFC 5424 syslog.
    Syslog,
    /// JSON object.
    Json,
    /// Could not determine the format.
    Unknown,
}

/// Detect the log format from the first bytes of a line.
///
/// Uses prefix-matching:
/// - `"CEF:"` indicates CEF
/// - `"LEEF:"` indicates LEEF
/// - `'<'` followed by digits and `'>'` indicates syslog
/// - `'{'` indicates JSON
#[must_use]
pub fn detect_format(line: &str) -> LogFormat {
    let trimmed = line.trim();
    match () {
        () if trimmed.starts_with("CEF:") => LogFormat::Cef,
        () if trimmed.starts_with("LEEF:") => LogFormat::Leef,
        () if is_syslog_prefix(trimmed) => LogFormat::Syslog,
        () if trimmed.starts_with('{') => LogFormat::Json,
        () => LogFormat::Unknown,
    }
}

fn is_syslog_prefix(s: &str) -> bool {
    s.starts_with('<')
        && s.get(1..6)
            .is_some_and(|window| window.contains('>'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cef() {
        assert_eq!(detect_format("CEF:0|Vendor|Product|1.0|100|Name|5|key=val"), LogFormat::Cef);
    }

    #[test]
    fn detects_leef() {
        assert_eq!(detect_format("LEEF:2.0|Vendor|Product|1.0|EventID|src=1.2.3.4"), LogFormat::Leef);
    }

    #[test]
    fn detects_syslog() {
        assert_eq!(detect_format("<34>1 2024-01-15T12:00:00Z host app 1234 - - msg"), LogFormat::Syslog);
    }

    #[test]
    fn detects_json() {
        assert_eq!(detect_format(r#"{"event": "login", "src": "10.0.0.1"}"#), LogFormat::Json);
    }

    #[test]
    fn returns_unknown_for_garbage() {
        assert_eq!(detect_format("random garbage line"), LogFormat::Unknown);
    }
}
