//! Log ingestion: parsing raw lines into format-specific records.
//!
//! This bounded context handles the first stage of the pipeline:
//! taking a raw log line, detecting its format, and parsing it
//! into a typed intermediate record.

pub mod cef;
pub mod format;
pub mod json;
pub mod leef;
pub mod syslog;

use crate::error::{Error, ParseDetail};

/// A parsed event, discriminated by source format.
///
/// This is the intermediate representation between raw parsing
/// and normalization.
#[derive(Debug, Clone)]
pub enum ParsedEvent {
    /// A parsed CEF record.
    Cef(cef::CefRecord),
    /// A parsed LEEF record.
    Leef(leef::LeefRecord),
    /// A parsed syslog record.
    Syslog(syslog::SyslogRecord),
    /// A parsed JSON record.
    Json(json::JsonRecord),
}

/// Parse a single log line, auto-detecting its format.
///
/// # Errors
///
/// Returns [`Error::UnrecognizedFormat`] if the format cannot be
/// detected, or a format-specific error if parsing fails.
pub fn parse_line(line: &str) -> Result<ParsedEvent, Error> {
    match format::detect_format(line) {
        format::LogFormat::Cef => cef::parse_cef(line).map(ParsedEvent::Cef),
        format::LogFormat::Leef => leef::parse_leef(line).map(ParsedEvent::Leef),
        format::LogFormat::Syslog => syslog::parse_syslog(line).map(ParsedEvent::Syslog),
        format::LogFormat::Json => json::parse_json(line).map(ParsedEvent::Json),
        format::LogFormat::Unknown => Err(Error::UnrecognizedFormat(
            ParseDetail::new(format!(
                "could not detect format for line starting with: {}",
                line.chars().take(30).collect::<String>(),
            )),
        )),
    }
}
