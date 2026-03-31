//! Single project-wide error type.
//!
//! Every fallible operation in morpheus-rs returns `Result<T, Error>`.
//! Each variant wraps a domain-specific context so that callers can
//! match on the error kind without losing diagnostic detail.

use std::fmt;

/// Contextual detail for a parse failure.
#[derive(Debug, Clone)]
pub struct ParseDetail(String);

impl ParseDetail {
    /// Create a new parse detail.
    #[must_use]
    pub fn new(detail: impl Into<String>) -> Self {
        Self(detail.into())
    }

    /// The detail message.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A field name that was missing or invalid.
#[derive(Debug, Clone)]
pub struct FieldName(String);

impl FieldName {
    /// Create a new field name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// The field name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The single error type for the entire morpheus-rs crate.
///
/// Each variant corresponds to a domain boundary or failure mode.
#[derive(Debug)]
pub enum Error {
    /// The input does not match any recognized log format.
    UnrecognizedFormat(ParseDetail),

    /// A CEF record could not be parsed.
    CefParse(ParseDetail),

    /// A LEEF record could not be parsed.
    LeefParse(ParseDetail),

    /// A syslog record could not be parsed (RFC 5424).
    SyslogParse(ParseDetail),

    /// A JSON record could not be parsed.
    JsonParse(ParseDetail),

    /// JSON deserialization error from `serde_json`.
    JsonDeserialize(serde_json::Error),

    /// A timestamp string could not be parsed to [`EpochSeconds`](crate::event::timestamp::EpochSeconds).
    TimestampParse(ParseDetail),

    /// A required field was missing during normalization.
    MissingField(FieldName),

    /// The builder was invoked without all required fields.
    BuilderIncomplete(FieldName),

    /// I/O error during file or stream reading.
    Io(std::io::Error),

    /// A correlation window was configured with invalid parameters.
    InvalidWindow(ParseDetail),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnrecognizedFormat(d) => write!(f, "unrecognized log format: {}", d.as_str()),
            Self::CefParse(d) => write!(f, "CEF parse error: {}", d.as_str()),
            Self::LeefParse(d) => write!(f, "LEEF parse error: {}", d.as_str()),
            Self::SyslogParse(d) => write!(f, "syslog parse error: {}", d.as_str()),
            Self::JsonParse(d) => write!(f, "JSON parse error: {}", d.as_str()),
            Self::JsonDeserialize(e) => write!(f, "JSON deserialization error: {e}"),
            Self::TimestampParse(d) => write!(f, "timestamp parse error: {}", d.as_str()),
            Self::MissingField(n) => write!(f, "missing required field: {}", n.as_str()),
            Self::BuilderIncomplete(n) => write!(f, "builder incomplete, missing: {}", n.as_str()),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidWindow(d) => write!(f, "invalid correlation window: {}", d.as_str()),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::JsonDeserialize(e) => Some(e),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::JsonDeserialize(e)
    }
}
