//! CEF (Common Event Format) parser.
//!
//! CEF format:
//! `CEF:Version|Device Vendor|Device Product|Device Version|Device Event Class ID|Name|Severity|[Extension]`
//!
//! Extensions are space-delimited `key=value` pairs.

use crate::error::{Error, ParseDetail};

/// A CEF version number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CefVersion(u8);

impl CefVersion {
    /// The version number.
    #[must_use]
    pub fn value(self) -> u8 {
        self.0
    }
}

/// A CEF severity string (numeric 0-10 or word).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CefSeverity(String);

impl CefSeverity {
    /// The severity string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A key in the CEF extension block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionKey(String);

impl ExtensionKey {
    /// The key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A value in the CEF extension block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionValue(String);

impl ExtensionValue {
    /// The value string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A parsed CEF record.
#[derive(Debug, Clone)]
pub struct CefRecord {
    version: CefVersion,
    vendor: String,
    product: String,
    device_version: String,
    event_class_id: String,
    name: String,
    severity: CefSeverity,
    extensions: Vec<(ExtensionKey, ExtensionValue)>,
}

impl CefRecord {
    /// The CEF version.
    #[must_use]
    pub fn version(&self) -> CefVersion {
        self.version
    }

    /// The device vendor.
    #[must_use]
    pub fn vendor(&self) -> &str {
        &self.vendor
    }

    /// The device product.
    #[must_use]
    pub fn product(&self) -> &str {
        &self.product
    }

    /// The device version.
    #[must_use]
    pub fn device_version(&self) -> &str {
        &self.device_version
    }

    /// The event class ID.
    #[must_use]
    pub fn event_class_id(&self) -> &str {
        &self.event_class_id
    }

    /// The event name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The severity.
    #[must_use]
    pub fn severity(&self) -> &CefSeverity {
        &self.severity
    }

    /// The extension key-value pairs.
    #[must_use]
    pub fn extensions(&self) -> &[(ExtensionKey, ExtensionValue)] {
        &self.extensions
    }

    /// Look up an extension value by key.
    #[must_use]
    pub fn extension_value(&self, key: &str) -> Option<&str> {
        self.extensions
            .iter()
            .find(|(k, _)| k.as_str() == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Parse a single CEF log line.
///
/// # Errors
///
/// Returns [`Error::CefParse`] if the line is not valid CEF.
pub fn parse_cef(line: &str) -> Result<CefRecord, Error> {
    let body = line
        .strip_prefix("CEF:")
        .ok_or_else(|| Error::CefParse(ParseDetail::new("missing CEF: prefix")))?;

    let header_parts: Vec<&str> = body.splitn(8, '|').collect();
    match header_parts.len() {
        n if n < 7 => Err(Error::CefParse(ParseDetail::new(
            format!("expected at least 7 pipe-delimited header fields, got {n}"),
        ))),
        _ => {
            let version = header_parts[0]
                .parse::<u8>()
                .map_err(|_| Error::CefParse(ParseDetail::new(
                    format!("invalid CEF version: {}", header_parts[0]),
                )))?;

            let extensions_str = header_parts.get(7).copied().unwrap_or("");
            let extensions = parse_extensions(extensions_str);

            Ok(CefRecord {
                version: CefVersion(version),
                vendor: header_parts[1].to_owned(),
                product: header_parts[2].to_owned(),
                device_version: header_parts[3].to_owned(),
                event_class_id: header_parts[4].to_owned(),
                name: header_parts[5].to_owned(),
                severity: CefSeverity(header_parts[6].to_owned()),
                extensions,
            })
        }
    }
}

fn parse_extensions(s: &str) -> Vec<(ExtensionKey, ExtensionValue)> {
    s.split_whitespace()
        .filter_map(|pair| {
            pair.find('=').map(|eq_pos| {
                let key = ExtensionKey(pair[..eq_pos].to_owned());
                let value = ExtensionValue(pair[eq_pos + 1..].to_owned());
                (key, value)
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_cef_line() {
        let line = "CEF:0|Security|IDS|1.0|100|Intrusion Detected|8|src=10.0.0.1 dst=192.168.1.1 act=blocked";
        let result = parse_cef(line);
        assert!(result.is_ok());
        let record = result.unwrap_or_else(|_| std::process::exit(1));
        assert_eq!(record.version().value(), 0);
        assert_eq!(record.vendor(), "Security");
        assert_eq!(record.product(), "IDS");
        assert_eq!(record.name(), "Intrusion Detected");
        assert_eq!(record.extension_value("src"), Some("10.0.0.1"));
        assert_eq!(record.extension_value("dst"), Some("192.168.1.1"));
        assert_eq!(record.extension_value("act"), Some("blocked"));
    }

    #[test]
    fn rejects_missing_prefix() {
        let result = parse_cef("not a CEF line");
        assert!(result.is_err());
    }

    #[test]
    fn rejects_too_few_fields() {
        let result = parse_cef("CEF:0|Vendor|Product");
        assert!(result.is_err());
    }

    #[test]
    fn handles_empty_extensions() {
        let line = "CEF:0|V|P|1.0|100|Name|5|";
        let result = parse_cef(line);
        assert!(result.is_ok());
        let record = result.unwrap_or_else(|_| std::process::exit(1));
        assert!(record.extensions().is_empty());
    }

    #[test]
    fn handles_no_extension_field() {
        let line = "CEF:0|V|P|1.0|100|Name|5";
        let result = parse_cef(line);
        assert!(result.is_ok());
    }
}
