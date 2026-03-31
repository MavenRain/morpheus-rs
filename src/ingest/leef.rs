//! LEEF (Log Event Extended Format) parser.
//!
//! LEEF 1.0: `LEEF:1.0|Vendor|Product|Version|EventID|key=value` (tab-delimited attrs)
//! LEEF 2.0: `LEEF:2.0|Vendor|Product|Version|EventID|delimiter|key=value` (custom delimiter)

use crate::error::{Error, ParseDetail};

/// A LEEF version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeefVersion(String);

impl LeefVersion {
    /// The version string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is LEEF 2.0 (which supports a custom delimiter).
    #[must_use]
    pub fn is_v2(&self) -> bool {
        self.0.starts_with('2')
    }
}

/// A key in the LEEF attribute block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeefKey(String);

impl LeefKey {
    /// The key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A value in the LEEF attribute block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeefValue(String);

impl LeefValue {
    /// The value string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A parsed LEEF record.
#[derive(Debug, Clone)]
pub struct LeefRecord {
    version: LeefVersion,
    vendor: String,
    product: String,
    product_version: String,
    event_id: String,
    attributes: Vec<(LeefKey, LeefValue)>,
}

impl LeefRecord {
    /// The LEEF version.
    #[must_use]
    pub fn version(&self) -> &LeefVersion {
        &self.version
    }

    /// The vendor.
    #[must_use]
    pub fn vendor(&self) -> &str {
        &self.vendor
    }

    /// The product.
    #[must_use]
    pub fn product(&self) -> &str {
        &self.product
    }

    /// The product version.
    #[must_use]
    pub fn product_version(&self) -> &str {
        &self.product_version
    }

    /// The event ID.
    #[must_use]
    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    /// The attribute key-value pairs.
    #[must_use]
    pub fn attributes(&self) -> &[(LeefKey, LeefValue)] {
        &self.attributes
    }

    /// Look up an attribute value by key.
    #[must_use]
    pub fn attribute_value(&self, key: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k.as_str() == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Parse a single LEEF log line.
///
/// # Errors
///
/// Returns [`Error::LeefParse`] if the line is not valid LEEF.
pub fn parse_leef(line: &str) -> Result<LeefRecord, Error> {
    let body = line
        .strip_prefix("LEEF:")
        .ok_or_else(|| Error::LeefParse(ParseDetail::new("missing LEEF: prefix")))?;

    let header_parts: Vec<&str> = body.splitn(7, '|').collect();
    match header_parts.len() {
        n if n < 5 => Err(Error::LeefParse(ParseDetail::new(
            format!("expected at least 5 pipe-delimited header fields, got {n}"),
        ))),
        _ => {
            let version = LeefVersion(header_parts[0].to_owned());

            let (delimiter, attrs_str) = if version.is_v2() {
                let delim = header_parts.get(5).copied().unwrap_or("\t");
                let attrs = header_parts.get(6).copied().unwrap_or("");
                (delim, attrs)
            } else {
                let attrs = header_parts.get(5).copied().unwrap_or("");
                ("\t", attrs)
            };

            let attributes = parse_leef_attributes(attrs_str, delimiter);

            Ok(LeefRecord {
                version,
                vendor: header_parts[1].to_owned(),
                product: header_parts[2].to_owned(),
                product_version: header_parts[3].to_owned(),
                event_id: header_parts[4].to_owned(),
                attributes,
            })
        }
    }
}

fn parse_leef_attributes(s: &str, delimiter: &str) -> Vec<(LeefKey, LeefValue)> {
    s.split(delimiter)
        .filter(|part| !part.is_empty())
        .filter_map(|pair| {
            pair.find('=').map(|eq_pos| {
                let key = LeefKey(pair[..eq_pos].to_owned());
                let value = LeefValue(pair[eq_pos + 1..].to_owned());
                (key, value)
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_leef_1_0() {
        let line = "LEEF:1.0|Vendor|Product|1.0|EventID|src=10.0.0.1\tdst=192.168.1.1";
        let result = parse_leef(line);
        assert!(result.is_ok());
        let record = result.unwrap_or_else(|_| std::process::exit(1));
        assert_eq!(record.vendor(), "Vendor");
        assert_eq!(record.attribute_value("src"), Some("10.0.0.1"));
        assert_eq!(record.attribute_value("dst"), Some("192.168.1.1"));
    }

    #[test]
    fn parses_leef_2_0_with_custom_delimiter() {
        let line = "LEEF:2.0|Vendor|Product|1.0|EventID|^|src=10.0.0.1^dst=192.168.1.1^action=blocked";
        let result = parse_leef(line);
        assert!(result.is_ok());
        let record = result.unwrap_or_else(|_| std::process::exit(1));
        assert!(record.version().is_v2());
        assert_eq!(record.attribute_value("src"), Some("10.0.0.1"));
        assert_eq!(record.attribute_value("action"), Some("blocked"));
    }

    #[test]
    fn rejects_missing_prefix() {
        let result = parse_leef("not LEEF");
        assert!(result.is_err());
    }

    #[test]
    fn handles_empty_attributes() {
        let line = "LEEF:1.0|V|P|1.0|E|";
        let result = parse_leef(line);
        assert!(result.is_ok());
        let record = result.unwrap_or_else(|_| std::process::exit(1));
        assert!(record.attributes().is_empty());
    }
}
