//! JSON / NDJSON log parser.
//!
//! Parses a JSON object and extracts well-known security fields
//! by key name.

use serde_json::Value;

use crate::error::{Error, ParseDetail};

/// A parsed JSON log record.
///
/// Stores the raw [`serde_json::Value`] plus extracted fields
/// for common security event keys.
#[derive(Debug, Clone)]
pub struct JsonRecord {
    timestamp: Option<String>,
    event_name: Option<String>,
    severity: Option<String>,
    source_ip: Option<String>,
    destination_ip: Option<String>,
    source_port: Option<u16>,
    destination_port: Option<u16>,
    action: Option<String>,
    username: Option<String>,
    hostname: Option<String>,
    process_name: Option<String>,
    process_id: Option<u32>,
    message: Option<String>,
}

impl JsonRecord {
    /// The timestamp string, if present.
    #[must_use]
    pub fn timestamp(&self) -> Option<&str> {
        self.timestamp.as_deref()
    }

    /// The event name, if present.
    #[must_use]
    pub fn event_name(&self) -> Option<&str> {
        self.event_name.as_deref()
    }

    /// The severity string, if present.
    #[must_use]
    pub fn severity(&self) -> Option<&str> {
        self.severity.as_deref()
    }

    /// The source IP, if present.
    #[must_use]
    pub fn source_ip(&self) -> Option<&str> {
        self.source_ip.as_deref()
    }

    /// The destination IP, if present.
    #[must_use]
    pub fn destination_ip(&self) -> Option<&str> {
        self.destination_ip.as_deref()
    }

    /// The source port, if present.
    #[must_use]
    pub fn source_port(&self) -> Option<u16> {
        self.source_port
    }

    /// The destination port, if present.
    #[must_use]
    pub fn destination_port(&self) -> Option<u16> {
        self.destination_port
    }

    /// The action, if present.
    #[must_use]
    pub fn action(&self) -> Option<&str> {
        self.action.as_deref()
    }

    /// The username, if present.
    #[must_use]
    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    /// The hostname, if present.
    #[must_use]
    pub fn hostname(&self) -> Option<&str> {
        self.hostname.as_deref()
    }

    /// The process name, if present.
    #[must_use]
    pub fn process_name(&self) -> Option<&str> {
        self.process_name.as_deref()
    }

    /// The process ID, if present.
    #[must_use]
    pub fn process_id(&self) -> Option<u32> {
        self.process_id
    }

    /// The message, if present.
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }
}

/// Parse a single JSON log line.
///
/// # Errors
///
/// Returns [`Error::JsonParse`] if the line is not a valid JSON object.
pub fn parse_json(line: &str) -> Result<JsonRecord, Error> {
    let value: Value = serde_json::from_str(line)?;

    match value {
        Value::Object(ref map) => Ok(JsonRecord {
            timestamp: extract_string_field(map, &["timestamp", "time", "@timestamp", "ts", "datetime"]),
            event_name: extract_string_field(map, &["event", "event_name", "event_type", "name", "type"]),
            severity: extract_string_field(map, &["severity", "level", "priority", "sev"]),
            source_ip: extract_string_field(map, &["src", "source_ip", "src_ip", "srcip", "source"]),
            destination_ip: extract_string_field(map, &["dst", "destination_ip", "dst_ip", "dstip", "dest"]),
            source_port: extract_u16_field(map, &["src_port", "source_port", "srcport", "spt"]),
            destination_port: extract_u16_field(map, &["dst_port", "destination_port", "dstport", "dpt"]),
            action: extract_string_field(map, &["action", "act", "outcome"]),
            username: extract_string_field(map, &["user", "username", "user_name", "suser", "duser"]),
            hostname: extract_string_field(map, &["hostname", "host", "device_host"]),
            process_name: extract_string_field(map, &["process", "process_name", "app", "application"]),
            process_id: extract_u32_field(map, &["pid", "process_id"]),
            message: extract_string_field(map, &["message", "msg", "description"]),
        }),
        _ => Err(Error::JsonParse(ParseDetail::new("expected a JSON object"))),
    }
}

fn extract_string_field(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| map.get(*key))
        .and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
}

fn extract_u16_field(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<u16> {
    keys.iter()
        .find_map(|key| map.get(*key))
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
}

fn extract_u32_field(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<u32> {
    keys.iter()
        .find_map(|key| map.get(*key))
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_json() {
        let line = r#"{"timestamp":"2024-01-15T12:00:00Z","event":"login","src":"10.0.0.1","dst":"192.168.1.1","severity":"high","user":"admin"}"#;
        let result = parse_json(line);
        assert!(result.is_ok());
        let record = result.unwrap_or_else(|_| std::process::exit(1));
        assert_eq!(record.source_ip(), Some("10.0.0.1"));
        assert_eq!(record.username(), Some("admin"));
        assert_eq!(record.severity(), Some("high"));
    }

    #[test]
    fn parses_alternative_field_names() {
        let line = r#"{"@timestamp":"2024-01-15","source_ip":"1.2.3.4","level":"critical","msg":"alert"}"#;
        let result = parse_json(line);
        assert!(result.is_ok());
        let record = result.unwrap_or_else(|_| std::process::exit(1));
        assert_eq!(record.source_ip(), Some("1.2.3.4"));
        assert_eq!(record.severity(), Some("critical"));
        assert_eq!(record.message(), Some("alert"));
    }

    #[test]
    fn rejects_non_object() {
        let result = parse_json("[1, 2, 3]");
        assert!(result.is_err());
    }

    #[test]
    fn handles_missing_fields() {
        let line = r#"{"event":"minimal"}"#;
        let result = parse_json(line);
        assert!(result.is_ok());
        let record = result.unwrap_or_else(|_| std::process::exit(1));
        assert!(record.source_ip().is_none());
        assert!(record.username().is_none());
    }
}
