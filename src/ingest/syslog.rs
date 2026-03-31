//! Syslog (RFC 5424) parser.
//!
//! Format: `<PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [STRUCTURED-DATA] MSG`

use crate::error::{Error, ParseDetail};

/// The syslog facility (0-23).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facility(u8);

impl Facility {
    /// The facility number.
    #[must_use]
    pub fn value(self) -> u8 {
        self.0
    }
}

/// The syslog severity (0-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyslogSeverity(u8);

impl SyslogSeverity {
    /// The severity number (0 = emergency, 7 = debug).
    #[must_use]
    pub fn value(self) -> u8 {
        self.0
    }
}

/// A parsed syslog record.
#[derive(Debug, Clone)]
pub struct SyslogRecord {
    facility: Facility,
    severity: SyslogSeverity,
    version: Option<u8>,
    timestamp: Option<String>,
    hostname: Option<String>,
    app_name: Option<String>,
    proc_id: Option<String>,
    msg_id: Option<String>,
    message: String,
}

impl SyslogRecord {
    /// The syslog facility.
    #[must_use]
    pub fn facility(&self) -> Facility {
        self.facility
    }

    /// The syslog severity.
    #[must_use]
    pub fn severity(&self) -> SyslogSeverity {
        self.severity
    }

    /// The syslog version, if present.
    #[must_use]
    pub fn version(&self) -> Option<u8> {
        self.version
    }

    /// The timestamp string, if present.
    #[must_use]
    pub fn timestamp_str(&self) -> Option<&str> {
        self.timestamp.as_deref()
    }

    /// The hostname, if present.
    #[must_use]
    pub fn hostname(&self) -> Option<&str> {
        self.hostname.as_deref()
    }

    /// The application name, if present.
    #[must_use]
    pub fn app_name(&self) -> Option<&str> {
        self.app_name.as_deref()
    }

    /// The process ID string, if present.
    #[must_use]
    pub fn proc_id(&self) -> Option<&str> {
        self.proc_id.as_deref()
    }

    /// The message ID, if present.
    #[must_use]
    pub fn msg_id(&self) -> Option<&str> {
        self.msg_id.as_deref()
    }

    /// The message body.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Parse a single RFC 5424 syslog line.
///
/// # Errors
///
/// Returns [`Error::SyslogParse`] if the line is not valid syslog.
pub fn parse_syslog(line: &str) -> Result<SyslogRecord, Error> {
    let (pri, rest) = extract_pri(line)?;
    let facility = Facility(pri / 8);
    let severity = SyslogSeverity(pri % 8);

    let fields: Vec<&str> = rest.splitn(7, ' ').collect();

    match fields.len() {
        0 => Ok(SyslogRecord {
            facility,
            severity,
            version: None,
            timestamp: None,
            hostname: None,
            app_name: None,
            proc_id: None,
            msg_id: None,
            message: String::new(),
        }),
        1 => Ok(SyslogRecord {
            facility,
            severity,
            version: parse_version(fields[0]),
            timestamp: None,
            hostname: None,
            app_name: None,
            proc_id: None,
            msg_id: None,
            message: fields[0].to_owned(),
        }),
        _ => {
            let version = parse_version(fields[0]);
            let (offset, timestamp) = match version {
                Some(_) => (1, non_nil(fields.get(1).copied())),
                None => (0, non_nil(Some(fields[0]))),
            };
            let hostname = non_nil(fields.get(offset + 1).copied());
            let app_name = non_nil(fields.get(offset + 2).copied());
            let proc_id = non_nil(fields.get(offset + 3).copied());
            let msg_id = non_nil(fields.get(offset + 4).copied());
            let message = fields
                .get(offset + 5)
                .copied()
                .unwrap_or("")
                .trim_start_matches("- ")
                .to_owned();

            Ok(SyslogRecord {
                facility,
                severity,
                version,
                timestamp: timestamp.map(String::from),
                hostname: hostname.map(String::from),
                app_name: app_name.map(String::from),
                proc_id: proc_id.map(String::from),
                msg_id: msg_id.map(String::from),
                message,
            })
        }
    }
}

fn extract_pri(line: &str) -> Result<(u8, &str), Error> {
    let line = line.trim();
    line.strip_prefix('<')
        .and_then(|rest| {
            rest.find('>').map(|pos| (&rest[..pos], &rest[pos + 1..]))
        })
        .and_then(|(pri_str, rest)| {
            pri_str.parse::<u8>().ok().map(|pri| (pri, rest))
        })
        .ok_or_else(|| Error::SyslogParse(ParseDetail::new("missing or invalid PRI field")))
}

fn parse_version(s: &str) -> Option<u8> {
    match s.len() {
        1 => s.parse::<u8>().ok(),
        _ => None,
    }
}

fn non_nil(s: Option<&str>) -> Option<&str> {
    s.filter(|v| *v != "-" && !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc5424_full() {
        let line = "<34>1 2024-01-15T12:00:00Z firewall sshd 1234 - - Failed password for root from 10.0.0.5";
        let result = parse_syslog(line);
        assert!(result.is_ok());
        let record = result.unwrap_or_else(|_| std::process::exit(1));
        assert_eq!(record.facility().value(), 4);
        assert_eq!(record.severity().value(), 2);
        assert_eq!(record.version(), Some(1));
        assert_eq!(record.hostname(), Some("firewall"));
        assert_eq!(record.app_name(), Some("sshd"));
        assert!(record.message().contains("Failed password"));
    }

    #[test]
    fn parses_minimal_syslog() {
        let line = "<13>message only";
        let result = parse_syslog(line);
        assert!(result.is_ok());
        let record = result.unwrap_or_else(|_| std::process::exit(1));
        assert_eq!(record.facility().value(), 1);
        assert_eq!(record.severity().value(), 5);
    }

    #[test]
    fn rejects_missing_pri() {
        let result = parse_syslog("no angle brackets here");
        assert!(result.is_err());
    }
}
