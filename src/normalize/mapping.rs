//! Format-specific normalization and MITRE TTP mapping.
//!
//! Each source format gets a dedicated normalizer that maps its
//! intermediate record into a [`NormalizedEvent`].  The MITRE
//! lookup table is a small hardcoded mapping for v0.1.

use crate::error::Error;
use crate::event::artifact::{
    Artifact, EventId, Hostname, IpAddress, Port, ProcessId, ProcessName, Username,
};
use crate::event::mitre::{MitreTtp, SubTechniqueId, TacticId, TechniqueId};
use crate::event::schema::{
    DeviceProduct, DeviceVendor, EventAction, EventClassId, EventName,
    NormalizedEvent, NormalizedEventBuilder, RawLog, Severity, SourceFormat,
};
use crate::event::timestamp::{parse_iso8601, EpochSeconds};
use crate::ingest::ParsedEvent;

/// A counter to generate monotonic event IDs.
///
/// Thread-local to avoid needing synchronization.
static EVENT_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_event_id() -> EventId {
    let n = EVENT_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    EventId::from_counter(n)
}

/// Normalize any parsed event to the common schema.
///
/// # Errors
///
/// Returns an error if required fields are missing or a timestamp
/// cannot be parsed.
pub fn normalize(parsed: ParsedEvent, raw: RawLog) -> Result<NormalizedEvent, Error> {
    match parsed {
        ParsedEvent::Cef(record) => normalize_cef(record, raw),
        ParsedEvent::Leef(record) => normalize_leef(record, raw),
        ParsedEvent::Syslog(record) => normalize_syslog(record, raw),
        ParsedEvent::Json(record) => normalize_json(record, raw),
    }
}

fn normalize_cef(
    record: crate::ingest::cef::CefRecord,
    raw: RawLog,
) -> Result<NormalizedEvent, Error> {
    let timestamp = record
        .extension_value("rt")
        .or_else(|| record.extension_value("end"))
        .or_else(|| record.extension_value("start"))
        .map(parse_iso8601)
        .transpose()?
        .unwrap_or(EpochSeconds::new(0));

    let severity = map_cef_severity(record.severity().as_str());
    let event_name = EventName::new(record.name());
    let class_id = EventClassId::new(record.event_class_id());
    let action = record.extension_value("act").map(map_action);

    let source_ip = record.extension_value("src").map(IpAddress::new);
    let destination_ip = record.extension_value("dst").map(IpAddress::new);
    let source_port = record.extension_value("spt").and_then(parse_port);
    let destination_port = record.extension_value("dpt").and_then(parse_port);
    let username = record
        .extension_value("suser")
        .or_else(|| record.extension_value("duser"))
        .map(Username::new);
    let hostname = record.extension_value("dhost")
        .or_else(|| record.extension_value("shost"))
        .map(Hostname::new);

    let artifacts = collect_artifacts(
        source_ip.as_ref(),
        destination_ip.as_ref(),
        source_port,
        destination_port,
        username.as_ref(),
        hostname.as_ref(),
    );

    let mitre_ttps = map_mitre_ttp(&event_name, Some(&class_id));

    NormalizedEventBuilder::new()
        .id(next_event_id())
        .timestamp(timestamp)
        .source_format(SourceFormat::Cef)
        .vendor(DeviceVendor::new(record.vendor()))
        .product(DeviceProduct::new(record.product()))
        .name(event_name)
        .class_id(class_id)
        .severity(severity)
        .action_opt(action)
        .source_ip_opt(source_ip)
        .destination_ip_opt(destination_ip)
        .source_port_opt(source_port)
        .destination_port_opt(destination_port)
        .username_opt(username)
        .hostname_opt(hostname)
        .artifacts(artifacts)
        .mitre_ttps(mitre_ttps)
        .raw(raw)
        .build()
}

fn normalize_leef(
    record: crate::ingest::leef::LeefRecord,
    raw: RawLog,
) -> Result<NormalizedEvent, Error> {
    let timestamp = record
        .attribute_value("devTime")
        .or_else(|| record.attribute_value("timestamp"))
        .map(parse_iso8601)
        .transpose()?
        .unwrap_or(EpochSeconds::new(0));

    let event_name = EventName::new(record.event_id());
    let severity = record
        .attribute_value("sev")
        .or_else(|| record.attribute_value("severity"))
        .map_or(Severity::Unknown, map_severity_string);

    let action = record.attribute_value("action").map(map_action);
    let source_ip = record.attribute_value("src").map(IpAddress::new);
    let destination_ip = record.attribute_value("dst").map(IpAddress::new);
    let source_port = record.attribute_value("srcPort").and_then(parse_port);
    let destination_port = record.attribute_value("dstPort").and_then(parse_port);
    let username = record.attribute_value("usrName")
        .or_else(|| record.attribute_value("user"))
        .map(Username::new);
    let hostname = record.attribute_value("hostname").map(Hostname::new);

    let artifacts = collect_artifacts(
        source_ip.as_ref(),
        destination_ip.as_ref(),
        source_port,
        destination_port,
        username.as_ref(),
        hostname.as_ref(),
    );

    let mitre_ttps = map_mitre_ttp(&event_name, None);

    NormalizedEventBuilder::new()
        .id(next_event_id())
        .timestamp(timestamp)
        .source_format(SourceFormat::Leef)
        .vendor(DeviceVendor::new(record.vendor()))
        .product(DeviceProduct::new(record.product()))
        .name(event_name)
        .severity(severity)
        .action_opt(action)
        .source_ip_opt(source_ip)
        .destination_ip_opt(destination_ip)
        .source_port_opt(source_port)
        .destination_port_opt(destination_port)
        .username_opt(username)
        .hostname_opt(hostname)
        .artifacts(artifacts)
        .mitre_ttps(mitre_ttps)
        .raw(raw)
        .build()
}

fn normalize_syslog(
    record: crate::ingest::syslog::SyslogRecord,
    raw: RawLog,
) -> Result<NormalizedEvent, Error> {
    let timestamp = record
        .timestamp_str()
        .map(parse_iso8601)
        .transpose()?
        .unwrap_or(EpochSeconds::new(0));

    let event_name = EventName::new(
        record.app_name().unwrap_or("syslog"),
    );

    let severity = map_syslog_severity(record.severity().value());

    let hostname = record.hostname().map(Hostname::new);
    let process_name = record.app_name().map(ProcessName::new);
    let process_id = record
        .proc_id()
        .and_then(|s| s.parse::<u32>().ok())
        .map(ProcessId::new);

    let username = extract_username_from_message(record.message());
    let source_ip = extract_ip_from_message(record.message());

    let action = detect_action_from_message(record.message());

    let artifacts = collect_artifacts(
        source_ip.as_ref(),
        None,
        None,
        None,
        username.as_ref(),
        hostname.as_ref(),
    );

    let mitre_ttps = map_mitre_ttp(&event_name, None);

    let builder = NormalizedEventBuilder::new()
        .id(next_event_id())
        .timestamp(timestamp)
        .source_format(SourceFormat::Syslog)
        .name(event_name)
        .severity(severity)
        .action_opt(action)
        .source_ip_opt(source_ip)
        .username_opt(username)
        .hostname_opt(hostname)
        .process_name_opt(process_name)
        .artifacts(artifacts)
        .mitre_ttps(mitre_ttps)
        .raw(raw);

    let builder = match process_id {
        Some(pid) => builder.process_id(pid),
        None => builder,
    };

    builder.build()
}

fn normalize_json(
    record: crate::ingest::json::JsonRecord,
    raw: RawLog,
) -> Result<NormalizedEvent, Error> {
    let timestamp = record
        .timestamp()
        .map(parse_iso8601)
        .transpose()?
        .unwrap_or(EpochSeconds::new(0));

    let event_name = EventName::new(
        record.event_name().unwrap_or("json_event"),
    );

    let severity = record
        .severity()
        .map_or(Severity::Unknown, map_severity_string);

    let action = record.action().map(map_action);
    let source_ip = record.source_ip().map(IpAddress::new);
    let destination_ip = record.destination_ip().map(IpAddress::new);
    let source_port = record.source_port().map(Port::new);
    let destination_port = record.destination_port().map(Port::new);
    let username = record.username().map(Username::new);
    let hostname = record.hostname().map(Hostname::new);
    let process_name = record.process_name().map(ProcessName::new);

    let process_id = record.process_id().map(ProcessId::new);

    let artifacts = collect_artifacts(
        source_ip.as_ref(),
        destination_ip.as_ref(),
        source_port,
        destination_port,
        username.as_ref(),
        hostname.as_ref(),
    );

    let mitre_ttps = map_mitre_ttp(&event_name, None);

    let builder = NormalizedEventBuilder::new()
        .id(next_event_id())
        .timestamp(timestamp)
        .source_format(SourceFormat::Json)
        .name(event_name)
        .severity(severity)
        .action_opt(action)
        .source_ip_opt(source_ip)
        .destination_ip_opt(destination_ip)
        .source_port_opt(source_port)
        .destination_port_opt(destination_port)
        .username_opt(username)
        .hostname_opt(hostname)
        .process_name_opt(process_name)
        .artifacts(artifacts)
        .mitre_ttps(mitre_ttps)
        .raw(raw);

    let builder = match process_id {
        Some(pid) => builder.process_id(pid),
        None => builder,
    };

    builder.build()
}

// --- Helper functions ---

fn map_cef_severity(s: &str) -> Severity {
    s.parse::<u8>().map_or_else(
        |_| map_severity_string(s),
        |n| match n {
            0..=3 => Severity::Low,
            4..=6 => Severity::Medium,
            7..=8 => Severity::High,
            9..=10 => Severity::Critical,
            _ => Severity::Unknown,
        },
    )
}

fn map_syslog_severity(level: u8) -> Severity {
    match level {
        0 | 1 => Severity::Critical,
        2 | 3 => Severity::High,
        4 => Severity::Medium,
        5 | 6 => Severity::Low,
        7 => Severity::Informational,
        _ => Severity::Unknown,
    }
}

fn map_severity_string(s: &str) -> Severity {
    match s.to_lowercase().as_str() {
        "critical" | "crit" | "fatal" => Severity::Critical,
        "high" | "error" | "err" => Severity::High,
        "medium" | "med" | "warning" | "warn" => Severity::Medium,
        "low" | "notice" => Severity::Low,
        "informational" | "info" | "debug" => Severity::Informational,
        _ => Severity::Unknown,
    }
}

fn map_action(s: &str) -> EventAction {
    match s.to_lowercase().as_str() {
        "allowed" | "allow" | "permit" => EventAction::Allowed,
        "blocked" | "block" | "deny" | "denied" | "drop" => EventAction::Blocked,
        "detected" | "detect" | "alert" => EventAction::Detected,
        "attempted" | "attempt" => EventAction::Attempted,
        "failed" | "fail" | "failure" => EventAction::Failed,
        "succeeded" | "success" | "ok" => EventAction::Succeeded,
        _ => EventAction::Other(crate::event::schema::ActionName::new(s)),
    }
}

fn parse_port(s: &str) -> Option<Port> {
    s.parse::<u16>().ok().map(Port::new)
}

fn collect_artifacts(
    src_ip: Option<&IpAddress>,
    dst_ip: Option<&IpAddress>,
    src_port: Option<Port>,
    dst_port: Option<Port>,
    username: Option<&Username>,
    hostname: Option<&Hostname>,
) -> Vec<Artifact> {
    src_ip.into_iter().map(|ip| Artifact::Ip(ip.clone()))
        .chain(dst_ip.into_iter().map(|ip| Artifact::Ip(ip.clone())))
        .chain(src_port.into_iter().map(Artifact::Port))
        .chain(dst_port.into_iter().map(Artifact::Port))
        .chain(username.into_iter().map(|u| Artifact::User(u.clone())))
        .chain(hostname.into_iter().map(|h| Artifact::Host(h.clone())))
        .collect()
}

fn extract_username_from_message(msg: &str) -> Option<Username> {
    msg.find("for ")
        .map(|pos| &msg[pos + 4..])
        .and_then(|rest| rest.split_whitespace().next())
        .map(Username::new)
}

fn extract_ip_from_message(msg: &str) -> Option<IpAddress> {
    msg.find("from ")
        .map(|pos| &msg[pos + 5..])
        .and_then(|rest| rest.split_whitespace().next())
        .filter(|candidate| candidate.contains('.') || candidate.contains(':'))
        .map(IpAddress::new)
}

fn detect_action_from_message(msg: &str) -> Option<EventAction> {
    let lower = msg.to_lowercase();
    match () {
        () if lower.contains("failed") || lower.contains("failure") => Some(EventAction::Failed),
        () if lower.contains("accepted") || lower.contains("success") => Some(EventAction::Succeeded),
        () if lower.contains("denied") || lower.contains("blocked") => Some(EventAction::Blocked),
        () => None,
    }
}

/// Map an event name / class ID to MITRE ATT&CK TTPs.
///
/// v0.1: small hardcoded lookup table.
fn map_mitre_ttp(name: &EventName, class_id: Option<&EventClassId>) -> Vec<MitreTtp> {
    let name_lower = name.as_str().to_lowercase();
    let class_lower = class_id.map_or(String::new(), |c| c.as_str().to_lowercase());

    let combined = format!("{name_lower} {class_lower}");

    let mut ttps = Vec::new();

    match () {
        () if combined.contains("brute") || combined.contains("failed password") || combined.contains("failed login") => {
            ttps.push(MitreTtp::new(
                TacticId::new("TA0006"),
                TechniqueId::new("T1110"),
                None,
            ));
        }
        () if combined.contains("intrusion") || combined.contains("exploit") => {
            ttps.push(MitreTtp::new(
                TacticId::new("TA0001"),
                TechniqueId::new("T1190"),
                None,
            ));
        }
        () if combined.contains("malware") || combined.contains("trojan") || combined.contains("virus") => {
            ttps.push(MitreTtp::new(
                TacticId::new("TA0002"),
                TechniqueId::new("T1204"),
                None,
            ));
        }
        () if combined.contains("lateral") || combined.contains("psexec") || combined.contains("wmi") => {
            ttps.push(MitreTtp::new(
                TacticId::new("TA0008"),
                TechniqueId::new("T1021"),
                None,
            ));
        }
        () if combined.contains("privilege") || combined.contains("escalat") || combined.contains("sudo") => {
            ttps.push(MitreTtp::new(
                TacticId::new("TA0004"),
                TechniqueId::new("T1548"),
                None,
            ));
        }
        () if combined.contains("exfiltrat") || combined.contains("data transfer") => {
            ttps.push(MitreTtp::new(
                TacticId::new("TA0010"),
                TechniqueId::new("T1041"),
                None,
            ));
        }
        () if combined.contains("scan") || combined.contains("recon") || combined.contains("probe") => {
            ttps.push(MitreTtp::new(
                TacticId::new("TA0043"),
                TechniqueId::new("T1595"),
                None,
            ));
        }
        () if combined.contains("powershell") || combined.contains("script") => {
            ttps.push(MitreTtp::new(
                TacticId::new("TA0002"),
                TechniqueId::new("T1059"),
                Some(SubTechniqueId::new("T1059.001")),
            ));
        }
        () if combined.contains("ssh") || combined.contains("sshd") => {
            ttps.push(MitreTtp::new(
                TacticId::new("TA0006"),
                TechniqueId::new("T1110"),
                None,
            ));
        }
        () => {}
    }

    ttps
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest;

    #[test]
    fn normalizes_cef_event() {
        let line = "CEF:0|Security|IDS|1.0|100|Intrusion Detected|8|src=10.0.0.1 dst=192.168.1.1 act=blocked";
        let parsed = ingest::parse_line(line).unwrap_or_else(|_| std::process::exit(1));
        let raw = RawLog::new(line);
        let event = normalize(parsed, raw);
        assert!(event.is_ok());
        let event = event.unwrap_or_else(|_| std::process::exit(1));
        assert_eq!(event.source_format(), SourceFormat::Cef);
        assert_eq!(event.source_ip().map(|ip| ip.as_str()), Some("10.0.0.1"));
        assert_eq!(event.severity(), Severity::High);
        assert!(!event.mitre_ttps().is_empty());
    }

    #[test]
    fn normalizes_json_event() {
        let line = r#"{"timestamp":"2024-01-15T12:00:00Z","event":"login","src":"1.2.3.4","severity":"high","user":"admin"}"#;
        let parsed = ingest::parse_line(line).unwrap_or_else(|_| std::process::exit(1));
        let raw = RawLog::new(line);
        let event = normalize(parsed, raw);
        assert!(event.is_ok());
        let event = event.unwrap_or_else(|_| std::process::exit(1));
        assert_eq!(event.source_format(), SourceFormat::Json);
        assert_eq!(event.username().map(|u| u.as_str()), Some("admin"));
    }

    #[test]
    fn normalizes_syslog_event() {
        let line = "<34>1 2024-01-15T12:00:00Z firewall sshd 1234 - - Failed password for root from 10.0.0.5";
        let parsed = ingest::parse_line(line).unwrap_or_else(|_| std::process::exit(1));
        let raw = RawLog::new(line);
        let event = normalize(parsed, raw);
        assert!(event.is_ok());
        let event = event.unwrap_or_else(|_| std::process::exit(1));
        assert_eq!(event.source_format(), SourceFormat::Syslog);
        assert_eq!(event.action(), Some(&EventAction::Failed));
    }

    #[test]
    fn mitre_maps_brute_force_keywords() {
        let name = EventName::new("Failed password attempt");
        let ttps = map_mitre_ttp(&name, None);
        assert!(!ttps.is_empty());
        assert_eq!(ttps[0].technique().as_str(), "T1110");
    }

    #[test]
    fn severity_mapping_numeric_cef() {
        assert_eq!(map_cef_severity("0"), Severity::Low);
        assert_eq!(map_cef_severity("5"), Severity::Medium);
        assert_eq!(map_cef_severity("8"), Severity::High);
        assert_eq!(map_cef_severity("10"), Severity::Critical);
    }
}
