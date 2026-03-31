//! The normalized event schema.
//!
//! [`NormalizedEvent`] is the single internal representation that
//! all parsers map their outputs into.  It is entity-centric:
//! typed [`Artifact`]s are first-class citizens, enabling the
//! correlation engine to build entity graphs directly.

use std::fmt;

use comp_cat_rs::foundation::JoinSemilattice;

use super::artifact::{
    Artifact, EventId, Hostname, IpAddress, Port, ProcessId, ProcessName, Username,
};
use super::mitre::MitreTtp;
use super::timestamp::EpochSeconds;
use crate::error::{Error, FieldName};

/// Severity of a security event, ordered from lowest to highest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Severity could not be determined.
    Unknown,
    /// Informational, no action required.
    Informational,
    /// Low severity.
    Low,
    /// Medium severity.
    Medium,
    /// High severity.
    High,
    /// Critical severity, immediate action required.
    Critical,
}

impl JoinSemilattice for Severity {
    fn join(&self, other: &Self) -> Self {
        std::cmp::max(*self, *other)
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => write!(f, "unknown"),
            Self::Informational => write!(f, "informational"),
            Self::Low => write!(f, "low"),
            Self::Medium => write!(f, "medium"),
            Self::High => write!(f, "high"),
            Self::Critical => write!(f, "critical"),
        }
    }
}

/// An action name for non-standard actions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ActionName(String);

impl ActionName {
    /// Create a new action name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// The action name string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The action taken or observed in a security event.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EventAction {
    /// Traffic or activity was allowed.
    Allowed,
    /// Traffic or activity was blocked.
    Blocked,
    /// A threat was detected but no action taken.
    Detected,
    /// An action was attempted (may or may not have succeeded).
    Attempted,
    /// An action failed (e.g. authentication failure).
    Failed,
    /// An action succeeded.
    Succeeded,
    /// A non-standard action.
    Other(ActionName),
}

impl fmt::Display for EventAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allowed => write!(f, "allowed"),
            Self::Blocked => write!(f, "blocked"),
            Self::Detected => write!(f, "detected"),
            Self::Attempted => write!(f, "attempted"),
            Self::Failed => write!(f, "failed"),
            Self::Succeeded => write!(f, "succeeded"),
            Self::Other(name) => write!(f, "{}", name.as_str()),
        }
    }
}

/// The source log format from which an event was parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceFormat {
    /// Common Event Format.
    Cef,
    /// Log Event Extended Format.
    Leef,
    /// RFC 5424 syslog.
    Syslog,
    /// JSON (single object or NDJSON line).
    Json,
}

impl fmt::Display for SourceFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cef => write!(f, "CEF"),
            Self::Leef => write!(f, "LEEF"),
            Self::Syslog => write!(f, "syslog"),
            Self::Json => write!(f, "JSON"),
        }
    }
}

/// A device vendor identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceVendor(String);

impl DeviceVendor {
    /// Create a new device vendor.
    #[must_use]
    pub fn new(vendor: impl Into<String>) -> Self {
        Self(vendor.into())
    }

    /// The vendor string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A device product identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceProduct(String);

impl DeviceProduct {
    /// Create a new device product.
    #[must_use]
    pub fn new(product: impl Into<String>) -> Self {
        Self(product.into())
    }

    /// The product string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A free-text event name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EventName(String);

impl EventName {
    /// Create a new event name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// The event name string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EventName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A source-specific event class identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EventClassId(String);

impl EventClassId {
    /// Create a new event class identifier.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The class ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The raw log line preserved for forensic reference.
#[derive(Debug, Clone)]
pub struct RawLog(String);

impl RawLog {
    /// Create a new raw log.
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    /// The raw log string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The normalized, format-agnostic event schema.
///
/// This is the single internal representation that all parsers
/// map their outputs into.  Entity-centric: artifacts are first-class.
/// Constructed via [`NormalizedEventBuilder`].
#[derive(Debug, Clone)]
pub struct NormalizedEvent {
    id: EventId,
    timestamp: EpochSeconds,
    source_format: SourceFormat,
    vendor: Option<DeviceVendor>,
    product: Option<DeviceProduct>,
    name: EventName,
    class_id: Option<EventClassId>,
    severity: Severity,
    action: Option<EventAction>,
    source_ip: Option<IpAddress>,
    destination_ip: Option<IpAddress>,
    source_port: Option<Port>,
    destination_port: Option<Port>,
    hostname: Option<Hostname>,
    process_id: Option<ProcessId>,
    process_name: Option<ProcessName>,
    username: Option<Username>,
    artifacts: Vec<Artifact>,
    mitre_ttps: Vec<MitreTtp>,
    raw: RawLog,
}

impl NormalizedEvent {
    /// The event identifier.
    #[must_use]
    pub fn id(&self) -> &EventId {
        &self.id
    }

    /// The event timestamp.
    #[must_use]
    pub fn timestamp(&self) -> EpochSeconds {
        self.timestamp
    }

    /// The source log format.
    #[must_use]
    pub fn source_format(&self) -> SourceFormat {
        self.source_format
    }

    /// The device vendor, if known.
    #[must_use]
    pub fn vendor(&self) -> Option<&DeviceVendor> {
        self.vendor.as_ref()
    }

    /// The device product, if known.
    #[must_use]
    pub fn product(&self) -> Option<&DeviceProduct> {
        self.product.as_ref()
    }

    /// The event name.
    #[must_use]
    pub fn name(&self) -> &EventName {
        &self.name
    }

    /// The event class identifier, if known.
    #[must_use]
    pub fn class_id(&self) -> Option<&EventClassId> {
        self.class_id.as_ref()
    }

    /// The event severity.
    #[must_use]
    pub fn severity(&self) -> Severity {
        self.severity
    }

    /// The action taken or observed, if known.
    #[must_use]
    pub fn action(&self) -> Option<&EventAction> {
        self.action.as_ref()
    }

    /// The source IP address, if present.
    #[must_use]
    pub fn source_ip(&self) -> Option<&IpAddress> {
        self.source_ip.as_ref()
    }

    /// The destination IP address, if present.
    #[must_use]
    pub fn destination_ip(&self) -> Option<&IpAddress> {
        self.destination_ip.as_ref()
    }

    /// The source port, if present.
    #[must_use]
    pub fn source_port(&self) -> Option<Port> {
        self.source_port
    }

    /// The destination port, if present.
    #[must_use]
    pub fn destination_port(&self) -> Option<Port> {
        self.destination_port
    }

    /// The hostname, if present.
    #[must_use]
    pub fn hostname(&self) -> Option<&Hostname> {
        self.hostname.as_ref()
    }

    /// The process ID, if present.
    #[must_use]
    pub fn process_id(&self) -> Option<ProcessId> {
        self.process_id
    }

    /// The process name, if present.
    #[must_use]
    pub fn process_name(&self) -> Option<&ProcessName> {
        self.process_name.as_ref()
    }

    /// The username, if present.
    #[must_use]
    pub fn username(&self) -> Option<&Username> {
        self.username.as_ref()
    }

    /// All extracted artifacts.
    #[must_use]
    pub fn artifacts(&self) -> &[Artifact] {
        &self.artifacts
    }

    /// All mapped MITRE ATT&CK TTPs.
    #[must_use]
    pub fn mitre_ttps(&self) -> &[MitreTtp] {
        &self.mitre_ttps
    }

    /// The raw log line.
    #[must_use]
    pub fn raw(&self) -> &RawLog {
        &self.raw
    }
}

/// Builder for [`NormalizedEvent`].
///
/// Required fields: `id`, `timestamp`, `source_format`, `name`, `severity`, `raw`.
#[derive(Debug)]
pub struct NormalizedEventBuilder {
    id: Option<EventId>,
    timestamp: Option<EpochSeconds>,
    source_format: Option<SourceFormat>,
    vendor: Option<DeviceVendor>,
    product: Option<DeviceProduct>,
    name: Option<EventName>,
    class_id: Option<EventClassId>,
    severity: Option<Severity>,
    action: Option<EventAction>,
    source_ip: Option<IpAddress>,
    destination_ip: Option<IpAddress>,
    source_port: Option<Port>,
    destination_port: Option<Port>,
    hostname: Option<Hostname>,
    process_id: Option<ProcessId>,
    process_name: Option<ProcessName>,
    username: Option<Username>,
    artifacts: Vec<Artifact>,
    mitre_ttps: Vec<MitreTtp>,
    raw: Option<RawLog>,
}

impl NormalizedEventBuilder {
    /// Create a new empty builder.
    #[must_use]
    pub fn new() -> Self {
        Self {
            id: None,
            timestamp: None,
            source_format: None,
            vendor: None,
            product: None,
            name: None,
            class_id: None,
            severity: None,
            action: None,
            source_ip: None,
            destination_ip: None,
            source_port: None,
            destination_port: None,
            hostname: None,
            process_id: None,
            process_name: None,
            username: None,
            artifacts: Vec::new(),
            mitre_ttps: Vec::new(),
            raw: None,
        }
    }

    /// Set the event ID.
    #[must_use]
    pub fn id(self, id: EventId) -> Self {
        Self { id: Some(id), ..self }
    }

    /// Set the timestamp.
    #[must_use]
    pub fn timestamp(self, ts: EpochSeconds) -> Self {
        Self { timestamp: Some(ts), ..self }
    }

    /// Set the source format.
    #[must_use]
    pub fn source_format(self, fmt: SourceFormat) -> Self {
        Self { source_format: Some(fmt), ..self }
    }

    /// Set the device vendor.
    #[must_use]
    pub fn vendor(self, vendor: DeviceVendor) -> Self {
        Self { vendor: Some(vendor), ..self }
    }

    /// Set the device product.
    #[must_use]
    pub fn product(self, product: DeviceProduct) -> Self {
        Self { product: Some(product), ..self }
    }

    /// Set the event name.
    #[must_use]
    pub fn name(self, name: EventName) -> Self {
        Self { name: Some(name), ..self }
    }

    /// Set the event class ID.
    #[must_use]
    pub fn class_id(self, id: EventClassId) -> Self {
        Self { class_id: Some(id), ..self }
    }

    /// Set the severity.
    #[must_use]
    pub fn severity(self, severity: Severity) -> Self {
        Self { severity: Some(severity), ..self }
    }

    /// Set the action.
    #[must_use]
    pub fn action(self, action: EventAction) -> Self {
        Self { action: Some(action), ..self }
    }

    /// Set the source IP.
    #[must_use]
    pub fn source_ip(self, ip: IpAddress) -> Self {
        Self { source_ip: Some(ip), ..self }
    }

    /// Set the destination IP.
    #[must_use]
    pub fn destination_ip(self, ip: IpAddress) -> Self {
        Self { destination_ip: Some(ip), ..self }
    }

    /// Set the source port.
    #[must_use]
    pub fn source_port(self, port: Port) -> Self {
        Self { source_port: Some(port), ..self }
    }

    /// Set the destination port.
    #[must_use]
    pub fn destination_port(self, port: Port) -> Self {
        Self { destination_port: Some(port), ..self }
    }

    /// Set the hostname.
    #[must_use]
    pub fn hostname(self, hostname: Hostname) -> Self {
        Self { hostname: Some(hostname), ..self }
    }

    /// Set the process ID.
    #[must_use]
    pub fn process_id(self, pid: ProcessId) -> Self {
        Self { process_id: Some(pid), ..self }
    }

    /// Set the process name.
    #[must_use]
    pub fn process_name(self, name: ProcessName) -> Self {
        Self { process_name: Some(name), ..self }
    }

    /// Set the username.
    #[must_use]
    pub fn username(self, username: Username) -> Self {
        Self { username: Some(username), ..self }
    }

    /// Add an artifact.
    #[must_use]
    pub fn artifact(self, artifact: Artifact) -> Self {
        let artifacts = self.artifacts.into_iter().chain(std::iter::once(artifact)).collect();
        Self { artifacts, ..self }
    }

    /// Set all artifacts at once.
    #[must_use]
    pub fn artifacts(self, artifacts: Vec<Artifact>) -> Self {
        Self { artifacts, ..self }
    }

    /// Add a MITRE TTP.
    #[must_use]
    pub fn mitre_ttp(self, ttp: MitreTtp) -> Self {
        let mitre_ttps = self.mitre_ttps.into_iter().chain(std::iter::once(ttp)).collect();
        Self { mitre_ttps, ..self }
    }

    /// Set all MITRE TTPs at once.
    #[must_use]
    pub fn mitre_ttps(self, ttps: Vec<MitreTtp>) -> Self {
        Self { mitre_ttps: ttps, ..self }
    }

    /// Set the raw log.
    #[must_use]
    pub fn raw(self, raw: RawLog) -> Self {
        Self { raw: Some(raw), ..self }
    }

    // --- Optional-aware setters for normalization convenience ---

    /// Set the action if `Some`.
    #[must_use]
    pub fn action_opt(self, action: Option<EventAction>) -> Self {
        Self { action, ..self }
    }

    /// Set the source IP if `Some`.
    #[must_use]
    pub fn source_ip_opt(self, ip: Option<IpAddress>) -> Self {
        Self { source_ip: ip, ..self }
    }

    /// Set the destination IP if `Some`.
    #[must_use]
    pub fn destination_ip_opt(self, ip: Option<IpAddress>) -> Self {
        Self { destination_ip: ip, ..self }
    }

    /// Set the source port if `Some`.
    #[must_use]
    pub fn source_port_opt(self, port: Option<Port>) -> Self {
        Self { source_port: port, ..self }
    }

    /// Set the destination port if `Some`.
    #[must_use]
    pub fn destination_port_opt(self, port: Option<Port>) -> Self {
        Self { destination_port: port, ..self }
    }

    /// Set the username if `Some`.
    #[must_use]
    pub fn username_opt(self, username: Option<Username>) -> Self {
        Self { username, ..self }
    }

    /// Set the hostname if `Some`.
    #[must_use]
    pub fn hostname_opt(self, hostname: Option<Hostname>) -> Self {
        Self { hostname, ..self }
    }

    /// Set the process name if `Some`.
    #[must_use]
    pub fn process_name_opt(self, name: Option<ProcessName>) -> Self {
        Self { process_name: name, ..self }
    }

    /// Build the [`NormalizedEvent`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::BuilderIncomplete`] if any required field is missing.
    pub fn build(self) -> Result<NormalizedEvent, Error> {
        let id = self.id.ok_or_else(|| Error::BuilderIncomplete(FieldName::new("id")))?;
        let timestamp = self.timestamp.ok_or_else(|| Error::BuilderIncomplete(FieldName::new("timestamp")))?;
        let source_format = self.source_format.ok_or_else(|| Error::BuilderIncomplete(FieldName::new("source_format")))?;
        let name = self.name.ok_or_else(|| Error::BuilderIncomplete(FieldName::new("name")))?;
        let severity = self.severity.ok_or_else(|| Error::BuilderIncomplete(FieldName::new("severity")))?;
        let raw = self.raw.ok_or_else(|| Error::BuilderIncomplete(FieldName::new("raw")))?;
        Ok(NormalizedEvent {
            id,
            timestamp,
            source_format,
            vendor: self.vendor,
            product: self.product,
            name,
            class_id: self.class_id,
            severity,
            action: self.action,
            source_ip: self.source_ip,
            destination_ip: self.destination_ip,
            source_port: self.source_port,
            destination_port: self.destination_port,
            hostname: self.hostname,
            process_id: self.process_id,
            process_name: self.process_name,
            username: self.username,
            artifacts: self.artifacts,
            mitre_ttps: self.mitre_ttps,
            raw,
        })
    }
}

impl Default for NormalizedEventBuilder {
    fn default() -> Self {
        Self::new()
    }
}
