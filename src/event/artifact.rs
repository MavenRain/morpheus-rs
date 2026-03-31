//! Typed security artifacts (observables / indicators of compromise).
//!
//! Every observable extracted from a log event is wrapped in a
//! domain-specific newtype.  The [`Artifact`] sum type collects
//! all observable kinds into a single discriminated union for
//! storage on [`super::schema::NormalizedEvent`].

use std::fmt;

/// A source or destination IP address (v4 or v6).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IpAddress(String);

impl IpAddress {
    /// Create a new IP address.
    #[must_use]
    pub fn new(addr: impl Into<String>) -> Self {
        Self(addr.into())
    }

    /// The address string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IpAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A TCP/UDP port number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Port(u16);

impl Port {
    /// Create a new port.
    #[must_use]
    pub fn new(port: u16) -> Self {
        Self(port)
    }

    /// The port number.
    #[must_use]
    pub fn value(self) -> u16 {
        self.0
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The algorithm used to compute a file hash.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    /// MD5 (128-bit).
    Md5,
    /// SHA-1 (160-bit).
    Sha1,
    /// SHA-256 (256-bit).
    Sha256,
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Md5 => write!(f, "MD5"),
            Self::Sha1 => write!(f, "SHA1"),
            Self::Sha256 => write!(f, "SHA256"),
        }
    }
}

/// A hex-encoded hash value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HashValue(String);

impl HashValue {
    /// Create a new hash value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The hex string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A file hash with its algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileHash {
    algorithm: HashAlgorithm,
    value: HashValue,
}

impl FileHash {
    /// Create a new file hash.
    #[must_use]
    pub fn new(algorithm: HashAlgorithm, value: HashValue) -> Self {
        Self { algorithm, value }
    }

    /// The hash algorithm.
    #[must_use]
    pub fn algorithm(&self) -> &HashAlgorithm {
        &self.algorithm
    }

    /// The hash value.
    #[must_use]
    pub fn value(&self) -> &HashValue {
        &self.value
    }
}

impl fmt::Display for FileHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.algorithm, self.value.as_str())
    }
}

/// A DNS domain name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainName(String);

impl DomainName {
    /// Create a new domain name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// The domain string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A CVE identifier (e.g. "CVE-2024-1234").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CveId(String);

impl CveId {
    /// Create a new CVE identifier.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The CVE string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CveId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A username observed in a log event.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Username(String);

impl Username {
    /// Create a new username.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// The username string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A hostname.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Hostname(String);

impl Hostname {
    /// Create a new hostname.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// The hostname string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Hostname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A process identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessId(u32);

impl ProcessId {
    /// Create a new process identifier.
    #[must_use]
    pub fn new(pid: u32) -> Self {
        Self(pid)
    }

    /// The process ID value.
    #[must_use]
    pub fn value(self) -> u32 {
        self.0
    }
}

impl fmt::Display for ProcessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A process name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProcessName(String);

impl ProcessName {
    /// Create a new process name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// The process name string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProcessName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A unique event identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EventId(String);

impl EventId {
    /// Create a new event identifier.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Generate an ID from a counter value.
    #[must_use]
    pub fn from_counter(n: u64) -> Self {
        Self(format!("evt-{n:08}"))
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The union of all typed security artifacts.
///
/// Each variant wraps a domain-specific newtype.  This is the
/// primary type stored on [`super::schema::NormalizedEvent`] for
/// entity-centric correlation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Artifact {
    /// An IP address.
    Ip(IpAddress),
    /// A TCP/UDP port.
    Port(Port),
    /// A file hash.
    Hash(FileHash),
    /// A DNS domain name.
    Domain(DomainName),
    /// A CVE identifier.
    Cve(CveId),
    /// A username.
    User(Username),
    /// A hostname.
    Host(Hostname),
    /// A process name.
    Process(ProcessName),
}

impl fmt::Display for Artifact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(a) => write!(f, "ip:{a}"),
            Self::Port(a) => write!(f, "port:{a}"),
            Self::Hash(a) => write!(f, "hash:{a}"),
            Self::Domain(a) => write!(f, "domain:{a}"),
            Self::Cve(a) => write!(f, "cve:{a}"),
            Self::User(a) => write!(f, "user:{a}"),
            Self::Host(a) => write!(f, "host:{a}"),
            Self::Process(a) => write!(f, "process:{a}"),
        }
    }
}
