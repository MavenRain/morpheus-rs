//! MITRE ATT&CK technique types.
//!
//! Provides newtypes for tactic IDs, technique IDs, and
//! sub-technique IDs, plus a composite [`MitreTtp`] that
//! represents a full TTP reference.

use std::fmt;

/// A MITRE ATT&CK tactic identifier (e.g. "TA0001").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TacticId(String);

impl TacticId {
    /// Create a new tactic identifier.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The tactic ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TacticId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A MITRE ATT&CK technique identifier (e.g. "T1190").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TechniqueId(String);

impl TechniqueId {
    /// Create a new technique identifier.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The technique ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TechniqueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A MITRE ATT&CK sub-technique identifier (e.g. "T1059.001").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SubTechniqueId(String);

impl SubTechniqueId {
    /// Create a new sub-technique identifier.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The sub-technique ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SubTechniqueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A full MITRE ATT&CK TTP reference: tactic + technique + optional sub-technique.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MitreTtp {
    tactic: TacticId,
    technique: TechniqueId,
    sub_technique: Option<SubTechniqueId>,
}

impl MitreTtp {
    /// Create a new TTP reference.
    #[must_use]
    pub fn new(
        tactic: TacticId,
        technique: TechniqueId,
        sub_technique: Option<SubTechniqueId>,
    ) -> Self {
        Self {
            tactic,
            technique,
            sub_technique,
        }
    }

    /// The tactic.
    #[must_use]
    pub fn tactic(&self) -> &TacticId {
        &self.tactic
    }

    /// The technique.
    #[must_use]
    pub fn technique(&self) -> &TechniqueId {
        &self.technique
    }

    /// The sub-technique, if any.
    #[must_use]
    pub fn sub_technique(&self) -> Option<&SubTechniqueId> {
        self.sub_technique.as_ref()
    }
}

impl fmt::Display for MitreTtp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.tactic, self.technique)?;
        self.sub_technique.as_ref().map_or(Ok(()), |st| write!(f, "/{st}"))
    }
}
