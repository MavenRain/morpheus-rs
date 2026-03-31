//! Investigation output: the final deliverable of the pipeline.
//!
//! An [`Investigation`] bundles all attack chains, the entity graph,
//! a risk score, a narrative, and a timeline into a single
//! structured result.

use crate::correlate::chain::{AttackChain, RiskScore};
use crate::correlate::entity::EntityGraph;
use crate::event::mitre::MitreTtp;
use crate::event::timestamp::EpochSeconds;

/// A unique investigation identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InvestigationId(String);

impl InvestigationId {
    /// Create a new investigation ID.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Generate a monotonic ID.
    #[must_use]
    pub fn generate() -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self(format!("inv-{n:06}"))
    }

    /// The ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A human-readable attack narrative.
#[derive(Debug, Clone)]
pub struct AttackNarrative(String);

impl AttackNarrative {
    /// Create a new narrative.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The narrative text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for AttackNarrative {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A single entry in the investigation timeline.
#[derive(Debug, Clone)]
pub struct TimelineEntry {
    timestamp: EpochSeconds,
    summary: String,
}

impl TimelineEntry {
    /// Create a new timeline entry.
    #[must_use]
    pub fn new(timestamp: EpochSeconds, summary: impl Into<String>) -> Self {
        Self {
            timestamp,
            summary: summary.into(),
        }
    }

    /// The entry timestamp.
    #[must_use]
    pub fn timestamp(&self) -> EpochSeconds {
        self.timestamp
    }

    /// The entry summary.
    #[must_use]
    pub fn summary(&self) -> &str {
        &self.summary
    }
}

/// The bundled outputs of the correlation engine.
#[derive(Debug, Clone)]
pub struct CorrelationResult {
    chains: Vec<AttackChain>,
    entity_graph: EntityGraph,
    overall_risk: RiskScore,
    mitre_summary: Vec<MitreTtp>,
}

impl CorrelationResult {
    /// Create a new correlation result.
    #[must_use]
    pub fn new(
        chains: Vec<AttackChain>,
        entity_graph: EntityGraph,
        overall_risk: RiskScore,
        mitre_summary: Vec<MitreTtp>,
    ) -> Self {
        Self { chains, entity_graph, overall_risk, mitre_summary }
    }

    /// The detected attack chains.
    #[must_use]
    pub fn chains(&self) -> &[AttackChain] {
        &self.chains
    }

    /// The entity relationship graph.
    #[must_use]
    pub fn entity_graph(&self) -> &EntityGraph {
        &self.entity_graph
    }

    /// The overall risk score (max of all chain scores).
    #[must_use]
    pub fn overall_risk(&self) -> RiskScore {
        self.overall_risk
    }

    /// The deduplicated MITRE ATT&CK TTPs across all chains.
    #[must_use]
    pub fn mitre_summary(&self) -> &[MitreTtp] {
        &self.mitre_summary
    }
}

/// The complete investigation output.
#[derive(Debug, Clone)]
pub struct Investigation {
    id: InvestigationId,
    timestamp: EpochSeconds,
    correlation: CorrelationResult,
    narrative: AttackNarrative,
    timeline: Vec<TimelineEntry>,
    total_events: usize,
}

impl Investigation {
    /// Create a new investigation.
    #[must_use]
    pub fn new(
        id: InvestigationId,
        timestamp: EpochSeconds,
        correlation: CorrelationResult,
        narrative: AttackNarrative,
        timeline: Vec<TimelineEntry>,
        total_events: usize,
    ) -> Self {
        Self { id, timestamp, correlation, narrative, timeline, total_events }
    }

    /// The investigation ID.
    #[must_use]
    pub fn id(&self) -> &InvestigationId {
        &self.id
    }

    /// When the investigation was created.
    #[must_use]
    pub fn timestamp(&self) -> EpochSeconds {
        self.timestamp
    }

    /// The correlation results.
    #[must_use]
    pub fn correlation(&self) -> &CorrelationResult {
        &self.correlation
    }

    /// The detected attack chains.
    #[must_use]
    pub fn chains(&self) -> &[AttackChain] {
        self.correlation.chains()
    }

    /// The entity relationship graph.
    #[must_use]
    pub fn entity_graph(&self) -> &EntityGraph {
        self.correlation.entity_graph()
    }

    /// The overall risk score (max of all chain scores).
    #[must_use]
    pub fn overall_risk(&self) -> RiskScore {
        self.correlation.overall_risk()
    }

    /// The human-readable narrative.
    #[must_use]
    pub fn narrative(&self) -> &AttackNarrative {
        &self.narrative
    }

    /// The event timeline.
    #[must_use]
    pub fn timeline(&self) -> &[TimelineEntry] {
        &self.timeline
    }

    /// The deduplicated MITRE ATT&CK TTPs across all chains.
    #[must_use]
    pub fn mitre_summary(&self) -> &[MitreTtp] {
        self.correlation.mitre_summary()
    }

    /// The total number of events ingested.
    #[must_use]
    pub fn total_events(&self) -> usize {
        self.total_events
    }
}
