//! Attack chain detection.
//!
//! Identifies patterns in normalized events that indicate
//! coordinated attack behavior: lateral movement, brute force,
//! privilege escalation.

use std::collections::HashMap;

use comp_cat_rs::foundation::JoinSemilattice;

use crate::event::artifact::{EventId, IpAddress};
use crate::event::mitre::MitreTtp;
use crate::event::schema::{EventAction, NormalizedEvent, Severity};
use crate::event::timestamp::{DurationSeconds, EpochSeconds};
use crate::correlate::window::{TimeWindow, WindowConfig};

/// A unique chain identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChainId(String);

impl ChainId {
    /// Create a new chain ID.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The type of attack chain detected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainType {
    /// Same source contacting multiple distinct destinations.
    LateralMovement,
    /// Repeated failed authentications followed by a success.
    BruteForce,
    /// Events of increasing severity on the same host/user.
    PrivilegeEscalation,
    /// Scanning / reconnaissance activity.
    Reconnaissance,
}

impl std::fmt::Display for ChainType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LateralMovement => write!(f, "lateral movement"),
            Self::BruteForce => write!(f, "brute force"),
            Self::PrivilegeEscalation => write!(f, "privilege escalation"),
            Self::Reconnaissance => write!(f, "reconnaissance"),
        }
    }
}

/// Risk score: 0-100.
///
/// Forms a [`JoinSemilattice`] where join is max.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RiskScore(u8);

impl RiskScore {
    /// Create a risk score, clamping to `[0, 100]`.
    #[must_use]
    pub fn new(score: u8) -> Self {
        Self(if score > 100 { 100 } else { score })
    }

    /// The numeric score.
    #[must_use]
    pub fn value(self) -> u8 {
        self.0
    }
}

impl JoinSemilattice for RiskScore {
    fn join(&self, other: &Self) -> Self {
        Self(std::cmp::max(self.0, other.0))
    }
}

/// A detected attack chain.
#[derive(Debug, Clone)]
pub struct AttackChain {
    id: ChainId,
    chain_type: ChainType,
    event_ids: Vec<EventId>,
    mitre_ttps: Vec<MitreTtp>,
    risk_score: RiskScore,
    start_time: EpochSeconds,
    end_time: EpochSeconds,
    description: String,
}

impl AttackChain {
    /// The chain identifier.
    #[must_use]
    pub fn id(&self) -> &ChainId {
        &self.id
    }

    /// The chain type.
    #[must_use]
    pub fn chain_type(&self) -> &ChainType {
        &self.chain_type
    }

    /// The event IDs in this chain.
    #[must_use]
    pub fn event_ids(&self) -> &[EventId] {
        &self.event_ids
    }

    /// The MITRE TTPs associated with this chain.
    #[must_use]
    pub fn mitre_ttps(&self) -> &[MitreTtp] {
        &self.mitre_ttps
    }

    /// The risk score.
    #[must_use]
    pub fn risk_score(&self) -> RiskScore {
        self.risk_score
    }

    /// The time of the first event in the chain.
    #[must_use]
    pub fn start_time(&self) -> EpochSeconds {
        self.start_time
    }

    /// The time of the last event in the chain.
    #[must_use]
    pub fn end_time(&self) -> EpochSeconds {
        self.end_time
    }

    /// A human-readable description.
    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }
}

/// Configuration for the correlation engine.
#[derive(Debug, Clone)]
pub struct CorrelationConfig {
    window: WindowConfig,
    lateral_threshold: usize,
    brute_force_threshold: usize,
}

impl CorrelationConfig {
    /// The temporal window configuration.
    #[must_use]
    pub fn window(&self) -> &WindowConfig {
        &self.window
    }

    /// Create a new correlation config.
    #[must_use]
    pub fn new(
        window: WindowConfig,
        lateral_threshold: usize,
        brute_force_threshold: usize,
    ) -> Self {
        Self {
            window,
            lateral_threshold,
            brute_force_threshold,
        }
    }

    /// Default configuration: 5-minute window, 3 lateral threshold, 5 brute force threshold.
    #[must_use]
    pub fn default_config() -> Self {
        Self {
            window: WindowConfig::new(DurationSeconds::new(300)),
            lateral_threshold: 3,
            brute_force_threshold: 5,
        }
    }
}

static CHAIN_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_chain_id() -> ChainId {
    let n = CHAIN_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    ChainId::new(format!("chain-{n:06}"))
}

/// Detect attack chains within a set of normalized events.
///
/// Scans for:
/// 1. Lateral movement: same source IP contacting multiple distinct destinations
/// 2. Brute force: repeated failed auth from same source, possibly followed by success
/// 3. Privilege escalation: events with increasing severity on the same host
#[must_use]
pub fn detect_chains(events: &[NormalizedEvent], config: &CorrelationConfig) -> Vec<AttackChain> {
    let lateral = detect_lateral_movement(events, config);
    let brute = detect_brute_force(events, config);
    let escalation = detect_escalation(events, config);
    lateral.into_iter()
        .chain(brute)
        .chain(escalation)
        .collect()
}

fn detect_lateral_movement(
    events: &[NormalizedEvent],
    config: &CorrelationConfig,
) -> Vec<AttackChain> {
    let windowed = window_filter(events, config);
    let by_source: HashMap<String, Vec<&NormalizedEvent>> = windowed
        .iter()
        .filter_map(|event| event.source_ip().map(|src| (src.as_str().to_owned(), *event)))
        .fold(HashMap::new(), |mut acc, (key, event)| {
            acc.entry(key).or_default().push(event);
            acc
        });

    by_source
        .into_iter()
        .filter_map(|(src_ip, group)| {
            let distinct_dsts: Vec<&IpAddress> = group
                .iter()
                .filter_map(|e| e.destination_ip())
                .fold(Vec::new(), |acc, ip| {
                    if acc.iter().any(|existing: &&IpAddress| existing.as_str() == ip.as_str()) {
                        acc
                    } else {
                        acc.into_iter().chain(std::iter::once(ip)).collect()
                    }
                });

            if distinct_dsts.len() >= config.lateral_threshold {
                let event_ids: Vec<EventId> = group.iter().map(|e| e.id().clone()).collect();
                let ttps: Vec<MitreTtp> = group
                    .iter()
                    .flat_map(|e| e.mitre_ttps().iter().cloned())
                    .collect();
                let risk = compute_risk(&group);
                let (start, end) = time_range(&group);

                Some(AttackChain {
                    id: next_chain_id(),
                    chain_type: ChainType::LateralMovement,
                    event_ids,
                    mitre_ttps: ttps,
                    risk_score: risk,
                    start_time: start,
                    end_time: end,
                    description: format!(
                        "Source {src_ip} contacted {} distinct destinations",
                        distinct_dsts.len(),
                    ),
                })
            } else {
                None
            }
        })
        .collect()
}

fn detect_brute_force(
    events: &[NormalizedEvent],
    config: &CorrelationConfig,
) -> Vec<AttackChain> {
    let windowed = window_filter(events, config);
    let failed_events: Vec<&NormalizedEvent> = windowed
        .iter()
        .copied()
        .filter(|e| e.action() == Some(&EventAction::Failed))
        .collect();

    let by_target: HashMap<String, Vec<&NormalizedEvent>> = failed_events
        .iter()
        .filter_map(|event| {
            event
                .source_ip()
                .map(|ip| ip.as_str().to_owned())
                .or_else(|| event.username().map(|u| u.as_str().to_owned()))
                .map(|key| (key, event))
        })
        .fold(HashMap::new(), |mut acc, (key, event)| {
            acc.entry(key).or_default().push(event);
            acc
        });

    by_target
        .into_iter()
        .filter_map(|(target, group)| {
            if group.len() >= config.brute_force_threshold {
                let event_ids: Vec<EventId> = group.iter().map(|e| e.id().clone()).collect();
                let ttps: Vec<MitreTtp> = group
                    .iter()
                    .flat_map(|e| e.mitre_ttps().iter().cloned())
                    .collect();
                let risk = compute_risk(&group);
                let (start, end) = time_range(&group);

                Some(AttackChain {
                    id: next_chain_id(),
                    chain_type: ChainType::BruteForce,
                    event_ids,
                    mitre_ttps: ttps,
                    risk_score: risk,
                    start_time: start,
                    end_time: end,
                    description: format!(
                        "Brute force: {} failed attempts from/against {target}",
                        group.len(),
                    ),
                })
            } else {
                None
            }
        })
        .collect()
}

fn detect_escalation(
    events: &[NormalizedEvent],
    config: &CorrelationConfig,
) -> Vec<AttackChain> {
    let windowed = window_filter(events, config);
    let by_host: HashMap<String, Vec<&NormalizedEvent>> = windowed
        .iter()
        .filter_map(|event| event.hostname().map(|host| (host.as_str().to_owned(), *event)))
        .fold(HashMap::new(), |mut acc, (key, event)| {
            acc.entry(key).or_default().push(event);
            acc
        });

    by_host
        .into_iter()
        .filter_map(|(host, group)| {
            let sorted: Vec<&NormalizedEvent> = {
                let mut v: Vec<&NormalizedEvent> = group;
                v.sort_by_key(|e| e.timestamp());
                v
            };

            let has_escalation = sorted.windows(2).any(|pair| {
                pair[1].severity() > pair[0].severity()
                    && pair[1].severity() >= Severity::High
            });

            if has_escalation && sorted.len() >= 2 {
                let event_ids: Vec<EventId> = sorted.iter().map(|e| e.id().clone()).collect();
                let ttps: Vec<MitreTtp> = sorted
                    .iter()
                    .flat_map(|e| e.mitre_ttps().iter().cloned())
                    .collect();
                let risk = compute_risk(&sorted);
                let (start, end) = time_range(&sorted);

                Some(AttackChain {
                    id: next_chain_id(),
                    chain_type: ChainType::PrivilegeEscalation,
                    event_ids,
                    mitre_ttps: ttps,
                    risk_score: risk,
                    start_time: start,
                    end_time: end,
                    description: format!(
                        "Privilege escalation on host {host}: severity increased across {} events",
                        sorted.len(),
                    ),
                })
            } else {
                None
            }
        })
        .collect()
}

/// Filter events to those within the configured window.
///
/// Uses the earliest event as the window anchor.
fn window_filter<'a>(
    events: &'a [NormalizedEvent],
    config: &CorrelationConfig,
) -> Vec<&'a NormalizedEvent> {
    events
        .iter()
        .min_by_key(|e| e.timestamp())
        .map_or_else(Vec::new, |earliest| {
            let window = TimeWindow::from_start(
                earliest.timestamp(),
                config.window().duration(),
            );
            events
                .iter()
                .filter(|e| window.contains(e.timestamp()))
                .collect()
        })
}

fn compute_risk(events: &[&NormalizedEvent]) -> RiskScore {
    let severity_score = events
        .iter()
        .map(|e| severity_to_score(e.severity()))
        .fold(RiskScore::new(0), |acc, s| acc.join(&s));

    let count_bonus = std::cmp::min(u8::try_from(events.len()).unwrap_or(u8::MAX), 20);
    RiskScore::new(severity_score.value().saturating_add(count_bonus))
}

fn severity_to_score(s: Severity) -> RiskScore {
    RiskScore::new(match s {
        Severity::Unknown => 0,
        Severity::Informational => 5,
        Severity::Low => 15,
        Severity::Medium => 35,
        Severity::High => 60,
        Severity::Critical => 80,
    })
}

fn time_range(events: &[&NormalizedEvent]) -> (EpochSeconds, EpochSeconds) {
    let start = events
        .iter()
        .map(|e| e.timestamp())
        .min()
        .unwrap_or(EpochSeconds::new(0));
    let end = events
        .iter()
        .map(|e| e.timestamp())
        .max()
        .unwrap_or(EpochSeconds::new(0));
    (start, end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_score_clamps_at_100() {
        let score = RiskScore::new(150);
        assert_eq!(score.value(), 100);
    }

    #[test]
    fn risk_score_join_is_max() {
        let a = RiskScore::new(30);
        let b = RiskScore::new(70);
        assert_eq!(a.join(&b), RiskScore::new(70));
    }

    #[test]
    fn risk_score_join_is_commutative() {
        let a = RiskScore::new(40);
        let b = RiskScore::new(60);
        assert_eq!(a.join(&b), b.join(&a));
    }

    #[test]
    fn risk_score_join_is_idempotent() {
        let a = RiskScore::new(50);
        assert_eq!(a.join(&a), a);
    }
}
