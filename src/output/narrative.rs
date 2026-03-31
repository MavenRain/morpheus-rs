//! Attack narrative and timeline generation.
//!
//! Pure functions that produce human-readable summaries from
//! attack chains and normalized events.

use crate::correlate::chain::AttackChain;
use crate::event::schema::NormalizedEvent;
use crate::output::investigation::{AttackNarrative, TimelineEntry};

/// Generate a textual narrative from detected attack chains.
#[must_use]
pub fn generate_narrative(chains: &[AttackChain]) -> AttackNarrative {
    if chains.is_empty() {
        AttackNarrative::new("No attack chains detected.")
    } else {
        let header = format!("Detected {} attack chain(s).\n", chains.len());
        let body: String = chains
            .iter()
            .enumerate()
            .map(|(i, chain)| {
                format!(
                    "Chain {} ({}): {} [risk: {}] [{} events]",
                    i + 1,
                    chain.chain_type(),
                    chain.description(),
                    chain.risk_score().value(),
                    chain.event_ids().len(),
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        AttackNarrative::new(format!("{header}{body}"))
    }
}

/// Build a timeline from sorted normalized events.
#[must_use]
pub fn build_timeline(events: &[NormalizedEvent]) -> Vec<TimelineEntry> {
    let sorted = {
        let mut v: Vec<&NormalizedEvent> = events.iter().collect();
        v.sort_by_key(|e| e.timestamp());
        v
    };

    sorted
        .iter()
        .map(|event| {
            let summary = format!(
                "[{}] {} ({})",
                event.source_format(),
                event.name(),
                event.severity(),
            );
            TimelineEntry::new(event.timestamp(), summary)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_chains_produce_no_attack_narrative() {
        let narrative = generate_narrative(&[]);
        assert!(narrative.as_str().contains("No attack chains"));
    }
}
