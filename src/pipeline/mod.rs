//! Pipeline composition: wiring ingestion, normalization,
//! correlation, and output together using comp-cat-rs effects.
//!
//! The pipeline is composed as:
//! ```text
//! Stream<Error, String>  (raw lines)
//!   -> Stream<Error, NormalizedEvent>  (parsed + normalized)
//!   -> Io<Error, Vec<NormalizedEvent>> (collected)
//!   -> Io<Error, Investigation>        (correlated + output)
//! ```
//!
//! `run()` is called only at the boundary.

use std::sync::Arc;

use comp_cat_rs::effect::io::Io;
use comp_cat_rs::effect::stream::Stream;
use comp_cat_rs::foundation::JoinSemilattice;

use crate::correlate::chain::{AttackChain, detect_chains, CorrelationConfig, RiskScore};
use crate::correlate::entity::EntityGraph;
use crate::error::Error;
use crate::event::schema::{NormalizedEvent, RawLog};
use crate::event::timestamp::EpochSeconds;
use crate::ingest;
use crate::normalize::mapping::normalize;
use crate::output::investigation::{CorrelationResult, Investigation, InvestigationId};
use crate::output::narrative::{build_timeline, generate_narrative};

/// Run the full pipeline: ingest, normalize, correlate, output.
///
/// Takes raw log lines and a correlation config, produces an
/// [`Investigation`] wrapped in `Io`.  Call `.run()` at the
/// boundary to execute.
#[must_use]
pub fn run_pipeline(
    lines: Vec<String>,
    config: CorrelationConfig,
) -> Io<Error, Investigation> {
    let event_stream: Stream<Error, NormalizedEvent> = Stream::unfold(
        lines,
        Arc::new(|remaining: Vec<String>| {
            Io::suspend(move || {
                match remaining.split_first() {
                    None => Ok(None),
                    Some((head, tail)) => {
                        let raw = RawLog::new(head.clone());
                        ingest::parse_line(head)
                            .and_then(|parsed| normalize(parsed, raw))
                            .map(|event| Some((event, tail.to_vec())))
                    }
                }
            })
        }),
    );

    let all_events: Io<Error, Vec<NormalizedEvent>> = event_stream.collect();

    all_events.flat_map(move |events| {
        Io::suspend(move || {
            let graph = events.iter().fold(
                EntityGraph::empty(),
                EntityGraph::add_event,
            );

            let chains = detect_chains(&events, &config);

            let overall_risk = chains
                .iter()
                .map(AttackChain::risk_score)
                .fold(RiskScore::new(0), |acc, r| acc.join(&r));

            let mitre_summary: Vec<_> = {
                let mut seen = std::collections::HashSet::new();
                chains
                    .iter()
                    .flat_map(|c| c.mitre_ttps().iter().cloned())
                    .filter(|ttp| seen.insert(ttp.clone()))
                    .collect()
            };

            let narrative = generate_narrative(&chains);
            let timeline = build_timeline(&events);
            let total_events = events.len();

            let correlation = CorrelationResult::new(
                chains,
                graph,
                overall_risk,
                mitre_summary,
            );

            Ok(Investigation::new(
                InvestigationId::generate(),
                EpochSeconds::new(0),
                correlation,
                narrative,
                timeline,
                total_events,
            ))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::correlate::chain::CorrelationConfig;

    #[test]
    fn empty_input_produces_empty_investigation() {
        let io = run_pipeline(Vec::new(), CorrelationConfig::default_config());
        let result = io.run();
        assert!(result.is_ok());
        let inv = result.unwrap_or_else(|_| std::process::exit(1));
        assert!(inv.chains().is_empty());
        assert_eq!(inv.total_events(), 0);
    }

    #[test]
    fn single_cef_event_produces_investigation() {
        let lines = vec![
            "CEF:0|Security|IDS|1.0|100|Intrusion Detected|8|src=10.0.0.1 dst=192.168.1.1 act=blocked".to_owned(),
        ];
        let io = run_pipeline(lines, CorrelationConfig::default_config());
        let result = io.run();
        assert!(result.is_ok());
        let inv = result.unwrap_or_else(|_| std::process::exit(1));
        assert_eq!(inv.total_events(), 1);
    }

    #[test]
    fn mixed_formats_all_normalize() {
        let lines = vec![
            "CEF:0|V|P|1.0|100|Test|5|src=10.0.0.1 dst=10.0.0.2".to_owned(),
            r#"{"event":"login","src":"1.2.3.4","severity":"high","timestamp":"2024-01-15T12:00:00Z"}"#.to_owned(),
            "<34>1 2024-01-15T12:00:00Z host sshd 1234 - - Failed password for root from 10.0.0.5".to_owned(),
        ];
        let io = run_pipeline(lines, CorrelationConfig::default_config());
        let result = io.run();
        assert!(result.is_ok());
        let inv = result.unwrap_or_else(|_| std::process::exit(1));
        assert_eq!(inv.total_events(), 3);
    }

    #[test]
    fn lateral_movement_detected() {
        // Same source, 3+ distinct destinations
        let lines = vec![
            "CEF:0|V|P|1.0|100|Scan|5|src=10.0.0.1 dst=192.168.1.1".to_owned(),
            "CEF:0|V|P|1.0|100|Scan|5|src=10.0.0.1 dst=192.168.1.2".to_owned(),
            "CEF:0|V|P|1.0|100|Scan|5|src=10.0.0.1 dst=192.168.1.3".to_owned(),
        ];
        let io = run_pipeline(lines, CorrelationConfig::default_config());
        let result = io.run();
        assert!(result.is_ok());
        let inv = result.unwrap_or_else(|_| std::process::exit(1));
        assert!(!inv.chains().is_empty());
    }
}
