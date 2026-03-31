//! morpheus-rs: security log pipeline.
//!
//! Ingests security logs in CEF, LEEF, syslog, and JSON/NDJSON
//! formats, normalizes them to a common event schema, and performs
//! temporal correlation to surface attack chains.
//!
//! Inspired by D3 Security's Morpheus SOAR platform.
//! Built on [`comp_cat_rs`] v0.5.

pub mod correlate;
pub mod error;
pub mod event;
pub mod ingest;
pub mod normalize;
pub mod output;
pub mod pipeline;
