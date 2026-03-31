//! The common event model.
//!
//! This bounded context defines the normalized event schema,
//! typed artifacts, MITRE ATT&CK references, and temporal
//! primitives used throughout the pipeline.

pub mod artifact;
pub mod mitre;
pub mod schema;
pub mod timestamp;
