//! Temporal correlation and attack chain detection.
//!
//! This bounded context takes normalized events and identifies
//! coordinated attack patterns via entity graph construction
//! and temporal windowing.

pub mod chain;
pub mod entity;
pub mod window;
