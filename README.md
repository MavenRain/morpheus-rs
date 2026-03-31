# morpheus-rs

Security log pipeline built on [comp-cat-rs](https://crates.io/crates/comp-cat-rs) v0.5.  Ingests security logs in multiple formats, normalizes them to a common event schema, and performs temporal correlation to surface attack chains.

Inspired by [D3 Security's Morpheus](https://d3security.com/morpheus/) SOAR platform.

## Features

- **Multi-format ingestion** -- CEF, LEEF, syslog (RFC 5424), JSON/NDJSON with automatic format detection
- **Entity-centric normalization** -- typed artifacts (IPs, hashes, domains, CVEs, usernames), MITRE ATT&CK TTP tagging, unified event schema
- **Temporal correlation** -- windowed attack chain detection: lateral movement, brute force, privilege escalation
- **Immutable entity graph** -- fold-based construction linking users, assets, hosts, and processes by observed relationships
- **Categorical foundations** -- `JoinSemilattice` for `Severity` and `RiskScore` (join = max); pipeline composed via `Stream::unfold` and `Io::flat_map` from comp-cat-rs

## Architecture

Modules are organized by domain context:

```
event/       Common event model: NormalizedEvent, typed artifacts, MITRE types, timestamps
ingest/      Format detection and parsing (CEF, LEEF, syslog, JSON)
normalize/   Per-format normalization to the common schema, MITRE TTP lookup
correlate/   Temporal windowing, entity graph, attack chain detection
output/      Investigation results, narrative generation, timeline
pipeline/    Stream/Io composition wiring the full pipeline
```

## Usage

```rust
use morpheus_rs::correlate::chain::CorrelationConfig;
use morpheus_rs::pipeline::run_pipeline;

let lines = vec![
    "CEF:0|Security|IDS|1.0|100|Intrusion Detected|8|src=10.0.0.1 dst=192.168.1.1 act=blocked".to_owned(),
    r#"{"event":"login","src":"10.0.0.1","dst":"192.168.1.2","severity":"high","timestamp":"2024-01-15T12:00:00Z"}"#.to_owned(),
    "<34>1 2024-01-15T12:00:00Z firewall sshd 1234 - - Failed password for root from 10.0.0.1".to_owned(),
];

let config = CorrelationConfig::default_config();
let investigation = run_pipeline(lines, config).run();
```

The pipeline is lazy until `.run()` is called at the boundary.  Everything composes inside `Io` and `Stream` from comp-cat-rs.

## Building

Requires Rust nightly (edition 2024).

```sh
cargo build
cargo test
RUSTFLAGS="-D warnings" cargo clippy
cargo doc --no-deps --document-private-items --open
```

## License

Licensed under either of

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option.
