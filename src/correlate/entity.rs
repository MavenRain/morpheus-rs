//! Entity graph for relationship tracking.
//!
//! Nodes represent security-relevant entities (users, assets, hosts).
//! Edges represent observed relationships between entities, each
//! linked to the event that established it.

use crate::event::artifact::{EventId, Hostname, IpAddress, ProcessName, Username};
use crate::event::schema::{NormalizedEvent, Severity};
use crate::event::timestamp::EpochSeconds;

/// A node in the entity graph.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EntityNode {
    /// A user identity.
    User(Username),
    /// A network asset (IP address).
    Asset(IpAddress),
    /// A named host.
    Host(Hostname),
    /// A named process.
    Process(ProcessName),
}

/// Index into the node list of an [`EntityGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeIndex(usize);

impl NodeIndex {
    /// The raw index.
    #[must_use]
    pub fn value(self) -> usize {
        self.0
    }
}

/// The kind of relationship an edge represents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeKind {
    /// Network communication from source to destination.
    NetworkFlow,
    /// A user authenticated to an asset.
    Authentication,
    /// Execution of a process on a host.
    Execution,
    /// Lateral movement between assets.
    LateralMovement,
}

/// An edge in the entity graph.
#[derive(Debug, Clone)]
pub struct EntityEdge {
    source: NodeIndex,
    target: NodeIndex,
    kind: EdgeKind,
    timestamp: EpochSeconds,
    event_id: EventId,
    severity: Severity,
}

impl EntityEdge {
    /// The source node.
    #[must_use]
    pub fn source(&self) -> NodeIndex {
        self.source
    }

    /// The target node.
    #[must_use]
    pub fn target(&self) -> NodeIndex {
        self.target
    }

    /// The edge kind.
    #[must_use]
    pub fn kind(&self) -> &EdgeKind {
        &self.kind
    }

    /// The timestamp of the event that created this edge.
    #[must_use]
    pub fn timestamp(&self) -> EpochSeconds {
        self.timestamp
    }

    /// The event ID that created this edge.
    #[must_use]
    pub fn event_id(&self) -> &EventId {
        &self.event_id
    }

    /// The severity of the originating event.
    #[must_use]
    pub fn severity(&self) -> Severity {
        self.severity
    }
}

/// An immutable entity relationship graph.
///
/// Built by folding over [`NormalizedEvent`]s.  Each call to
/// [`add_event`](Self::add_event) returns a new graph with the
/// event's entities and relationships added.
#[derive(Debug, Clone)]
pub struct EntityGraph {
    nodes: Vec<EntityNode>,
    edges: Vec<EntityEdge>,
}

impl EntityGraph {
    /// An empty graph.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            nodes: Vec::new(),
            edges: Vec::new(),
        }
    }

    /// The nodes in the graph.
    #[must_use]
    pub fn nodes(&self) -> &[EntityNode] {
        &self.nodes
    }

    /// The edges in the graph.
    #[must_use]
    pub fn edges(&self) -> &[EntityEdge] {
        &self.edges
    }

    /// Add an event's entities and relationships, returning a new graph.
    #[must_use]
    pub fn add_event(self, event: &NormalizedEvent) -> Self {
        let (nodes_after_src, src_idx) = event
            .source_ip()
            .map_or((self.nodes.clone(), None), |ip| {
                let node = EntityNode::Asset(ip.clone());
                upsert_node(self.nodes.clone(), node)
            });

        let (nodes_after_dst, dst_idx) = event
            .destination_ip()
            .map_or((nodes_after_src.clone(), None), |ip| {
                let node = EntityNode::Asset(ip.clone());
                upsert_node(nodes_after_src, node)
            });

        let (nodes_after_user, user_idx) = event
            .username()
            .map_or((nodes_after_dst.clone(), None), |u| {
                let node = EntityNode::User(u.clone());
                upsert_node(nodes_after_dst, node)
            });

        let (nodes_after_host, host_idx) = event
            .hostname()
            .map_or((nodes_after_user.clone(), None), |h| {
                let node = EntityNode::Host(h.clone());
                upsert_node(nodes_after_user, node)
            });

        let final_nodes = nodes_after_host;

        let new_edges = build_edges(
            src_idx,
            dst_idx,
            user_idx,
            host_idx,
            event.timestamp(),
            event.id().clone(),
            event.severity(),
        );

        let edges = self.edges.into_iter().chain(new_edges).collect();

        Self {
            nodes: final_nodes,
            edges,
        }
    }
}

fn upsert_node(nodes: Vec<EntityNode>, node: EntityNode) -> (Vec<EntityNode>, Option<NodeIndex>) {
    let pos = nodes.iter().position(|n| n == &node);
    let idx = NodeIndex(pos.unwrap_or(nodes.len()));
    // Conditionally extend: if node is new, fold it in; otherwise the fold is a no-op.
    let final_nodes = pos
        .is_none()
        .then_some(node)
        .into_iter()
        .fold(nodes, |ns, n| ns.into_iter().chain(std::iter::once(n)).collect());
    (final_nodes, Some(idx))
}

fn build_edges(
    src_idx: Option<NodeIndex>,
    dst_idx: Option<NodeIndex>,
    user_idx: Option<NodeIndex>,
    host_idx: Option<NodeIndex>,
    timestamp: EpochSeconds,
    event_id: EventId,
    severity: Severity,
) -> Vec<EntityEdge> {
    let network = src_idx.zip(dst_idx).map(|(s, d)| EntityEdge {
        source: s,
        target: d,
        kind: EdgeKind::NetworkFlow,
        timestamp,
        event_id: event_id.clone(),
        severity,
    });

    let user_host = user_idx.zip(host_idx).map(|(u, h)| EntityEdge {
        source: u,
        target: h,
        kind: EdgeKind::Authentication,
        timestamp,
        event_id: event_id.clone(),
        severity,
    });

    let user_dst = user_idx
        .zip(dst_idx)
        .filter(|(_, d)| host_idx != Some(*d))
        .map(|(u, d)| EntityEdge {
            source: u,
            target: d,
            kind: EdgeKind::Authentication,
            timestamp,
            event_id,
            severity,
        });

    network.into_iter()
        .chain(user_host)
        .chain(user_dst)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::artifact::EventId;
    use crate::event::schema::{
        EventName, NormalizedEventBuilder, RawLog, Severity, SourceFormat,
    };
    use crate::event::artifact::IpAddress;
    use crate::event::timestamp::EpochSeconds;

    fn make_event(src: &str, dst: &str) -> NormalizedEvent {
        NormalizedEventBuilder::new()
            .id(EventId::from_counter(0))
            .timestamp(EpochSeconds::new(1000))
            .source_format(SourceFormat::Cef)
            .name(EventName::new("test"))
            .severity(Severity::Medium)
            .source_ip(IpAddress::new(src))
            .destination_ip(IpAddress::new(dst))
            .raw(RawLog::new("raw"))
            .build()
            .unwrap_or_else(|_| std::process::exit(1))
    }

    #[test]
    fn empty_graph_has_no_nodes() {
        let g = EntityGraph::empty();
        assert!(g.nodes().is_empty());
        assert!(g.edges().is_empty());
    }

    #[test]
    fn add_event_creates_nodes_and_edges() {
        let event = make_event("10.0.0.1", "192.168.1.1");
        let g = EntityGraph::empty().add_event(&event);
        assert_eq!(g.nodes().len(), 2);
        assert_eq!(g.edges().len(), 1);
    }

    #[test]
    fn duplicate_nodes_are_deduplicated() {
        let e1 = make_event("10.0.0.1", "192.168.1.1");
        let e2 = make_event("10.0.0.1", "192.168.1.1");
        let g = EntityGraph::empty().add_event(&e1).add_event(&e2);
        assert_eq!(g.nodes().len(), 2);
        assert_eq!(g.edges().len(), 2);
    }

    #[test]
    fn new_destination_creates_new_node() {
        let e1 = make_event("10.0.0.1", "192.168.1.1");
        let e2 = make_event("10.0.0.1", "192.168.1.2");
        let g = EntityGraph::empty().add_event(&e1).add_event(&e2);
        assert_eq!(g.nodes().len(), 3);
    }
}
