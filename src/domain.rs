// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:CMDB
// SPDX-License-Identifier: Apache-2.0

//! Pure domain logic: the dependency graph walk and the reconciliation diff.
//!
//! The traversal is the service's most consequential computation: it answers
//! "what does this change touch". Three properties are reported independently
//! because a bounded answer, an answer with a known hole, and an answer that
//! under-counts fan-out are three different risks to weigh
//! (`DESIGN.md` section 2):
//!
//! - `truncated` - the depth cap stopped the walk, so the set may be larger.
//! - `is_complete` - every path reached a real endpoint, so there is no
//!   unconnected end.
//! - `is_split` - a path crossed a breakout, so one target reaches several.
//!
//! The walk itself lives here, over an in-memory edge set, so the graph
//! reasoning is proved by unit tests rather than by a database run.

use std::collections::{HashMap, HashSet, VecDeque};
use uuid::Uuid;

use serv8::cmdb::contracts::{DriftKind, EdgeKind, TraversalDirection};

/// One edge as the traversal reads it.
#[derive(Debug, Clone)]
pub struct WalkEdge {
    /// Where it starts.
    pub from: Uuid,
    /// Where it ends.
    pub to: Uuid,
    /// The relationship.
    pub kind: EdgeKind,
    /// Whether the hop is transparent in path reporting.
    pub pass_through: bool,
    /// Whether the edge is a breakout.
    pub is_positional: bool,
}

/// One configuration item as the traversal reads it.
#[derive(Debug, Clone)]
pub struct WalkNode {
    /// The item.
    pub id: Uuid,
    /// Whether it collapses in path reporting.
    pub pass_through: bool,
}

/// The traversal's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkResult {
    /// The affected items, excluding the roots and excluding pass-through hops
    /// from the reported set.
    pub affected: Vec<Uuid>,
    /// The depth reached.
    pub max_depth: u8,
    /// The depth cap stopped the walk.
    pub truncated: bool,
    /// Every path reached a real endpoint.
    pub is_complete: bool,
    /// A path crossed a breakout.
    pub is_split: bool,
}

/// Walk the graph from a set of roots.
///
/// Pass-through items collapse in the reported set while remaining real items in
/// the graph: a transparent hop does not fragment a path and does not appear in
/// the answer as if it were a target. A breakout marks the answer split, because
/// one target reaching several under-counts fan-out.
pub fn traverse(
    nodes: &[WalkNode],
    edges: &[WalkEdge],
    roots: &[Uuid],
    direction: TraversalDirection,
    depth_cap: u8,
) -> WalkResult {
    let pass_through: HashSet<Uuid> = nodes
        .iter()
        .filter(|n| n.pass_through)
        .map(|n| n.id)
        .collect();
    let known: HashSet<Uuid> = nodes.iter().map(|n| n.id).collect();

    // Adjacency by direction.
    let mut forward: HashMap<Uuid, Vec<&WalkEdge>> = HashMap::new();
    let mut backward: HashMap<Uuid, Vec<&WalkEdge>> = HashMap::new();
    for e in edges {
        forward.entry(e.from).or_default().push(e);
        backward.entry(e.to).or_default().push(e);
    }

    let mut visited: HashSet<Uuid> = roots.iter().copied().collect();
    let mut queue: VecDeque<(Uuid, u8)> = roots.iter().map(|r| (*r, 0u8)).collect();
    let mut reported: Vec<Uuid> = Vec::new();
    let mut max_depth = 0u8;
    let mut truncated = false;
    let mut is_complete = true;
    let mut is_split = false;

    while let Some((current, depth)) = queue.pop_front() {
        if depth >= depth_cap {
            // The cap stopped the walk: the answer is bounded, not wrong.
            if has_outgoing(&forward, &backward, current, direction, &visited) {
                truncated = true;
            }
            continue;
        }

        let next_edges: Vec<&WalkEdge> = match direction {
            TraversalDirection::Downstream => forward.get(&current).cloned().unwrap_or_default(),
            TraversalDirection::Upstream => backward.get(&current).cloned().unwrap_or_default(),
            TraversalDirection::Both => {
                let mut v = forward.get(&current).cloned().unwrap_or_default();
                v.extend(backward.get(&current).cloned().unwrap_or_default());
                v
            }
        };

        for e in next_edges {
            if e.is_positional {
                is_split = true;
            }
            let neighbour = match direction {
                TraversalDirection::Upstream => e.from,
                _ => e.to,
            };
            // A neighbour that is not a recorded item is an unconnected end: the
            // answer has a hole rather than being merely long.
            if !known.contains(&neighbour) {
                is_complete = false;
                continue;
            }
            if visited.insert(neighbour) {
                max_depth = max_depth.max(depth + 1);
                if !pass_through.contains(&neighbour) {
                    reported.push(neighbour);
                }
                // A pass-through hop still continues the walk, which is the
                // whole point of the flag.
                queue.push_back((neighbour, depth + 1));
            }
        }
    }

    reported.sort();
    reported.dedup();
    WalkResult {
        affected: reported,
        max_depth,
        truncated,
        is_complete,
        is_split,
    }
}

fn has_outgoing(
    forward: &HashMap<Uuid, Vec<&WalkEdge>>,
    backward: &HashMap<Uuid, Vec<&WalkEdge>>,
    node: Uuid,
    direction: TraversalDirection,
    visited: &HashSet<Uuid>,
) -> bool {
    let candidates: Vec<&WalkEdge> = match direction {
        TraversalDirection::Downstream => forward.get(&node).cloned().unwrap_or_default(),
        TraversalDirection::Upstream => backward.get(&node).cloned().unwrap_or_default(),
        TraversalDirection::Both => {
            let mut v = forward.get(&node).cloned().unwrap_or_default();
            v.extend(backward.get(&node).cloned().unwrap_or_default());
            v
        }
    };
    candidates.iter().any(|e| {
        let neighbour = match direction {
            TraversalDirection::Upstream => e.from,
            _ => e.to,
        };
        !visited.contains(&neighbour)
    })
}

/// One observation from a discovery run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// The source's identifier for the asset.
    pub external_ref: String,
    /// The class the source reports.
    pub class: String,
    /// The asset's name.
    pub name: String,
}

/// One recorded item, as the reconciliation reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedItem {
    /// The recorded external reference, when it has one.
    pub external_ref: Option<String>,
    /// Its recorded name.
    pub name: String,
}

/// One reconciliation finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// What kind of divergence.
    pub kind: DriftKind,
    /// The external reference the finding concerns.
    pub external_ref: String,
    /// A human-readable explanation.
    pub detail: String,
}

/// Diff observations against recorded state.
///
/// Discovery never writes the recorded state. It writes observations, and the
/// difference becomes findings. An observation with no recorded counterpart is
/// **unauthorised**, not a new configuration item: creating the item silently
/// would make "unauthorised asset" an impossible report.
pub fn reconcile(recorded: &[RecordedItem], observed: &[Observation]) -> Vec<Finding> {
    let recorded_refs: HashSet<&str> = recorded
        .iter()
        .filter_map(|r| r.external_ref.as_deref())
        .collect();
    let observed_refs: HashSet<&str> = observed.iter().map(|o| o.external_ref.as_str()).collect();

    let mut findings = Vec::new();

    for o in observed {
        if !recorded_refs.contains(o.external_ref.as_str()) {
            findings.push(Finding {
                kind: DriftKind::Unauthorised,
                external_ref: o.external_ref.clone(),
                detail: format!(
                    "observed {} '{}' has no recorded counterpart",
                    o.class, o.name
                ),
            });
        }
    }

    for r in recorded {
        let Some(ext) = r.external_ref.as_deref() else {
            continue;
        };
        if !observed_refs.contains(ext) {
            findings.push(Finding {
                kind: DriftKind::Missing,
                external_ref: ext.to_string(),
                detail: format!("recorded item '{}' was not observed", r.name),
            });
        }
    }

    // Stable order so two runs over the same inputs produce the same report.
    findings
        .sort_by(|a, b| (a.kind_label(), &a.external_ref).cmp(&(b.kind_label(), &b.external_ref)));
    findings
}

impl Finding {
    fn kind_label(&self) -> &'static str {
        match self.kind {
            DriftKind::Unauthorised => "unauthorised",
            DriftKind::ChangedOutsideChange => "changed_outside_change",
            DriftKind::Missing => "missing",
            DriftKind::AttributeDrift => "attribute_drift",
        }
    }
}

/// The class vocabulary, as a closed set.
pub const KNOWN_CLASSES: [&str; 7] = [
    "server",
    "application",
    "api",
    "database",
    "network",
    "service",
    "endpoint",
];

/// Whether a class string is in the declared vocabulary.
pub fn class_is_known(class: &str) -> bool {
    KNOWN_CLASSES.contains(&class)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: Uuid, pass_through: bool) -> WalkNode {
        WalkNode { id, pass_through }
    }

    fn edge(from: Uuid, to: Uuid) -> WalkEdge {
        WalkEdge {
            from,
            to,
            kind: EdgeKind::DependsOn,
            pass_through: false,
            is_positional: false,
        }
    }

    #[test]
    fn a_simple_chain_reports_the_downstream_set() {
        let (a, b, c) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let nodes = vec![node(a, false), node(b, false), node(c, false)];
        let edges = vec![edge(a, b), edge(b, c)];
        let result = traverse(&nodes, &edges, &[a], TraversalDirection::Downstream, 6);
        assert_eq!(result.affected, vec![b, c]);
        assert!(result.is_complete);
        assert!(!result.truncated);
    }

    #[test]
    fn the_root_is_never_in_its_own_blast_radius() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let nodes = vec![node(a, false), node(b, false)];
        let edges = vec![edge(a, b)];
        let result = traverse(&nodes, &edges, &[a], TraversalDirection::Downstream, 6);
        assert!(!result.affected.contains(&a));
    }

    #[test]
    fn a_pass_through_item_collapses_but_continues_the_walk() {
        let (a, hop, c) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let nodes = vec![node(a, false), node(hop, true), node(c, false)];
        let edges = vec![edge(a, hop), edge(hop, c)];
        let result = traverse(&nodes, &edges, &[a], TraversalDirection::Downstream, 6);
        // The hop is not reported, but the item beyond it is.
        assert_eq!(result.affected, vec![c]);
    }

    #[test]
    fn the_depth_cap_reports_truncation() {
        let ids: Vec<Uuid> = (1..=5).map(Uuid::from_u128).collect();
        let nodes: Vec<WalkNode> = ids.iter().map(|i| node(*i, false)).collect();
        let edges: Vec<WalkEdge> = ids.windows(2).map(|w| edge(w[0], w[1])).collect();
        let result = traverse(&nodes, &edges, &[ids[0]], TraversalDirection::Downstream, 2);
        assert!(result.truncated, "the cap stopped a walk with more to see");
        assert!(result.affected.len() < 4);
    }

    #[test]
    fn a_cap_that_coincides_with_the_end_is_not_truncated() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let nodes = vec![node(a, false), node(b, false)];
        let edges = vec![edge(a, b)];
        let result = traverse(&nodes, &edges, &[a], TraversalDirection::Downstream, 1);
        assert!(!result.truncated);
        assert_eq!(result.affected, vec![b]);
    }

    #[test]
    fn an_unknown_neighbour_is_an_incomplete_answer() {
        let (a, ghost) = (Uuid::from_u128(1), Uuid::from_u128(9));
        let nodes = vec![node(a, false)];
        let edges = vec![edge(a, ghost)];
        let result = traverse(&nodes, &edges, &[a], TraversalDirection::Downstream, 6);
        assert!(
            !result.is_complete,
            "an unrecorded end is a hole, not a target"
        );
        assert!(result.affected.is_empty());
    }

    #[test]
    fn a_breakout_marks_the_answer_split() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let nodes = vec![node(a, false), node(b, false)];
        let edges = vec![WalkEdge {
            is_positional: true,
            ..edge(a, b)
        }];
        let result = traverse(&nodes, &edges, &[a], TraversalDirection::Downstream, 6);
        assert!(result.is_split, "a breakout under-counts fan-out");
    }

    #[test]
    fn a_cycle_does_not_loop() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let nodes = vec![node(a, false), node(b, false)];
        let edges = vec![edge(a, b), edge(b, a)];
        let result = traverse(&nodes, &edges, &[a], TraversalDirection::Both, 6);
        assert_eq!(result.affected, vec![b]);
    }

    #[test]
    fn upstream_walks_the_other_way() {
        let (a, b, c) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let nodes = vec![node(a, false), node(b, false), node(c, false)];
        let edges = vec![edge(a, b), edge(b, c)];
        let result = traverse(&nodes, &edges, &[c], TraversalDirection::Upstream, 6);
        assert_eq!(result.affected, vec![a, b]);
    }

    #[test]
    fn an_observed_asset_with_no_recorded_counterpart_is_unauthorised() {
        let recorded = vec![RecordedItem {
            external_ref: Some("srv-1".into()),
            name: "web-1".into(),
        }];
        let observed = vec![Observation {
            external_ref: "srv-2".into(),
            class: "server".into(),
            name: "rogue".into(),
        }];
        let findings = reconcile(&recorded, &observed);
        assert_eq!(findings.len(), 2);
        assert!(findings
            .iter()
            .any(|f| f.kind == DriftKind::Unauthorised && f.external_ref == "srv-2"));
        // The recorded item was not in the observation either, so it is missing.
        assert!(findings
            .iter()
            .any(|f| f.kind == DriftKind::Missing && f.external_ref == "srv-1"));
    }

    #[test]
    fn reconciliation_never_invents_a_configuration_item() {
        let findings = reconcile(
            &[],
            &[Observation {
                external_ref: "srv-9".into(),
                class: "server".into(),
                name: "new".into(),
            }],
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, DriftKind::Unauthorised);
    }

    #[test]
    fn matching_observations_produce_no_findings() {
        let recorded = vec![RecordedItem {
            external_ref: Some("srv-1".into()),
            name: "web-1".into(),
        }];
        let observed = vec![Observation {
            external_ref: "srv-1".into(),
            class: "server".into(),
            name: "web-1".into(),
        }];
        assert!(reconcile(&recorded, &observed).is_empty());
    }

    #[test]
    fn the_class_vocabulary_is_closed() {
        assert!(class_is_known("server"));
        assert!(!class_is_known("widget"));
    }
}
