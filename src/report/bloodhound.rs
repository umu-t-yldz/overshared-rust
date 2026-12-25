//! BloodHound CE **OpenGraph** export (roadmap B1).
//!
//! Emits a generic-graph JSON that BloodHound Community Edition (v8+) can ingest, carrying only the
//! **share edges overShared already collects** — `Computer → Share` (hosts) and
//! `Trustee → Share` (`CanRead` / `CanWrite`). It deliberately does **not** perform SharpHound-style
//! AD collection (sessions, GPOs, trusts, ACL-to-DA); it drops *share exposure* into a graph teams
//! already use.
//!
//! Payload shape (per the SpecterOps OpenGraph spec):
//! ```json
//! { "graph": { "nodes": [ {"id","kinds","properties"} ],
//!              "edges": [ {"start":{"value","match_by"},"end":{…},"kind","properties"} ] },
//!   "metadata": { "source_kind": "OverShared" } }
//! ```
//! Trustees are keyed by their **SID** when the backend resolved one, so an emitted trustee node
//! coincides with the matching AD principal BloodHound already holds (BloodHound keys principals by
//! SID) — the share edges then attach to real users/groups. When no SID is available the trustee is
//! a self-contained, name-keyed node, so the export is always valid on its own.

use crate::model::{AccessType, ScanResults, Share, ShareAcl};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const SRC_KIND: &str = "OverShared";
const KIND_COMPUTER: &str = "OverSharedComputer";
const KIND_SHARE: &str = "OverSharedShare";
const KIND_TRUSTEE: &str = "OverSharedTrustee";
const EDGE_HOSTS: &str = "OverSharedHostsShare";
const EDGE_CANREAD: &str = "OverSharedCanRead";
const EDGE_CANWRITE: &str = "OverSharedCanWrite";

type Props = BTreeMap<String, serde_json::Value>;

/// A BloodHound OpenGraph ingest payload.
#[derive(Debug, Serialize)]
pub struct OpenGraph {
    pub graph: Graph,
    pub metadata: Metadata,
}

#[derive(Debug, Serialize)]
pub struct Metadata {
    pub source_kind: String,
}

#[derive(Debug, Serialize)]
pub struct Graph {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

#[derive(Debug, Serialize)]
pub struct Node {
    pub id: String,
    pub kinds: Vec<String>,
    pub properties: Props,
}

#[derive(Debug, Serialize)]
pub struct Edge {
    pub start: EndRef,
    pub end: EndRef,
    pub kind: String,
    #[serde(skip_serializing_if = "Props::is_empty")]
    pub properties: Props,
}

/// A reference to one end of an edge: a node `value` matched `by` either `id` (default) or `name`.
#[derive(Debug, Serialize)]
pub struct EndRef {
    pub value: String,
    pub match_by: String,
}

impl OpenGraph {
    pub fn node_count(&self) -> usize {
        self.graph.nodes.len()
    }
    pub fn edge_count(&self) -> usize {
        self.graph.edges.len()
    }
}

fn str_val(s: &str) -> serde_json::Value {
    serde_json::Value::String(s.to_string())
}

fn by_id(id: &str) -> EndRef {
    EndRef {
        value: id.to_string(),
        match_by: "id".to_string(),
    }
}

fn computer_id(computer: &str) -> String {
    format!("overshared:computer:{}", computer.to_lowercase())
}

fn share_id(computer: &str, share: &str) -> String {
    format!(
        "overshared:share:{}\\{}",
        computer.to_lowercase(),
        share.to_lowercase()
    )
}

/// Looks like a real SID (`S-1-...`) we can key a principal by.
fn is_sid(s: &str) -> bool {
    s.starts_with("S-1-") || s.starts_with("s-1-")
}

/// Node id for a trustee: its SID (uppercased, so it aligns with BloodHound's AD principal nodes)
/// when known, otherwise a self-contained name-keyed id.
fn trustee_id(a: &ShareAcl) -> String {
    match a.sid.as_deref() {
        Some(s) if is_sid(s) => s.to_uppercase(),
        _ => format!("overshared:trustee:{}", a.identity.to_lowercase()),
    }
}

fn computer_node(id: String, computer: &str) -> Node {
    let mut p = Props::new();
    p.insert("name".into(), str_val(computer));
    p.insert("displayname".into(), str_val(computer));
    Node {
        id,
        kinds: vec![KIND_COMPUTER.to_string()],
        properties: p,
    }
}

fn share_node(id: String, share: &Share) -> Node {
    let mut p = Props::new();
    p.insert(
        "name".into(),
        str_val(&format!("\\\\{}\\{}", share.computer, share.name)),
    );
    p.insert("sharename".into(), str_val(&share.name));
    p.insert("computer".into(), str_val(&share.computer));
    if let Some(path) = &share.path {
        p.insert("path".into(), str_val(path));
    }
    if let Some(remark) = &share.remark {
        p.insert("remark".into(), str_val(remark));
    }
    Node {
        id,
        kinds: vec![KIND_SHARE.to_string()],
        properties: p,
    }
}

fn trustee_node(id: String, a: &ShareAcl) -> Node {
    let mut p = Props::new();
    p.insert("name".into(), str_val(&a.identity));
    p.insert("displayname".into(), str_val(&a.identity));
    if let Some(sid) = a.sid.as_deref().filter(|s| is_sid(s)) {
        p.insert("objectid".into(), str_val(&sid.to_uppercase()));
    }
    Node {
        id,
        kinds: vec![KIND_TRUSTEE.to_string()],
        properties: p,
    }
}

/// Coarse access the permission string grants: `(can_read, can_write)`. A `Custom` mask is treated
/// as read-only (its raw value is carried on the edge for an analyst to inspect) so the export does
/// not invent a write path that may not exist.
fn rights(permission: &str) -> (bool, bool) {
    match permission {
        "Full Control" | "Change" => (true, true),
        "Read" => (true, false),
        _ => (true, false),
    }
}

/// Build the OpenGraph payload from a scan's shares + ACLs. Only `Allow` ACEs become access edges.
pub fn build(r: &ScanResults) -> OpenGraph {
    let mut nodes: BTreeMap<String, Node> = BTreeMap::new();
    let mut edges: Vec<Edge> = Vec::new();
    // Dedup edges on (start, end, kind): a trustee can appear in several ACEs that fold to the same
    // capability, and a trustee reaches a share once per capability.
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();

    let mut add_edge = |start: &str, end: &str, kind: &str, permission: Option<&str>| {
        let key = (start.to_string(), end.to_string(), kind.to_string());
        if !seen.insert(key) {
            return;
        }
        let mut props = Props::new();
        if let Some(p) = permission {
            props.insert("permission".into(), str_val(p));
        }
        edges.push(Edge {
            start: by_id(start),
            end: by_id(end),
            kind: kind.to_string(),
            properties: props,
        });
    };

    for share in &r.shares {
        let cid = computer_id(&share.computer);
        nodes
            .entry(cid.clone())
            .or_insert_with(|| computer_node(cid.clone(), &share.computer));
        let sid = share_id(&share.computer, &share.name);
        nodes
            .entry(sid.clone())
            .or_insert_with(|| share_node(sid.clone(), share));
        add_edge(&cid, &sid, EDGE_HOSTS, None);

        for a in &share.acls {
            if a.access_type != AccessType::Allow {
                continue;
            }
            let tid = trustee_id(a);
            nodes
                .entry(tid.clone())
                .or_insert_with(|| trustee_node(tid.clone(), a));
            let (read, write) = rights(&a.permissions);
            if read {
                add_edge(&tid, &sid, EDGE_CANREAD, Some(&a.permissions));
            }
            if write {
                add_edge(&tid, &sid, EDGE_CANWRITE, Some(&a.permissions));
            }
        }
    }

    OpenGraph {
        graph: Graph {
            nodes: nodes.into_values().collect(),
            edges,
        },
        metadata: Metadata {
            source_kind: SRC_KIND.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Computer, ScanResults, Share, ShareAcl};

    fn acl(identity: &str, perms: &str, sid: Option<&str>, allow: bool) -> ShareAcl {
        ShareAcl {
            computer: "FS01".into(),
            share_name: "Finance".into(),
            share_path: None,
            share_remark: None,
            identity: identity.into(),
            permissions: perms.into(),
            access_type: if allow {
                AccessType::Allow
            } else {
                AccessType::Deny
            },
            sid: sid.map(|s| s.into()),
        }
    }

    fn results(acls: Vec<ShareAcl>) -> ScanResults {
        ScanResults {
            computers: vec![Computer::new("FS01")],
            shares: vec![Share {
                computer: "FS01".into(),
                name: "Finance".into(),
                path: Some("C:\\Finance".into()),
                remark: None,
                acls,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn builds_computer_share_and_hosts_edge() {
        let g = build(&results(vec![]));
        // One computer node, one share node, one HostsShare edge.
        assert!(g.graph.nodes.iter().any(|n| n.kinds == [KIND_COMPUTER]));
        assert!(g.graph.nodes.iter().any(|n| n.kinds == [KIND_SHARE]));
        assert_eq!(
            g.graph
                .edges
                .iter()
                .filter(|e| e.kind == EDGE_HOSTS)
                .count(),
            1
        );
        assert_eq!(g.metadata.source_kind, "OverShared");
    }

    #[test]
    fn trustee_with_sid_is_keyed_by_uppercased_sid() {
        let g = build(&results(vec![acl(
            "DEMO\\Domain Users",
            "Read",
            Some("S-1-5-21-1-2-3-513"),
            true,
        )]));
        let t = g
            .graph
            .nodes
            .iter()
            .find(|n| n.kinds == [KIND_TRUSTEE])
            .expect("trustee node");
        assert_eq!(t.id, "S-1-5-21-1-2-3-513");
        assert_eq!(t.properties["objectid"], str_val("S-1-5-21-1-2-3-513"));
        // The CanRead edge references that SID by id, so it merges with BloodHound's AD principal.
        let e = g
            .graph
            .edges
            .iter()
            .find(|e| e.kind == EDGE_CANREAD)
            .expect("CanRead edge");
        assert_eq!(e.start.value, "S-1-5-21-1-2-3-513");
        assert_eq!(e.start.match_by, "id");
    }

    #[test]
    fn trustee_without_sid_is_self_contained() {
        let g = build(&results(vec![acl("Everyone", "Read", None, true)]));
        let t = g
            .graph
            .nodes
            .iter()
            .find(|n| n.kinds == [KIND_TRUSTEE])
            .expect("trustee node");
        assert_eq!(t.id, "overshared:trustee:everyone");
    }

    #[test]
    fn full_control_yields_both_read_and_write_edges() {
        let g = build(&results(vec![acl("Everyone", "Full Control", None, true)]));
        assert_eq!(
            g.graph
                .edges
                .iter()
                .filter(|e| e.kind == EDGE_CANREAD)
                .count(),
            1
        );
        assert_eq!(
            g.graph
                .edges
                .iter()
                .filter(|e| e.kind == EDGE_CANWRITE)
                .count(),
            1
        );
    }

    #[test]
    fn read_only_has_no_write_edge() {
        let g = build(&results(vec![acl("Everyone", "Read", None, true)]));
        assert!(g.graph.edges.iter().all(|e| e.kind != EDGE_CANWRITE));
    }

    #[test]
    fn deny_ace_produces_no_access_edge() {
        let g = build(&results(vec![acl("Everyone", "Full Control", None, false)]));
        // Only the HostsShare edge; no CanRead/CanWrite from a Deny ACE.
        assert!(g.graph.edges.iter().all(|e| e.kind == EDGE_HOSTS));
    }

    #[test]
    fn duplicate_capability_edges_are_deduped() {
        // Two ACEs for the same trustee that both grant read collapse to one CanRead edge.
        let g = build(&results(vec![
            acl("Everyone", "Read", None, true),
            acl("Everyone", "Read", None, true),
        ]));
        assert_eq!(
            g.graph
                .edges
                .iter()
                .filter(|e| e.kind == EDGE_CANREAD)
                .count(),
            1
        );
    }

    #[test]
    fn serializes_to_opengraph_shape() {
        let g = build(&results(vec![acl("Everyone", "Read", None, true)]));
        let v = serde_json::to_value(&g).unwrap();
        assert!(v["graph"]["nodes"].is_array());
        assert!(v["graph"]["edges"].is_array());
        assert_eq!(v["metadata"]["source_kind"], "OverShared");
        // Edge end refs carry value + match_by.
        let e = &v["graph"]["edges"][0];
        assert!(e["start"]["value"].is_string());
        assert_eq!(e["start"]["match_by"], "id");
    }
}
