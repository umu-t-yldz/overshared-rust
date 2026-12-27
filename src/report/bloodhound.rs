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
//!
//! ## B2 sensitivity + reachability enrichment
//!
//! Each share node additionally carries the B2 exposure signal reused from
//! [`crate::report::reachability`] — as **properties only** (no new edge kind, no new output file):
//! `sensitive` (bool), `interestingfiles`, `secretcount`, `contentmatches` (counts), `dataexposure`
//! (bool), and `role` (the fingerprint label, present only when known). Each `CanRead`/`CanWrite`
//! access edge carries `via` (`direct-ace` / `broad-group`, the breadth of the trustee named on the
//! ACE) and `sensitive` (whether the reached share is sensitive); the `HostsShare` edge stays
//! property-free.
//!
//! **No-secret-values invariant:** the graph never contains recovered secret *material* — only
//! counts and classifications. `secretcount` is deliberately named to make clear it is a count, not
//! a value. Secret values, usernames, secret kinds, content-rule reasons and interesting-file names
//! are all omitted.
//!
//! This enrichment is still **properties only**: it performs NO SharpHound-style AD pathing and NO
//! group-membership expansion — a broad group is flagged by its name/SID on the ACE alone.
//!
//! ## Custom-node styling
//!
//! With `--bloodhound`, a companion [`CUSTOM_NODES_FILE`] is written next to `bloodhound.json`: the
//! exact `POST /api/v2/custom-nodes` request body that styles overShared's custom node kinds in
//! BloodHound CE with Font Awesome icons + colors. Only the three NODE kinds are styled — CE's
//! custom-nodes API is keyed by node kind, so the edge kinds (`…HostsShare` / `…CanRead` /
//! `…CanWrite`) and the `OverShared` source kind cannot be styled. POST the body once; the API
//! returns `409 Conflict` if a kind already exists, in which case
//! `PUT /api/v2/custom-nodes/{kind}` with a `{"config": {…}}` body updates it instead. The v9
//! extension-schema mechanism is deliberately NOT emitted — it would require renaming the kinds to a
//! `<namespace>_` form and break existing consumers of `bloodhound.json`.

use crate::model::{AccessType, ScanResults, Share, ShareAcl};
use crate::report::reachability::{self, Sensitivity, Via};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const SRC_KIND: &str = "OverShared";
const KIND_COMPUTER: &str = "OverSharedComputer";
const KIND_SHARE: &str = "OverSharedShare";
const KIND_TRUSTEE: &str = "OverSharedTrustee";
const EDGE_HOSTS: &str = "OverSharedHostsShare";
const EDGE_CANREAD: &str = "OverSharedCanRead";
const EDGE_CANWRITE: &str = "OverSharedCanWrite";

/// The literal `icon.type` BloodHound CE expects for a Font Awesome glyph.
const FA_TYPE: &str = "font-awesome";

/// `(kind, Font-Awesome glyph, hex color)` for each custom NODE kind overShared emits. Keyed off
/// the same `KIND_*` consts the node builders use, so the styling keys can never drift from the
/// kinds actually emitted into `bloodhound.json`. The glyphs are free-solid names (no `fa-` prefix)
/// that exist in both FA5 and FA6.
const NODE_STYLES: [(&str, &str, &str); 3] = [
    (KIND_COMPUTER, "server", "#4D93D9"),
    (KIND_SHARE, "folder-open", "#F5A623"),
    (KIND_TRUSTEE, "users", "#7ED321"),
];

/// Companion file written next to `bloodhound.json`: the `POST /api/v2/custom-nodes` request body.
pub const CUSTOM_NODES_FILE: &str = "bloodhound-custom-nodes.json";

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

fn num_val(n: usize) -> serde_json::Value {
    serde_json::Value::Number((n as u64).into())
}

fn bool_val(b: bool) -> serde_json::Value {
    serde_json::Value::Bool(b)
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

fn share_node(id: String, share: &Share, sens: &Sensitivity, sensitive: bool) -> Node {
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
    // B2 sensitivity signal — counts and flags only, NEVER secret material (see module docs).
    p.insert("sensitive".into(), bool_val(sensitive));
    p.insert("interestingfiles".into(), num_val(sens.interesting_files));
    p.insert("secretcount".into(), num_val(sens.secrets));
    p.insert("contentmatches".into(), num_val(sens.content_matches));
    p.insert("dataexposure".into(), bool_val(sens.data_exposure));
    if let Some(role) = &sens.role {
        p.insert("role".into(), str_val(role));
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

/// Coarse `(can_read, can_write)` an ACE grants. Classifies from the raw access mask when the
/// backend provided one — precise across *every* mask, including the pure backend's non-standard
/// `Custom` masks and the Windows-native composite strings (`Read/Write`, `Write`, …) that a
/// whole-string match would otherwise collapse to read-only and drop the CanWrite (binary-planting)
/// edge. Falls back to parsing the permission string only when no mask is available (old
/// `results.json` baselines).
pub(crate) fn rights(a: &ShareAcl) -> (bool, bool) {
    match a.access_mask {
        Some(mask) => (mask_grants_read(mask), mask_grants_write(mask)),
        None => rights_from_str(&a.permissions),
    }
}

pub(crate) fn mask_grants_read(mask: u32) -> bool {
    const FILE_READ_DATA: u32 = 0x0000_0001;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    mask & (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL) != 0
}

pub(crate) fn mask_grants_write(mask: u32) -> bool {
    const FILE_WRITE_DATA: u32 = 0x0000_0002;
    const FILE_APPEND_DATA: u32 = 0x0000_0004;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    mask & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL) != 0
}

/// String fallback when no access mask is present. Recognizes the standard share buckets and the
/// Windows-native composite forms (`Read/Write`, `Write`, `Write/Execute`, …).
pub(crate) fn rights_from_str(p: &str) -> (bool, bool) {
    let p = p.to_ascii_lowercase();
    if p == "full control" || p == "change" {
        return (true, true);
    }
    if p == "read" {
        return (true, false);
    }
    let write =
        p.contains("write") || p.contains("full") || p.contains("change") || p.contains("all");
    // A value with no recognizable token (e.g. "Custom", a hex mask) still represents *some* access,
    // so it surfaces as readable; its raw string is carried on the edge for an analyst.
    let read = p.contains("read")
        || p.contains("full")
        || p.contains("change")
        || p.contains("all")
        || !write;
    (read, write)
}

/// Rank a permission string so the most-permissive ACE wins the edge's displayed `permission`.
fn perm_rank(p: &str) -> u8 {
    match p {
        "Full Control" => 5,
        "Change" => 4,
        _ => {
            let l = p.to_ascii_lowercase();
            if l.contains("write") {
                3
            } else if l == "read" {
                1
            } else {
                2 // Custom / hex / other
            }
        }
    }
}

/// A trustee's folded capability across all its `Allow` ACEs on one share: unioned read/write, the
/// most-permissive permission label (by `rank`), and whether *any* folded ACE named a broad
/// well-known group (`broad` wins across the fold → the edge's `via`).
struct Cap {
    read: bool,
    write: bool,
    perm: String,
    rank: u8,
    broad: bool,
}

/// Build the OpenGraph payload from a scan's shares + ACLs. Only `Allow` ACEs become access edges.
/// Share nodes and access edges carry the B2 sensitivity/reachability signal as properties (see the
/// module docs); the computation reuses [`reachability::ShareSignals`] and performs no AD pathing.
pub fn build(r: &ScanResults) -> OpenGraph {
    let signals = reachability::ShareSignals::build(r);
    let mut nodes: BTreeMap<String, Node> = BTreeMap::new();
    let mut edges: Vec<Edge> = Vec::new();
    // Dedup edges on (start, end, kind): a trustee can appear in several ACEs that fold to the same
    // capability, and a trustee reaches a share once per capability.
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();

    let mut add_edge = |start: &str,
                        end: &str,
                        kind: &str,
                        permission: Option<&str>,
                        extra: Option<(Via, bool)>| {
        let key = (start.to_string(), end.to_string(), kind.to_string());
        if !seen.insert(key) {
            return;
        }
        let mut props = Props::new();
        if let Some(p) = permission {
            props.insert("permission".into(), str_val(p));
        }
        // Access edges carry the reachability signal; the HostsShare edge passes `None`.
        if let Some((via, sensitive)) = extra {
            props.insert("via".into(), str_val(via.token()));
            props.insert("sensitive".into(), bool_val(sensitive));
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

        // B2 signal for this share: gating counts + role, and whether the share is sensitive.
        let mut sens = signals.markers(share);
        sens.role = signals.role(share);
        let sensitive = reachability::ShareSignals::is_sensitive(share, &sens);

        let sid = share_id(&share.computer, &share.name);
        nodes
            .entry(sid.clone())
            .or_insert_with(|| share_node(sid.clone(), share, &sens, sensitive));
        add_edge(&cid, &sid, EDGE_HOSTS, None, None);

        // Aggregate each trustee's capability across all its Allow ACEs on this share, keeping the
        // most-permissive permission label so a low-rank ACE ("Read") seen before a high-rank one
        // ("Full Control") does not understate the edge.
        let mut caps: BTreeMap<String, Cap> = BTreeMap::new();
        for a in &share.acls {
            if a.access_type != AccessType::Allow {
                continue;
            }
            // Within one scan every ACE comes from a single backend, so a given principal is keyed
            // consistently (pure backend: always by SID; Windows-native: always by name) — the two
            // keyings never mix for the same trustee, so its edges don't fragment across nodes.
            let tid = trustee_id(a);
            nodes
                .entry(tid.clone())
                .or_insert_with(|| trustee_node(tid.clone(), a));
            let (read, write) = rights(a);
            let rank = perm_rank(&a.permissions);
            let broad = reachability::via_for(a) == Via::BroadGroup;
            let e = caps.entry(tid).or_insert_with(|| Cap {
                read: false,
                write: false,
                perm: a.permissions.clone(),
                rank,
                broad: false,
            });
            e.read |= read;
            e.write |= write;
            // Broad wins across folded ACEs: if any ACE for this trustee is a broad group, the
            // reach is via a broad group.
            e.broad |= broad;
            if rank >= e.rank {
                e.rank = rank;
                e.perm = a.permissions.clone();
            }
        }
        for (tid, cap) in caps {
            let via = if cap.broad {
                Via::BroadGroup
            } else {
                Via::DirectAce
            };
            let extra = Some((via, sensitive));
            if cap.read {
                add_edge(&tid, &sid, EDGE_CANREAD, Some(&cap.perm), extra);
            }
            if cap.write {
                add_edge(&tid, &sid, EDGE_CANWRITE, Some(&cap.perm), extra);
            }
        }
    }

    // Determinism: nodes are already ordered by id (BTreeMap) and each Props is key-sorted
    // (BTreeMap); sort the edges by their unique (start, end, kind) triple so two runs over the same
    // scan serialize identically regardless of share/ACE iteration order.
    edges.sort_by(|a, b| {
        a.start
            .value
            .cmp(&b.start.value)
            .then_with(|| a.end.value.cmp(&b.end.value))
            .then_with(|| a.kind.cmp(&b.kind))
    });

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

/// The `POST /api/v2/custom-nodes` request body: each custom NODE kind mapped to its icon. A
/// `BTreeMap` key order + the fixed field order of [`Icon`] make the serialization deterministic.
#[derive(Debug, Serialize)]
pub struct CustomNodes {
    pub custom_types: BTreeMap<String, CustomType>,
}

/// One custom-node kind's styling entry.
#[derive(Debug, Serialize)]
pub struct CustomType {
    pub icon: Icon,
}

/// A Font Awesome icon: `type` (always [`FA_TYPE`]), a free-solid glyph `name` (no `fa-` prefix),
/// and a `#RRGGBB` color.
#[derive(Debug, Serialize)]
pub struct Icon {
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub color: String,
}

/// Build the BloodHound CE custom-node styling payload from [`NODE_STYLES`]. Takes no
/// [`ScanResults`]: it is static, built from consts only, so it can never carry scan data or
/// recovered secret material into the styling file.
pub fn custom_nodes() -> CustomNodes {
    let custom_types = NODE_STYLES
        .iter()
        .map(|(kind, name, color)| {
            (
                (*kind).to_string(),
                CustomType {
                    icon: Icon {
                        kind: FA_TYPE.to_string(),
                        name: (*name).to_string(),
                        color: (*color).to_string(),
                    },
                },
            )
        })
        .collect();
    CustomNodes { custom_types }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Computer, ContentMatch, FileEntry, Finding, RiskLevel, ScanResults, SecretFinding, Share,
        ShareAcl,
    };

    fn acl(identity: &str, perms: &str, sid: Option<&str>, allow: bool) -> ShareAcl {
        acl_mask(identity, perms, sid, allow, None)
    }

    fn acl_mask(
        identity: &str,
        perms: &str,
        sid: Option<&str>,
        allow: bool,
        mask: Option<u32>,
    ) -> ShareAcl {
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
            access_mask: mask,
        }
    }

    fn results(acls: Vec<ShareAcl>) -> ScanResults {
        results_named("Finance", acls)
    }

    /// A one-share scan on FS01 with a chosen share name (no markers → non-sensitive).
    fn results_named(share_name: &str, acls: Vec<ShareAcl>) -> ScanResults {
        ScanResults {
            computers: vec![Computer::new("FS01")],
            shares: vec![Share {
                computer: "FS01".into(),
                name: share_name.into(),
                path: Some(format!("C:\\{share_name}")),
                remark: None,
                acls,
            }],
            ..Default::default()
        }
    }

    // --- B2 sensitivity fixtures. Each uses a distinctive sentinel so `no_secret_values_in_graph`
    // can assert none of the underlying material leaks into the exported graph. ---

    const SENTINEL_FILE: &str = "project-topsecret.pfx";
    const SENTINEL_SECRET: &str = "S3ntinel-P4ss-Value!";
    const SENTINEL_USER: &str = "svc-sentinel-acct";
    const SENTINEL_KIND: &str = "gpp-cpassword";
    const SENTINEL_REASON: &str = "contains sentinel 'password=' assignment";

    fn interesting_file(share: &str) -> FileEntry {
        FileEntry {
            computer: "FS01".into(),
            share_name: share.into(),
            unc_path: format!("\\\\FS01\\{share}\\{SENTINEL_FILE}"),
            relative_path: format!("\\{SENTINEL_FILE}"),
            is_dir: false,
            size: 10,
            created: None,
            modified: None,
            accessed: None,
            interesting: true,
            interest_reason: Some("Certificate / key".into()),
            owner: None,
            group: None,
            ntfs_acls: Vec::new(),
            content: None,
        }
    }

    fn secret_finding(share: &str) -> SecretFinding {
        SecretFinding {
            computer: "FS01".into(),
            share_name: share.into(),
            relative_path: "\\gpp\\Groups.xml".into(),
            unc_path: format!("\\\\FS01\\{share}\\gpp\\Groups.xml"),
            kind: SENTINEL_KIND.into(),
            username: Some(SENTINEL_USER.into()),
            secret: Some(SENTINEL_SECRET.into()),
            note: None,
            decrypted: true,
        }
    }

    fn content_match(share: &str) -> ContentMatch {
        ContentMatch {
            computer: "FS01".into(),
            share_name: share.into(),
            relative_path: "\\notes.txt".into(),
            unc_path: format!("\\\\FS01\\{share}\\notes.txt"),
            rule_id: "password-assignment".into(),
            severity: "medium".into(),
            reason: SENTINEL_REASON.into(),
        }
    }

    fn data_exposure_finding(share: &str) -> Finding {
        Finding {
            computer: "FS01".into(),
            share_name: share.into(),
            share_path: None,
            identity: "Everyone".into(),
            permissions: "Read".into(),
            risk: RiskLevel::HighRisk,
            reason: format!("Broad trustee 'Everyone' can read {share} (high-value data exposure)"),
        }
    }

    /// Push an interesting file + a secret + a content match for `share`, making it sensitive.
    fn mark_sensitive(r: &mut ScanResults, share: &str) {
        r.files.push(interesting_file(share));
        r.secrets.push(secret_finding(share));
        r.content_matches.push(content_match(share));
    }

    /// The single share node in a graph.
    fn share_props(g: &OpenGraph) -> &Props {
        &g.graph
            .nodes
            .iter()
            .find(|n| n.kinds == [KIND_SHARE])
            .expect("share node")
            .properties
    }

    /// The first edge of `kind` in a graph.
    fn edge_of<'a>(g: &'a OpenGraph, kind: &str) -> &'a Edge {
        g.graph
            .edges
            .iter()
            .find(|e| e.kind == kind)
            .expect("edge of requested kind")
    }

    #[test]
    fn sensitive_share_node_carries_signal() {
        let mut r = results(vec![acl("Everyone", "Read", None, true)]);
        mark_sensitive(&mut r, "Finance");
        let g = build(&r);
        let p = share_props(&g);
        assert_eq!(p["sensitive"].as_bool(), Some(true));
        assert_eq!(p["interestingfiles"].as_u64(), Some(1));
        assert_eq!(p["secretcount"].as_u64(), Some(1));
        assert_eq!(p["contentmatches"].as_u64(), Some(1));
        assert_eq!(p["dataexposure"].as_bool(), Some(false));
        assert_eq!(p["role"].as_str(), Some("Office documents"));
    }

    #[test]
    fn non_sensitive_share_is_flagged_false() {
        // No markers pushed → not sensitive; all count/flag keys still present and zero/false.
        let g = build(&results(vec![acl("DEMO\\Alice", "Read", None, true)]));
        let p = share_props(&g);
        assert_eq!(p["sensitive"].as_bool(), Some(false));
        assert_eq!(p["interestingfiles"].as_u64(), Some(0));
        assert_eq!(p["secretcount"].as_u64(), Some(0));
        assert_eq!(p["contentmatches"].as_u64(), Some(0));
        assert_eq!(p["dataexposure"].as_bool(), Some(false));
    }

    #[test]
    fn data_exposure_finding_sets_flag() {
        let mut r = results(vec![acl("Everyone", "Read", None, true)]);
        r.findings.push(data_exposure_finding("Finance"));
        let g = build(&r);
        let p = share_props(&g);
        assert_eq!(p["dataexposure"].as_bool(), Some(true));
        assert_eq!(p["sensitive"].as_bool(), Some(true));
    }

    #[test]
    fn excluded_share_is_never_sensitive() {
        // SYSVOL is excluded: even with an interesting file it is never flagged sensitive, but the
        // raw count is still reported.
        let mut r = results_named("SYSVOL", vec![acl("Everyone", "Read", None, true)]);
        mark_sensitive(&mut r, "SYSVOL");
        let g = build(&r);
        let p = share_props(&g);
        assert_eq!(p["sensitive"].as_bool(), Some(false));
        assert_eq!(p["interestingfiles"].as_u64(), Some(1));
    }

    #[test]
    fn broad_group_edge_to_sensitive_share() {
        let mut r = results(vec![acl("Everyone", "Read", None, true)]);
        mark_sensitive(&mut r, "Finance");
        let g = build(&r);
        let e = edge_of(&g, EDGE_CANREAD);
        assert_eq!(e.properties["via"].as_str(), Some("broad-group"));
        assert_eq!(e.properties["sensitive"].as_bool(), Some(true));
    }

    #[test]
    fn direct_trustee_edge_is_direct_ace() {
        let mut r = results(vec![acl("DEMO\\Alice", "Read", None, true)]);
        mark_sensitive(&mut r, "Finance");
        let g = build(&r);
        let e = edge_of(&g, EDGE_CANREAD);
        assert_eq!(e.properties["via"].as_str(), Some("direct-ace"));
        assert_eq!(e.properties["sensitive"].as_bool(), Some(true));
    }

    #[test]
    fn broad_by_sid_and_non_sensitive_edge() {
        // Domain Users SID (RID 513) is broad even with an opaque identity; the share has no
        // markers so the edge's `sensitive` is false.
        let g = build(&results(vec![acl(
            "S-1-5-21-1-2-3-513",
            "Read",
            Some("S-1-5-21-1-2-3-513"),
            true,
        )]));
        let e = edge_of(&g, EDGE_CANREAD);
        assert_eq!(e.properties["via"].as_str(), Some("broad-group"));
        assert_eq!(e.properties["sensitive"].as_bool(), Some(false));
    }

    #[test]
    fn write_edge_carries_same_props() {
        // Full Control → both CanRead and CanWrite edges, with identical via/sensitive props.
        let mut r = results(vec![acl("Everyone", "Full Control", None, true)]);
        mark_sensitive(&mut r, "Finance");
        let g = build(&r);
        let re = edge_of(&g, EDGE_CANREAD);
        let we = edge_of(&g, EDGE_CANWRITE);
        assert_eq!(re.properties["via"], we.properties["via"]);
        assert_eq!(re.properties["sensitive"], we.properties["sensitive"]);
        assert_eq!(we.properties["via"].as_str(), Some("broad-group"));
        assert_eq!(we.properties["sensitive"].as_bool(), Some(true));
    }

    #[test]
    fn hosts_edge_has_no_properties() {
        let mut r = results(vec![acl("Everyone", "Read", None, true)]);
        mark_sensitive(&mut r, "Finance");
        let g = build(&r);
        let e = edge_of(&g, EDGE_HOSTS);
        assert!(
            e.properties.is_empty(),
            "HostsShare edge must stay property-free"
        );
    }

    #[test]
    fn edges_are_sorted_and_output_is_stable() {
        // Two shares supplied in reverse name order must still yield edges sorted by
        // (start, end, kind), and two independent builds must serialize identically.
        let build_two = || {
            let mut r = ScanResults {
                computers: vec![Computer::new("FS01")],
                shares: vec![
                    Share {
                        computer: "FS01".into(),
                        name: "Zeta".into(),
                        path: Some("C:\\Zeta".into()),
                        remark: None,
                        acls: vec![acl("Everyone", "Read", None, true)],
                    },
                    Share {
                        computer: "FS01".into(),
                        name: "Alpha".into(),
                        path: Some("C:\\Alpha".into()),
                        remark: None,
                        acls: vec![acl("Everyone", "Read", None, true)],
                    },
                ],
                ..Default::default()
            };
            mark_sensitive(&mut r, "Zeta");
            mark_sensitive(&mut r, "Alpha");
            build(&r)
        };
        let g = build_two();
        let triples: Vec<(&str, &str, &str)> = g
            .graph
            .edges
            .iter()
            .map(|e| {
                (
                    e.start.value.as_str(),
                    e.end.value.as_str(),
                    e.kind.as_str(),
                )
            })
            .collect();
        let mut sorted = triples.clone();
        sorted.sort();
        assert_eq!(
            triples, sorted,
            "edges must be sorted by (start, end, kind)"
        );

        let a = serde_json::to_string(&build_two()).unwrap();
        let b = serde_json::to_string(&build_two()).unwrap();
        assert_eq!(a, b, "two builds over the same scan must be byte-identical");
    }

    #[test]
    fn no_secret_values_in_graph() {
        // The export must carry counts/classifications only — never secret material.
        let mut r = results(vec![acl("Everyone", "Full Control", None, true)]);
        mark_sensitive(&mut r, "Finance");
        r.findings.push(data_exposure_finding("Finance"));
        let g = build(&r);
        let raw = serde_json::to_string(&g).unwrap();
        for needle in [
            SENTINEL_SECRET,
            SENTINEL_USER,
            SENTINEL_KIND,
            SENTINEL_REASON,
            SENTINEL_FILE,
        ] {
            assert!(
                !raw.contains(needle),
                "graph must not leak sensitive material: found {needle}"
            );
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
    fn custom_mask_with_write_bits_yields_canwrite() {
        // Pure backend surfaces a non-standard mask as "Custom"; classification must come from the
        // mask, so a write bit still produces a CanWrite edge.
        let change_mask = 0x0013_01BF; // includes FILE_WRITE_DATA (0x2)
        let g = build(&results(vec![acl_mask(
            "Everyone",
            "Custom",
            None,
            true,
            Some(change_mask),
        )]));
        assert_eq!(
            g.graph
                .edges
                .iter()
                .filter(|e| e.kind == EDGE_CANWRITE)
                .count(),
            1,
            "a Custom mask with write bits must yield a CanWrite edge"
        );
    }

    #[test]
    fn write_only_mask_has_no_read_edge() {
        let write_only = 0x0000_0002; // FILE_WRITE_DATA only
        let g = build(&results(vec![acl_mask(
            "Everyone",
            "Custom",
            None,
            true,
            Some(write_only),
        )]));
        assert!(g.graph.edges.iter().any(|e| e.kind == EDGE_CANWRITE));
        assert!(g.graph.edges.iter().all(|e| e.kind != EDGE_CANREAD));
    }

    #[test]
    fn slash_permission_string_without_mask_classifies_write() {
        // Windows-native composite string, no mask available -> string fallback must see write.
        let g = build(&results(vec![acl("Everyone", "Read/Write", None, true)]));
        assert!(g.graph.edges.iter().any(|e| e.kind == EDGE_CANREAD));
        assert!(g.graph.edges.iter().any(|e| e.kind == EDGE_CANWRITE));
    }

    #[test]
    fn edge_label_uses_most_permissive_ace() {
        // A "Read" ACE before a "Full Control" ACE for the same trustee: the CanRead edge label
        // must reflect Full Control, not the earlier Read.
        let g = build(&results(vec![
            acl("Everyone", "Read", None, true),
            acl("Everyone", "Full Control", None, true),
        ]));
        let e = g
            .graph
            .edges
            .iter()
            .find(|e| e.kind == EDGE_CANREAD)
            .expect("CanRead edge");
        assert_eq!(e.properties["permission"], str_val("Full Control"));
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
    fn every_emitted_node_kind_is_styled() {
        // A single Allow ACE emits all three NODE kinds (computer + share + trustee). SRC_KIND is
        // only the metadata source_kind — it is never appended to a node's `kinds` — so every kind
        // on every node must be a styled custom-node kind.
        let g = build(&results(vec![acl("Everyone", "Read", None, true)]));
        let styled = custom_nodes().custom_types;
        let emitted: BTreeSet<&str> = g
            .graph
            .nodes
            .iter()
            .flat_map(|n| n.kinds.iter().map(String::as_str))
            .collect();
        assert_eq!(
            emitted,
            [KIND_COMPUTER, KIND_SHARE, KIND_TRUSTEE]
                .into_iter()
                .collect::<BTreeSet<_>>(),
            "the one-ACE graph emits exactly the three NODE kinds"
        );
        for kind in &emitted {
            assert!(
                styled.contains_key(*kind),
                "emitted node kind {kind} must be styled"
            );
        }
    }

    #[test]
    fn no_extra_styled_kinds() {
        let styled = custom_nodes().custom_types;
        let keys: BTreeSet<&str> = styled.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [KIND_COMPUTER, KIND_SHARE, KIND_TRUSTEE]
                .into_iter()
                .collect::<BTreeSet<_>>(),
            "only the three NODE kinds are styled"
        );
        // No edge kind and no source kind may appear as a styled key.
        for forbidden in [EDGE_HOSTS, EDGE_CANREAD, EDGE_CANWRITE, SRC_KIND] {
            assert!(
                !styled.contains_key(forbidden),
                "{forbidden} must not be styled (CE custom-nodes is keyed by node kind only)"
            );
        }
    }

    #[test]
    fn custom_nodes_shape_matches_api() {
        let v = serde_json::to_value(custom_nodes()).unwrap();
        let types = &v["custom_types"];
        for kind in [KIND_COMPUTER, KIND_SHARE, KIND_TRUSTEE] {
            let icon = &types[kind]["icon"];
            assert_eq!(icon["type"], "font-awesome", "{kind} icon.type");
            let name = icon["name"].as_str().expect("name is a string");
            assert!(!name.is_empty(), "{kind} icon.name non-empty");
            assert!(name.is_ascii(), "{kind} icon.name ASCII");
            assert!(
                !name.starts_with("fa-"),
                "{kind} icon.name must omit the fa- prefix"
            );
            let color = icon["color"].as_str().expect("color is a string");
            assert!(
                color.len() == 7 && color.starts_with('#'),
                "{kind} icon.color is #RRGGBB: {color}"
            );
            assert!(
                color[1..].chars().all(|c| c.is_ascii_hexdigit()),
                "{kind} icon.color is 6 ASCII hex digits: {color}"
            );
        }
    }

    #[test]
    fn custom_nodes_serialization_is_stable() {
        let a = serde_json::to_string_pretty(&custom_nodes()).unwrap();
        let b = serde_json::to_string_pretty(&custom_nodes()).unwrap();
        assert_eq!(a, b, "two serializations must be byte-identical");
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
