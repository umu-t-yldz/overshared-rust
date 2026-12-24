//! ShareGraph: a dependency-free relationship graph for the HTML dashboard.
//!
//! Findings describe "trustee T can reach computer C's share S at risk R". This module turns that
//! into a `computer → share → trustee` node/edge graph, computes a **deterministic**
//! force-directed layout (Fruchterman–Reingold, fixed seed and iteration count — same input always
//! yields the same picture), and renders a static inline `<svg>`. No external assets, so it opens
//! offline and is fully unit-testable (no browser needed to verify the layout or the emitted
//! markup). A small optional vanilla-JS layer adds pan/zoom and node dragging as progressive
//! enhancement — with scripting off, the static SVG is the full, identical fallback.

use crate::model::{Finding, RiskLevel};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const W: f64 = 920.0;
const H: f64 = 560.0;
const MARGIN: f64 = 40.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeKind {
    Computer,
    Share,
    Trustee,
}

#[derive(Clone, Debug)]
pub(crate) struct Node {
    pub label: String,
    pub kind: NodeKind,
}

/// `sev`: 0 high, 1 write, 2 read (share→trustee grants); 3 = structural (computer→share).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Edge {
    pub a: usize,
    pub b: usize,
    pub sev: u8,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Graph {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

fn risk_sev(r: RiskLevel) -> u8 {
    match r {
        RiskLevel::HighRisk => 0,
        RiskLevel::ExcessiveWrite => 1,
        RiskLevel::ExcessiveRead => 2,
    }
}

/// Build the relationship graph from findings. Findings with no concrete trustee (`(any)`, the
/// high-risk share-name rule) are skipped — they have nothing to connect.
pub(crate) fn build_graph(findings: &[Finding]) -> Graph {
    let mut g = Graph::default();
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    // Structural (computer→share) edges are deduped by node-pair; grant edges keep the worst sev.
    let mut struct_edges: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut grant_edges: BTreeMap<(usize, usize), u8> = BTreeMap::new();

    let mut intern = |g: &mut Graph, id: String, label: String, kind: NodeKind| -> usize {
        if let Some(&i) = index.get(&id) {
            return i;
        }
        let i = g.nodes.len();
        index.insert(id, i);
        g.nodes.push(Node { label, kind });
        i
    };

    for f in findings {
        if f.identity == "(any)" {
            continue;
        }
        let ci = intern(
            &mut g,
            format!("C:{}", f.computer),
            f.computer.clone(),
            NodeKind::Computer,
        );
        let si = intern(
            &mut g,
            format!("S:{}\\{}", f.computer, f.share_name),
            f.share_name.clone(),
            NodeKind::Share,
        );
        let ti = intern(
            &mut g,
            format!("T:{}", f.identity),
            f.identity.clone(),
            NodeKind::Trustee,
        );
        struct_edges.insert((ci, si));
        let sev = risk_sev(f.risk);
        grant_edges
            .entry((si, ti))
            .and_modify(|cur| *cur = (*cur).min(sev))
            .or_insert(sev);
    }

    for &(a, b) in &struct_edges {
        g.edges.push(Edge { a, b, sev: 3 });
    }
    for (&(a, b), &sev) in &grant_edges {
        g.edges.push(Edge { a, b, sev });
    }
    g
}

/// Deterministic Fruchterman–Reingold layout. Returns one `(x, y)` per node, scaled to fit the
/// drawing area with a margin. Pure and seedless: initial positions are placed on a circle by
/// index, so the output depends only on the graph.
pub(crate) fn layout(g: &Graph) -> Vec<(f64, f64)> {
    let n = g.nodes.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![(W / 2.0, H / 2.0)];
    }

    // Deterministic circle seed.
    let mut pos: Vec<(f64, f64)> = (0..n)
        .map(|i| {
            let ang = std::f64::consts::TAU * (i as f64) / (n as f64);
            let r = (W.min(H)) / 3.0;
            (W / 2.0 + r * ang.cos(), H / 2.0 + r * ang.sin())
        })
        .collect();

    let area = W * H;
    let k = (area / n as f64).sqrt();
    let iterations = if n <= 150 { 300 } else { 150 };
    let mut temp = W / 6.0;
    let cooling = 0.96;

    for _ in 0..iterations {
        let mut disp = vec![(0.0f64, 0.0f64); n];
        // Repulsion between every pair.
        for i in 0..n {
            for j in (i + 1)..n {
                let dx = pos[i].0 - pos[j].0;
                let dy = pos[i].1 - pos[j].1;
                let dist = (dx * dx + dy * dy).sqrt().max(0.01);
                let force = k * k / dist;
                let (ux, uy) = (dx / dist, dy / dist);
                disp[i].0 += ux * force;
                disp[i].1 += uy * force;
                disp[j].0 -= ux * force;
                disp[j].1 -= uy * force;
            }
        }
        // Attraction along edges.
        for e in &g.edges {
            let dx = pos[e.a].0 - pos[e.b].0;
            let dy = pos[e.a].1 - pos[e.b].1;
            let dist = (dx * dx + dy * dy).sqrt().max(0.01);
            let force = dist * dist / k;
            let (ux, uy) = (dx / dist, dy / dist);
            disp[e.a].0 -= ux * force;
            disp[e.a].1 -= uy * force;
            disp[e.b].0 += ux * force;
            disp[e.b].1 += uy * force;
        }
        // Apply, capped by the cooling temperature.
        for (p, &(dx, dy)) in pos.iter_mut().zip(disp.iter()) {
            let d = (dx * dx + dy * dy).sqrt().max(0.01);
            let step = d.min(temp);
            p.0 += dx / d * step;
            p.1 += dy / d * step;
        }
        temp *= cooling;
    }

    rescale(&mut pos);
    pos
}

/// Rescale positions to fit `[MARGIN, W-MARGIN] × [MARGIN, H-MARGIN]`.
fn rescale(pos: &mut [(f64, f64)]) {
    let (mut minx, mut miny, mut maxx, mut maxy) = (f64::MAX, f64::MAX, f64::MIN, f64::MIN);
    for &(x, y) in pos.iter() {
        minx = minx.min(x);
        miny = miny.min(y);
        maxx = maxx.max(x);
        maxy = maxy.max(y);
    }
    let spanx = (maxx - minx).max(1e-6);
    let spany = (maxy - miny).max(1e-6);
    let tw = W - 2.0 * MARGIN;
    let th = H - 2.0 * MARGIN;
    for p in pos.iter_mut() {
        p.0 = MARGIN + (p.0 - minx) / spanx * tw;
        p.1 = MARGIN + (p.1 - miny) / spany * th;
    }
}

fn edge_color(sev: u8) -> &'static str {
    match sev {
        0 => "#CE112D",
        1 => "#E8640C",
        2 => "#C9A227",
        _ => "#c9d2da",
    }
}

fn node_style(kind: NodeKind) -> (&'static str, f64) {
    match kind {
        NodeKind::Computer => ("#07142A", 9.0),
        NodeKind::Share => ("#1f7a8c", 7.0),
        NodeKind::Trustee => ("#8a4b9c", 6.0),
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Render the ShareGraph HTML section, or an empty string if there is nothing to graph.
pub(crate) fn render_sharegraph(findings: &[Finding]) -> String {
    let g = build_graph(findings);
    if g.nodes.is_empty() {
        return String::new();
    }
    let pos = layout(&g);

    let mut svg = String::new();
    let _ = write!(
        svg,
        "<svg viewBox=\"0 0 {w} {h}\" class=\"sharegraph\" role=\"img\" \
         aria-label=\"Computer to share to trustee relationship graph\">",
        w = W as u32,
        h = H as u32,
    );

    // Everything lives in a viewport group so the optional JS layer can pan/zoom via one transform;
    // with no JS the group has no transform and renders identically (static fallback).
    svg.push_str("<g class=\"gvp\">");

    // Edges first (under the nodes). `data-a`/`data-b` let the JS drag handler move the right
    // endpoints when a node is dragged.
    for e in &g.edges {
        let (x1, y1) = pos[e.a];
        let (x2, y2) = pos[e.b];
        let width = if e.sev == 3 { 1.0 } else { 2.0 };
        let _ = write!(
            svg,
            "<line class=\"ge\" data-a=\"{a}\" data-b=\"{b}\" \
             x1=\"{x1:.1}\" y1=\"{y1:.1}\" x2=\"{x2:.1}\" y2=\"{y2:.1}\" \
             stroke=\"{col}\" stroke-width=\"{width}\" stroke-opacity=\"0.6\"/>",
            a = e.a,
            b = e.b,
            col = edge_color(e.sev),
        );
    }

    // Nodes + labels.
    for (i, node) in g.nodes.iter().enumerate() {
        let (x, y) = pos[i];
        let (fill, r) = node_style(node.kind);
        let kind_label = match node.kind {
            NodeKind::Computer => "computer",
            NodeKind::Share => "share",
            NodeKind::Trustee => "trustee",
        };
        let _ = write!(
            svg,
            "<g class=\"gn\" data-node=\"{i}\"><circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"{r}\" \
             fill=\"{fill}\" stroke=\"#fff\" stroke-width=\"1.5\">\
             <title>{kind}: {full}</title></circle>\
             <text x=\"{tx:.1}\" y=\"{ty:.1}\" class=\"gl\">{short}</text></g>",
            kind = kind_label,
            full = esc(&node.label),
            tx = x + r + 2.0,
            ty = y + 3.5,
            short = esc(&truncate(&node.label, 22)),
        );
    }

    svg.push_str("</g></svg>");

    let legend = "<div class=\"glegend\">\
        <span><i style=\"background:#07142A\"></i>Computer</span>\
        <span><i style=\"background:#1f7a8c\"></i>Share</span>\
        <span><i style=\"background:#8a4b9c\"></i>Trustee</span>\
        <span><i style=\"background:#CE112D\"></i>High</span>\
        <span><i style=\"background:#E8640C\"></i>Write</span>\
        <span><i style=\"background:#C9A227\"></i>Read</span></div>";

    // Optional progressive-enhancement layer: pan (drag background), zoom (wheel), and node drag.
    // Pure vanilla JS, no deps; selects the static SVG and transforms the `gvp` viewport group.
    // Absent scripting, none of this runs and the static SVG above stands on its own.
    let script = "<script>(function(){\
var svg=document.querySelector('svg.sharegraph');if(!svg)return;\
var vp=svg.querySelector('g.gvp');if(!vp)return;\
var s=1,tx=0,ty=0;\
function apply(){vp.setAttribute('transform','translate('+tx+' '+ty+') scale('+s+')');}\
function pt(e){var m=svg.getScreenCTM();if(!m)return null;var p=svg.createSVGPoint();p.x=e.clientX;p.y=e.clientY;return p.matrixTransform(m.inverse());}\
svg.style.cursor='grab';svg.style.touchAction='none';\
svg.addEventListener('wheel',function(e){e.preventDefault();var q=pt(e);if(!q)return;var lx=(q.x-tx)/s,ly=(q.y-ty)/s;var f=e.deltaY<0?1.1:1/1.1;var ns=Math.max(0.2,Math.min(8,s*f));tx=q.x-lx*ns;ty=q.y-ly*ns;s=ns;apply();},{passive:false});\
var d=null;\
svg.addEventListener('pointerdown',function(e){var gn=e.target.closest('g.gn');var q=pt(e);if(!q)return;if(gn){d={t:'n',el:gn,i:gn.getAttribute('data-node'),x:q.x,y:q.y};}else{d={t:'p',x:q.x,y:q.y,tx:tx,ty:ty};svg.style.cursor='grabbing';}try{svg.setPointerCapture(e.pointerId);}catch(_){}});\
svg.addEventListener('pointermove',function(e){if(!d)return;var q=pt(e);if(!q)return;if(d.t==='p'){tx=d.tx+(q.x-d.x);ty=d.ty+(q.y-d.y);apply();return;}var dx=(q.x-d.x)/s,dy=(q.y-d.y)/s;d.x=q.x;d.y=q.y;var c=d.el.querySelector('circle'),t=d.el.querySelector('text');if(!c||!t)return;var cx=parseFloat(c.getAttribute('cx'))+dx,cy=parseFloat(c.getAttribute('cy'))+dy;c.setAttribute('cx',cx);c.setAttribute('cy',cy);t.setAttribute('x',parseFloat(t.getAttribute('x'))+dx);t.setAttribute('y',parseFloat(t.getAttribute('y'))+dy);vp.querySelectorAll('line.ge[data-a=\"'+d.i+'\"]').forEach(function(l){l.setAttribute('x1',cx);l.setAttribute('y1',cy);});vp.querySelectorAll('line.ge[data-b=\"'+d.i+'\"]').forEach(function(l){l.setAttribute('x2',cx);l.setAttribute('y2',cy);});});\
function end(e){if(d){d=null;svg.style.cursor='grab';try{svg.releasePointerCapture(e.pointerId);}catch(_){}}}\
svg.addEventListener('pointerup',end);svg.addEventListener('pointercancel',end);\
})();</script>";

    format!(
        "<h2>Share graph</h2><div class=\"graph-wrap\">{svg}{legend}{script}</div>\
         <p class=\"ghint\">Who can reach what: computers, the shares they host, and the broad \
         trustees that can read or write them. Hover a node for its full name; drag a node to \
         rearrange, scroll to zoom, drag the background to pan.</p>"
    )
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fnd(computer: &str, share: &str, identity: &str, risk: RiskLevel) -> Finding {
        Finding {
            computer: computer.into(),
            share_name: share.into(),
            share_path: None,
            identity: identity.into(),
            permissions: "Read".into(),
            risk,
            reason: String::new(),
        }
    }

    #[test]
    fn graph_builds_nodes_and_edges() {
        let findings = vec![
            fnd("fs1", "data", "Everyone", RiskLevel::ExcessiveRead),
            fnd(
                "fs1",
                "data",
                "DEMO\\Domain Users",
                RiskLevel::ExcessiveWrite,
            ),
            fnd("fs2", "pub", "Everyone", RiskLevel::HighRisk),
        ];
        let g = build_graph(&findings);
        // Nodes: fs1, fs2 (computers), fs1\data, fs2\pub (shares), Everyone, Domain Users (trustees).
        assert_eq!(g.nodes.len(), 6);
        // Structural edges: fs1->data, fs2->pub = 2. Grant edges: data->Everyone, data->DomainUsers,
        // pub->Everyone = 3. Total 5.
        assert_eq!(g.edges.len(), 5);
        // "Everyone" trustee is shared between the two shares (interned once).
        let trustees = g
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Trustee)
            .count();
        assert_eq!(trustees, 2);
    }

    #[test]
    fn grant_edge_keeps_worst_severity() {
        // Same share+trustee at two risks -> one edge at the worst (lowest sev number).
        let findings = vec![
            fnd("fs1", "data", "Everyone", RiskLevel::ExcessiveRead),
            fnd("fs1", "data", "Everyone", RiskLevel::HighRisk),
        ];
        let g = build_graph(&findings);
        let grant: Vec<_> = g.edges.iter().filter(|e| e.sev != 3).collect();
        assert_eq!(grant.len(), 1);
        assert_eq!(grant[0].sev, 0); // HighRisk wins
    }

    #[test]
    fn any_trustee_findings_are_skipped() {
        let findings = vec![fnd("fs1", "c$", "(any)", RiskLevel::HighRisk)];
        assert!(build_graph(&findings).nodes.is_empty());
        assert!(render_sharegraph(&findings).is_empty());
    }

    #[test]
    fn layout_is_deterministic_and_in_bounds() {
        let findings = vec![
            fnd("fs1", "data", "Everyone", RiskLevel::ExcessiveRead),
            fnd(
                "fs1",
                "data",
                "DEMO\\Domain Users",
                RiskLevel::ExcessiveWrite,
            ),
            fnd("fs2", "pub", "Everyone", RiskLevel::HighRisk),
        ];
        let g = build_graph(&findings);
        let a = layout(&g);
        let b = layout(&g);
        assert_eq!(a, b, "layout must be deterministic");
        for (x, y) in a {
            assert!(x.is_finite() && y.is_finite());
            assert!(
                (MARGIN - 0.5..=W - MARGIN + 0.5).contains(&x),
                "x in bounds: {x}"
            );
            assert!(
                (MARGIN - 0.5..=H - MARGIN + 0.5).contains(&y),
                "y in bounds: {y}"
            );
        }
    }

    #[test]
    fn svg_mentions_nodes_and_is_wellformed() {
        let findings = vec![fnd("fs1", "data", "Everyone", RiskLevel::ExcessiveRead)];
        let html = render_sharegraph(&findings);
        assert!(html.contains("<svg"));
        assert_eq!(html.matches("</svg>").count(), 1);
        assert!(html.contains("computer: fs1"));
        assert!(html.contains("share: data"));
        assert!(html.contains("trustee: Everyone"));
        // One structural + one grant edge = 2 lines.
        assert_eq!(html.matches("<line").count(), 2);
        // Three node circles.
        assert_eq!(html.matches("<circle").count(), 3);
    }

    #[test]
    fn interactive_layer_is_wired() {
        let findings = vec![fnd("fs1", "data", "Everyone", RiskLevel::ExcessiveRead)];
        let html = render_sharegraph(&findings);
        // Viewport group the JS transforms for pan/zoom, with the static SVG as the fallback.
        assert!(html.contains("<g class=\"gvp\">"));
        // Edges carry endpoint node ids and nodes carry their index, so the drag handler can move
        // the right line endpoints.
        assert!(html.contains("data-a=\"") && html.contains("data-b=\""));
        assert!(html.contains("data-node=\""));
        // Exactly one enhancement script is emitted.
        assert_eq!(html.matches("<script>").count(), 1);
        assert_eq!(html.matches("</script>").count(), 1);
        // The script must not break the structural counts the static fallback relies on.
        assert_eq!(html.matches("</svg>").count(), 1);
    }
}
