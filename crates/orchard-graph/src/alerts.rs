use crate::ask::{find_piece, folder_matches, BriefNode};
use crate::reader::read_text;
use crate::types::{GraphSnapshot, Node, Piece};
use orchard_core::content::get_bytes;
use orchard_core::errors::{ErrorCode, OrchardError, Result};
use orchard_core::hash::{is_id, Domain};
use orchard_core::store::Store;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

pub const HUB_CALLERS: usize = 20;
pub const ALERTS_MAX: usize = 60;
pub const AFFECTED_DEPTH: usize = 3;

const DEPEND_IN: &[&str] = &[
    "imports", "calls", "refers", "extends", "requests", "handles", "queries", "may-use",
    "bundles", "names",
];
const DEPEND_OUT: &[&str] = &["emits", "writes-key"];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedRow {
    pub node: BriefNode,
    pub of: String,
    pub kind: String,
    pub rule: String,
    pub how: String,
    pub hops: usize,
    pub confidence: i32,
    pub must: bool,
    pub hub: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedResult {
    pub node: BriefNode,
    pub rows: Vec<AffectedRow>,
    pub left_out: usize,
}

fn dependents_of<'a>(snap: &'a GraphSnapshot, id: &str) -> Vec<(&'a Node, String, i32, String, String)> {
    let mut best: HashMap<&str, (&'a Node, String, i32, String, String)> = HashMap::new();
    for l in snap.in_links(id) {
        if DEPEND_IN.contains(&l.kind.as_str()) {
            if let Some(other) = snap.node(&l.from) {
                let replace = best
                    .get(other.id.as_str())
                    .map(|e| l.score > e.2)
                    .unwrap_or(true);
                if replace {
                    best.insert(
                        other.id.as_str(),
                        (other, l.kind.clone(), l.score, l.rule.clone(), l.how.clone()),
                    );
                }
            }
        }
    }
    for l in snap.out_links(id) {
        if DEPEND_OUT.contains(&l.kind.as_str()) {
            if let Some(other) = snap.node(&l.to) {
                let replace = best
                    .get(other.id.as_str())
                    .map(|e| l.score > e.2)
                    .unwrap_or(true);
                if replace {
                    best.insert(
                        other.id.as_str(),
                        (other, l.kind.clone(), l.score, l.rule.clone(), l.how.clone()),
                    );
                }
            }
        }
    }
    let mut out: Vec<_> = best.into_values().collect();
    out.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.id.cmp(&b.0.id)));
    out
}

pub fn affected_by(
    snap: &GraphSnapshot,
    piece_arg: &str,
    depth: Option<usize>,
    limit: Option<usize>,
    under: Option<&str>,
    not_under: &[String],
    must: bool,
) -> Result<AffectedResult> {
    let start = find_piece(snap, piece_arg)?;
    let max_depth = depth.unwrap_or(AFFECTED_DEPTH).clamp(1, 8);
    let max_rows = limit.unwrap_or(ALERTS_MAX).clamp(1, 500);

    let mut seen: HashSet<&str> = HashSet::new();
    seen.insert(start.id.as_str());
    let mut rows = Vec::new();
    let mut left_out = 0usize;
    let mut level: Vec<(&str, i32)> = vec![(start.id.as_str(), 100)];

    for hops in 1..=max_depth {
        if level.is_empty() {
            break;
        }
        let mut next = Vec::new();
        for (at_id, base_conf) in level {
            let deps = dependents_of(snap, at_id);
            let is_hub = deps.len() > HUB_CALLERS;
            for (other, kind, score, rule, how) in &deps {
                if !seen.insert(other.id.as_str()) {
                    continue;
                }
                let mut conf = (base_conf * score) / 100;
                if is_hub {
                    conf = (conf * HUB_CALLERS as i32) / (deps.len() as i32);
                }
                let keep = folder_matches(&other.path, under, not_under);
                if !keep {
                    if conf > 0 {
                        next.push((other.id.as_str(), conf));
                    }
                    continue;
                }
                if rows.len() >= max_rows {
                    left_out += 1;
                    continue;
                }
                rows.push(AffectedRow {
                    node: BriefNode {
                        id: other.id.clone(),
                        place: other.place(),
                        kind: other.kind.clone(),
                        name: other.name.clone(),
                        line: other.line,
                    },
                    of: at_id.to_string(),
                    kind: kind.clone(),
                    rule: rule.clone(),
                    how: how.clone(),
                    hops,
                    confidence: conf,
                    must: must && hops == 1,
                    hub: is_hub,
                });
                if conf > 0 {
                    next.push((other.id.as_str(), conf));
                }
            }
        }
        level = next;
    }

    Ok(AffectedResult {
        node: BriefNode {
            id: start.id.clone(),
            place: start.place(),
            kind: start.kind.clone(),
            name: start.name.clone(),
            line: start.line,
        },
        rows,
        left_out,
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TouchedPiece {
    pub what: String, // "contract" | "internal" | "removed" | "renamed"
    pub id: Option<String>,
    pub path: String,
    pub qual: String,
    pub place: String,
    pub name: String,
    pub kind: String,
    pub before: String,
    pub after: Option<String>,
    pub to: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactAlert {
    pub node: BriefNode,
    pub of: usize, // index into touched
    pub kind: String,
    pub rule: String,
    pub how: String,
    pub hops: usize,
    pub confidence: i32,
    pub must: bool,
    pub hub: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactResult {
    pub change: String,
    pub parent: Option<String>,
    pub touched: Vec<TouchedPiece>,
    pub alerts: Vec<ImpactAlert>,
    pub left_out: usize,
    pub stopped: bool,
}

pub fn impact_of_change(
    store: &Store,
    snap: &GraphSnapshot,
    change_id: &str,
    limit: Option<usize>,
) -> Result<ImpactResult> {
    if !is_id(change_id, Some(Domain::Change)) {
        return Err(OrchardError::new(ErrorCode::Usage, "a change is named by its id (c_…)"));
    }
    let ch = store.change(change_id)?.ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("change {change_id} not found")))?;
    let parent_id = ch.parents.first().cloned();
    let before_files = store.files_at(parent_id.as_deref())?;
    let after_files = store.files_at(Some(change_id))?;

    let mut touched = Vec::new();

    for entry in &ch.entries {
        let path = &entry.path;
        let before_reading = before_files
            .get(path)
            .and_then(|f| get_bytes(&store.files, &f.hash).ok().flatten())
            .and_then(|b| String::from_utf8(b).ok())
            .map(|t| read_text(path, &t));
        let after_reading = after_files
            .get(path)
            .and_then(|f| get_bytes(&store.files, &f.hash).ok().flatten())
            .and_then(|b| String::from_utf8(b).ok())
            .map(|t| read_text(path, &t));

        let before_map: HashMap<&str, &Piece> = before_reading
            .as_ref()
            .map(|r| {
                r.pieces
                    .iter()
                    .filter(|p| p.kind != "file")
                    .map(|p| (p.qual.as_str(), p))
                    .collect()
            })
            .unwrap_or_default();
        let after_map: HashMap<&str, &Piece> = after_reading
            .as_ref()
            .map(|r| {
                r.pieces
                    .iter()
                    .filter(|p| p.kind != "file")
                    .map(|p| (p.qual.as_str(), p))
                    .collect()
            })
            .unwrap_or_default();

        for (qual, bp) in &before_map {
            let place = format!("{path}::{qual}");
            if let Some(ap) = after_map.get(qual) {
                if bp.sig != ap.sig || bp.kind != ap.kind || (bp.exported && !ap.exported) {
                    touched.push(TouchedPiece {
                        what: "contract".to_string(),
                        id: snap.id_at(path, qual).map(str::to_string),
                        path: path.clone(),
                        qual: (*qual).to_string(),
                        place,
                        name: bp.name.clone(),
                        kind: bp.kind.clone(),
                        before: bp.sig.clone(),
                        after: Some(ap.sig.clone()),
                        to: None,
                    });
                } else if bp.body != ap.body {
                    touched.push(TouchedPiece {
                        what: "internal".to_string(),
                        id: snap.id_at(path, qual).map(str::to_string),
                        path: path.clone(),
                        qual: (*qual).to_string(),
                        place,
                        name: bp.name.clone(),
                        kind: bp.kind.clone(),
                        before: bp.sig.clone(),
                        after: Some(ap.sig.clone()),
                        to: None,
                    });
                }
            } else {
                // Check if renamed in same file (identical body hash)
                let renamed_to = after_map
                    .values()
                    .find(|ap| !before_map.contains_key(ap.qual.as_str()) && ap.body == bp.body);
                if let Some(ap) = renamed_to {
                    touched.push(TouchedPiece {
                        what: "renamed".to_string(),
                        id: snap.id_at(path, &ap.qual).map(str::to_string),
                        path: path.clone(),
                        qual: (*qual).to_string(),
                        place,
                        name: bp.name.clone(),
                        kind: bp.kind.clone(),
                        before: bp.sig.clone(),
                        after: Some(ap.sig.clone()),
                        to: Some(format!("{path}::{}", ap.qual)),
                    });
                } else {
                    touched.push(TouchedPiece {
                        what: "removed".to_string(),
                        id: None,
                        path: path.clone(),
                        qual: (*qual).to_string(),
                        place,
                        name: bp.name.clone(),
                        kind: bp.kind.clone(),
                        before: bp.sig.clone(),
                        after: None,
                        to: None,
                    });
                }
            }
        }
    }

    let max_alerts = limit.unwrap_or(ALERTS_MAX).clamp(1, 500);
    let mut alerts = Vec::new();
    let mut left_out = 0usize;

    for (idx, t) in touched.iter().enumerate() {
        if t.what == "internal" {
            continue;
        }
        if let Some(nid) = &t.id {
            if let Ok(aff) = affected_by(snap, nid, Some(AFFECTED_DEPTH), Some(max_alerts), None, &[], true)
            {
                for r in aff.rows {
                    if alerts.len() >= max_alerts {
                        left_out += 1;
                        continue;
                    }
                    alerts.push(ImpactAlert {
                        node: r.node,
                        of: idx,
                        kind: r.kind,
                        rule: r.rule,
                        how: r.how,
                        hops: r.hops,
                        confidence: r.confidence,
                        must: r.must,
                        hub: r.hub,
                    });
                }
            }
        }
    }

    Ok(ImpactResult {
        change: change_id.to_string(),
        parent: parent_id,
        touched,
        alerts,
        left_out,
        stopped: false,
    })
}
