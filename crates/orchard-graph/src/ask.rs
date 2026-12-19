use crate::tags::{has_tags, layer_of, tags_for};
use crate::types::{GraphSnapshot, Node};
use crate::words::{asked_words, best_text_snippet, bm25_idf, code_sub_tokens, TEXT_RANK};
use orchard_core::content::get_bytes;
use orchard_core::errors::{ErrorCode, OrchardError, Result};
use orchard_core::hash::{is_id, Domain};
use orchard_core::store::Store;
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};

pub const SEARCH_LIMIT: usize = 30;
pub const TRACE_DEPTH: usize = 4;
pub const TRACE_NODES: usize = 100;
pub const CONTEXT_NODES: usize = 200;
pub const RANK_START: i32 = 1000;
pub const RANK_MIN: i32 = 40;
pub const HOP: i32 = 85;
pub const INWARD: i32 = 60;
pub const SPREAD_HITS: usize = 3;
pub const SPREAD_SEEDS: usize = 3;
pub const SPREAD_MAX: i32 = 400;

pub fn link_weight(kind: &str) -> i32 {
    match kind {
        "requests" | "handles" | "queries" => 100,
        "calls" => 90,
        "extends" => 80,
        "emits" | "writes-key" => 70,
        "refers" => 60,
        "imports" | "contains" | "may-use" | "bundles" => 50,
        "names" => 40,
        "runs-before" => 30,
        _ => 40,
    }
}

pub fn kind_bonus(kind: &str) -> i32 {
    match kind {
        "function" | "method" | "class" | "route" | "table" => 10,
        "type" | "variable" => 6,
        "element" | "selector" | "key" | "heading" => 3,
        "file" => 1,
        _ => 0,
    }
}

pub fn folder_matches(path: &str, under: Option<&str>, not_under: &[String]) -> bool {
    let norm = |f: &str| {
        f.trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_string()
    };
    if let Some(u) = under {
        let uf = norm(u);
        if !uf.is_empty() && path != uf && !path.starts_with(&format!("{uf}/")) {
            return false;
        }
    }
    for nu in not_under {
        let nuf = norm(nu);
        if !nuf.is_empty() && (path == nuf || path.starts_with(&format!("{nuf}/"))) {
            return false;
        }
    }
    true
}

/// Resolve a piece argument: `n_...` ID, `PATH::NAME`, `PATH`, or unique name.
pub fn find_piece<'a>(snap: &'a GraphSnapshot, text: &str) -> Result<&'a Node> {
    if is_id(text, Some(Domain::Node)) {
        if let Some(n) = snap.node(text) {
            return Ok(n);
        }
    }
    if let Some((path, qual)) = text.split_once("::") {
        if let Some(id) = snap
            .id_at(path, qual)
            .or_else(|| snap.id_at(path, &format!("#{qual}")))
        {
            if let Some(n) = snap.node(id) {
                return Ok(n);
            }
        }
    } else if let Some(id) = snap.id_at(text, "") {
        if let Some(n) = snap.node(id) {
            return Ok(n);
        }
    }

    let by_name = snap.by_name(text);
    if by_name.len() == 1 {
        return Ok(by_name[0]);
    }
    if by_name.len() > 1 {
        let choices: Vec<String> = by_name.iter().take(5).map(|n| n.place()).collect();
        return Err(OrchardError::new(ErrorCode::Usage, format!(
            "\"{}\" names {} pieces; give the place (such as {})",
            text,
            by_name.len(),
            choices.join(", ")
        )));
    }
    Err(OrchardError::new(ErrorCode::Unknown, format!(
        "there is no piece \"{}\" on the line \"{}\" that you may read",
        text, snap.line
    )))
}

#[derive(Debug, Clone, Default)]
pub struct SearchOpts {
    pub q: String,
    pub tags: Vec<String>,
    pub under: Option<String>,
    pub not_under: Vec<String>,
    pub limit: Option<usize>,
    pub loose: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchRow {
    pub id: String,
    pub place: String,
    pub path: String,
    pub qual: String,
    pub name: String,
    pub kind: String,
    pub line: usize,
    pub end_line: usize,
    pub sig: String,
    pub exported: bool,
    pub rank: i32,
    pub tier: u8,
    pub why: String,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<usize>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holds: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AskedWordCount {
    pub word: String,
    pub rows: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchResult {
    pub line: String,
    pub q: String,
    pub loose: bool,
    pub rows: Vec<SearchRow>,
    pub left_out: usize,
    pub left_out_text: usize,
    pub stopped: bool,
    pub words: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub asked: Vec<AskedWordCount>,
}

struct Cand<'a> {
    node: &'a Node,
    rank: i32,
    exact: bool,
    by_word: bool,
    by_text: bool,
    part: bool,
    holds: Vec<String>,
}

pub fn search_nodes(store: &Store, snap: &GraphSnapshot, opts: &SearchOpts) -> Result<SearchResult> {
    let q = opts.q.trim();
    let limit = opts.limit.unwrap_or(SEARCH_LIMIT).clamp(1, 500);
    if opts.loose && q.is_empty() {
        return Err(OrchardError::new(ErrorCode::Usage, 
            "--loose needs words to look for, such as: orchard search --loose login token",
        ));
    }
    if q.is_empty() && opts.under.is_none() && opts.tags.is_empty() {
        return Err(OrchardError::new(ErrorCode::Usage, 
            "a search names what is looked for: a name, a place, or a folder with tags",
        ));
    }
    if q.is_empty() && opts.under.is_none() {
        return Err(OrchardError::new(ErrorCode::Usage, 
            "a search with tags only also names a folder to look in (under)",
        ));
    }

    let mut cands: HashMap<&str, Cand<'_>> = HashMap::new();
    let q_words = if q.is_empty() {
        Vec::new()
    } else {
        asked_words(q)
    };
    let q_tokens = if q.is_empty() {
        Vec::new()
    } else {
        code_sub_tokens(&q.replace('#', " "))
    };

    let inside = |path: &str| folder_matches(path, opts.under.as_deref(), &opts.not_under);

    if !q.is_empty() {
        // Tier 1: exact node ID, PATH::QUAL, exact file path, exact symbol name
        if is_id(q, Some(Domain::Node)) {
            if let Some(n) = snap.node(q) {
                if inside(&n.path) {
                    cands.insert(
                        n.id.as_str(),
                        Cand {
                            node: n,
                            rank: 100,
                            exact: true,
                            by_word: false,
                            by_text: false,
                            part: false,
                            holds: q_words.clone(),
                        },
                    );
                }
            }
        }
        if let Some((p, ql)) = q.split_once("::") {
            if let Some(id) = snap
                .id_at(p, ql)
                .or_else(|| snap.id_at(p, &format!("#{ql}")))
            {
                if let Some(n) = snap.node(id) {
                    if inside(&n.path) {
                        cands.insert(
                            n.id.as_str(),
                            Cand {
                                node: n,
                                rank: 100,
                                exact: true,
                                by_word: false,
                                by_text: false,
                                part: false,
                                holds: q_words.clone(),
                            },
                        );
                    }
                }
            }
        } else if let Some(id) = snap.id_at(q, "") {
            if let Some(n) = snap.node(id) {
                if inside(&n.path) {
                    cands.insert(
                        n.id.as_str(),
                        Cand {
                            node: n,
                            rank: 100,
                            exact: true,
                            by_word: false,
                            by_text: false,
                            part: false,
                            holds: q_words.clone(),
                        },
                    );
                }
            }
        }
        for n in snap.by_name(q) {
            if inside(&n.path) {
                cands
                    .entry(n.id.as_str())
                    .and_modify(|c| {
                        c.rank += 33;
                        c.exact = true;
                    })
                    .or_insert(Cand {
                        node: n,
                        rank: 100,
                        exact: true,
                        by_word: false,
                        by_text: false,
                        part: false,
                        holds: q_words.clone(),
                    });
            }
        }

        // Tier 2a: Name / qual word matching
        if !q_words.is_empty() {
            for n in snap.nodes.values() {
                if !inside(&n.path) || cands.contains_key(n.id.as_str()) {
                    continue;
                }
                let name_toks: HashSet<String> =
                    code_sub_tokens(&format!("{} {}", n.name, n.qual))
                        .into_iter()
                        .collect();
                let mut matched = Vec::new();
                for w in &q_words {
                    if name_toks.contains(w) {
                        matched.push(w.clone());
                    }
                }
                if !matched.is_empty() {
                    let part = matched.len() < q_words.len();
                    let rank = if part {
                        ((matched.len() * 8) / q_words.len()).max(1) as i32
                    } else {
                        50
                    };
                    cands.insert(
                        n.id.as_str(),
                        Cand {
                            node: n,
                            rank,
                            exact: false,
                            by_word: true,
                            by_text: false,
                            part,
                            holds: matched,
                        },
                    );
                }
            }

            // Tier 2b: Full-text word index search
            let mut file_hits: HashMap<&str, Vec<String>> = HashMap::new();
            for w in &q_words {
                if let Some(occs) = snap.word_index.get(w) {
                    for occ in occs {
                        if !inside(&occ.path) {
                            continue;
                        }
                        let entry = file_hits.entry(occ.path.as_str()).or_default();
                        if !entry.contains(w) {
                            entry.push(w.clone());
                        }
                    }
                }
            }

            let all_match_count = file_hits
                .values()
                .filter(|v| v.len() == q_words.len())
                .count();
            let allow_partial_text = opts.loose || (q_words.len() > 1 && all_match_count < SPREAD_HITS);

            for (path, holds) in file_hits {
                let is_full = holds.len() == q_words.len();
                if !is_full && !allow_partial_text {
                    continue;
                }
                if let Some(fid) = snap.id_at(path, "") {
                    if let Some(node) = snap.node(fid) {
                        cands
                            .entry(node.id.as_str())
                            .and_modify(|c| {
                                c.by_text = true;
                                if is_full {
                                    c.part = false;
                                    c.rank += TEXT_RANK;
                                    c.holds = holds.clone();
                                }
                            })
                            .or_insert(Cand {
                                node,
                                rank: if is_full { TEXT_RANK + 10 } else { TEXT_RANK },
                                exact: false,
                                by_word: false,
                                by_text: true,
                                part: !is_full,
                                holds,
                            });
                    }
                }
            }
        }
    } else {
        // Folder + tags listing
        for n in snap.nodes.values() {
            if inside(&n.path) {
                cands.insert(
                    n.id.as_str(),
                    Cand {
                        node: n,
                        rank: 50,
                        exact: false,
                        by_word: false,
                        by_text: false,
                        part: false,
                        holds: Vec::new(),
                    },
                );
            }
        }
    }

    // Filter by tags & pre-tokenize for BM25F
    let mut filtered: Vec<(Cand<'_>, Vec<String>)> = Vec::new();
    type DocTokenSets = (HashSet<String>, HashSet<String>, HashSet<String>);
    let mut doc_toks: HashMap<&str, DocTokenSets> =
        HashMap::new();
    let mut local_df: HashMap<String, usize> = HashMap::new();

    for (_, c) in cands {
        let all_tags = tags_for(snap, c.node);
        if !opts.tags.is_empty() && !has_tags(&all_tags, &opts.tags) {
            continue;
        }
        if !q_tokens.is_empty() {
            let name_set: HashSet<String> =
                code_sub_tokens(&format!("{} {}", c.node.name, c.node.qual))
                    .into_iter()
                    .collect();
            let tag_set: HashSet<String> = all_tags
                .iter()
                .flat_map(|t| code_sub_tokens(t.trim_start_matches('#')))
                .collect();
            let mut text_set: HashSet<String> = code_sub_tokens(&c.node.path)
                .into_iter()
                .chain(code_sub_tokens(&c.node.sig))
                .collect();
            for h in &c.holds {
                for st in code_sub_tokens(h) {
                    text_set.insert(st);
                }
            }
            for t in &q_tokens {
                if name_set.contains(t) || tag_set.contains(t) || text_set.contains(t) {
                    *local_df.entry(t.clone()).or_insert(0) += 1;
                }
            }
            doc_toks.insert(c.node.id.as_str(), (name_set, tag_set, text_set));
        }
        filtered.push((c, all_tags));
    }

    let n_docs = filtered.len().max(1);
    let mut idfs: HashMap<&str, f64> = HashMap::new();
    for t in &q_tokens {
        let df = local_df.get(t).copied().unwrap_or(0);
        idfs.insert(t.as_str(), bm25_idf(n_docs, df));
    }

    let mut raw_bm25: HashMap<&str, f64> = HashMap::new();
    let mut max_bm25 = 0.0f64;
    for (c, _) in &filtered {
        if c.exact {
            continue;
        }
        let mut score = 0.0f64;
        if let Some((ns, ts, xs)) = doc_toks.get(c.node.id.as_str()) {
            for t in &q_tokens {
                let idf = idfs.get(t.as_str()).copied().unwrap_or(0.0);
                let tf = if ns.contains(t) { 4.0 } else { 0.0 }
                    + if ts.contains(t) { 2.5 } else { 0.0 }
                    + if xs.contains(t) { 1.0 } else { 0.0 };
                if tf > 0.0 {
                    score += idf * ((tf * 2.2) / (tf + 1.2));
                }
            }
            if c.by_text && !c.part {
                score += 0.5;
            }
        }
        if score > max_bm25 {
            max_bm25 = score;
        }
        raw_bm25.insert(c.node.id.as_str(), score);
    }

    let mut rows: Vec<(SearchRow, bool, bool, bool)> = Vec::new(); // (row, is_partial, is_whole_name, is_by_text)
    let mut full_min = i32::MAX;
    let mut text_max = i32::MIN;

    for (c, all_tags) in filtered {
        let bonus = kind_bonus(&c.node.kind) + if c.node.exported { 3 } else { 0 };
        let (tier, rank) = if c.exact {
            (1u8, 900 + c.rank + bonus)
        } else {
            let raw = raw_bm25.get(c.node.id.as_str()).copied().unwrap_or(0.0);
            let norm = if max_bm25 > 0.0 {
                ((raw / max_bm25) * 450.0).round() as i32
            } else {
                c.rank
            };
            let b = if c.by_text || c.part { 0 } else { bonus };
            (2u8, (norm + b).min(899))
        };

        let is_whole_name = !c.exact && !c.part && !c.by_text && !q.is_empty();
        if c.by_text {
            text_max = text_max.max(rank);
        }
        if c.by_text && !c.part {
            full_min = full_min.min(rank);
        }

        let why = if c.exact {
            "name".to_string()
        } else if c.by_word && c.by_text {
            "name, text".to_string()
        } else if c.by_text {
            "text".to_string()
        } else if c.by_word {
            "name".to_string()
        } else {
            "tag".to_string()
        };

        rows.push((
            SearchRow {
                id: c.node.id.clone(),
                place: c.node.place(),
                path: c.node.path.clone(),
                qual: c.node.qual.clone(),
                name: c.node.name.clone(),
                kind: c.node.kind.clone(),
                line: c.node.line,
                end_line: c.node.end_line,
                sig: c.node.sig.clone(),
                exported: c.node.exported,
                rank,
                tier,
                why,
                tags: all_tags,
                at: None,
                text: String::new(),
                holds: if opts.loose { Some(c.holds) } else { None },
            },
            c.part,
            is_whole_name,
            c.by_text,
        ));
    }

    // Enforce exact ordering invariants from ask.mjs:
    // 1. Partial matches stand below all-word text matches.
    // 2. Whole-name matches stand above text-only matches.
    if full_min != i32::MAX {
        for (r, is_part, _, _) in &mut rows {
            if *is_part && r.tier == 2 {
                r.rank = r.rank.min((full_min - 1).max(0));
            }
        }
    }
    if text_max != i32::MIN {
        for (r, _, is_whole, _) in &mut rows {
            if *is_whole && r.tier == 2 {
                r.rank = r.rank.max(text_max + 1).min(899);
            }
        }
    }

    // Tier 3 spread when fewer than SPREAD_HITS direct results found
    if !q.is_empty() && !opts.loose && !rows.is_empty() && rows.len() < SPREAD_HITS {
        let idx = snap.build_indexes();
        let existing_ids: HashSet<String> = rows.iter().map(|(r, ..)| r.id.clone()).collect();
        let below = rows
            .iter()
            .filter(|(r, ..)| r.tier == 2)
            .map(|(r, ..)| r.rank)
            .min()
            .unwrap_or(SPREAD_MAX + 1);
        let seeds: Vec<(String, i32)> = rows
            .iter()
            .take(SPREAD_SEEDS)
            .map(|(r, ..)| (r.id.clone(), r.rank))
            .collect();
        let mut spread_scores: HashMap<&str, f64> = HashMap::new();
        for (sid, srank) in &seeds {
            let mut neigh = Vec::new();
            if let Some(outs) = idx.out_map.get(sid.as_str()) {
                for l in outs {
                    if l.kind != "contains" {
                        neigh.push(l.to.as_str());
                    }
                }
            }
            if let Some(ins) = idx.in_map.get(sid.as_str()) {
                for l in ins {
                    if l.kind != "contains" {
                        neigh.push(l.from.as_str());
                    }
                }
            }
            neigh.sort_unstable();
            neigh.dedup();
            let valid: Vec<&str> = neigh
                .into_iter()
                .filter(|nid| {
                    !existing_ids.contains(*nid)
                        && snap.node(nid).is_some_and(|n| inside(&n.path))
                })
                .collect();
            if valid.is_empty() {
                continue;
            }
            let share = 0.5 * ((*srank).min(450) as f64) / (valid.len() as f64).sqrt();
            for nid in valid {
                *spread_scores.entry(nid).or_insert(0.0) += share;
            }
        }
        for (nid, sc) in spread_scores {
            if let Some(n) = snap.node(nid) {
                let tags = tags_for(snap, n);
                if !opts.tags.is_empty() && !has_tags(&tags, &opts.tags) {
                    continue;
                }
                let rank = (sc.round() as i32).min(SPREAD_MAX).min(below - 1).max(1);
                rows.push((
                    SearchRow {
                        id: n.id.clone(),
                        place: n.place(),
                        path: n.path.clone(),
                        qual: n.qual.clone(),
                        name: n.name.clone(),
                        kind: n.kind.clone(),
                        line: n.line,
                        end_line: n.end_line,
                        sig: n.sig.clone(),
                        exported: n.exported,
                        rank,
                        tier: 3,
                        why: "link".to_string(),
                        tags,
                        at: None,
                        text: String::new(),
                        holds: None,
                    },
                    false,
                    false,
                    false,
                ));
            }
        }
    }

    rows.sort_by(|a, b| {
        b.0.rank
            .cmp(&a.0.rank)
            .then_with(|| a.0.tier.cmp(&b.0.tier))
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.0.place.cmp(&b.0.place))
    });

    let left_out = rows.len().saturating_sub(limit);
    let left_out_text = rows.iter().skip(limit).filter(|x| x.3).count();
    let mut final_rows: Vec<SearchRow> = rows.into_iter().take(limit).map(|x| x.0).collect();

    // Populate text snippets for text hits
    if !q_words.is_empty() {
        for r in &mut final_rows {
            if r.why.contains("text") {
                if let Some(meta) = snap.files.get(&r.path) {
                    if let Ok(Some(bytes)) = get_bytes(&store.files, &meta.hash) {
                        if let Ok(text) = std::str::from_utf8(&bytes) {
                            if let Some((line_no, snippet, _)) = best_text_snippet(text, &q_words) {
                                r.at = Some(line_no);
                                r.text = snippet;
                            }
                        }
                    }
                }
            }
        }
    }

    let asked = if opts.loose {
        q_words
            .iter()
            .map(|w| {
                let count = final_rows
                    .iter()
                    .filter(|r| {
                        r.holds
                            .as_ref()
                            .is_some_and(|h| h.iter().any(|x| x == w))
                    })
                    .count();
                AskedWordCount {
                    word: w.clone(),
                    rows: count,
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    Ok(SearchResult {
        line: snap.line.clone(),
        q: q.to_string(),
        loose: opts.loose,
        rows: final_rows,
        left_out,
        left_out_text,
        stopped: false,
        words: "complete".to_string(),
        asked,
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefNode {
    pub id: String,
    pub place: String,
    pub kind: String,
    pub name: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainLinkRow {
    pub kind: String,
    pub how: String,
    pub score: i32,
    pub rule: String,
    pub line: Option<usize>,
    pub other: BriefNode,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainNodeDetail {
    pub id: String,
    pub place: String,
    pub path: String,
    pub qual: String,
    pub name: String,
    pub kind: String,
    pub line: usize,
    pub end_line: usize,
    pub sig: String,
    pub exported: bool,
    pub language: Option<String>,
    pub version: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainResult {
    pub node: ExplainNodeDetail,
    pub layer: String,
    pub tags: Vec<String>,
    pub versions: u32,
    pub stands_in: Option<BriefNode>,
    pub holds: Vec<BriefNode>,
    pub uses: Vec<ExplainLinkRow>,
    pub used_by: Vec<ExplainLinkRow>,
    pub problems: Vec<crate::types::Problem>,
    pub left_out: usize,
}

fn brief(n: &Node) -> BriefNode {
    BriefNode {
        id: n.id.clone(),
        place: n.place(),
        kind: n.kind.clone(),
        name: n.name.clone(),
        line: n.line,
    }
}

pub fn explain_node(snap: &GraphSnapshot, piece_arg: &str) -> Result<ExplainResult> {
    let node = find_piece(snap, piece_arg)?;
    let layer = layer_of(&node.path, &node.kind, node.language.as_deref()).to_string();
    let tags = tags_for(snap, node);

    let mut stands_in = None;
    let mut holds = Vec::new();
    let mut uses = Vec::new();
    let mut used_by = Vec::new();

    for l in snap.out_links(&node.id) {
        let Some(other) = snap.node(&l.to) else {
            continue;
        };
        if l.kind == "contains" {
            holds.push(brief(other));
        } else {
            uses.push(ExplainLinkRow {
                kind: l.kind.clone(),
                how: l.how.clone(),
                score: l.score,
                rule: l.rule.clone(),
                line: l.line,
                other: brief(other),
            });
        }
    }
    for l in snap.in_links(&node.id) {
        let Some(other) = snap.node(&l.from) else {
            continue;
        };
        if l.kind == "contains" {
            if stands_in.is_none() {
                stands_in = Some(brief(other));
            }
        } else {
            used_by.push(ExplainLinkRow {
                kind: l.kind.clone(),
                how: l.how.clone(),
                score: l.score,
                rule: l.rule.clone(),
                line: l.line,
                other: brief(other),
            });
        }
    }

    uses.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.other.place.cmp(&b.other.place)));
    used_by.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.other.place.cmp(&b.other.place)));
    holds.sort_by_key(|h| h.line);

    let problems = snap
        .readings
        .get(&node.path)
        .map(|r| r.problems.iter().take(20).cloned().collect())
        .unwrap_or_default();

    Ok(ExplainResult {
        node: ExplainNodeDetail {
            id: node.id.clone(),
            place: node.place(),
            path: node.path.clone(),
            qual: node.qual.clone(),
            name: node.name.clone(),
            kind: node.kind.clone(),
            line: node.line,
            end_line: node.end_line,
            sig: node.sig.clone(),
            exported: node.exported,
            language: node.language.clone(),
            version: node.version,
        },
        layer,
        tags,
        versions: node.version,
        stands_in,
        holds,
        uses,
        used_by,
        problems,
        left_out: 0,
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceStep {
    pub from: String,
    pub to: String,
    pub kind: String,
    pub score: i32,
    pub hops: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceResult {
    pub node: BriefNode,
    pub direction: String,
    pub depth: usize,
    pub nodes: Vec<BriefNode>,
    pub steps: Vec<TraceStep>,
    pub deeper: bool,
    pub left_out: usize,
}

pub fn trace_from(
    snap: &GraphSnapshot,
    piece_arg: &str,
    inward: bool,
    kinds: &[String],
    depth: Option<usize>,
    limit: Option<usize>,
) -> Result<TraceResult> {
    let start = find_piece(snap, piece_arg)?;
    let max_depth = depth.unwrap_or(TRACE_DEPTH).clamp(1, 12);
    let max_nodes = limit.unwrap_or(TRACE_NODES).clamp(1, 500);
    let idx = snap.build_indexes();

    let mut visited: HashSet<&str> = HashSet::new();
    visited.insert(start.id.as_str());
    let mut nodes = vec![brief(start)];
    let mut steps = Vec::new();
    let mut queue: VecDeque<(&str, usize)> = VecDeque::new();
    queue.push_back((start.id.as_str(), 0));
    let mut deeper = false;
    let mut left_out = 0usize;

    while let Some((cur, hops)) = queue.pop_front() {
        let links = if inward {
            idx.in_map.get(cur)
        } else {
            idx.out_map.get(cur)
        };
        let Some(links) = links else { continue };
        for l in links {
            if l.kind == "contains" && kinds.is_empty() {
                continue;
            }
            if !kinds.is_empty() && !kinds.iter().any(|k| k == &l.kind) {
                continue;
            }
            let next_id = if inward {
                l.from.as_str()
            } else {
                l.to.as_str()
            };
            if hops >= max_depth {
                if !visited.contains(next_id) {
                    deeper = true;
                }
                continue;
            }
            if visited.contains(next_id) {
                continue;
            }
            if nodes.len() >= max_nodes {
                left_out += 1;
                continue;
            }
            if let Some(nn) = snap.node(next_id) {
                visited.insert(next_id);
                nodes.push(brief(nn));
                steps.push(TraceStep {
                    from: l.from.clone(),
                    to: l.to.clone(),
                    kind: l.kind.clone(),
                    score: l.score,
                    hops: hops + 1,
                });
                queue.push_back((next_id, hops + 1));
            }
        }
    }

    Ok(TraceResult {
        node: brief(start),
        direction: if inward { "in" } else { "out" }.to_string(),
        depth: max_depth,
        nodes,
        steps,
        deeper,
        left_out,
    })
}

/// Rank nodes around a set of asked pieces for `context`, matching `rankAround` in `ask.mjs`.
#[derive(Debug, Clone)]
pub struct RankedNode<'a> {
    pub node: &'a Node,
    pub rank: i32,
    pub hops: usize,
    pub via: Option<String>,
}

pub fn rank_around<'a>(snap: &'a GraphSnapshot, asked: &[&'a Node]) -> Vec<RankedNode<'a>> {
    let idx = snap.build_indexes();
    let mut best: HashMap<&str, (i32, usize, Option<String>)> = HashMap::new();
    let mut frontier: Vec<(&str, i32, usize)> = Vec::new();

    for n in asked {
        best.insert(n.id.as_str(), (RANK_START, 0, None));
        frontier.push((n.id.as_str(), RANK_START, 0));
    }

    while !frontier.is_empty() && best.len() < CONTEXT_NODES {
        let mut next = Vec::new();
        for (cur, cur_rank, hops) in frontier {
            if hops >= 4 {
                continue;
            }
            // Outward links
            if let Some(outs) = idx.out_map.get(cur) {
                for l in outs {
                    let w = link_weight(&l.kind);
                    let r = (cur_rank * HOP * w * l.score) / (100 * 100 * 100);
                    if r < RANK_MIN {
                        continue;
                    }
                    let better = best
                        .get(l.to.as_str())
                        .map(|(old, _, _)| r > *old)
                        .unwrap_or(true);
                    if better && (best.contains_key(l.to.as_str()) || best.len() < CONTEXT_NODES) {
                        best.insert(l.to.as_str(), (r, hops + 1, Some(l.kind.clone())));
                        next.push((l.to.as_str(), r, hops + 1));
                    }
                }
            }
            // Inward links
            if let Some(ins) = idx.in_map.get(cur) {
                for l in ins {
                    let w = link_weight(&l.kind);
                    let r = (cur_rank * INWARD * w * l.score) / (100 * 100 * 100);
                    if r < RANK_MIN {
                        continue;
                    }
                    let better = best
                        .get(l.from.as_str())
                        .map(|(old, _, _)| r > *old)
                        .unwrap_or(true);
                    if better && (best.contains_key(l.from.as_str()) || best.len() < CONTEXT_NODES) {
                        best.insert(
                            l.from.as_str(),
                            (r, hops + 1, Some(format!("used-by:{}", l.kind))),
                        );
                        next.push((l.from.as_str(), r, hops + 1));
                    }
                }
            }
        }
        frontier = next;
    }

    let mut out: Vec<RankedNode<'a>> = best
        .into_iter()
        .filter_map(|(id, (rank, hops, via))| {
            snap.node(id).map(|node| RankedNode {
                node,
                rank,
                hops,
                via,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        b.rank
            .cmp(&a.rank)
            .then_with(|| a.hops.cmp(&b.hops))
            .then_with(|| a.node.place().cmp(&b.node.place()))
    });
    out
}
