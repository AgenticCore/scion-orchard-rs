use crate::types::mask_text_str;
use std::collections::{BTreeMap, HashSet};

pub const WORD_MIN: usize = 2;
pub const WORD_MAX: usize = 40;
pub const LINE_SCAN: usize = 2000;
pub const FILE_WORDS: usize = 20000;
pub const WORD_LINES: usize = 32;
pub const ASKED_MAX: usize = 12;
pub const TEXT_FILES: usize = 300;
pub const TEXT_SCAN: usize = 5000;
pub const TEXT_RANK: i32 = 10;
pub const NEAR_MAX: i32 = 15;
pub const SNIPPET_MAX: usize = 160;

/// Split a camelCase / PascalCase / snake_case / kebab-case identifier or text into lowercase tokens,
/// matching `codeSubTokens` and `wordsOf` in `src/graph/words.mjs`.
pub fn code_sub_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push_tok = |s: &str| {
        let lower = s.to_ascii_lowercase();
        if lower.len() >= WORD_MIN && lower.len() <= WORD_MAX && seen.insert(lower.clone()) {
            out.push(lower);
        }
    };

    for raw in text.split(|c: char| !c.is_alphanumeric() && c != '_') {
        if raw.is_empty() {
            continue;
        }
        // Whole identifier without underscores
        let compact = raw.replace('_', "");
        if !compact.is_empty() {
            push_tok(&compact);
        }
        // Split on underscores
        for part in raw.split('_') {
            if part.is_empty() {
                continue;
            }
            push_tok(part);
            // Split camelCase / PascalCase / digit boundaries
            let chars: Vec<char> = part.chars().collect();
            let mut start = 0usize;
            for i in 1..chars.len() {
                let prev = chars[i - 1];
                let cur = chars[i];
                let next = chars.get(i + 1).copied();
                let boundary = (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
                    || (prev.is_ascii_uppercase()
                        && cur.is_ascii_uppercase()
                        && next.is_some_and(|n| n.is_ascii_lowercase()))
                    || (prev.is_ascii_alphabetic() && cur.is_ascii_digit())
                    || (prev.is_ascii_digit() && cur.is_ascii_alphabetic());
                if boundary {
                    let seg: String = chars[start..i].iter().collect();
                    push_tok(&seg);
                    start = i;
                }
            }
            if start > 0 && start < chars.len() {
                let seg: String = chars[start..].iter().collect();
                push_tok(&seg);
            }
        }
    }
    out
}

/// Extract query words (capped at ASKED_MAX).
pub fn asked_words(q: &str) -> Vec<String> {
    let cleaned = q.replace('#', " ");
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in cleaned.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-') {
        let w = raw.to_ascii_lowercase();
        if w.len() >= WORD_MIN && w.len() <= WORD_MAX && seen.insert(w.clone()) {
            out.push(w);
            if out.len() >= ASKED_MAX {
                break;
            }
        }
        for sub in code_sub_tokens(raw) {
            if seen.insert(sub.clone()) {
                out.push(sub);
                if out.len() >= ASKED_MAX {
                    break;
                }
            }
        }
        if out.len() >= ASKED_MAX {
            break;
        }
    }
    out
}

/// Extract question words (raw whitespace-split + subtokens, capped at ASKED_MAX).
pub fn question_words(q: &str) -> Vec<String> {
    asked_words(q)
}

/// Index words of a text file line-by-line (masking secrets first!).
/// Returns map of lowercase word -> up to WORD_LINES 1-based line numbers.
pub fn index_text_words(text: &str) -> (BTreeMap<String, Vec<usize>>, usize) {
    let (masked, masked_count) = mask_text_str(text);
    let mut map: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut total_words = 0usize;

    for (idx, line) in masked.lines().enumerate() {
        let line_no = idx + 1;
        let scan = if line.len() > LINE_SCAN {
            let mut end = LINE_SCAN;
            while end > 0 && !line.is_char_boundary(end) {
                end -= 1;
            }
            &line[..end]
        } else {
            line
        };
        let toks = code_sub_tokens(scan);
        for tok in toks {
            let entry = map.entry(tok).or_default();
            if entry.len() < WORD_LINES && entry.last().copied() != Some(line_no) {
                entry.push(line_no);
            }
            total_words += 1;
            if total_words >= FILE_WORDS {
                return (map, masked_count);
            }
        }
    }
    (map, masked_count)
}

/// BM25 IDF matching `ask.mjs`: `ln(1 + (N - df + 0.5) / (df + 0.5))`
pub fn bm25_idf(n: usize, df: usize) -> f64 {
    let nf = n.max(1) as f64;
    let dff = df as f64;
    ((nf - dff + 0.5) / (dff + 0.5) + 1.0).ln().max(0.0)
}

/// Find the best line in `text` containing the asked words (preferring exact phrase, then most words
/// on one line, then tightest span), returning `(line_no, masked_snippet, proximity_bonus)`.
pub fn best_text_snippet(text: &str, words: &[String]) -> Option<(usize, String, i32)> {
    if words.is_empty() {
        return None;
    }
    let (masked, _) = mask_text_str(text);
    let phrase = words.join(" ");
    let mut best: Option<(i32, usize, String)> = None;

    for (idx, line) in masked.lines().enumerate() {
        let line_no = idx + 1;
        let lower = line.to_ascii_lowercase();
        let mut hits = 0i32;
        for w in words {
            if lower.contains(w.as_str()) {
                hits += 1;
            }
        }
        if hits == 0 {
            continue;
        }
        let mut score = hits * 4;
        if words.len() > 1 && lower.contains(&phrase) {
            score += NEAR_MAX;
        } else if hits as usize == words.len() && words.len() > 1 {
            score += 8;
        }
        let better = match &best {
            None => true,
            Some((bs, _, _)) => score > *bs,
        };
        if better {
            let trimmed = line.trim();
            let snippet = clip_str(trimmed, SNIPPET_MAX);
            best = Some((score, line_no, snippet));
            if words.len() == 1 || score >= (words.len() as i32 * 4 + NEAR_MAX) {
                break;
            }
        }
    }

    best.map(|(score, line_no, snippet)| {
        let bonus = score.min(NEAR_MAX);
        (line_no, snippet, bonus)
    })
}

pub fn clip_str(s: &str, max_chars: usize) -> String {
    for (count, (idx, _)) in s.char_indices().enumerate() {
        if count == max_chars {
            return format!("{}…", &s[..idx]);
        }
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn camel_case_splitting() {
        let toks = code_sub_tokens("findUserById");
        assert!(toks.contains(&"finduserbyid".to_string()));
        assert!(toks.contains(&"find".to_string()));
        assert!(toks.contains(&"user".to_string()));
        assert!(toks.contains(&"by".to_string()));
        assert!(toks.contains(&"id".to_string()));
    }
}
