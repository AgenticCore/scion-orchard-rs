use crate::types::{GraphSnapshot, Node};
use crate::words::code_sub_tokens;
use std::collections::HashSet;

const TOPIC_MAX: usize = 4;

const STOP_WORDS: &[&str] = &[
    "the", "and", "for", "with", "from", "this", "that", "have", "not", "but", "are", "was",
    "were", "has", "had", "can", "will", "all", "one", "two", "new", "get", "set", "run", "use",
    "src", "lib", "app", "index", "main", "mod", "util", "utils", "helper", "helpers", "common",
    "shared", "core", "base", "test", "tests", "spec", "file", "data", "item", "items", "value",
    "values", "name", "type", "kind", "list", "map", "node", "line", "text", "str", "num", "obj",
    "err", "res", "req", "ctx", "opt", "opts", "cfg", "env", "arg", "args", "fn", "func", "var",
    "let", "const", "pub", "def", "class", "impl", "struct", "enum", "trait", "return", "async",
    "await", "export", "import", "default", "true", "false", "null", "none", "void",
];

const FRAMEWORKS: &[(&str, &str)] = &[
    ("react", "react"),
    ("next", "nextjs"),
    ("vue", "vue"),
    ("angular", "angular"),
    ("svelte", "svelte"),
    ("express", "express"),
    ("fastify", "fastify"),
    ("koa", "koa"),
    ("hono", "hono"),
    ("django", "django"),
    ("flask", "flask"),
    ("fastapi", "fastapi"),
    ("rails", "rails"),
    ("spring", "spring"),
    ("actix", "actix"),
    ("axum", "axum"),
    ("rocket", "rocket"),
    ("tokio", "tokio"),
    ("gin", "gin"),
    ("echo", "echo"),
    ("prisma", "prisma"),
    ("sequelize", "sequelize"),
    ("mongoose", "mongoose"),
    ("sqlalchemy", "sqlalchemy"),
    ("tailwind", "tailwind"),
    ("pytest", "pytest"),
    ("jest", "jest"),
    ("vitest", "vitest"),
    ("mocha", "mocha"),
];

/// Determine architectural layer matching `src/graph/tags.mjs`.
pub fn layer_of(path: &str, kind: &str, language: Option<&str>) -> &'static str {
    let lower = path.to_ascii_lowercase();
    let segs: Vec<&str> = lower.split('/').collect();

    if segs.iter().any(|s| {
        *s == "test"
            || *s == "tests"
            || *s == "__tests__"
            || *s == "spec"
            || *s == "specs"
            || s.ends_with(".test.js")
            || s.ends_with(".test.mjs")
            || s.ends_with(".test.ts")
            || s.ends_with(".spec.js")
            || s.ends_with(".spec.ts")
            || s.starts_with("test_")
            || s.ends_with("_test.go")
            || s.ends_with("_test.rs")
    }) {
        return "test";
    }
    if matches!(language, Some("markdown"))
        || segs
            .iter()
            .any(|s| *s == "docs" || *s == "doc" || *s == "notes")
    {
        return "docs";
    }
    if matches!(language, Some("json" | "yaml"))
        || segs
            .iter()
            .any(|s| *s == "config" || *s == "configs" || *s == "settings")
    {
        return "config";
    }
    if matches!(language, Some("css")) || kind == "selector" {
        return "style";
    }
    if matches!(language, Some("html"))
        || kind == "element"
        || lower.ends_with(".jsx")
        || lower.ends_with(".tsx")
        || segs.iter().any(|s| {
            *s == "components"
                || *s == "pages"
                || *s == "views"
                || *s == "screens"
                || *s == "ui"
                || *s == "frontend"
        })
    {
        return "screen";
    }
    if kind == "table"
        || segs.iter().any(|s| {
            *s == "db"
                || *s == "database"
                || *s == "models"
                || *s == "migrations"
                || *s == "schema"
                || *s == "sql"
                || *s == "data"
        })
    {
        return "data";
    }
    if kind == "route"
        || segs
            .iter()
            .any(|s| *s == "api" || *s == "routes" || *s == "endpoints" || *s == "controllers")
    {
        return "api";
    }
    if segs
        .iter()
        .any(|s| *s == "client" || *s == "sdk" || *s == "browser" || *s == "web")
    {
        return "client";
    }
    if segs
        .iter()
        .any(|s| *s == "server" || *s == "backend" || *s == "services" || *s == "service")
    {
        return "server";
    }
    "other"
}

/// Compute all tags for a node:
/// `kind:`, `language:`, `folder:`, `layer:`, `framework:`, `topic:` + user `#tags` from frontmatter/companion notes.
pub fn tags_for(snapshot: &GraphSnapshot, node: &Node) -> Vec<String> {
    let mut tags = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |t: String| {
        if seen.insert(t.clone()) {
            tags.push(t);
        }
    };

    push(format!("kind:{}", node.kind));
    if let Some(lang) = &node.language {
        push(format!("language:{lang}"));
    }
    if let Some((first_dir, _)) = node.path.split_once('/') {
        if !first_dir.is_empty() {
            push(format!("folder:{}", first_dir.to_ascii_lowercase()));
        }
    }
    let layer = layer_of(&node.path, &node.kind, node.language.as_deref());
    push(format!("layer:{layer}"));

    // Frameworks detected from imports/refs in the file's reading
    if let Some(reading) = snapshot.readings.get(&node.path) {
        for r in &reading.refs {
            if r.kind == "import" {
                let target = r
                    .module
                    .as_deref()
                    .unwrap_or(&r.name)
                    .to_ascii_lowercase();
                for (needle, fw) in FRAMEWORKS {
                    if target == *needle
                        || target.starts_with(&format!("{needle}/"))
                        || target.starts_with(&format!("@{needle}/"))
                    {
                        push(format!("framework:{fw}"));
                    }
                }
            }
        }
        // User tags from frontmatter / markdown #tags
        if let Some(arr) = reading.keys.get("tags").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(t) = item.as_str() {
                    let clean = t.trim().trim_start_matches('#').to_ascii_lowercase();
                    if !clean.is_empty() {
                        push(clean);
                    }
                }
            }
        }
    }

    // Companion note tags (<path>.note.md)
    let companion = format!("{}.note.md", node.path);
    if let Some(comp_reading) = snapshot.readings.get(&companion) {
        if let Some(arr) = comp_reading.keys.get("tags").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(t) = item.as_str() {
                    let clean = t.trim().trim_start_matches('#').to_ascii_lowercase();
                    if !clean.is_empty() {
                        push(clean);
                    }
                }
            }
        }
    }

    // Topic words (up to TOPIC_MAX, len 3..=30, stop-list filtered)
    let stop: HashSet<&str> = STOP_WORDS.iter().copied().collect();
    let mut topic_count = 0usize;
    let source = format!("{} {} {}", node.path, node.name, node.qual);
    for tok in code_sub_tokens(&source) {
        if tok.len() >= 3
            && tok.len() <= 30
            && !stop.contains(tok.as_str())
            && !tok.chars().all(|c| c.is_ascii_digit())
        {
            let tag = format!("topic:{tok}");
            if seen.insert(tag.clone()) {
                tags.push(tag);
                topic_count += 1;
                if topic_count >= TOPIC_MAX {
                    break;
                }
            }
        }
    }

    tags
}

pub fn has_tags(node_tags: &[String], wanted: &[String]) -> bool {
    wanted.iter().all(|w| {
        let wl = w.trim().trim_start_matches('#').to_ascii_lowercase();
        node_tags.iter().any(|t| {
            let tl = t.to_ascii_lowercase();
            tl == wl || tl == format!("topic:{wl}")
        })
    })
}
