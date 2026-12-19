//! Knowledge graph crate: multi-language parsers, parallel Rayon graph builder,
//! full-text/symbol BM25F search, notes, tags, explain, trace, affected, impact, context, and file words.

pub mod alerts;
pub mod ask;
pub mod build;
pub mod context;
pub mod identity;
pub mod links;
pub mod notes;
pub mod reader;
pub mod tags;
pub mod types;
pub mod words;

pub use alerts::{affected_by, impact_of_change};
pub use ask::{explain_node, find_piece, rank_around, search_nodes, trace_from, SearchOpts};
pub use build::{build_graph, ensure_graph, ensure_graph_lite, ensure_graph_search, graph_status, measure_gold};
pub use context::build_context;
pub use notes::{
    companion_of, companion_text, file_words, note_links, note_search, note_stale, tag_find,
    tag_list_all, tag_list_file, tag_word, target_of,
};
