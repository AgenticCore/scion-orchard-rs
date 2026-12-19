use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::store::Store;
use orchard_vcs::advanced::{
    bisect_reset, bisect_start, bisect_status, bisect_step, blame_file, load_proposals,
    propose_change, repair_plan, review_proposal, shelf_apply, shelf_drop, shelf_list, shelf_save,
    vote_proposal,
};
use serde_json::{json, Value as JsonValue};

fn opt_one<'a>(opts: &'a BTreeMap<String, Vec<String>>, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.first()).map(String::as_str)
}

fn opt_flag(opts: &BTreeMap<String, Vec<String>>, name: &str) -> bool {
    opts.contains_key(name)
}

pub fn handle_vcs_advanced<F>(
    sdir: &Path,
    fdir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    let cmd = pos[0].as_str();
    let sub = pos.get(1).map(String::as_str).unwrap_or("");
    let line = opt_one(opts, "line").unwrap_or("main");

    match cmd {
        "blame" => {
            let path = pos
                .get(1)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "blame needs <path>"))?;
            let store = Store::open(sdir, true)?;
            let lines = blame_file(&store, line, path)?;
            let text = lines
                .iter()
                .map(|l| format!("{:>4} {} {} | {}", l.line_no, &l.change[..l.change.len().min(12)], &l.author[..l.author.len().min(10)], l.text))
                .collect::<Vec<_>>()
                .join("\n");
            Ok((json!({ "path": path, "line": line, "lines": lines }), text, 0))
        }

        "shelf" => match sub {
            "save" => {
                let name = pos
                    .get(2)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "shelf save needs <name>"))?;
                let rec = shelf_save(fdir, name)?;
                let text = format!("Saved shelf \"{}\" ({} files).", rec.name, rec.files);
                Ok((serde_json::to_value(&rec).unwrap_or_default(), text, 0))
            }
            "" | "list" => {
                let list = shelf_list(fdir)?;
                let text = if list.is_empty() {
                    "No shelves saved.".to_string()
                } else {
                    list.iter().map(|s| format!("  {}", s.name)).collect::<Vec<_>>().join("\n")
                };
                Ok((json!({ "shelves": list }), text, 0))
            }
            "apply" => {
                let name = pos
                    .get(2)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "shelf apply needs <name>"))?;
                let files = shelf_apply(fdir, name)?;
                let text = format!("Applied shelf \"{name}\" ({files} files).");
                Ok((json!({ "name": name, "files": files }), text, 0))
            }
            "drop" => {
                let name = pos
                    .get(2)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "shelf drop needs <name>"))?;
                shelf_drop(fdir, name)?;
                let text = format!("Dropped shelf \"{name}\".");
                Ok((json!({ "name": name, "dropped": true }), text, 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown shelf subcommand \"{other}\"")),
        },

        "bisect" => match sub {
            "start" => {
                let good = pos
                    .get(2)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "bisect start needs <good> <bad>"))?;
                let bad = pos
                    .get(3)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "bisect start needs <good> <bad>"))?;
                let store = Store::open(sdir, true)?;
                let st = bisect_start(&store, fdir, line, good, bad)?;
                let cur = st.commits.get(st.current).cloned().unwrap_or_default();
                let text = format!("Bisect started on {line}: test {cur} ({} candidates).", st.commits.len());
                Ok((serde_json::to_value(&st).unwrap_or_default(), text, 0))
            }
            "good" => {
                let st = bisect_step(fdir, true)?;
                let text = if let Some(ref c) = st.culprit {
                    format!("Bisect complete: culprit is {c}.")
                } else {
                    let cur = st.commits.get(st.current).cloned().unwrap_or_default();
                    format!("Bisect next: test {cur}.")
                };
                Ok((serde_json::to_value(&st).unwrap_or_default(), text, 0))
            }
            "bad" => {
                let st = bisect_step(fdir, false)?;
                let text = if let Some(ref c) = st.culprit {
                    format!("Bisect complete: culprit is {c}.")
                } else {
                    let cur = st.commits.get(st.current).cloned().unwrap_or_default();
                    format!("Bisect next: test {cur}.")
                };
                Ok((serde_json::to_value(&st).unwrap_or_default(), text, 0))
            }
            "" | "status" => {
                let st = bisect_status(fdir)?;
                let text = match &st {
                    Some(s) => format!("Bisect active on {} (done={}).", s.line, s.done),
                    None => "No active bisect session.".to_string(),
                };
                Ok((json!({ "bisect": st }), text, 0))
            }
            "reset" => {
                let cleared = bisect_reset(fdir)?;
                let text = if cleared {
                    "Bisect session reset.".to_string()
                } else {
                    "No active bisect session.".to_string()
                };
                Ok((json!({ "reset": cleared }), text, 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown bisect subcommand \"{other}\"")),
        },

        "propose" => {
            if sub == "list" {
                let store = Store::open(sdir, true)?;
                let list = load_proposals(&store)?;
                let text = if list.is_empty() {
                    "No proposals.".to_string()
                } else {
                    list.iter()
                        .map(|p| format!("  {}  [{}]  {}", p.id, p.state, p.reason))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                return Ok((json!({ "proposals": list }), text, 0));
            }
            let reason = opt_one(opts, "reason").unwrap_or("");
            let store = Store::open(sdir, false)?;
            let signer = load_primary()?;
            let rec = propose_change(&store, &signer, line, reason)?;
            let text = format!("Opened proposal {} on {} ({}).", rec.id, rec.line, rec.state);
            Ok((serde_json::to_value(&rec).unwrap_or_default(), text, 0))
        }

        "vote" => {
            let pid = pos
                .get(1)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "vote needs <proposal> --yes|--no"))?;
            let answer = if opt_flag(opts, "yes") {
                "yes"
            } else if opt_flag(opts, "no") {
                "no"
            } else {
                return fail(ErrorCode::Usage, "vote needs --yes or --no");
            };
            let store = Store::open(sdir, false)?;
            let signer = load_primary()?;
            let rec = vote_proposal(&store, &signer, pid, answer, opt_one(opts, "reason"))?;
            let text = format!("Voted {answer} on {} -> {}.", rec.id, rec.state);
            Ok((serde_json::to_value(&rec).unwrap_or_default(), text, 0))
        }

        "review" => {
            let pid = pos
                .get(1)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "review needs <proposal>"))?;
            let comment = opt_one(opts, "reason")
                .or_else(|| opt_one(opts, "comment"))
                .unwrap_or("reviewed");
            let store = Store::open(sdir, false)?;
            let signer = load_primary()?;
            let rec = review_proposal(&store, &signer, pid, comment)?;
            let text = format!("Reviewed {} ({} reviews).", rec.id, rec.reviews);
            Ok((serde_json::to_value(&rec).unwrap_or_default(), text, 0))
        }

        "repair" => match sub {
            "" | "plan" => {
                let store = Store::open(sdir, true)?;
                let plan = repair_plan(&store)?;
                let text = plan.actions.join("\n");
                let exit = if plan.ok { 0 } else { 3 };
                Ok((serde_json::to_value(&plan).unwrap_or_default(), text, exit))
            }
            other => fail(ErrorCode::Usage, format!("unknown repair subcommand \"{other}\"")),
        },

        _ => fail(ErrorCode::Usage, format!("unknown command \"{cmd}\"")),
    }
}
