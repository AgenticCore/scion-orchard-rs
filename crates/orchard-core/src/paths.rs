use crate::errors::{fail, ErrorCode, Result};
use std::cmp::Ordering;

pub const MAX_PATH_BYTES: usize = 4096;

pub fn split_path(path: &str) -> Result<Vec<&str>> {
    if path.is_empty() {
        return fail(ErrorCode::BadPath, "a path must be text and not empty");
    }
    if path.len() > MAX_PATH_BYTES {
        return fail(
            ErrorCode::BadPath,
            format!("a path may have at most {MAX_PATH_BYTES} bytes"),
        );
    }
    if path.as_bytes().contains(&0) {
        return fail(ErrorCode::BadPath, "a path may not hold a zero byte");
    }
    let parts: Vec<&str> = path.split('/').collect();
    for part in &parts {
        if part.is_empty() {
            return fail(
                ErrorCode::BadPath,
                format!("the path \"{path}\" has an empty part (a leading, trailing or double \"/\")"),
            );
        }
        if *part == "." || *part == ".." {
            return fail(
                ErrorCode::BadPath,
                format!("the path \"{path}\" has a \".\" or \"..\" part"),
            );
        }
    }
    Ok(parts)
}

pub fn is_path(path: &str) -> bool {
    split_path(path).is_ok()
}

pub fn by_bytes(a: &str, b: &str) -> Ordering {
    a.as_bytes().cmp(b.as_bytes())
}

pub fn parent_path(path: &str) -> Option<&str> {
    path.rfind('/').map(|i| &path[..i])
}

pub fn basename_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

pub fn ext_of(path: &str) -> &str {
    let seg = basename_of(path);
    if seg.len() <= 1 {
        return "";
    }
    match seg[1..].find('.') {
        Some(idx) => &seg[idx + 1..],
        None => "",
    }
}
