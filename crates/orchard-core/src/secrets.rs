use regex::Regex;
use std::sync::OnceLock;

pub const SCANNER_FORMAT: u64 = 3;
pub const MASK: &str = "**MASKED**";

#[derive(Debug, Clone)]
pub struct SecretFinding {
    pub rule: &'static str,
    pub line: usize,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub masked: Vec<u8>,
    pub findings: Vec<SecretFinding>,
}

struct SecretPatterns {
    token_rules: Vec<(&'static str, Regex)>,
    assignment: Regex,
    placeholder: Regex,
    reference: Regex,
}

fn patterns() -> &'static SecretPatterns {
    static PATS: OnceLock<SecretPatterns> = OnceLock::new();
    PATS.get_or_init(|| {
        let token_rules = vec![
            (
                "private-key",
                Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
                    .expect("valid regex"),
            ),
            ("aws-access-key", Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").expect("valid regex")),
            ("github-token", Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b").expect("valid regex")),
            ("github-pat", Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b").expect("valid regex")),
            ("stripe-key", Regex::new(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b").expect("valid regex")),
            ("slack-token", Regex::new(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b").expect("valid regex")),
            ("openai-key", Regex::new(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b").expect("valid regex")),
            ("google-api-key", Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").expect("valid regex")),
        ];
        let assignment = Regex::new(
            r#"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|bearer)\b\s*[:=]\s*(?:"([^"\r\n]{8,})"|'([^'\r\n]{8,})'|([A-Za-z0-9_\-+/=.~!@#^*$%]{12,}))"#,
        )
        .expect("valid regex");
        let placeholder = Regex::new(
            r"(?i)^(?:x+|\*+|\.+|-+|_+|0+|1234\w*|abc(?:def\w*|\d*)|changeme|change[-_]?it|example\w*|sample\w*|dummy\w*|test\w*|fake\w*|placeholder|your(?:[-_][A-Za-z]+)*|password|passwd|secret|token|none|null|nil|undefined|true|false|todo|tbd|redacted|masked|hidden|\*\*masked\*\*)$",
        )
        .expect("valid regex");
        let reference = Regex::new(r"^(?:\$[A-Za-z_{(]|\{\{|<|%[A-Za-z_]|process\.env\.|os\.environ\b)").expect("valid regex");
        SecretPatterns {
            token_rules,
            assignment,
            placeholder,
            reference,
        }
    })
}

fn looks_like_text(bytes: &[u8]) -> bool {
    let probe = &bytes[..bytes.len().min(8192)];
    !probe.contains(&0)
}

fn line_of(text: &str, byte_offset: usize) -> usize {
    text[..byte_offset].bytes().filter(|&b| b == b'\n').count() + 1
}

pub fn scan_and_mask(bytes: &[u8]) -> ScanResult {
    if !looks_like_text(bytes) {
        return ScanResult {
            masked: bytes.to_vec(),
            findings: Vec::new(),
        };
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return ScanResult {
            masked: bytes.to_vec(),
            findings: Vec::new(),
        };
    };

    let pats = patterns();
    let mut raw_findings: Vec<SecretFinding> = Vec::new();

    for (rule, re) in &pats.token_rules {
        for m in re.find_iter(text) {
            if m.as_str() == MASK {
                continue;
            }
            raw_findings.push(SecretFinding {
                rule,
                line: line_of(text, m.start()),
                start: m.start(),
                end: m.end(),
            });
        }
    }

    for cap in pats.assignment.captures_iter(text) {
        let Some(val_m) = cap.get(1).or_else(|| cap.get(2)).or_else(|| cap.get(3)) else {
            continue;
        };
        let val = val_m.as_str();
        if val.len() > 4096 || val == MASK
            || val.contains(MASK)
            || pats.placeholder.is_match(val)
            || pats.reference.is_match(val)
        {
            continue;
        }
        let has_digit_or_sym = val.bytes().any(|b| !b.is_ascii_alphabetic() && !matches!(b, b'_' | b'-' | b'.' | b'/'));
        if !has_digit_or_sym {
            continue;
        }
        raw_findings.push(SecretFinding {
            rule: "secret-assignment",
            line: line_of(text, val_m.start()),
            start: val_m.start(),
            end: val_m.end(),
        });
    }

    if raw_findings.is_empty() {
        return ScanResult {
            masked: bytes.to_vec(),
            findings: Vec::new(),
        };
    }

    // Merge overlapping spans deterministically
    raw_findings.sort_by_key(|f| (f.start, f.end));
    let mut merged: Vec<SecretFinding> = Vec::new();
    for f in raw_findings {
        if let Some(last) = merged.last_mut() {
            if f.start <= last.end {
                if f.end > last.end {
                    last.end = f.end;
                }
                continue;
            }
        }
        merged.push(f);
    }

    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for f in &merged {
        out.push_str(&text[cursor..f.start]);
        out.push_str(MASK);
        cursor = f.end;
    }
    out.push_str(&text[cursor..]);

    ScanResult {
        masked: out.into_bytes(),
        findings: merged,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_aws_and_assignment_but_not_placeholder() {
        let input = b"AWS_KEY=AKIAIOSFODNN7EXAMPLE\npassword = \"changeme\"\napi_key = \"superSecret99!xyz\"\n";
        let res = scan_and_mask(input);
        let out = String::from_utf8(res.masked).unwrap();
        assert!(out.contains("AWS_KEY=**MASKED**"));
        assert!(out.contains("password = \"changeme\""));
        assert!(out.contains("api_key = \"**MASKED**\""));
        assert_eq!(res.findings.len(), 2);
    }
}
