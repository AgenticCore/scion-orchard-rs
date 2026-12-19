use serde_json::{json, Value as JsonValue};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    Fault,
    BadEncoding,
    BadId,
    Cas,
    Busy,
    ReadOnly,
    Damaged,
    NoStore,
    Exists,
    Usage,
    Unknown,
    BadPath,
    NotLocal,
    NoChange,
    NoReason,
    NeedsReason,
    TooBig,
    Secret,
    NotAllowed,
    NeverAutomatic,
    Stale,
    BadSignature,
    KeyUnsafe,
    Dirty,
    HiddenContent,
    StaysInside,
    Offline,
    Overload,
    OnHold,
    PlaybookRule,
    Waits,
    BadFormat,
}

pub struct CodeInfo {
    pub code: &'static str,
    pub exit: i32,
    pub retry: &'static str,
    pub meaning: &'static str,
    pub next: &'static str,
}

impl ErrorCode {
    pub const fn info(self) -> CodeInfo {
        match self {
            Self::Fault => CodeInfo {
                code: "FAULT",
                exit: 4,
                retry: "never",
                meaning: "A fault inside scion-orchard, not a mistake in the input.",
                next: "Run \"orchard verify\" and report the fault with its message.",
            },
            Self::BadEncoding => CodeInfo {
                code: "BAD_ENCODING",
                exit: 3,
                retry: "never",
                meaning: "Bytes are not in the fixed encoding.",
                next: "Run \"orchard repair plan\".",
            },
            Self::BadId => CodeInfo {
                code: "BAD_ID",
                exit: 1,
                retry: "fix",
                meaning: "This is not a valid id for the kind of thing asked for.",
                next: "Copy the id again from the command that printed it.",
            },
            Self::Cas => CodeInfo {
                code: "CAS",
                exit: 2,
                retry: "later",
                meaning: "Something changed since you read it.",
                next: "Read the newest state and try again.",
            },
            Self::Busy => CodeInfo {
                code: "BUSY",
                exit: 2,
                retry: "later",
                meaning: "Another writer holds the store.",
                next: "Wait a moment and try again.",
            },
            Self::ReadOnly => CodeInfo {
                code: "READ_ONLY",
                exit: 1,
                retry: "owner",
                meaning: "The store is open read-only.",
                next: "Open the store for writing, or ask its owner.",
            },
            Self::Damaged => CodeInfo {
                code: "DAMAGED",
                exit: 3,
                retry: "owner",
                meaning: "Stored data failed its integrity check.",
                next: "Run \"orchard repair plan\".",
            },
            Self::NoStore => CodeInfo {
                code: "NO_STORE",
                exit: 1,
                retry: "fix",
                meaning: "This folder holds no store. Nothing was created.",
                next: "Run \"orchard init\" first, or give the right folder.",
            },
            Self::Exists => CodeInfo {
                code: "EXISTS",
                exit: 1,
                retry: "fix",
                meaning: "It exists already and is never overwritten.",
                next: "Choose another name or folder.",
            },
            Self::Usage => CodeInfo {
                code: "USAGE",
                exit: 1,
                retry: "fix",
                meaning: "The command or call was not given what it needs.",
                next: "Read the message, correct the input and try again.",
            },
            Self::Unknown => CodeInfo {
                code: "UNKNOWN",
                exit: 1,
                retry: "fix",
                meaning: "The change, line, key or item does not exist.",
                next: "List what exists and use one of those names.",
            },
            Self::BadPath => CodeInfo {
                code: "BAD_PATH",
                exit: 1,
                retry: "fix",
                meaning: "A file path breaks the path rules, or cannot be applied to the files that are there.",
                next: "Correct the path named in the message and try again.",
            },
            Self::NotLocal => CodeInfo {
                code: "NOT_LOCAL",
                exit: 1,
                retry: "fix",
                meaning: "The bytes of a content are not in this store.",
                next: "Store the content first, or fetch it from the store that holds it.",
            },
            Self::NoChange => CodeInfo {
                code: "NO_CHANGE",
                exit: 1,
                retry: "fix",
                meaning: "The change touches no file.",
                next: "Change, add or delete at least one file, then offer the change again.",
            },
            Self::NoReason => CodeInfo {
                code: "NO_REASON",
                exit: 1,
                retry: "fix",
                meaning: "The change gives no reason.",
                next: "Say in a sentence why the change is made.",
            },
            Self::NeedsReason => CodeInfo {
                code: "NEEDS_REASON",
                exit: 1,
                retry: "fix",
                meaning: "The reason is too short.",
                next: "Write a longer reason: say why the change is made.",
            },
            Self::TooBig => CodeInfo {
                code: "TOO_BIG",
                exit: 1,
                retry: "fix",
                meaning: "Something is larger than a limit of the store.",
                next: "Make it smaller or split it; or ask the owner to raise the limit in the rule book.",
            },
            Self::Secret => CodeInfo {
                code: "SECRET",
                exit: 1,
                retry: "fix",
                meaning: "A secret was found that is not masked. Nothing was stored.",
                next: "Store the file through the normal read command, which masks the value; or remove the secret.",
            },
            Self::NotAllowed => CodeInfo {
                code: "NOT_ALLOWED",
                exit: 1,
                retry: "owner",
                meaning: "This key may not do this.",
                next: "Ask the person named in the message, or the owner of the store.",
            },
            Self::NeverAutomatic => CodeInfo {
                code: "NEVER_AUTOMATIC",
                exit: 1,
                retry: "owner",
                meaning: "This needs the signature of the owner, or of two admins.",
                next: "Ask the owner (or two admins) to sign it.",
            },
            Self::Stale => CodeInfo {
                code: "STALE",
                exit: 2,
                retry: "fix",
                meaning: "The thing you acted on has changed since you looked at it.",
                next: "Look at it again and repeat the action on what is there now.",
            },
            Self::BadSignature => CodeInfo {
                code: "BAD_SIGNATURE",
                exit: 1,
                retry: "fix",
                meaning: "A signature does not verify, or a key file does not open.",
                next: "Sign again with the right key, or give the right passphrase.",
            },
            Self::KeyUnsafe => CodeInfo {
                code: "KEY_UNSAFE",
                exit: 1,
                retry: "fix",
                meaning: "A private key file is kept in an unsafe way.",
                next: "Move the key file to your own key folder, outside every project, readable by you alone.",
            },
            Self::Dirty => CodeInfo {
                code: "DIRTY",
                exit: 1,
                retry: "fix",
                meaning: "The folder holds files that were changed since they were written, or files that are in the way. Nothing was written.",
                next: "Read the folder into the store first (so your changes are kept), or move the files named in the message away; then try again. To overwrite them, ask for it plainly (force).",
            },
            Self::HiddenContent => CodeInfo {
                code: "HIDDEN_CONTENT",
                exit: 1,
                retry: "owner",
                meaning: "This content was hidden or purged in this store, or it holds text that was. Nothing was stored.",
                next: "Take the hidden text out of the file; or ask an admin of the store why it was hidden.",
            },
            Self::StaysInside => CodeInfo {
                code: "STAYS_INSIDE",
                exit: 1,
                retry: "owner",
                meaning: "This may not leave the company. Nothing was sent.",
                next: "Only a code store, asked by a key that is registered for that outside door, is sent; the message says which rule held it back. Ask the owner of the store.",
            },
            Self::Offline => CodeInfo {
                code: "OFFLINE",
                exit: 2,
                retry: "later",
                meaning: "The server did not answer.",
                next: "See that the server runs (\"orchard server status\") and that the address is right (\"orchard remote list\"); then try again.",
            },
            Self::Overload => CodeInfo {
                code: "OVERLOAD",
                exit: 2,
                retry: "later",
                meaning: "The server is at one of its limits and took nothing of this call.",
                next: "Wait a moment and try again; or send less in one call.",
            },
            Self::OnHold => CodeInfo {
                code: "ON_HOLD",
                exit: 1,
                retry: "owner",
                meaning: "A hold stands on this: nothing of it is removed while the hold stands.",
                next: "Ask the owner or an admin about the hold named in the message (\"orchard hold list\").",
            },
            Self::PlaybookRule => CodeInfo {
                code: "PLAYBOOK_RULE",
                exit: 1,
                retry: "fix",
                meaning: "The folder of a Playbook breaks a rule of Playbooks (the detail names the rule, such as PLAYBOOK_NESTED or PLAYBOOK_FORMAT).",
                next: "Correct the files as the message says (\"orchard playbook check FOLDER\" lists every problem) and try again.",
            },
            Self::Waits => CodeInfo {
                code: "WAITS",
                exit: 1,
                retry: "later",
                meaning: "This waits: for an approval, or for a time that has not come yet.",
                next: "See what it waits for in the message; \"orchard todo list\" shows what waits for you.",
            },
            Self::BadFormat => CodeInfo {
                code: "BAD_FORMAT",
                exit: 3,
                retry: "owner",
                meaning: "A stored format is newer than this program can read.",
                next: "Use a newer scion-orchard to open this store.",
            },
        }
    }

    pub fn from_code_str(s: &str) -> Option<Self> {
        match s {
            "FAULT" => Some(Self::Fault),
            "BAD_ENCODING" => Some(Self::BadEncoding),
            "BAD_ID" => Some(Self::BadId),
            "CAS" => Some(Self::Cas),
            "BUSY" => Some(Self::Busy),
            "READ_ONLY" => Some(Self::ReadOnly),
            "DAMAGED" => Some(Self::Damaged),
            "NO_STORE" => Some(Self::NoStore),
            "EXISTS" => Some(Self::Exists),
            "USAGE" => Some(Self::Usage),
            "UNKNOWN" => Some(Self::Unknown),
            "BAD_PATH" => Some(Self::BadPath),
            "NOT_LOCAL" => Some(Self::NotLocal),
            "NO_CHANGE" => Some(Self::NoChange),
            "NO_REASON" => Some(Self::NoReason),
            "NEEDS_REASON" => Some(Self::NeedsReason),
            "TOO_BIG" => Some(Self::TooBig),
            "SECRET" => Some(Self::Secret),
            "NOT_ALLOWED" => Some(Self::NotAllowed),
            "NEVER_AUTOMATIC" => Some(Self::NeverAutomatic),
            "STALE" => Some(Self::Stale),
            "BAD_SIGNATURE" => Some(Self::BadSignature),
            "KEY_UNSAFE" => Some(Self::KeyUnsafe),
            "DIRTY" => Some(Self::Dirty),
            "HIDDEN_CONTENT" => Some(Self::HiddenContent),
            "STAYS_INSIDE" => Some(Self::StaysInside),
            "OFFLINE" => Some(Self::Offline),
            "OVERLOAD" => Some(Self::Overload),
            "ON_HOLD" => Some(Self::OnHold),
            "PLAYBOOK_RULE" => Some(Self::PlaybookRule),
            "WAITS" => Some(Self::Waits),
            "BAD_FORMAT" => Some(Self::BadFormat),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OrchardError {
    pub code: ErrorCode,
    pub message: String,
    pub detail: Option<JsonValue>,
}

impl OrchardError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let msg = message.into();
        let message = if msg.is_empty() {
            code.info().meaning.to_string()
        } else {
            msg
        };
        Self {
            code,
            message,
            detail: None,
        }
    }

    pub fn with_detail(code: ErrorCode, message: impl Into<String>, detail: JsonValue) -> Self {
        let mut e = Self::new(code, message);
        e.detail = Some(detail);
        e
    }

    pub fn exit_code(&self) -> i32 {
        self.code.info().exit
    }

    pub fn to_json(&self) -> JsonValue {
        let info = self.code.info();
        let mut obj = json!({
            "code": info.code,
            "message": self.message,
            "next": info.next,
            "retry": info.retry,
        });
        if let Some(ref d) = self.detail {
            obj["detail"] = d.clone();
        }
        obj
    }

    pub fn to_cli_text(&self) -> String {
        let info = self.code.info();
        format!(
            "Refused ({}): {}\nNext: {}\n",
            info.code, self.message, info.next
        )
    }
}

impl fmt::Display for OrchardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.info().code, self.message)
    }
}

impl std::error::Error for OrchardError {}

pub type Result<T> = std::result::Result<T, OrchardError>;

pub fn fail<T>(code: ErrorCode, message: impl Into<String>) -> Result<T> {
    Err(OrchardError::new(code, message))
}
