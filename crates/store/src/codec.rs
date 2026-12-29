//! Sole SQLite `files.facts_blob` codec (canonical sorted-key UTF-8 JSON).
//!
//! Rejects invalid UTF-8, duplicate JSON object keys at any depth, missing required domain keys,
//! and unknown fields.

use analysis::contracts::{ParsedFileFacts, canonical_json_bytes, parse_json_no_dup_keys};

use crate::StoreError;

const REQUIRED_DOMAIN_KEYS: &[&str] = &["gradle", "room", "manifest", "di"];

/// Encodes [`ParsedFileFacts`] into canonical sorted-key UTF-8 JSON bytes.
pub fn encode_facts(facts: &ParsedFileFacts) -> Result<Vec<u8>, StoreError> {
    canonical_json_bytes(facts).map_err(|e| StoreError::CorruptIndex(e.to_string()))
}

/// Strictly decodes [`ParsedFileFacts`] from UTF-8 canonical JSON bytes.
pub fn decode_facts(bytes: &[u8]) -> Result<ParsedFileFacts, StoreError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| StoreError::CorruptIndex("facts_blob is not valid UTF-8".to_string()))?;
    let val = parse_json_no_dup_keys(text)
        .map_err(|e| StoreError::CorruptIndex(format!("invalid facts_blob JSON: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(StoreError::CorruptIndex(
            "facts_blob must be a JSON object".to_string(),
        ));
    };
    for required in REQUIRED_DOMAIN_KEYS {
        if !obj.contains_key(*required) {
            return Err(StoreError::CorruptIndex(format!(
                "facts_blob missing required domain key '{required}'"
            )));
        }
    }
    if obj.len() != REQUIRED_DOMAIN_KEYS.len() {
        return Err(StoreError::CorruptIndex(
            "facts_blob contains unknown top-level key".to_string(),
        ));
    }
    serde_json::from_value(val)
        .map_err(|e| StoreError::CorruptIndex(format!("invalid facts_blob shape: {e}")))
}
