//! Tier-1 Exact Room Schema & DAO Graph Extractor and Deterministic Migration Diff Engine.
//!
//! Submodules:
//! - [`schema_json`] — safe 3-way Room JSON classifier and `formatVersion: 1` parser.
//! - [`validate`] — single-boundary snapshot validation and ASCII case-insensitive folding.
//! - [`dao_sql`] — pinned `sqlparser` (`SQLiteDialect`) AST walker for `@Query` SQL.
//! - [`ast`] — Kotlin/Java `tree-sitter` extractor for Room annotations and DTO relations.
//! - [`resolve`] — Phase B resolver producing validated [`DomainOutput`] and [`RoomProjections`].
//! - [`diff`] — deterministic structural endpoint diff engine with `AutoMigrationSpec` overlay.

pub mod ast;
pub mod dao_sql;
pub mod diff;
pub mod resolve;
pub mod schema_json;
pub mod validate;

pub use resolve::is_conventional_room_history_dir;

use crate::contracts::{
    AnalysisError, DomainOutput, ExtractionInput, ExtractionOutput, IntrinsicFile, ParseStatus,
    ParserKind, ResolutionOptions, SyntaxInput, parse_json_no_dup_keys,
};
use crate::id::DiagnosticId;
use crate::model::gradle::GradleContextFacts;
use crate::model::room::{RoomFileFacts, RoomJsonCandidate};
use crate::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticScope, DiagnosticSeverity, ReasonCode,
};
use crate::source::RepoInventory;

/// Phase A intrinsic extraction for Room JSON candidates and Kotlin/Java source facts.
///
/// Unrelated JSON files classify immediately to [`RoomJsonCandidate::NotRoom`] with zero raw
/// keys, values, or source text retained in `files.facts_blob`.
pub fn extract_file(
    input: &ExtractionInput<'_>,
) -> Result<ExtractionOutput<RoomFileFacts>, AnalysisError> {
    match input.kind() {
        ParserKind::Json => extract_json(input),
        ParserKind::Kotlin | ParserKind::Java => extract_source(input),
        _ => Ok(ExtractionOutput::ok(empty_facts())),
    }
}

fn extract_json(
    input: &ExtractionInput<'_>,
) -> Result<ExtractionOutput<RoomFileFacts>, AnalysisError> {
    let mut parse_status = ParseStatus::Ok;
    let json_candidate = match input.source().decode_utf8() {
        Err(_) => {
            parse_status = ParseStatus::Error;
            RoomJsonCandidate::InvalidUtf8
        }
        Ok(text) => match parse_json_no_dup_keys(text) {
            Err(AnalysisError::DuplicateJsonKey) => {
                parse_status = ParseStatus::Error;
                RoomJsonCandidate::Malformed {
                    reason_key: "duplicate_json_key".to_string(),
                }
            }
            Err(_) => {
                parse_status = ParseStatus::Error;
                RoomJsonCandidate::Malformed {
                    reason_key: "invalid_json".to_string(),
                }
            }
            Ok(val) => schema_json::classify_json_value(&val),
        },
    };

    Ok(ExtractionOutput {
        facts: RoomFileFacts {
            package_name: None,
            json_candidate: Some(json_candidate),
            databases: Vec::new(),
            entities: Vec::new(),
            daos: Vec::new(),
            auto_migration_specs: Vec::new(),
        },
        parse_status,
        diagnostics: Vec::new(),
    })
}

fn extract_source(
    input: &ExtractionInput<'_>,
) -> Result<ExtractionOutput<RoomFileFacts>, AnalysisError> {
    let SyntaxInput::Parsed(parsed) = input.syntax() else {
        return Ok(ExtractionOutput::ok(empty_facts()));
    };
    let Ok(text) = input.source().decode_utf8() else {
        return Ok(ExtractionOutput {
            facts: empty_facts(),
            parse_status: ParseStatus::Error,
            diagnostics: Vec::new(),
        });
    };
    let bundle = ast::extract_room_ast(text, parsed);
    let parse_status = if bundle.has_syntax_errors {
        ParseStatus::Partial
    } else {
        ParseStatus::Ok
    };
    let path = input.source().path;
    let diagnostics = bundle
        .unsupported_auto_migration_spans
        .into_iter()
        .enumerate()
        .map(|(ord, span)| Diagnostic {
            id: DiagnosticId::new(
                "file",
                ReasonCode::UnsupportedExpression.as_str(),
                path.as_str(),
                ord,
            ),
            domain: DiagnosticScope::File,
            severity: DiagnosticSeverity::Warning,
            reason_code: ReasonCode::UnsupportedExpression,
            message_key: "room_unsupported_auto_migration_arg".to_string(),
            params: std::collections::BTreeMap::new(),
            location: DiagnosticLocation::Source {
                path: path.clone(),
                span,
            },
            related_node_id: None,
        })
        .collect();
    Ok(ExtractionOutput {
        facts: bundle.facts,
        parse_status,
        diagnostics,
    })
}

fn empty_facts() -> RoomFileFacts {
    RoomFileFacts {
        package_name: None,
        json_candidate: None,
        databases: Vec::new(),
        entities: Vec::new(),
        daos: Vec::new(),
        auto_migration_specs: Vec::new(),
    }
}

/// Phase B resolver performing 3-way Room JSON classification, snapshot validation, and DAO access linking.
pub fn resolve(
    input_digest: [u8; 32],
    facts: &[(&IntrinsicFile, &RoomFileFacts)],
    inv: &RepoInventory,
    gradle: &GradleContextFacts,
    opts: &ResolutionOptions,
) -> DomainOutput {
    resolve::resolve(input_digest, facts, inv, gradle, opts)
}

#[cfg(test)]
mod tests;
