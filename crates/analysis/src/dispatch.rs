//! Single shared pure Phase A intrinsic dispatcher with one `tree-sitter` parse per file.

use std::collections::BTreeMap;

use crate::contracts::{
    AnalysisError, EXTRACTOR_VERSION, ExtractionInput, ExtractionOutput, IntrinsicFile,
    ParseStatus, ParsedFileFacts, ParserKind, SyntaxInput, compute_facts_hash,
};
use crate::id::DiagnosticId;
use crate::model::room::{RoomFileFacts, RoomJsonCandidate};
use crate::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticScope, DiagnosticSeverity, ReasonCode, Span,
};
use crate::source::SourceFile;
use crate::syntax::{grammar_for, parse_source};
use crate::{di, gradle, manifest, room};

fn merge_status(cur: ParseStatus, next: ParseStatus) -> ParseStatus {
    match (cur, next) {
        (ParseStatus::Error, _) | (_, ParseStatus::Error) => ParseStatus::Error,
        (ParseStatus::Partial, _) | (_, ParseStatus::Partial) => ParseStatus::Partial,
        (ParseStatus::Ok, ParseStatus::Ok) => ParseStatus::Ok,
    }
}

fn absorb<T>(
    out: ExtractionOutput<T>,
    status: &mut ParseStatus,
    diagnostics: &mut Vec<Diagnostic>,
) -> T {
    *status = merge_status(*status, out.parse_status);
    diagnostics.extend(out.diagnostics);
    out.facts
}

/// Runs pure Phase A extraction for a single file using at most one `tree-sitter` parse.
///
/// Dispatch table:
/// - `GradleKts | GradleGroovy` -> single Kotlin/Groovy parse -> `gradle` + `manifest`
/// - `Toml | Properties`        -> `NotApplicable`            -> `gradle`
/// - `Xml`                      -> `NotApplicable`            -> `manifest`
/// - `Json`                     -> `NotApplicable`            -> `room`
/// - `Kotlin | Java`            -> single Kotlin/Java parse   -> `gradle` + `room` + `di`
pub fn extract_intrinsic(
    source: SourceFile<'_>,
    kind: ParserKind,
) -> Result<IntrinsicFile, AnalysisError> {
    let content_sha256 = source.sha256();
    let byte_len = source.bytes.len() as u64;

    let text = match source.decode_utf8() {
        Ok(t) => t,
        Err(_) => {
            let mut file_diagnostics = vec![make_file_diagnostic(
                source.path,
                ReasonCode::SourceDecodeError,
                DiagnosticSeverity::Error,
                "source_decode_error",
                Span::point(1, 1).expect("1:1 is valid"),
                0,
            )];
            file_diagnostics.sort();
            let mut facts = ParsedFileFacts::default();
            // Preserve domain presence for invalid UTF-8 JSON exports so room::resolve emits Unavailable, not NoExports.
            if kind == ParserKind::Json {
                facts.room = Some(RoomFileFacts {
                    package_name: None,
                    json_candidate: Some(RoomJsonCandidate::InvalidUtf8),
                    databases: Vec::new(),
                    entities: Vec::new(),
                    daos: Vec::new(),
                    auto_migration_specs: Vec::new(),
                });
            }
            let facts_hash =
                compute_facts_hash(kind, ParseStatus::Error, &facts, &file_diagnostics)?;
            return Ok(IntrinsicFile {
                path: source.path.clone(),
                content_sha256,
                byte_len,
                parser_kind: kind,
                extractor_version: EXTRACTOR_VERSION,
                parse_status: ParseStatus::Error,
                facts_hash,
                facts,
                file_diagnostics,
            });
        }
    };

    let mut file_diagnostics = Vec::new();
    let mut parse_status = ParseStatus::Ok;
    let parsed_opt = match grammar_for(kind) {
        Some(grammar) => match parse_source(text, grammar) {
            Some(parsed) => {
                if parsed.has_errors() {
                    parse_status = ParseStatus::Partial;
                    let mut ord = 0usize;
                    for &span in parsed.error_spans() {
                        file_diagnostics.push(make_file_diagnostic(
                            source.path,
                            ReasonCode::MalformedInput,
                            DiagnosticSeverity::Warning,
                            "syntax_error_node",
                            span,
                            ord,
                        ));
                        ord += 1;
                    }
                    for &span in parsed.missing_spans() {
                        file_diagnostics.push(make_file_diagnostic(
                            source.path,
                            ReasonCode::MalformedInput,
                            DiagnosticSeverity::Warning,
                            "syntax_missing_node",
                            span,
                            ord,
                        ));
                        ord += 1;
                    }
                }
                Some(parsed)
            }
            None => {
                parse_status = ParseStatus::Error;
                file_diagnostics.push(make_file_diagnostic(
                    source.path,
                    ReasonCode::MalformedInput,
                    DiagnosticSeverity::Error,
                    "syntax_parse_failed",
                    Span::point(1, 1).expect("1:1 is valid"),
                    0,
                ));
                None
            }
        },
        None => None,
    };

    let syntax = match (&grammar_for(kind), parsed_opt.as_ref()) {
        (None, _) => SyntaxInput::NotApplicable,
        (Some(_), Some(parsed)) => SyntaxInput::Parsed(parsed),
        (Some(_), None) => SyntaxInput::ParseFailed,
    };
    let input = ExtractionInput::new(source, kind, syntax)?;

    let mut facts = ParsedFileFacts::default();
    match kind {
        ParserKind::GradleKts | ParserKind::GradleGroovy => {
            facts.gradle = Some(absorb(
                gradle::extract_file(&input)?,
                &mut parse_status,
                &mut file_diagnostics,
            ));
            facts.manifest = Some(absorb(
                manifest::extract_file(&input)?,
                &mut parse_status,
                &mut file_diagnostics,
            ));
        }
        ParserKind::Toml | ParserKind::Properties => {
            facts.gradle = Some(absorb(
                gradle::extract_file(&input)?,
                &mut parse_status,
                &mut file_diagnostics,
            ));
        }
        ParserKind::Xml => {
            facts.manifest = Some(absorb(
                manifest::extract_file(&input)?,
                &mut parse_status,
                &mut file_diagnostics,
            ));
        }
        ParserKind::Json => {
            facts.room = Some(absorb(
                room::extract_file(&input)?,
                &mut parse_status,
                &mut file_diagnostics,
            ));
        }
        ParserKind::Kotlin | ParserKind::Java => {
            facts.gradle = Some(absorb(
                gradle::extract_file(&input)?,
                &mut parse_status,
                &mut file_diagnostics,
            ));
            facts.room = Some(absorb(
                room::extract_file(&input)?,
                &mut parse_status,
                &mut file_diagnostics,
            ));
            facts.di = Some(absorb(
                di::extract_file(&input)?,
                &mut parse_status,
                &mut file_diagnostics,
            ));
        }
    }

    file_diagnostics.sort();
    file_diagnostics.dedup();
    let facts_hash = compute_facts_hash(kind, parse_status, &facts, &file_diagnostics)?;

    Ok(IntrinsicFile {
        path: source.path.clone(),
        content_sha256,
        byte_len,
        parser_kind: kind,
        extractor_version: EXTRACTOR_VERSION,
        parse_status,
        facts_hash,
        facts,
        file_diagnostics,
    })
}

fn make_file_diagnostic(
    path: &crate::source::RepoPath,
    reason_code: ReasonCode,
    severity: DiagnosticSeverity,
    message_key: &str,
    span: Span,
    ordinal: usize,
) -> Diagnostic {
    Diagnostic {
        id: DiagnosticId::new("file", reason_code.as_str(), path.as_str(), ordinal),
        domain: DiagnosticScope::File,
        severity,
        reason_code,
        message_key: message_key.to_string(),
        params: BTreeMap::new(),
        location: DiagnosticLocation::Source {
            path: path.clone(),
            span,
        },
        related_node_id: None,
    }
}
