//! Hilt/Dagger/JSR-330, Metro, and Koin DI Phase A extractor and Phase B resolver.

mod annotation_di;
mod koin;
mod kotlin_ast;
mod metro;
mod resolve;
mod types;

use crate::contracts::{
    AnalysisError, DomainOutput, ExtractionInput, ExtractionOutput, IntrinsicFile, ParseStatus,
    ParserKind, ResolutionOptions, SyntaxInput,
};
use crate::model::di::DiFileFacts;
use crate::model::gradle::GradleContextFacts;
use crate::source::RepoInventory;

/// Strips balanced generic argument lists (`<...>`, ignoring Kotlin `->` arrows) while preserving
/// outer and nested nominal classifier segments (e.g., `Outer<T>.Inner<U>` -> `Outer.Inner`).
/// Strips a trailing `?` nullability marker and leaves unbalanced strings untouched.
pub fn normalize_di_classifier(raw: &str) -> String {
    let cleaned = types::strip_balanced_generics(raw);
    cleaned
        .strip_suffix('?')
        .unwrap_or(&cleaned)
        .trim()
        .to_string()
}

/// Phase A intrinsic extraction for Kotlin/Java DI syntax facts.
pub(crate) fn extract_file(
    input: &ExtractionInput<'_>,
) -> Result<ExtractionOutput<DiFileFacts>, AnalysisError> {
    let empty = DiFileFacts {
        package_name: None,
        imports: Vec::new(),
        type_aliases: Vec::new(),
        const_strings: Vec::new(),
        annotations: Vec::new(),
        modules: Vec::new(),
        bindings: Vec::new(),
        requests: Vec::new(),
        custom_calls: Vec::new(),
        diags: Vec::new(),
        has_java_di_signal: false,
        has_koin_delegated_injection: false,
        has_koin_compose_injection: false,
    };

    let syntax = match input.syntax() {
        SyntaxInput::Parsed(p) => *p,
        SyntaxInput::ParseFailed => {
            return Ok(ExtractionOutput {
                facts: empty,
                parse_status: ParseStatus::Error,
                diagnostics: Vec::new(),
            });
        }
        SyntaxInput::NotApplicable => return Ok(ExtractionOutput::ok(empty)),
    };

    let source = input.source().decode_utf8().map_err(|_| {
        AnalysisError::DomainInvariant("source failed UTF-8 decoding after dispatch".to_string())
    })?;

    match input.kind() {
        ParserKind::Java => {
            let (package_name, imports, meta, has_java_di_signal) =
                kotlin_ast::extract_java_di_signals(syntax, source);
            let status = if syntax.has_errors() {
                ParseStatus::Partial
            } else {
                ParseStatus::Ok
            };
            Ok(ExtractionOutput {
                facts: DiFileFacts {
                    package_name,
                    imports,
                    type_aliases: Vec::new(),
                    const_strings: Vec::new(),
                    annotations: meta,
                    modules: Vec::new(),
                    bindings: Vec::new(),
                    requests: Vec::new(),
                    custom_calls: Vec::new(),
                    diags: Vec::new(),
                    has_java_di_signal,
                    has_koin_delegated_injection: false,
                    has_koin_compose_injection: false,
                },
                parse_status: status,
                diagnostics: Vec::new(),
            })
        }
        ParserKind::Kotlin => {
            let (package_name, imports) = kotlin_ast::extract_imports_and_package(syntax, source);
            let decls = kotlin_ast::extract_file_declarations(
                syntax,
                source,
                package_name.as_deref(),
                &imports,
            );
            let type_aliases = decls.type_aliases;
            let const_strings = decls.const_strings;
            let decl_meta = decls.meta_annotations;

            let ann_out = annotation_di::extract_annotation_di(
                syntax,
                source,
                package_name.as_deref(),
                &imports,
                &decl_meta,
            );
            let koin_out = koin::extract_koin(
                syntax,
                source,
                package_name.as_deref(),
                &imports,
                &const_strings,
            );

            let mut annotations = decl_meta;
            annotations.extend(ann_out.raw_annotations);
            annotations.extend(ann_out.meta_annotations);
            annotations.extend(koin_out.meta_annotations);

            let mut modules = ann_out.modules;
            modules.extend(koin_out.modules);

            let mut bindings = ann_out.bindings;
            bindings.extend(koin_out.bindings);

            let mut requests = ann_out.requests;
            requests.extend(koin_out.requests);

            let status = if syntax.has_errors() {
                ParseStatus::Partial
            } else {
                ParseStatus::Ok
            };

            Ok(ExtractionOutput {
                facts: DiFileFacts {
                    package_name,
                    imports,
                    type_aliases,
                    const_strings,
                    annotations,
                    modules,
                    bindings,
                    requests,
                    custom_calls: koin_out.custom_calls,
                    diags: ann_out.diags,
                    has_java_di_signal: false,
                    has_koin_delegated_injection: koin_out.has_delegated_injection,
                    has_koin_compose_injection: koin_out.has_compose_injection,
                },
                parse_status: status,
                diagnostics: Vec::new(),
            })
        }
        _ => Ok(ExtractionOutput::ok(empty)),
    }
}

/// Phase B resolver relinking Hilt/Dagger/JSR-330 and Koin modules, bindings, exposures, and requests.
pub fn resolve(
    input_digest: [u8; 32],
    facts: &[(&IntrinsicFile, &DiFileFacts)],
    inv: &RepoInventory,
    gradle: &GradleContextFacts,
    opts: &ResolutionOptions,
) -> DomainOutput {
    resolve::resolve(input_digest, facts, inv, gradle, opts)
}

#[cfg(test)]
mod tests;
