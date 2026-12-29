//! Gradle Phase A extractor and Phase B resolver.
//!
//! Parses `settings.gradle(.kts)`, `build.gradle(.kts)`, `*.versions.toml`, `*.properties`,
//! precompiled `*.gradle.kts` scripts, and `.kt`/`.java` convention plugins via real `tree-sitter`
//! grammars and the `toml` crate (zero regex extraction).

mod ast_util;
mod build_groovy;
mod build_kts;
mod catalog;
pub mod classify;
mod convention;
mod resolve;
mod settings;

#[cfg(test)]
mod tests;

use crate::contracts::{
    AnalysisError, ExtractionInput, ExtractionOutput, ParseStatus, ParserKind, SyntaxInput,
};
use crate::model::gradle::{GradleFileFacts, GradlePropertiesFacts};

pub use classify::classify_configuration;
pub use resolve::resolve;

/// Phase A intrinsic extraction for Gradle settings, build scripts, catalogs, properties, and plugin sources.
pub fn extract_file(
    input: &ExtractionInput<'_>,
) -> Result<ExtractionOutput<GradleFileFacts>, AnalysisError> {
    let mut facts = GradleFileFacts {
        settings: None,
        build_file: None,
        catalog: None,
        properties: None,
        plugin_source: None,
        declared_refs: Vec::new(),
    };
    let mut diagnostics = Vec::new();
    let mut parse_status = ParseStatus::Ok;

    let path = input.source().path;
    let file_name = path.file_name().unwrap_or("");

    match input.kind() {
        ParserKind::Toml => {
            if file_name.ends_with(".versions.toml") {
                let text = input
                    .source()
                    .decode_utf8()
                    .map_err(|_| AnalysisError::DomainInvariant("invalid UTF-8".to_string()))?;
                let out = catalog::extract_catalog(path, text);
                parse_status = out.parse_status;
                diagnostics.extend(out.diagnostics);
                facts.catalog = Some(out.facts);
            }
        }
        ParserKind::Properties => {
            if let Ok(text) = input.source().decode_utf8() {
                // Clean-room hygiene: extract key names ONLY across logical (continuation-joined) lines.
                facts.properties = Some(GradlePropertiesFacts {
                    keys: parse_properties_keys(text),
                });
            } else {
                parse_status = ParseStatus::Error;
            }
        }
        ParserKind::GradleKts => {
            let parsed = match input.syntax() {
                SyntaxInput::Parsed(p) => *p,
                SyntaxInput::ParseFailed => {
                    return Ok(ExtractionOutput {
                        facts,
                        parse_status: ParseStatus::Error,
                        diagnostics,
                    });
                }
                SyntaxInput::NotApplicable => unreachable!("validated by ExtractionInput::new"),
            };
            let text = input
                .source()
                .decode_utf8()
                .map_err(|_| AnalysisError::DomainInvariant("invalid UTF-8".to_string()))?;

            if file_name == "settings.gradle.kts" {
                let out = settings::extract_settings_kts(path, text, parsed);
                parse_status = out.parse_status;
                diagnostics.extend(out.diagnostics);
                facts.declared_refs.extend(out.facts.declared_refs.iter().cloned());
                facts.settings = Some(out.facts);
            } else {
                let is_precompiled_plugin = file_name.ends_with(".gradle.kts")
                    && file_name != "build.gradle.kts"
                    && path.as_str().contains("/src/main/");
                let out = build_kts::extract_build_kts(path, text, parsed, is_precompiled_plugin);
                parse_status = out.parse_status;
                diagnostics.extend(out.diagnostics);
                let (bf, pf) = out.facts;
                facts.declared_refs.extend(bf.declared_refs.iter().cloned());
                facts.build_file = Some(bf);
                facts.plugin_source = pf;
            }
        }
        ParserKind::GradleGroovy => {
            let parsed = match input.syntax() {
                SyntaxInput::Parsed(p) => *p,
                SyntaxInput::ParseFailed => {
                    return Ok(ExtractionOutput {
                        facts,
                        parse_status: ParseStatus::Error,
                        diagnostics,
                    });
                }
                SyntaxInput::NotApplicable => unreachable!("validated by ExtractionInput::new"),
            };
            let text = input
                .source()
                .decode_utf8()
                .map_err(|_| AnalysisError::DomainInvariant("invalid UTF-8".to_string()))?;

            if file_name == "settings.gradle" {
                let out = settings::extract_settings_groovy(path, text, parsed);
                parse_status = out.parse_status;
                diagnostics.extend(out.diagnostics);
                facts.declared_refs.extend(out.facts.declared_refs.iter().cloned());
                facts.settings = Some(out.facts);
            } else {
                let out = build_groovy::extract_build_groovy(path, text, parsed);
                parse_status = out.parse_status;
                diagnostics.extend(out.diagnostics);
                facts.declared_refs.extend(out.facts.declared_refs.iter().cloned());
                facts.build_file = Some(out.facts);
            }
        }
        ParserKind::Kotlin => match input.syntax() {
            SyntaxInput::Parsed(parsed) => {
                if let Ok(text) = input.source().decode_utf8() {
                    let out = convention::extract_kotlin_plugin_source(path, text, parsed);
                    parse_status = out.parse_status;
                    diagnostics.extend(out.diagnostics);
                    facts.plugin_source = out.facts;
                } else {
                    parse_status = ParseStatus::Error;
                }
            }
            SyntaxInput::ParseFailed => {
                parse_status = ParseStatus::Error;
            }
            SyntaxInput::NotApplicable => unreachable!("validated by ExtractionInput::new"),
        },
        ParserKind::Java => match input.syntax() {
            SyntaxInput::Parsed(parsed) => {
                if let Ok(text) = input.source().decode_utf8() {
                    let out = convention::extract_java_plugin_source(path, text, parsed);
                    parse_status = out.parse_status;
                    diagnostics.extend(out.diagnostics);
                    facts.plugin_source = out.facts;
                } else {
                    parse_status = ParseStatus::Error;
                }
            }
            SyntaxInput::ParseFailed => {
                parse_status = ParseStatus::Error;
            }
            SyntaxInput::NotApplicable => unreachable!("validated by ExtractionInput::new"),
        },
        ParserKind::Xml | ParserKind::Json => {}
    }

    Ok(ExtractionOutput {
        facts,
        parse_status,
        diagnostics,
    })
}

/// Extracts Java `.properties` key names only, properly handling backslash continuations,
/// escaped separators, and whitespace key/value delimiters (never retains property values).
fn parse_properties_keys(text: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut logical = String::new();
    let mut continuing = false;

    for raw_line in text.lines() {
        if continuing {
            let trimmed_start = raw_line.trim_start();
            logical.push_str(trimmed_start);
            continuing = ends_with_odd_backslashes(trimmed_start);
            if continuing {
                logical.pop();
            }
        } else {
            let trimmed = raw_line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
                continue;
            }
            logical.clear();
            logical.push_str(trimmed);
            continuing = ends_with_odd_backslashes(trimmed);
            if continuing {
                logical.pop();
            }
        }
        if !continuing {
            if let Some(key) = extract_logical_property_key(&logical) {
                keys.push(key);
            }
            logical.clear();
        }
    }
    if !logical.is_empty()
        && let Some(key) = extract_logical_property_key(&logical)
    {
        keys.push(key);
    }
    keys
}

fn ends_with_odd_backslashes(s: &str) -> bool {
    s.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1
}

fn extract_logical_property_key(line: &str) -> Option<String> {
    let mut key = String::new();
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                'u' => {
                    let read_u16 = |it: &mut std::iter::Peekable<std::str::Chars<'_>>| -> Option<u16> {
                        let mut val = 0u16;
                        for _ in 0..4 {
                            let d = it.next()?.to_digit(16)? as u16;
                            val = (val << 4) | d;
                        }
                        Some(val)
                    };
                    let code = read_u16(&mut chars)?;
                    if (0xD800..=0xDBFF).contains(&code) {
                        if chars.next() != Some('\\') || chars.next() != Some('u') {
                            return None;
                        }
                        let low = read_u16(&mut chars)?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return None;
                        }
                        let scalar = 0x10000
                            + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                        key.push(char::from_u32(scalar)?);
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        return None;
                    } else {
                        key.push(char::from_u32(code as u32)?);
                    }
                }
                'n' => key.push('\n'),
                'r' => key.push('\r'),
                't' => key.push('\t'),
                'f' => key.push('\x0C'),
                other => key.push(other),
            }
            continue;
        }
        if matches!(ch, '=' | ':' | ' ' | '\t' | '\x0C') {
            break;
        }
        key.push(ch);
    }
    let valid = !key.is_empty()
        && !key.starts_with('.')
        && !key.ends_with('.')
        && !key.contains("..")
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    valid.then_some(key)
}

/// Convenience helper checking that a resolved output passes all sealed domain invariants.
#[cfg(test)]
pub(crate) fn resolve_checked(
    input_digest: [u8; 32],
    facts: &[(&crate::contracts::IntrinsicFile, &GradleFileFacts)],
    inv: &crate::source::RepoInventory,
    opts: &crate::contracts::ResolutionOptions,
) -> (crate::contracts::DomainOutput, crate::model::gradle::GradleContextFacts) {
    let (out, ctx) = resolve(input_digest, facts, inv, opts);
    out.validate().expect("DomainOutput must validate");
    (out, ctx)
}
