//! Single shared `tree-sitter` parsing helper for Kotlin, Java, and Groovy sources.

use tree_sitter::{Language, Parser, Tree};

use crate::contracts::ParserKind;
use crate::provenance::{LineIndex, Span};

/// Supported `tree-sitter` grammars.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SyntaxGrammar {
    Kotlin,
    Java,
    Groovy,
}

impl SyntaxGrammar {
    pub fn language(self) -> Language {
        match self {
            Self::Kotlin => tree_sitter_kotlin_ng::LANGUAGE.into(),
            Self::Java => tree_sitter_java::LANGUAGE.into(),
            Self::Groovy => dekobon_tree_sitter_groovy::LANGUAGE.into(),
        }
    }
}

/// Maps a [`ParserKind`] to its `tree-sitter` grammar, if applicable.
pub const fn grammar_for(kind: ParserKind) -> Option<SyntaxGrammar> {
    match kind {
        ParserKind::Kotlin | ParserKind::GradleKts => Some(SyntaxGrammar::Kotlin),
        ParserKind::Java => Some(SyntaxGrammar::Java),
        ParserKind::GradleGroovy => Some(SyntaxGrammar::Groovy),
        ParserKind::Xml | ParserKind::Json | ParserKind::Toml | ParserKind::Properties => None,
    }
}

/// Parsed syntax tree paired with its self-contained [`LineIndex`] and `ERROR`/`MISSING` regions.
///
/// Descendants inside `ERROR` subtrees are not separately enumerated (the enclosing `ERROR`
/// span already covers the malformed region). Distinct from `SyntaxInput::ParseFailed`, which
/// represents `parse_source(...) == None`.
pub struct ParsedSyntax {
    grammar: SyntaxGrammar,
    tree: Tree,
    line_index: LineIndex,
    error_spans: Vec<Span>,
    missing_spans: Vec<Span>,
    invalid_byte_ranges: Vec<(usize, usize)>,
}

impl ParsedSyntax {
    pub fn grammar(&self) -> SyntaxGrammar {
        self.grammar
    }

    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    pub fn line_index(&self) -> &LineIndex {
        &self.line_index
    }

    pub fn error_spans(&self) -> &[Span] {
        &self.error_spans
    }

    pub fn missing_spans(&self) -> &[Span] {
        &self.missing_spans
    }

    pub fn has_errors(&self) -> bool {
        !self.error_spans.is_empty() || !self.missing_spans.is_empty()
    }

    /// Returns `true` when `[start_byte, end_byte)` intersects any `ERROR` or `MISSING` region.
    pub fn intersects_error(&self, start_byte: usize, end_byte: usize) -> bool {
        self.invalid_byte_ranges.iter().any(|&(es, ee)| {
            if es == ee {
                if start_byte == end_byte {
                    es == start_byte
                } else {
                    es >= start_byte && es < end_byte
                }
            } else {
                start_byte < ee && es < end_byte
            }
        })
    }
}

/// Parses UTF-8 source text with the requested `tree-sitter` grammar.
///
/// Returns `None` only when grammar setup or `Parser::parse` fails (mapped to `ParseFailed`).
/// Outer `ERROR` and non-nested `MISSING` descendants are collected into [`ParsedSyntax`].
pub fn parse_source(source: &str, grammar: SyntaxGrammar) -> Option<ParsedSyntax> {
    let mut parser = Parser::new();
    parser.set_language(&grammar.language()).ok()?;
    let tree = parser.parse(source, None)?;
    let line_index = LineIndex::new(source);

    let mut error_spans = Vec::new();
    let mut missing_spans = Vec::new();
    let mut invalid_byte_ranges = Vec::new();

    // Iterative cursor traversal avoids stack overflows on deeply nested syntax trees.
    let mut cursor = tree.walk();
    let mut descend = true;
    loop {
        if descend {
            let node = cursor.node();
            if node.is_missing() {
                let s = node.start_byte();
                let e = node.end_byte();
                if let Some(span) = line_index.span(s, e) {
                    missing_spans.push(span);
                }
                invalid_byte_ranges.push((s, e));
                descend = false;
            } else if node.is_error() {
                let s = node.start_byte();
                let e = node.end_byte();
                if let Some(span) = line_index.span(s, e) {
                    error_spans.push(span);
                }
                invalid_byte_ranges.push((s, e));
                descend = false;
            } else if cursor.goto_first_child() {
                continue;
            } else {
                descend = false;
            }
        }

        if cursor.goto_next_sibling() {
            descend = true;
        } else if !cursor.goto_parent() {
            break;
        }
    }

    drop(cursor);
    error_spans.sort();
    missing_spans.sort();

    Some(ParsedSyntax {
        grammar,
        tree,
        line_index,
        error_spans,
        missing_spans,
        invalid_byte_ranges,
    })
}
