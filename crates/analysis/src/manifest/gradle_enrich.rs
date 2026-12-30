//! AST-based Gradle build-script enrichment extracting `namespace` and `manifest.srcFile(...)`.

use tree_sitter::Node;

use crate::model::manifest::{ManifestNamespaceObservation, ManifestSrcFileObservation};
use crate::provenance::Span;
use crate::source::DeclaredLiteral;
use crate::syntax::{ParsedSyntax, SyntaxGrammar};

/// Supported receiver patterns have at most 5 segments (`android.sourceSets.getByName("x").manifest.srcFile`).
const MAX_PATH_SEGMENTS: usize = 6;
/// Hard Phase A cap on cumulative Gradle namespace/`manifest.srcFile` observation payload bytes.
pub const MAX_GRADLE_OBSERVATION_BYTES: usize = 4 * 1024 * 1024;

const SHADOW_NAMESPACE: u8 = 1 << 0;
const SHADOW_TEST_NAMESPACE: u8 = 1 << 1;
const SHADOW_MANIFEST: u8 = 1 << 2;
const SHADOW_SOURCE_SETS: u8 = 1 << 3;
const SHADOW_ANDROID: u8 = 1 << 4;
const SHADOW_ANDROID_LIBRARY: u8 = 1 << 5;
const SHADOW_KOTLIN: u8 = 1 << 6;
const SHADOW_PROJECT_DIR: u8 = 1 << 7;

fn shadow_bit(name: &str) -> u8 {
    match name {
        "namespace" => SHADOW_NAMESPACE,
        "testNamespace" => SHADOW_TEST_NAMESPACE,
        "manifest" => SHADOW_MANIFEST,
        "sourceSets" => SHADOW_SOURCE_SETS,
        "android" => SHADOW_ANDROID,
        "androidLibrary" => SHADOW_ANDROID_LIBRARY,
        "kotlin" => SHADOW_KOTLIN,
        "projectDir" => SHADOW_PROJECT_DIR,
        _ => 0,
    }
}

#[derive(Clone, Copy, Debug)]
enum BlockCtx {
    TopLevel,
    Kotlin,
    Android,
    SourceSets,
    /// `Some(ss_idx)` indexes into the walker's `ss_names: Vec<String>`; `None` = dynamic/collection receiver.
    SourceSet(Option<usize>),
    SourceSetManifest(Option<usize>),
}

#[derive(Clone, Debug)]
enum PathSeg<'a> {
    Ident(&'a str),
    Call {
        method: &'a str,
        literal_arg: Option<String>,
        arg_count: usize,
    },
}

/// Persistent singly-linked lexical binding entry stored in a flat arena.
/// Frames carry only a `Copy` `Option<usize>` head pointer (constant-size 16 bytes
/// on 64-bit targets), so wide AST nodes never clone the visible binding set and
/// sibling branches remain strictly isolated.
struct LocalBinding<'src> {
    name: &'src str,
    prev: Option<usize>,
}

struct BindingArena<'src> {
    nodes: Vec<LocalBinding<'src>>,
    /// Fast-reject set of all local names declared anywhere in the script; skips
    /// walking the arena when an identifier is never locally declared.
    any_declared: std::collections::BTreeSet<&'src str>,
}

impl<'src> BindingArena<'src> {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            any_declared: std::collections::BTreeSet::new(),
        }
    }

    fn push(&mut self, head: Option<usize>, name: &'src str) -> Option<usize> {
        let idx = self.nodes.len();
        self.nodes.push(LocalBinding { name, prev: head });
        self.any_declared.insert(name);
        Some(idx)
    }

    fn contains(&self, head: Option<usize>, name: &str) -> bool {
        if !self.any_declared.contains(name) {
            return false;
        }
        let mut cur = head;
        while let Some(idx) = cur {
            let entry = &self.nodes[idx];
            if entry.name == name {
                return true;
            }
            cur = entry.prev;
        }
        false
    }
}

#[derive(Clone, Copy, Debug)]
struct Frame<'tree> {
    node: Node<'tree>,
    ctx: BlockCtx,
    conditional: bool,
    /// Value-copied lexical shadow mask; sibling branches NEVER share mutable state.
    shadowed: u8,
    /// Persistent arena head for arbitrary locally bound variable names (`Copy`, constant-size).
    local_head: Option<usize>,
    /// `true` when this frame opens a lexical statement sequence (`statements`/`block`/`lambda_literal`/`closure`).
    is_block_root: bool,
}

#[derive(Clone, Debug)]
enum WorkItem<'tree> {
    Visit(Frame<'tree>),
    /// Sequence of sibling statements sharing a local `shadowed: u8` + `local_head` cursor
    /// that advances strictly in document order (isolated from outer and sibling blocks!).
    Seq {
        nodes: Vec<Node<'tree>>,
        next_idx: usize,
        ctx: BlockCtx,
        conditional: bool,
        shadowed: u8,
        local_head: Option<usize>,
    },
}

/// Container/scope methods that must never be mistaken for concrete Gradle source-set names.
fn is_container_or_scope_method(name: &str) -> bool {
    matches!(
        name,
        "configureEach"
            | "all"
            | "matching"
            | "withType"
            | "whenObjectAdded"
            | "whenObjectRemoved"
            | "forEach"
            | "apply"
            | "let"
            | "run"
            | "with"
            | "also"
            | "takeIf"
            | "takeUnless"
            | "findByName"
            | "iterator"
            | "names"
            | "asMap"
            | "getByName"
            | "named"
            | "create"
            | "maybeCreate"
            | "register"
    )
}

fn is_source_set_factory(name: &str) -> bool {
    matches!(
        name,
        "getByName" | "named" | "create" | "maybeCreate" | "register"
    )
}

fn is_collection_callback(name: &str) -> bool {
    matches!(
        name,
        "configureEach" | "all" | "matching" | "withType" | "whenObjectAdded" | "forEach"
    )
}

fn is_conditional_kind(kind: &str) -> bool {
    matches!(
        kind,
        "if_expression"
            | "if_statement"
            | "when_expression"
            | "switch_expression"
            | "for_statement"
            | "for_in_statement"
            | "while_statement"
            | "do_while_statement"
            | "try_expression"
            | "try_statement"
            | "ternary_expression"
            | "elvis_expression"
    )
}

fn is_non_executed_decl_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "method_declaration"
            | "class_declaration"
            | "object_declaration"
            | "interface_declaration"
            | "constructor_declaration"
            | "secondary_constructor"
            | "anonymous_initializer"
    )
}

fn is_comment_or_extra(node: Node<'_>) -> bool {
    node.is_extra()
        || matches!(
            node.kind(),
            "comment" | "line_comment" | "block_comment" | "multiline_comment"
        )
}

pub fn extract_gradle_manifest_facts(
    source: &str,
    parsed: &ParsedSyntax,
) -> Result<(Vec<ManifestNamespaceObservation>, Vec<ManifestSrcFileObservation>), &'static str> {
    let mut namespaces = Vec::new();
    let mut src_files = Vec::new();
    let mut obs_bytes = 0usize;

    match parsed.grammar() {
        SyntaxGrammar::Kotlin => {
            walk_kotlin(source, parsed, &mut namespaces, &mut src_files, &mut obs_bytes)?;
        }
        SyntaxGrammar::Groovy => {
            walk_groovy(source, parsed, &mut namespaces, &mut src_files, &mut obs_bytes)?;
        }
        SyntaxGrammar::Java => {}
    }

    Ok((namespaces, src_files))
}

fn charge_obs_bytes(obs_bytes: &mut usize, add: usize) -> Result<(), &'static str> {
    let next = obs_bytes.saturating_add(add);
    if next > MAX_GRADLE_OBSERVATION_BYTES {
        return Err("manifest_gradle_expansion_limit_exceeded");
    }
    *obs_bytes = next;
    Ok(())
}

fn node_span(parsed: &ParsedSyntax, node: Node<'_>) -> Span {
    let s = node.start_byte();
    let e = node.end_byte();
    parsed
        .line_index()
        .span(s, e)
        .or_else(|| {
            parsed
                .line_index()
                .position(s)
                .and_then(|(l, c)| Span::point(l, c).ok())
        })
        .unwrap_or_else(|| Span::point(1, 1).expect("1:1 is valid"))
}

fn node_text<'a>(source: &'a str, node: Node<'_>) -> &'a str {
    source.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

fn push_seq<'tree>(
    stack: &mut Vec<WorkItem<'tree>>,
    node: Node<'tree>,
    ctx: BlockCtx,
    conditional: bool,
    shadowed: u8,
    local_head: Option<usize>,
) {
    let mut cursor = node.walk();
    let nodes: Vec<Node<'tree>> = node
        .named_children(&mut cursor)
        .filter(|c| !is_comment_or_extra(*c))
        .collect();
    if !nodes.is_empty() {
        stack.push(WorkItem::Seq {
            nodes,
            next_idx: 0,
            ctx,
            conditional,
            shadowed,
            local_head,
        });
    }
}

fn push_children_independent<'tree>(
    stack: &mut Vec<WorkItem<'tree>>,
    node: Node<'tree>,
    ctx: BlockCtx,
    conditional: bool,
    shadowed: u8,
    local_head: Option<usize>,
) {
    let mut cursor = node.walk();
    let children: Vec<Node<'tree>> = node
        .named_children(&mut cursor)
        .filter(|c| !is_comment_or_extra(*c))
        .collect();
    for child in children.into_iter().rev() {
        stack.push(WorkItem::Visit(Frame {
            node: child,
            ctx,
            conditional,
            shadowed,
            local_head,
            is_block_root: matches!(
                child.kind(),
                "statements" | "block" | "lambda_literal" | "closure" | "control_structure_body"
            ),
        }));
    }
}

fn root_ident_shadowed(
    segs: &[PathSeg<'_>],
    shadowed: u8,
    arena: &BindingArena<'_>,
    local_head: Option<usize>,
) -> bool {
    let Some(PathSeg::Ident(name)) = segs.first() else {
        return false;
    };
    (shadowed & shadow_bit(name)) != 0 || arena.contains(local_head, name)
}

fn intern_ss_name(ss_names: &mut Vec<String>, name: String) -> usize {
    let idx = ss_names.len();
    ss_names.push(name);
    idx
}

struct ExtractedSrcPath {
    relative: String,
    allows_interpolation: bool,
}

fn build_declared_src_literal(extracted: ExtractedSrcPath) -> Option<DeclaredLiteral> {
    if extracted.relative.is_empty() {
        return None;
    }
    if extracted.allows_interpolation && extracted.relative.contains('$') {
        return None;
    }
    Some(DeclaredLiteral::from_source_literal(&extracted.relative))
}

fn resolve_block_ctx<'a>(
    ctx: BlockCtx,
    segs: &[PathSeg<'a>],
    ss_names: &mut Vec<String>,
) -> Option<BlockCtx> {
    match (ctx, segs) {
        (BlockCtx::TopLevel, [PathSeg::Ident("kotlin")]) => Some(BlockCtx::Kotlin),
        (BlockCtx::TopLevel | BlockCtx::Kotlin, [PathSeg::Ident("android" | "androidLibrary")]) => {
            Some(BlockCtx::Android)
        }
        (BlockCtx::Android, [PathSeg::Ident("sourceSets")]) => Some(BlockCtx::SourceSets),
        (
            BlockCtx::TopLevel | BlockCtx::Kotlin,
            [PathSeg::Ident("android" | "androidLibrary"), PathSeg::Ident("sourceSets")],
        ) => Some(BlockCtx::SourceSets),
        (
            BlockCtx::SourceSets,
            [PathSeg::Call { method, literal_arg, arg_count }],
        ) if is_source_set_factory(method) && *arg_count == 1 => {
            let idx = literal_arg
                .as_ref()
                .map(|s| intern_ss_name(ss_names, s.clone()));
            Some(BlockCtx::SourceSet(idx))
        }
        (
            BlockCtx::Android,
            [PathSeg::Ident("sourceSets"), PathSeg::Call { method, literal_arg, arg_count }],
        ) if is_source_set_factory(method) && *arg_count == 1 => {
            let idx = literal_arg
                .as_ref()
                .map(|s| intern_ss_name(ss_names, s.clone()));
            Some(BlockCtx::SourceSet(idx))
        }
        (
            BlockCtx::TopLevel | BlockCtx::Kotlin,
            [
                PathSeg::Ident("android" | "androidLibrary"),
                PathSeg::Ident("sourceSets"),
                PathSeg::Call { method, literal_arg, arg_count },
            ],
        ) if is_source_set_factory(method) && *arg_count == 1 => {
            let idx = literal_arg
                .as_ref()
                .map(|s| intern_ss_name(ss_names, s.clone()));
            Some(BlockCtx::SourceSet(idx))
        }
        (BlockCtx::SourceSets, [PathSeg::Ident(name)]) if is_collection_callback(name) => {
            Some(BlockCtx::SourceSet(None))
        }
        (BlockCtx::SourceSets, [PathSeg::Ident(ident)])
            if !is_container_or_scope_method(ident) =>
        {
            let idx = intern_ss_name(ss_names, (*ident).to_string());
            Some(BlockCtx::SourceSet(Some(idx)))
        }
        (
            BlockCtx::SourceSets,
            [PathSeg::Ident(ident), PathSeg::Ident("manifest")],
        ) if !is_container_or_scope_method(ident) && !is_collection_callback(ident) => {
            let idx = intern_ss_name(ss_names, (*ident).to_string());
            Some(BlockCtx::SourceSetManifest(Some(idx)))
        }
        (
            BlockCtx::SourceSets,
            [PathSeg::Ident(name), PathSeg::Ident("manifest")],
        ) if is_collection_callback(name) => Some(BlockCtx::SourceSetManifest(None)),
        (
            BlockCtx::SourceSets,
            [
                PathSeg::Call { method, literal_arg, arg_count },
                PathSeg::Ident("manifest"),
            ],
        ) if is_source_set_factory(method) && *arg_count == 1 => {
            let idx = literal_arg
                .as_ref()
                .map(|s| intern_ss_name(ss_names, s.clone()));
            Some(BlockCtx::SourceSetManifest(idx))
        }
        (BlockCtx::SourceSet(ss_opt), [PathSeg::Ident("manifest")]) => {
            Some(BlockCtx::SourceSetManifest(ss_opt))
        }
        _ => None,
    }
}

/// Resolves a direct `manifest.srcFile` / `srcFile` target returning `Some(Some(ss_name))`
/// as a borrowed `&str` (avoiding any `String` clone until budget check succeeds!).
fn match_manifest_src_file<'a>(
    ctx: BlockCtx,
    segs: &'a [PathSeg<'a>],
    ss_names: &'a [String],
) -> Option<Option<&'a str>> {
    match (ctx, segs) {
        (BlockCtx::SourceSet(ss), [PathSeg::Ident("manifest"), PathSeg::Ident("srcFile")]) => {
            Some(ss.map(|i| ss_names[i].as_str()))
        }
        (BlockCtx::SourceSetManifest(ss), [PathSeg::Ident("srcFile")]) => {
            Some(ss.map(|i| ss_names[i].as_str()))
        }
        (
            BlockCtx::SourceSets,
            [PathSeg::Ident(ss), PathSeg::Ident("manifest"), PathSeg::Ident("srcFile")],
        ) if !is_container_or_scope_method(ss) => Some(Some(*ss)),
        (
            BlockCtx::SourceSets,
            [PathSeg::Call { method, literal_arg, arg_count }, PathSeg::Ident("manifest"), PathSeg::Ident("srcFile")],
        ) if is_source_set_factory(method) && *arg_count == 1 => {
            Some(literal_arg.as_deref())
        }
        (
            BlockCtx::Android,
            [PathSeg::Ident("sourceSets"), PathSeg::Ident(ss), PathSeg::Ident("manifest"), PathSeg::Ident("srcFile")],
        ) if !is_container_or_scope_method(ss) => Some(Some(*ss)),
        (
            BlockCtx::Android,
            [PathSeg::Ident("sourceSets"), PathSeg::Call { method, literal_arg, arg_count }, PathSeg::Ident("manifest"), PathSeg::Ident("srcFile")],
        ) if is_source_set_factory(method) && *arg_count == 1 => {
            Some(literal_arg.as_deref())
        }
        (
            BlockCtx::TopLevel | BlockCtx::Kotlin,
            [
                PathSeg::Ident("android" | "androidLibrary"),
                PathSeg::Ident("sourceSets"),
                PathSeg::Ident(ss),
                PathSeg::Ident("manifest"),
                PathSeg::Ident("srcFile"),
            ],
        ) if !is_container_or_scope_method(ss) => Some(Some(*ss)),
        (
            BlockCtx::TopLevel | BlockCtx::Kotlin,
            [
                PathSeg::Ident("android" | "androidLibrary"),
                PathSeg::Ident("sourceSets"),
                PathSeg::Call { method, literal_arg, arg_count },
                PathSeg::Ident("manifest"),
                PathSeg::Ident("srcFile"),
            ],
        ) if is_source_set_factory(method) && *arg_count == 1 => {
            Some(literal_arg.as_deref())
        }
        _ => None,
    }
}

fn match_namespace_target<'a>(ctx: BlockCtx, segs: &[PathSeg<'a>]) -> Option<bool> {
    match (ctx, segs) {
        (BlockCtx::Android, [PathSeg::Ident(name)])
            if *name == "namespace" || *name == "testNamespace" =>
        {
            Some(*name == "testNamespace")
        }
        (
            BlockCtx::TopLevel | BlockCtx::Kotlin,
            [PathSeg::Ident("android" | "androidLibrary"), PathSeg::Ident(name)],
        ) if *name == "namespace" || *name == "testNamespace" => Some(*name == "testNamespace"),
        _ => None,
    }
}

fn push_src_file_observation(
    source_set_name: Option<&str>,
    extracted: Option<ExtractedSrcPath>,
    conditional_or_err: bool,
    span: Span,
    src_files: &mut Vec<ManifestSrcFileObservation>,
    obs_bytes: &mut usize,
) -> Result<(), &'static str> {
    let Some(ss_name) = source_set_name else {
        charge_obs_bytes(obs_bytes, 64)?;
        src_files.push(ManifestSrcFileObservation {
            source_set_name: String::new(),
            target_literal: None,
            is_dynamic_or_conditional: true,
            span,
        });
        return Ok(());
    };

    let target_len = extracted.as_ref().map_or(0, |e| e.relative.len());
    charge_obs_bytes(obs_bytes, ss_name.len().saturating_add(target_len).saturating_add(64))?;

    match extracted.and_then(build_declared_src_literal) {
        Some(lit) => src_files.push(ManifestSrcFileObservation {
            source_set_name: ss_name.to_string(),
            target_literal: Some(lit),
            is_dynamic_or_conditional: conditional_or_err,
            span,
        }),
        None => src_files.push(ManifestSrcFileObservation {
            source_set_name: ss_name.to_string(),
            target_literal: None,
            is_dynamic_or_conditional: true,
            span,
        }),
    }
    Ok(())
}

fn push_ns_observation(
    namespace: Option<String>,
    is_test_namespace: bool,
    is_dynamic_or_conditional: bool,
    span: Span,
    namespaces: &mut Vec<ManifestNamespaceObservation>,
    obs_bytes: &mut usize,
) -> Result<(), &'static str> {
    let ns_len = namespace.as_ref().map_or(0, String::len);
    charge_obs_bytes(obs_bytes, ns_len.saturating_add(48))?;
    namespaces.push(ManifestNamespaceObservation {
        namespace,
        is_test_namespace,
        is_dynamic_or_conditional,
        span,
    });
    Ok(())
}

// ============================================================================
// Kotlin DSL (`build.gradle.kts`)
// ============================================================================

fn walk_kotlin(
    source: &str,
    parsed: &ParsedSyntax,
    namespaces: &mut Vec<ManifestNamespaceObservation>,
    src_files: &mut Vec<ManifestSrcFileObservation>,
    obs_bytes: &mut usize,
) -> Result<(), &'static str> {
    let mut arena = BindingArena::new();
    let mut ss_names: Vec<String> = Vec::new();
    let mut stack: Vec<WorkItem<'_>> = Vec::new();
    push_seq(
        &mut stack,
        parsed.tree().root_node(),
        BlockCtx::TopLevel,
        false,
        0,
        None,
    );

    while let Some(item) = stack.pop() {
        let Frame {
            node,
            ctx,
            conditional,
            shadowed,
            local_head,
            is_block_root,
        } = match item {
            WorkItem::Seq {
                nodes,
                next_idx,
                ctx,
                conditional,
                mut shadowed,
                mut local_head,
            } => {
                if next_idx >= nodes.len() {
                    continue;
                }
                let stmt = nodes[next_idx];
                if stmt.kind() == "property_declaration" {
                    let (mask, new_head) =
                        record_kotlin_local_bindings(source, stmt, &mut arena, local_head);
                    shadowed |= mask;
                    local_head = new_head;
                    if next_idx + 1 < nodes.len() {
                        stack.push(WorkItem::Seq {
                            nodes,
                            next_idx: next_idx + 1,
                            ctx,
                            conditional,
                            shadowed,
                            local_head,
                        });
                    }
                    continue;
                }
                if next_idx + 1 < nodes.len() {
                    stack.push(WorkItem::Seq {
                        nodes,
                        next_idx: next_idx + 1,
                        ctx,
                        conditional,
                        shadowed,
                        local_head,
                    });
                }
                Frame {
                    node: stmt,
                    ctx,
                    conditional,
                    shadowed,
                    local_head,
                    is_block_root: matches!(
                        stmt.kind(),
                        "statements" | "block" | "lambda_literal" | "control_structure_body"
                    ),
                }
            }
            WorkItem::Visit(f) => f,
        };

        let kind = node.kind();
        if is_non_executed_decl_kind(kind) || kind == "property_declaration" {
            continue;
        }
        if kind == "lambda_literal" || kind == "annotated_lambda" {
            continue;
        }
        if is_block_root {
            push_seq(&mut stack, node, ctx, conditional, shadowed, local_head);
            continue;
        }

        let next_cond = conditional || is_conditional_kind(kind);

        match kind {
            "assignment"
                if handle_kotlin_assignment(
                    source,
                    parsed,
                    node,
                    ctx,
                    conditional,
                    shadowed,
                    &arena,
                    local_head,
                    namespaces,
                    obs_bytes,
                )? =>
            {
                continue;
            }
            "binary_expression"
                if matches!(ctx, BlockCtx::TopLevel)
                    && let Some((root_ident, lambda_node)) =
                        crate::gradle::match_kotlin_agp_configure(node, source) =>
            {
                if !root_ident_shadowed(
                    &[PathSeg::Ident(root_ident)],
                    shadowed,
                    &arena,
                    local_head,
                ) {
                    push_seq(
                        &mut stack,
                        lambda_node,
                        BlockCtx::Android,
                        conditional,
                        shadowed,
                        local_head,
                    );
                }
                continue;
            }
            "call_expression"
                if matches!(ctx, BlockCtx::TopLevel)
                    && let Some((root_ident, lambda_node)) =
                        crate::gradle::match_kotlin_agp_configure(node, source) =>
            {
                if !root_ident_shadowed(
                    &[PathSeg::Ident(root_ident)],
                    shadowed,
                    &arena,
                    local_head,
                ) {
                    push_seq(
                        &mut stack,
                        lambda_node,
                        BlockCtx::Android,
                        conditional,
                        shadowed,
                        local_head,
                    );
                }
                continue;
            }
            "call_expression"
                if handle_kotlin_call(
                    source,
                    parsed,
                    node,
                    ctx,
                    conditional,
                    shadowed,
                    &arena,
                    &mut ss_names,
                    local_head,
                    &mut stack,
                    namespaces,
                    src_files,
                    obs_bytes,
                )? =>
            {
                continue;
            }
            _ => {}
        }

        push_children_independent(&mut stack, node, ctx, next_cond, shadowed, local_head);
    }
    Ok(())
}

/// Records both simple (`val x = ...`) and destructured (`val (x, y) = ...`) Kotlin bindings.
fn record_kotlin_local_bindings<'src>(
    source: &'src str,
    node: Node<'_>,
    arena: &mut BindingArena<'src>,
    mut head: Option<usize>,
) -> (u8, Option<usize>) {
    let mut mask = 0u8;
    let mut cursor = node.walk();
    for ch in node
        .named_children(&mut cursor)
        .filter(|c| !is_comment_or_extra(*c))
    {
        match ch.kind() {
            "variable_declaration" => {
                let mut vc = ch.walk();
                if let Some(id) = ch
                    .named_children(&mut vc)
                    .find(|n| n.kind() == "identifier")
                {
                    let name = node_text(source, id);
                    let bit = shadow_bit(name);
                    if bit != 0 {
                        mask |= bit;
                    } else {
                        head = arena.push(head, name);
                    }
                }
            }
            "multi_variable_declaration" => {
                let mut mc = ch.walk();
                for inner in ch
                    .named_children(&mut mc)
                    .filter(|c| c.kind() == "variable_declaration")
                {
                    let mut vc = inner.walk();
                    if let Some(id) = inner
                        .named_children(&mut vc)
                        .find(|n| n.kind() == "identifier")
                    {
                        let name = node_text(source, id);
                        let bit = shadow_bit(name);
                        if bit != 0 {
                            mask |= bit;
                        } else {
                            head = arena.push(head, name);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    (mask, head)
}

#[allow(clippy::too_many_arguments)]
fn handle_kotlin_assignment(
    source: &str,
    parsed: &ParsedSyntax,
    node: Node<'_>,
    ctx: BlockCtx,
    conditional: bool,
    shadowed: u8,
    arena: &BindingArena<'_>,
    local_head: Option<usize>,
    namespaces: &mut Vec<ManifestNamespaceObservation>,
    obs_bytes: &mut usize,
) -> Result<bool, &'static str> {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return Ok(false);
    };
    let Some(lhs_segs) = split_kotlin_path(source, left) else {
        return Ok(false);
    };
    if root_ident_shadowed(&lhs_segs, shadowed, arena, local_head) {
        return Ok(false);
    }
    let Some(is_test_namespace) = match_namespace_target(ctx, &lhs_segs) else {
        return Ok(false);
    };

    let span = node_span(parsed, node);
    let op_is_eq = node
        .child_by_field_name("operator")
        .map(|op| node_text(source, op) == "=")
        .unwrap_or(false);
    let intersects_err = parsed.intersects_error(node.start_byte(), node.end_byte());

    if !op_is_eq {
        push_ns_observation(None, is_test_namespace, true, span, namespaces, obs_bytes)?;
        return Ok(true);
    }

    match extract_kotlin_string_literal(source, right) {
        Some(value) => push_ns_observation(
            Some(value),
            is_test_namespace,
            conditional || intersects_err,
            span,
            namespaces,
            obs_bytes,
        )?,
        None => push_ns_observation(None, is_test_namespace, true, span, namespaces, obs_bytes)?,
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn handle_kotlin_call<'tree>(
    source: &str,
    parsed: &ParsedSyntax,
    node: Node<'tree>,
    ctx: BlockCtx,
    conditional: bool,
    shadowed: u8,
    arena: &BindingArena<'_>,
    ss_names: &mut Vec<String>,
    local_head: Option<usize>,
    stack: &mut Vec<WorkItem<'tree>>,
    namespaces: &mut Vec<ManifestNamespaceObservation>,
    src_files: &mut Vec<ManifestSrcFileObservation>,
    obs_bytes: &mut usize,
) -> Result<bool, &'static str> {
    let mut cursor = node.walk();
    let children: Vec<Node<'tree>> = node
        .named_children(&mut cursor)
        .filter(|c| !is_comment_or_extra(*c))
        .collect();
    let Some(first_child) = children.first().copied() else {
        return Ok(false);
    };
    let lambda = children
        .iter()
        .copied()
        .find(|c| c.kind() == "annotated_lambda")
        .and_then(|al| {
            let mut c = al.walk();
            al.named_children(&mut c)
                .find(|n| n.kind() == "lambda_literal")
        });

    let (callee, value_args) = if lambda.is_some() && first_child.kind() == "call_expression" {
        let mut ic = first_child.walk();
        let inner: Vec<Node<'tree>> = first_child
            .named_children(&mut ic)
            .filter(|c| !is_comment_or_extra(*c))
            .collect();
        let inner_callee = inner.first().copied().unwrap_or(first_child);
        let inner_args = inner
            .iter()
            .copied()
            .find(|c| c.kind() == "value_arguments");
        (inner_callee, inner_args)
    } else {
        let direct_args = children
            .iter()
            .copied()
            .find(|c| c.kind() == "value_arguments");
        (first_child, direct_args)
    };

    let Some(callee_segs) = split_kotlin_path(source, callee) else {
        return Ok(lambda.is_some());
    };
    if root_ident_shadowed(&callee_segs, shadowed, arena, local_head) {
        return Ok(lambda.is_some());
    }

    let args = value_args
        .map(kotlin_arg_expressions)
        .unwrap_or_default();

    if lambda.is_none() {
        let span = node_span(parsed, node);
        let intersects_err = parsed.intersects_error(node.start_byte(), node.end_byte());

        if let Some(ss_opt) = match_manifest_src_file(ctx, &callee_segs, ss_names) {
            let allow_project_dir = (shadowed & SHADOW_PROJECT_DIR) == 0;
            let extracted = if args.len() == 1 {
                extract_kotlin_src_file_string(source, args[0], allow_project_dir)
            } else {
                None
            };
            push_src_file_observation(
                ss_opt,
                extracted,
                conditional || intersects_err,
                span,
                src_files,
                obs_bytes,
            )?;
            return Ok(true);
        }

        if let Some(is_test_namespace) = match_namespace_target(ctx, &callee_segs) {
            if args.len() == 1
                && let Some(val) = extract_kotlin_string_literal(source, args[0])
            {
                push_ns_observation(
                    Some(val),
                    is_test_namespace,
                    conditional || intersects_err,
                    span,
                    namespaces,
                    obs_bytes,
                )?;
            } else {
                push_ns_observation(None, is_test_namespace, true, span, namespaces, obs_bytes)?;
            }
            return Ok(true);
        }

        return Ok(false);
    }

    let lambda_node = lambda.expect("checked is_some");
    let block_segs: Vec<PathSeg<'_>> = if value_args.is_some()
        && let Some(PathSeg::Ident(method)) = callee_segs.last()
        && is_source_set_factory(method)
    {
        let method = *method;
        let mut combined = callee_segs[..callee_segs.len() - 1].to_vec();
        let literal_arg = args
            .first()
            .and_then(|a| extract_kotlin_string_literal(source, *a));
        combined.push(PathSeg::Call {
            method,
            literal_arg,
            arg_count: args.len(),
        });
        combined
    } else {
        callee_segs
    };

    if let Some(new_ctx) = resolve_block_ctx(ctx, &block_segs, ss_names) {
        push_seq(stack, lambda_node, new_ctx, conditional, shadowed, local_head);
    }
    Ok(true)
}

/// Strictly iterative, bounded receiver splitter (`MAX_PATH_SEGMENTS = 6`).
/// Returns `None` as soon as the chain exceeds supported depth or hits an unsupported node.
fn split_kotlin_path<'a>(source: &'a str, root: Node<'_>) -> Option<Vec<PathSeg<'a>>> {
    // Walk down the left spine collecting (node, pending_call_args_opt) from outermost to innermost.
    let mut rev_segs: Vec<PathSeg<'a>> = Vec::with_capacity(MAX_PATH_SEGMENTS);
    let mut cur = root;

    loop {
        if rev_segs.len() >= MAX_PATH_SEGMENTS {
            return None;
        }
        match cur.kind() {
            "navigation_expression" => {
                let mut cursor = cur.walk();
                let mut iter = cur
                    .named_children(&mut cursor)
                    .filter(|c| !is_comment_or_extra(*c));
                let left = iter.next()?;
                let right = iter.next()?;
                if iter.next().is_some() {
                    return None;
                }
                if right.kind() == "identifier" {
                    rev_segs.push(PathSeg::Ident(node_text(source, right)));
                } else {
                    return None;
                }
                cur = left;
            }
            "call_expression" => {
                let mut cursor = cur.walk();
                let children: Vec<Node<'_>> = cur
                    .named_children(&mut cursor)
                    .filter(|c| !is_comment_or_extra(*c))
                    .collect();
                let callee = children.first().copied()?;
                let args = children
                    .iter()
                    .copied()
                    .find(|c| c.kind() == "value_arguments")
                    .map(kotlin_arg_expressions)
                    .unwrap_or_default();
                let literal_arg = args
                    .first()
                    .and_then(|a| extract_kotlin_string_literal(source, *a));
                let arg_count = args.len();
                match callee.kind() {
                    "identifier" => {
                        rev_segs.push(PathSeg::Call {
                            method: node_text(source, callee),
                            literal_arg,
                            arg_count,
                        });
                        break;
                    }
                    "navigation_expression" => {
                        let mut nc = callee.walk();
                        let mut niter = callee
                            .named_children(&mut nc)
                            .filter(|c| !is_comment_or_extra(*c));
                        let left = niter.next()?;
                        let right = niter.next()?;
                        if niter.next().is_some() || right.kind() != "identifier" {
                            return None;
                        }
                        rev_segs.push(PathSeg::Call {
                            method: node_text(source, right),
                            literal_arg,
                            arg_count,
                        });
                        cur = left;
                    }
                    _ => return None,
                }
            }
            "identifier" => {
                rev_segs.push(PathSeg::Ident(node_text(source, cur)));
                break;
            }
            _ => return None,
        }
    }

    rev_segs.reverse();
    Some(rev_segs)
}

fn kotlin_arg_expressions<'tree>(value_args: Node<'tree>) -> Vec<Node<'tree>> {
    let mut out = Vec::new();
    let mut cursor = value_args.walk();
    for ch in value_args
        .named_children(&mut cursor)
        .filter(|c| !is_comment_or_extra(*c))
    {
        if ch.kind() == "value_argument" {
            let mut ac = ch.walk();
            if let Some(expr) = ch
                .named_children(&mut ac)
                .filter(|c| !is_comment_or_extra(*c))
                .last()
            {
                out.push(expr);
            }
        }
    }
    out
}

fn extract_kotlin_string_literal(source: &str, node: Node<'_>) -> Option<String> {
    if node.kind() != "string_literal" && node.kind() != "multiline_string_literal" {
        return None;
    }
    let mut out = String::new();
    let mut cursor = node.walk();
    for ch in node
        .named_children(&mut cursor)
        .filter(|c| !is_comment_or_extra(*c))
    {
        match ch.kind() {
            "string_content" => {
                let text = node_text(source, ch);
                if text.contains('$') {
                    return None;
                }
                out.push_str(text);
            }
            "escape_sequence" => out.push_str(&unescape_basic(node_text(source, ch))?),
            _ => return None,
        }
    }
    Some(out)
}

/// Extracts a Kotlin string literal using a single decoded buffer.
/// Leading `$projectDir/` or `${projectDir}/` is stripped ONLY when unescaped (never for `\$projectDir/`).
fn extract_kotlin_src_file_string(
    source: &str,
    node: Node<'_>,
    allow_project_dir: bool,
) -> Option<ExtractedSrcPath> {
    if node.kind() != "string_literal" && node.kind() != "multiline_string_literal" {
        return None;
    }
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node
        .named_children(&mut cursor)
        .filter(|c| !is_comment_or_extra(*c))
        .collect();

    let mut out = String::new();
    let mut starts_with_escape = false;
    let mut had_unescaped_interpolation = false;

    for (idx, ch) in children.iter().enumerate() {
        match ch.kind() {
            "interpolation" => {
                let raw_interp = node_text(source, *ch);
                if allow_project_dir
                    && idx == 0
                    && (raw_interp == "$projectDir" || raw_interp == "${projectDir}")
                {
                    had_unescaped_interpolation = true;
                    out.push_str(raw_interp);
                } else {
                    return None;
                }
            }
            "string_content" => {
                out.push_str(node_text(source, *ch));
            }
            "escape_sequence" => {
                if idx == 0 {
                    starts_with_escape = true;
                }
                out.push_str(&unescape_basic(node_text(source, *ch))?);
            }
            _ => return None,
        }
    }

    if starts_with_escape {
        return Some(ExtractedSrcPath {
            relative: out,
            allows_interpolation: false,
        });
    }

    if allow_project_dir
        && let Some(rest) = out
            .strip_prefix("${projectDir}/")
            .or_else(|| out.strip_prefix("$projectDir/"))
    {
        if rest.contains('$') {
            return None;
        }
        return Some(ExtractedSrcPath {
            relative: rest.to_string(),
            allows_interpolation: false,
        });
    }

    if had_unescaped_interpolation || out.contains('$') {
        return None;
    }

    Some(ExtractedSrcPath {
        relative: out,
        allows_interpolation: false,
    })
}

// ============================================================================
// Groovy DSL (`build.gradle`)
// ============================================================================

fn walk_groovy(
    source: &str,
    parsed: &ParsedSyntax,
    namespaces: &mut Vec<ManifestNamespaceObservation>,
    src_files: &mut Vec<ManifestSrcFileObservation>,
    obs_bytes: &mut usize,
) -> Result<(), &'static str> {
    let mut arena = BindingArena::new();
    let mut ss_names: Vec<String> = Vec::new();
    let mut stack: Vec<WorkItem<'_>> = Vec::new();
    push_seq(
        &mut stack,
        parsed.tree().root_node(),
        BlockCtx::TopLevel,
        false,
        0,
        None,
    );

    while let Some(item) = stack.pop() {
        let Frame {
            node,
            ctx,
            conditional,
            shadowed,
            local_head,
            is_block_root,
        } = match item {
            WorkItem::Seq {
                nodes,
                next_idx,
                ctx,
                conditional,
                mut shadowed,
                mut local_head,
            } => {
                if next_idx >= nodes.len() {
                    continue;
                }
                let stmt = nodes[next_idx];
                if stmt.kind() == "local_variable_declaration"
                    || stmt.kind() == "variable_declaration"
                    || stmt.kind() == "multi_assignment_declaration"
                {
                    let (mask, new_head) =
                        record_groovy_local_bindings(source, stmt, &mut arena, local_head);
                    shadowed |= mask;
                    local_head = new_head;
                    if next_idx + 1 < nodes.len() {
                        stack.push(WorkItem::Seq {
                            nodes,
                            next_idx: next_idx + 1,
                            ctx,
                            conditional,
                            shadowed,
                            local_head,
                        });
                    }
                    continue;
                }
                if next_idx + 1 < nodes.len() {
                    stack.push(WorkItem::Seq {
                        nodes,
                        next_idx: next_idx + 1,
                        ctx,
                        conditional,
                        shadowed,
                        local_head,
                    });
                }
                Frame {
                    node: stmt,
                    ctx,
                    conditional,
                    shadowed,
                    local_head,
                    is_block_root: matches!(stmt.kind(), "block" | "closure"),
                }
            }
            WorkItem::Visit(f) => f,
        };

        let kind = node.kind();
        if is_non_executed_decl_kind(kind)
            || kind == "local_variable_declaration"
            || kind == "variable_declaration"
            || kind == "multi_assignment_declaration"
            || kind == "closure"
        {
            continue;
        }
        if is_block_root {
            push_seq(&mut stack, node, ctx, conditional, shadowed, local_head);
            continue;
        }

        let next_cond = conditional || is_conditional_kind(kind);

        match kind {
            "assignment_expression"
                if handle_groovy_assignment(
                    source,
                    parsed,
                    node,
                    ctx,
                    conditional,
                    shadowed,
                    &arena,
                    local_head,
                    namespaces,
                    obs_bytes,
                )? =>
            {
                continue;
            }
            "command_chain"
                if handle_groovy_command_chain(
                    source,
                    parsed,
                    node,
                    ctx,
                    conditional,
                    shadowed,
                    &arena,
                    &mut ss_names,
                    local_head,
                    &mut stack,
                    namespaces,
                    src_files,
                    obs_bytes,
                )? =>
            {
                continue;
            }
            "method_invocation"
                if handle_groovy_method_invocation(
                    source,
                    parsed,
                    node,
                    ctx,
                    conditional,
                    shadowed,
                    &arena,
                    &mut ss_names,
                    local_head,
                    &mut stack,
                    namespaces,
                    src_files,
                    obs_bytes,
                )? =>
            {
                continue;
            }
            _ => {}
        }

        push_children_independent(&mut stack, node, ctx, next_cond, shadowed, local_head);
    }
    Ok(())
}

fn record_groovy_local_bindings<'src>(
    source: &'src str,
    node: Node<'_>,
    arena: &mut BindingArena<'src>,
    mut head: Option<usize>,
) -> (u8, Option<usize>) {
    let mut mask = 0u8;
    let mut cursor = node.walk();
    for ch in node
        .named_children(&mut cursor)
        .filter(|c| !is_comment_or_extra(*c))
    {
        if ch.kind() == "variable_declarator"
            && let Some(id) = ch.child_by_field_name("name")
        {
            let name = node_text(source, id);
            let bit = shadow_bit(name);
            if bit != 0 {
                mask |= bit;
            } else {
                head = arena.push(head, name);
            }
        }
    }
    (mask, head)
}

#[allow(clippy::too_many_arguments)]
fn handle_groovy_assignment(
    source: &str,
    parsed: &ParsedSyntax,
    node: Node<'_>,
    ctx: BlockCtx,
    conditional: bool,
    shadowed: u8,
    arena: &BindingArena<'_>,
    local_head: Option<usize>,
    namespaces: &mut Vec<ManifestNamespaceObservation>,
    obs_bytes: &mut usize,
) -> Result<bool, &'static str> {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return Ok(false);
    };
    let Some(lhs_segs) = split_groovy_path(source, left) else {
        return Ok(false);
    };
    if root_ident_shadowed(&lhs_segs, shadowed, arena, local_head) {
        return Ok(false);
    }
    let Some(is_test_namespace) = match_namespace_target(ctx, &lhs_segs) else {
        return Ok(false);
    };

    let span = node_span(parsed, node);
    let op_is_eq = node
        .child_by_field_name("operator")
        .map(|op| node_text(source, op) == "=")
        .unwrap_or(false);
    let intersects_err = parsed.intersects_error(node.start_byte(), node.end_byte());

    if !op_is_eq {
        push_ns_observation(None, is_test_namespace, true, span, namespaces, obs_bytes)?;
        return Ok(true);
    }

    match extract_groovy_string_literal(source, right, false) {
        Some(extracted) if !extracted.allows_interpolation || !extracted.relative.contains('$') => {
            push_ns_observation(
                Some(extracted.relative),
                is_test_namespace,
                conditional || intersects_err,
                span,
                namespaces,
                obs_bytes,
            )?;
        }
        _ => push_ns_observation(None, is_test_namespace, true, span, namespaces, obs_bytes)?,
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn handle_groovy_command_chain<'tree>(
    source: &str,
    parsed: &ParsedSyntax,
    node: Node<'tree>,
    ctx: BlockCtx,
    conditional: bool,
    shadowed: u8,
    arena: &BindingArena<'_>,
    ss_names: &mut Vec<String>,
    local_head: Option<usize>,
    stack: &mut Vec<WorkItem<'tree>>,
    namespaces: &mut Vec<ManifestNamespaceObservation>,
    src_files: &mut Vec<ManifestSrcFileObservation>,
    obs_bytes: &mut usize,
) -> Result<bool, &'static str> {
    let (Some(receiver), Some(argument)) = (
        node.child_by_field_name("receiver"),
        node.child_by_field_name("argument"),
    ) else {
        return Ok(false);
    };

    if argument.kind() == "closure" {
        let block_segs_opt = split_groovy_path(source, receiver);
        if let Some(block_segs) = block_segs_opt
            && !root_ident_shadowed(&block_segs, shadowed, arena, local_head)
            && let Some(new_ctx) = resolve_block_ctx(ctx, &block_segs, ss_names)
        {
            push_seq(stack, argument, new_ctx, conditional, shadowed, local_head);
        }
        return Ok(true);
    }

    let Some(callee_segs) = split_groovy_path(source, receiver) else {
        return Ok(false);
    };
    if root_ident_shadowed(&callee_segs, shadowed, arena, local_head) {
        return Ok(false);
    }

    let span = node_span(parsed, node);
    let intersects_err = parsed.intersects_error(node.start_byte(), node.end_byte());

    if let Some(is_test_namespace) = match_namespace_target(ctx, &callee_segs) {
        match extract_groovy_string_literal(source, argument, false) {
            Some(extracted)
                if !extracted.allows_interpolation || !extracted.relative.contains('$') =>
            {
                push_ns_observation(
                    Some(extracted.relative),
                    is_test_namespace,
                    conditional || intersects_err,
                    span,
                    namespaces,
                    obs_bytes,
                )?;
            }
            _ => push_ns_observation(None, is_test_namespace, true, span, namespaces, obs_bytes)?,
        }
        return Ok(true);
    }

    if let Some(ss_opt) = match_manifest_src_file(ctx, &callee_segs, ss_names) {
        let allow_project_dir = (shadowed & SHADOW_PROJECT_DIR) == 0;
        let extracted = extract_groovy_string_literal(source, argument, allow_project_dir);
        push_src_file_observation(
            ss_opt,
            extracted,
            conditional || intersects_err,
            span,
            src_files,
            obs_bytes,
        )?;
        return Ok(true);
    }

    Ok(false)
}

#[allow(clippy::too_many_arguments)]
fn handle_groovy_method_invocation<'tree>(
    source: &str,
    parsed: &ParsedSyntax,
    node: Node<'tree>,
    ctx: BlockCtx,
    conditional: bool,
    shadowed: u8,
    arena: &BindingArena<'_>,
    ss_names: &mut Vec<String>,
    local_head: Option<usize>,
    stack: &mut Vec<WorkItem<'tree>>,
    namespaces: &mut Vec<ManifestNamespaceObservation>,
    src_files: &mut Vec<ManifestSrcFileObservation>,
    obs_bytes: &mut usize,
) -> Result<bool, &'static str> {
    let Some(function) = node.child_by_field_name("function") else {
        return Ok(false);
    };
    let closure = node.child_by_field_name("closure");

    let Some(callee_segs) = split_groovy_path(source, function) else {
        return Ok(closure.is_some());
    };
    if root_ident_shadowed(&callee_segs, shadowed, arena, local_head) {
        return Ok(closure.is_some());
    }

    let args = node
        .child_by_field_name("arguments")
        .map(groovy_arg_expressions)
        .unwrap_or_default();

    if closure.is_none() {
        let span = node_span(parsed, node);
        let intersects_err = parsed.intersects_error(node.start_byte(), node.end_byte());

        if let Some(is_test_namespace) = match_namespace_target(ctx, &callee_segs) {
            if args.len() == 1
                && let Some(extracted) = extract_groovy_string_literal(source, args[0], false)
                && (!extracted.allows_interpolation || !extracted.relative.contains('$'))
            {
                push_ns_observation(
                    Some(extracted.relative),
                    is_test_namespace,
                    conditional || intersects_err,
                    span,
                    namespaces,
                    obs_bytes,
                )?;
            } else {
                push_ns_observation(None, is_test_namespace, true, span, namespaces, obs_bytes)?;
            }
            return Ok(true);
        }

        if let Some(ss_opt) = match_manifest_src_file(ctx, &callee_segs, ss_names) {
            let allow_project_dir = (shadowed & SHADOW_PROJECT_DIR) == 0;
            let extracted = if args.len() == 1 {
                extract_groovy_string_literal(source, args[0], allow_project_dir)
            } else {
                None
            };
            push_src_file_observation(
                ss_opt,
                extracted,
                conditional || intersects_err,
                span,
                src_files,
                obs_bytes,
            )?;
            return Ok(true);
        }

        return Ok(false);
    }

    let closure_node = closure.expect("checked is_some");
    let block_segs = combine_groovy_call_segs(source, callee_segs, &args);
    if let Some(new_ctx) = resolve_block_ctx(ctx, &block_segs, ss_names) {
        push_seq(
            stack,
            closure_node,
            new_ctx,
            conditional,
            shadowed,
            local_head,
        );
    }
    Ok(true)
}

fn combine_groovy_call_segs<'a>(
    source: &'a str,
    callee_segs: Vec<PathSeg<'a>>,
    args: &[Node<'_>],
) -> Vec<PathSeg<'a>> {
    if let Some(PathSeg::Ident(method)) = callee_segs.last()
        && is_source_set_factory(method)
    {
        let method = *method;
        let mut combined = callee_segs[..callee_segs.len() - 1].to_vec();
        let literal_arg = args
            .first()
            .and_then(|a| extract_groovy_string_literal(source, *a, false))
            .filter(|e| !e.allows_interpolation || !e.relative.contains('$'))
            .map(|e| e.relative);
        combined.push(PathSeg::Call {
            method,
            literal_arg,
            arg_count: args.len(),
        });
        combined
    } else {
        callee_segs
    }
}

/// Strictly iterative, bounded Groovy receiver splitter (`MAX_PATH_SEGMENTS = 6`).
fn split_groovy_path<'a>(source: &'a str, root: Node<'_>) -> Option<Vec<PathSeg<'a>>> {
    let mut rev_segs: Vec<PathSeg<'a>> = Vec::with_capacity(MAX_PATH_SEGMENTS);
    let mut cur = root;

    loop {
        if rev_segs.len() >= MAX_PATH_SEGMENTS {
            return None;
        }
        if is_comment_or_extra(cur) {
            return None;
        }
        match cur.kind() {
            "field_access" => {
                let obj = cur.child_by_field_name("object")?;
                let field = cur.child_by_field_name("field")?;
                if field.kind() != "identifier" {
                    return None;
                }
                rev_segs.push(PathSeg::Ident(node_text(source, field)));
                cur = obj;
            }
            "identifier" => {
                rev_segs.push(PathSeg::Ident(node_text(source, cur)));
                break;
            }
            "method_invocation" => {
                let fn_node = cur.child_by_field_name("function")?;
                let args = cur
                    .child_by_field_name("arguments")
                    .map(groovy_arg_expressions)
                    .unwrap_or_default();
                let literal_arg = args
                    .first()
                    .and_then(|a| extract_groovy_string_literal(source, *a, false))
                    .filter(|e| !e.allows_interpolation || !e.relative.contains('$'))
                    .map(|e| e.relative);
                let arg_count = args.len();
                match fn_node.kind() {
                    "identifier" => {
                        rev_segs.push(PathSeg::Call {
                            method: node_text(source, fn_node),
                            literal_arg,
                            arg_count,
                        });
                        break;
                    }
                    "field_access" => {
                        let obj = fn_node.child_by_field_name("object")?;
                        let field = fn_node.child_by_field_name("field")?;
                        if field.kind() != "identifier" {
                            return None;
                        }
                        rev_segs.push(PathSeg::Call {
                            method: node_text(source, field),
                            literal_arg,
                            arg_count,
                        });
                        cur = obj;
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }

    rev_segs.reverse();
    Some(rev_segs)
}

fn groovy_arg_expressions<'tree>(arg_list: Node<'tree>) -> Vec<Node<'tree>> {
    let mut cursor = arg_list.walk();
    arg_list
        .named_children(&mut cursor)
        .filter(|c| !is_comment_or_extra(*c))
        .collect()
}

fn extract_groovy_string_literal(
    source: &str,
    node: Node<'_>,
    allow_leading_project_dir: bool,
) -> Option<ExtractedSrcPath> {
    if node.kind() != "string_literal" {
        return None;
    }
    let raw = node_text(source, node);
    let allows_interpolation = raw.starts_with('"');

    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node
        .named_children(&mut cursor)
        .filter(|c| !is_comment_or_extra(*c))
        .collect();

    if children.is_empty() {
        let (inner, interp) = if let Some(s) = raw
            .strip_prefix("'''")
            .and_then(|s| s.strip_suffix("'''"))
        {
            (s, false)
        } else if let Some(s) = raw
            .strip_prefix("\"\"\"")
            .and_then(|s| s.strip_suffix("\"\"\""))
        {
            (s, true)
        } else if let Some(s) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
            (s, false)
        } else {
            let s = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"'))?;
            (s, true)
        };

        if interp && allow_leading_project_dir {
            let stripped = inner
                .strip_prefix("${projectDir}/")
                .or_else(|| inner.strip_prefix("$projectDir/"))
                .unwrap_or(inner);
            if stripped.contains('$') {
                return None;
            }
            return Some(ExtractedSrcPath {
                relative: stripped.to_string(),
                allows_interpolation: false,
            });
        }
        return Some(ExtractedSrcPath {
            relative: inner.to_string(),
            allows_interpolation: interp,
        });
    }

    let mut out = String::new();
    let mut had_project_dir = false;
    let mut stripped_slash = false;
    for (idx, ch) in children.iter().enumerate() {
        match ch.kind() {
            "string_fragment" => {
                let text = node_text(source, *ch);
                if had_project_dir && !stripped_slash {
                    let rest = text.strip_prefix('/')?;
                    out.push_str(rest);
                    stripped_slash = true;
                } else {
                    out.push_str(text);
                }
            }
            "gstring_dollar_interpolation" | "gstring_brace_interpolation" => {
                let raw_interp = node_text(source, *ch);
                if allow_leading_project_dir
                    && idx == 0
                    && (raw_interp == "$projectDir" || raw_interp == "${projectDir}")
                {
                    had_project_dir = true;
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }
    if had_project_dir && !stripped_slash {
        return None;
    }

    Some(ExtractedSrcPath {
        relative: out,
        allows_interpolation,
    })
}

fn unescape_basic(esc: &str) -> Option<String> {
    match esc {
        "\\n" => Some("\n".to_string()),
        "\\r" => Some("\r".to_string()),
        "\\t" => Some("\t".to_string()),
        "\\\\" => Some("\\".to_string()),
        "\\\"" => Some("\"".to_string()),
        "\\'" => Some("'".to_string()),
        "\\$" => Some("$".to_string()),
        _ => None,
    }
}
