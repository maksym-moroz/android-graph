//! Top-level Kotlin/Java package, imports, type/const/enum/meta-annotation declaration extraction.

use tree_sitter::Node;

use super::annotations::{
    annotation_short_name, extract_annotations, flatten_annotated_expression,
    recover_annotated_type_decl, resolve_di_annotation, union_leading_span,
};
use super::{
    clean_type_text, companion_owner_name, extract_clean_ident_chain,
    extract_simple_string_literal, first_child_of_kind, has_modifier, hash_const_string,
    is_kotlin_comment, is_safe_kotlin_ident, property_initializer, property_name,
};
use crate::di::types::{is_known_non_di_annotation, node_span, node_text};
use crate::model::di::{
    DiConstFact, DiEnumDeclFact, DiJavaSignals, DiMetaAnnotationDecl, DiMetaAnnotationKind,
    DiRawAnnotation, DiRawImport, DiTypeAliasFact, DiTypeDecl, DiTypeDeclKind,
};
use crate::provenance::Span;
use crate::syntax::ParsedSyntax;

/// Parsed Kotlin package and import statements.
pub(in crate::di) fn extract_imports_and_package(
    syntax: &ParsedSyntax,
    source: &str,
) -> (Option<String>, Vec<DiRawImport>) {
    let root = syntax.tree().root_node();
    let mut package_name = None;
    let mut imports = Vec::new();
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        match child.kind() {
            "package_header" => {
                if let Some(q) = first_child_of_kind(child, "qualified_identifier") {
                    package_name = extract_clean_ident_chain(q, source);
                } else if let Some(id) = first_child_of_kind(child, "identifier") {
                    package_name = is_safe_kotlin_ident(node_text(id, source));
                }
            }
            "import" => {
                if let Some(imp) = parse_import_node(syntax, child, source) {
                    imports.push(imp);
                }
            }
            _ => {}
        }
    }
    (package_name, imports)
}

fn parse_import_node(syntax: &ParsedSyntax, node: Node<'_>, source: &str) -> Option<DiRawImport> {
    let raw = node_text(node, source).trim();
    let mut path = None;
    let mut alias = None;
    let mut is_wildcard = false;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "qualified_identifier" => {
                if path.is_none() {
                    path = extract_clean_ident_chain(child, source);
                }
            }
            "identifier" => {
                if path.is_none() {
                    path = is_safe_kotlin_ident(node_text(child, source));
                } else {
                    alias = is_safe_kotlin_ident(node_text(child, source));
                }
            }
            "*" | "wildcard_import" => {
                is_wildcard = true;
            }
            _ => {}
        }
    }
    if raw.ends_with(".*") {
        is_wildcard = true;
    }
    let path = path?;
    if path.is_empty() {
        return None;
    }
    Some(DiRawImport {
        path,
        alias,
        is_wildcard,
        span: node_span(syntax, node),
    })
}

pub(in crate::di) struct FileDeclarations {
    pub type_decls: Vec<DiTypeDecl>,
    pub type_aliases: Vec<DiTypeAliasFact>,
    pub const_strings: Vec<DiConstFact>,
    pub meta_annotations: Vec<DiMetaAnnotationDecl>,
    pub enums: Vec<DiEnumDeclFact>,
}

/// Extracts top-level and nested Kotlin type declarations, type aliases, string constants,
/// meta-annotations (`@Qualifier`, `@Scope`, `@MapKey`), and enum declarations iteratively
/// (safe against stack overflow on deeply nested Kotlin classes).
pub(in crate::di) fn extract_file_declarations(
    syntax: &ParsedSyntax,
    source: &str,
    package_name: Option<&str>,
    imports: &[DiRawImport],
) -> FileDeclarations {
    enum DeclWork<'tree> {
        Node(Node<'tree>),
        EnterBody(Node<'tree>),
        EnterEnumBody {
            enum_body: Node<'tree>,
            fqcn: String,
            rel_name: String,
            span: Span,
        },
        ClearPending,
        ExitScope {
            prev_owner_len: usize,
            pop_pending: bool,
        },
    }

    let mut type_decls = Vec::new();
    let mut type_aliases = Vec::new();
    let mut const_strings = Vec::new();
    let mut meta_annotations = Vec::new();
    let mut enums = Vec::new();
    let mut owner_chain: Vec<(String, bool)> = Vec::new();
    let mut pending_stack: Vec<Vec<DiRawAnnotation>> = vec![Vec::new()];

    let join_chain = |chain: &[(String, bool)], sep: &str| {
        chain
            .iter()
            .map(|(n, _)| n.as_str())
            .collect::<Vec<_>>()
            .join(sep)
    };
    let const_owner_rel = |chain: &[(String, bool)]| {
        // Companion constants are lexically visible in the enclosing class scope (even when the
        // companion is named), while nested type declarations keep the full companion owner path.
        let end = chain
            .iter()
            .rposition(|(_, is_comp)| !*is_comp)
            .map_or(0, |i| i + 1);
        (end > 0).then(|| join_chain(&chain[..end], "."))
    };

    let root = syntax.tree().root_node();
    let mut stack: Vec<DeclWork<'_>> = Vec::new();
    {
        let mut cursor = root.walk();
        let children: Vec<Node<'_>> = root.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(DeclWork::Node(child));
        }
    }

    while let Some(work) = stack.pop() {
        match work {
            DeclWork::ClearPending => {
                if let Some(p) = pending_stack.last_mut() {
                    p.clear();
                }
            }
            DeclWork::ExitScope {
                prev_owner_len,
                pop_pending,
            } => {
                owner_chain.truncate(prev_owner_len);
                if pop_pending && pending_stack.len() > 1 {
                    pending_stack.pop();
                }
            }
            DeclWork::EnterBody(body) => {
                pending_stack.push(Vec::new());
                let mut c = body.walk();
                let children: Vec<Node<'_>> = body.children(&mut c).collect();
                for ch in children.into_iter().rev() {
                    stack.push(DeclWork::Node(ch));
                }
            }
            DeclWork::EnterEnumBody {
                enum_body,
                fqcn,
                rel_name,
                span,
            } => {
                pending_stack.push(Vec::new());
                let mut entries = Vec::new();
                let mut overrides_to_string = false;
                let mut deferred: Vec<DeclWork<'_>> = Vec::new();
                let mut c = enum_body.walk();
                for ch in enum_body.children(&mut c) {
                    if ch.kind() == "enum_entry" {
                        deferred.push(DeclWork::ClearPending);
                        if let Some(id) = first_child_of_kind(ch, "identifier") {
                            entries.push(node_text(id, source).trim().to_string());
                        }
                        if first_child_of_kind(ch, "class_body")
                            .is_some_and(|b| body_overrides_to_string(b, source))
                        {
                            overrides_to_string = true;
                        }
                    } else {
                        let fn_opt = if ch.kind() == "function_declaration" {
                            Some(ch)
                        } else if ch.kind() == "class_member_declaration" {
                            first_child_of_kind(ch, "function_declaration")
                        } else {
                            None
                        };
                        if let Some(fn_node) = fn_opt
                            && fn_node
                                .child_by_field_name("name")
                                .is_some_and(|n| node_text(n, source).trim() == "toString")
                            && has_modifier(fn_node, source, "override")
                        {
                            overrides_to_string = true;
                        }
                        if ch.kind() == "class_member_declaration"
                            || matches!(
                                ch.kind(),
                                "class_declaration"
                                    | "object_declaration"
                                    | "companion_object"
                                    | "annotated_expression"
                                    | "type_alias"
                                    | "property_declaration"
                            )
                            || is_kotlin_comment(ch)
                        {
                            deferred.push(DeclWork::Node(ch));
                        } else {
                            deferred.push(DeclWork::ClearPending);
                        }
                    }
                }
                enums.push(DiEnumDeclFact {
                    fqcn,
                    rel_name,
                    overrides_to_string,
                    entries,
                    span,
                });
                for item in deferred.into_iter().rev() {
                    stack.push(item);
                }
            }
            DeclWork::Node(node) => {
                if matches!(node.kind(), "package_header" | "import") || is_kotlin_comment(node) {
                    continue;
                }
                let pending_anns = pending_stack.last_mut().expect("pending scope exists");
                match node.kind() {
                    "type_alias" => {
                        pending_anns.clear();
                        let name_node = node
                            .child_by_field_name("type")
                            .or_else(|| first_child_of_kind(node, "identifier"));
                        let mut saw_eq = false;
                        let mut target_node = None;
                        let mut c = node.walk();
                        for ch in node.children(&mut c) {
                            if ch.kind() == "=" {
                                saw_eq = true;
                                continue;
                            }
                            if saw_eq && ch.is_named() && !is_kotlin_comment(ch) {
                                target_node = Some(ch);
                                break;
                            }
                        }
                        if let (Some(name_n), Some(target_n)) = (name_node, target_node)
                            && let Some(name) = is_safe_kotlin_ident(node_text(name_n, source))
                        {
                            let target = clean_type_text(node_text(target_n, source));
                            let span = node_span(syntax, node);
                            let is_generic = first_child_of_kind(node, "type_parameters").is_some();
                            type_aliases.push(DiTypeAliasFact {
                                name,
                                target,
                                is_generic,
                                span,
                            });
                        }
                    }
                    "property_declaration" => {
                        pending_anns.clear();
                        let owner_rel = const_owner_rel(&owner_chain);
                        record_const_string(syntax, node, source, owner_rel, &mut const_strings);
                    }
                    "class_declaration" => {
                        let extra_anns = std::mem::take(pending_anns);
                        let Some(name_node) = node.child_by_field_name("name") else {
                            continue;
                        };
                        let Some(name) = is_safe_kotlin_ident(node_text(name_node, source)) else {
                            continue;
                        };
                        let prev_owner_len = owner_chain.len();
                        owner_chain.push((name, false));
                        let rel_name = join_chain(&owner_chain, ".");
                        let rel_jvm = join_chain(&owner_chain, "$");
                        let (fqcn, jvm_binary_name) = match package_name {
                            Some(pkg) if !pkg.is_empty() => {
                                (format!("{pkg}.{rel_name}"), format!("{pkg}.{rel_jvm}"))
                            }
                            _ => (rel_name.clone(), rel_jvm),
                        };
                        let span = union_leading_span(&extra_anns, node_span(syntax, node));
                        let is_enum = has_modifier(node, source, "enum");
                        let is_annotation = has_modifier(node, source, "annotation");
                        let is_interface = {
                            let mut c = node.walk();
                            node.children(&mut c).any(|ch| ch.kind() == "interface")
                        };
                        let kind = if is_enum {
                            DiTypeDeclKind::Enum
                        } else if is_annotation {
                            DiTypeDeclKind::Annotation
                        } else if is_interface {
                            DiTypeDeclKind::Interface
                        } else {
                            DiTypeDeclKind::Class
                        };
                        let mut anns = extra_anns;
                        anns.extend(extract_annotations(syntax, node, source));
                        let has_only_non_di_annotations = is_annotation
                            && anns.iter().all(|a| {
                                is_known_non_di_annotation(annotation_short_name(&a.name))
                            });
                        type_decls.push(DiTypeDecl {
                            fqcn: fqcn.clone(),
                            rel_name: rel_name.clone(),
                            kind,
                            jvm_binary_name,
                            span,
                            has_only_non_di_annotations,
                        });
                        if is_annotation {
                            record_meta_annotation_decls(
                                imports,
                                &anns,
                                &fqcn,
                                &rel_name,
                                span,
                                &mut meta_annotations,
                            );
                        }

                        if is_enum
                            && let Some(enum_body) = first_child_of_kind(node, "enum_class_body")
                        {
                            stack.push(DeclWork::ExitScope {
                                prev_owner_len,
                                pop_pending: true,
                            });
                            stack.push(DeclWork::EnterEnumBody {
                                enum_body,
                                fqcn,
                                rel_name,
                                span,
                            });
                        } else if let Some(body) = first_child_of_kind(node, "class_body") {
                            stack.push(DeclWork::ExitScope {
                                prev_owner_len,
                                pop_pending: true,
                            });
                            stack.push(DeclWork::EnterBody(body));
                        } else {
                            owner_chain.truncate(prev_owner_len);
                        }
                    }
                    "object_declaration" => {
                        let extra_anns = std::mem::take(pending_anns);
                        if let Some(name_node) = node.child_by_field_name("name")
                            && let Some(name) = is_safe_kotlin_ident(node_text(name_node, source))
                        {
                            let prev_owner_len = owner_chain.len();
                            owner_chain.push((name, false));
                            let rel_name = join_chain(&owner_chain, ".");
                            let rel_jvm = join_chain(&owner_chain, "$");
                            let (fqcn, jvm_binary_name) = match package_name {
                                Some(pkg) if !pkg.is_empty() => {
                                    (format!("{pkg}.{rel_name}"), format!("{pkg}.{rel_jvm}"))
                                }
                                _ => (rel_name.clone(), rel_jvm),
                            };
                            let span = union_leading_span(&extra_anns, node_span(syntax, node));
                            type_decls.push(DiTypeDecl {
                                fqcn,
                                rel_name,
                                kind: DiTypeDeclKind::Object,
                                jvm_binary_name,
                                span,
                                has_only_non_di_annotations: false,
                            });
                            if let Some(body) = first_child_of_kind(node, "class_body") {
                                stack.push(DeclWork::ExitScope {
                                    prev_owner_len,
                                    pop_pending: true,
                                });
                                stack.push(DeclWork::EnterBody(body));
                            } else {
                                owner_chain.truncate(prev_owner_len);
                            }
                        }
                    }
                    "companion_object" => {
                        pending_anns.clear();
                        if let Some(body) = first_child_of_kind(node, "class_body") {
                            let Some(comp_name) = companion_owner_name(node, source) else {
                                // Still collect direct `const val` declarations under the enclosing
                                // class's lexical owner so dagger companion providers never fall
                                // through to a package-level decoy, while suppressing unsupported
                                // nested type identities.
                                let owner_rel = const_owner_rel(&owner_chain);
                                let mut c = body.walk();
                                for ch in body.children(&mut c) {
                                    let member = super::unwrap_class_member(ch);
                                    if member.kind() == "property_declaration" {
                                        record_const_string(
                                            syntax,
                                            member,
                                            source,
                                            owner_rel.clone(),
                                            &mut const_strings,
                                        );
                                    }
                                }
                                continue;
                            };
                            let prev_owner_len = owner_chain.len();
                            owner_chain.push((comp_name, true));
                            stack.push(DeclWork::ExitScope {
                                prev_owner_len,
                                pop_pending: true,
                            });
                            stack.push(DeclWork::EnterBody(body));
                        }
                    }
                    "annotated_expression" => {
                        let (mut anns, tail) = flatten_annotated_expression(syntax, node, source);
                        let Some(t) = tail else {
                            pending_anns.extend(anns);
                            continue;
                        };
                        let extra_anns = std::mem::take(pending_anns);
                        let span = union_leading_span(&extra_anns, node_span(syntax, node));
                        if !extra_anns.is_empty() {
                            let mut combined = extra_anns;
                            combined.append(&mut anns);
                            anns = combined;
                        }
                        if t.kind() == "infix_expression"
                            && let Some((lhs, op, rhs)) = {
                                let mut named = Vec::new();
                                let mut tc = t.walk();
                                for ch in t.children(&mut tc) {
                                    if ch.is_named() {
                                        named.push(ch);
                                    }
                                }
                                if named.len() == 3 {
                                    Some((
                                        node_text(named[0], source).trim(),
                                        node_text(named[1], source).trim(),
                                        node_text(named[2], source).trim(),
                                    ))
                                } else {
                                    None
                                }
                            }
                            && lhs == "annotation"
                            && op == "class"
                            && !rhs.is_empty()
                        {
                            let prev_owner_len = owner_chain.len();
                            owner_chain.push((rhs.to_string(), false));
                            let rel_name = join_chain(&owner_chain, ".");
                            let rel_jvm = join_chain(&owner_chain, "$");
                            let (fqcn, jvm_binary_name) = match package_name {
                                Some(pkg) if !pkg.is_empty() => {
                                    (format!("{pkg}.{rel_name}"), format!("{pkg}.{rel_jvm}"))
                                }
                                _ => (rel_name.clone(), rel_jvm),
                            };
                            let has_only_non_di_annotations = anns.iter().all(|a| {
                                is_known_non_di_annotation(annotation_short_name(&a.name))
                            });
                            type_decls.push(DiTypeDecl {
                                fqcn: fqcn.clone(),
                                rel_name: rel_name.clone(),
                                kind: DiTypeDeclKind::Annotation,
                                jvm_binary_name,
                                span,
                                has_only_non_di_annotations,
                            });
                            record_meta_annotation_decls(
                                imports,
                                &anns,
                                &fqcn,
                                &rel_name,
                                span,
                                &mut meta_annotations,
                            );
                            owner_chain.truncate(prev_owner_len);
                        } else if let Some(recovered) =
                            recover_annotated_type_decl(syntax, node, source)
                        {
                            let prev_owner_len = owner_chain.len();
                            owner_chain.push((recovered.name, false));
                            let rel_name = join_chain(&owner_chain, ".");
                            let rel_jvm = join_chain(&owner_chain, "$");
                            let (fqcn, jvm_binary_name) = match package_name {
                                Some(pkg) if !pkg.is_empty() => {
                                    (format!("{pkg}.{rel_name}"), format!("{pkg}.{rel_jvm}"))
                                }
                                _ => (rel_name.clone(), rel_jvm),
                            };
                            let kind = match recovered.kind {
                                "object" => DiTypeDeclKind::Object,
                                "interface" => DiTypeDeclKind::Interface,
                                _ => DiTypeDeclKind::Class,
                            };
                            type_decls.push(DiTypeDecl {
                                fqcn,
                                rel_name,
                                kind,
                                jvm_binary_name,
                                span,
                                has_only_non_di_annotations: false,
                            });
                            stack.push(DeclWork::ExitScope {
                                prev_owner_len,
                                pop_pending: true,
                            });
                            stack.push(DeclWork::EnterBody(recovered.body));
                        }
                    }
                    "class_member_declaration" | "statements" => {
                        let mut c = node.walk();
                        let children: Vec<Node<'_>> = node.children(&mut c).collect();
                        for ch in children.into_iter().rev() {
                            stack.push(DeclWork::Node(ch));
                        }
                    }
                    _ => {
                        pending_anns.clear();
                    }
                }
            }
        }
    }

    FileDeclarations {
        type_decls,
        type_aliases,
        const_strings,
        meta_annotations,
        enums,
    }
}

fn record_const_string(
    syntax: &ParsedSyntax,
    node: Node<'_>,
    source: &str,
    owner_rel: Option<String>,
    const_strings: &mut Vec<DiConstFact>,
) {
    if has_modifier(node, source, "const")
        && let Some(raw_name) = property_name(node, source)
        && let Some(name) = is_safe_kotlin_ident(&raw_name)
    {
        let span = node_span(syntax, node);
        let (value_digest, has_colon) = property_initializer(node)
            .and_then(|init| extract_simple_string_literal(init, source))
            .map_or((None, false), |val| {
                (Some(hash_const_string(&val)), val.contains(':'))
            });
        let is_private = has_modifier(node, source, "private");
        const_strings.push(DiConstFact {
            name,
            value_digest,
            has_colon,
            owner_rel,
            is_private,
            span,
        });
    }
}

fn record_meta_annotation_decls(
    imports: &[DiRawImport],
    anns: &[DiRawAnnotation],
    fqcn: &str,
    rel_name: &str,
    span: Span,
    meta_annotations: &mut Vec<DiMetaAnnotationDecl>,
) {
    for ann in anns {
        let (resolved_short, origin) = resolve_di_annotation(imports, &ann.name);
        if origin.is_contradicted() {
            continue;
        }
        if resolved_short == "Qualifier" {
            meta_annotations.push(DiMetaAnnotationDecl {
                kind: DiMetaAnnotationKind::Qualifier,
                fqcn: fqcn.to_string(),
                rel_name: rel_name.to_string(),
                span,
            });
        } else if resolved_short == "Scope" {
            meta_annotations.push(DiMetaAnnotationDecl {
                kind: DiMetaAnnotationKind::Scope,
                fqcn: fqcn.to_string(),
                rel_name: rel_name.to_string(),
                span,
            });
        } else if resolved_short == "MapKey" {
            let unwrap_false = ann
                .args
                .iter()
                .any(|a| a.replace(' ', "").contains("unwrapValue=false"));
            meta_annotations.push(DiMetaAnnotationDecl {
                kind: DiMetaAnnotationKind::MapKey {
                    unwrap_value: !unwrap_false,
                },
                fqcn: fqcn.to_string(),
                rel_name: rel_name.to_string(),
                span,
            });
        }
    }
}

fn body_overrides_to_string(body: Node<'_>, source: &str) -> bool {
    let mut c = body.walk();
    for ch in body.children(&mut c) {
        let fn_node = if ch.kind() == "function_declaration" {
            Some(ch)
        } else {
            first_child_of_kind(ch, "function_declaration")
        };
        if let Some(f) = fn_node
            && f.child_by_field_name("name")
                .is_some_and(|n| node_text(n, source).trim() == "toString")
            && has_modifier(f, source, "override")
        {
            return true;
        }
    }
    false
}

/// Inspects a parsed Java file for DI coverage-gap signals (without fabricating Java bindings).
pub(in crate::di) fn extract_java_di_signals(
    syntax: &ParsedSyntax,
    source: &str,
) -> (Option<String>, Vec<DiRawImport>, DiJavaSignals) {
    let root = syntax.tree().root_node();
    let mut package_name = None;
    let mut imports = Vec::new();
    let mut signals = DiJavaSignals::default();

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "package_declaration" => {
                if let Some(q) = first_child_of_kind(node, "scoped_identifier")
                    .or_else(|| first_child_of_kind(node, "identifier"))
                {
                    package_name = extract_clean_ident_chain(q, source);
                }
            }
            "import_declaration" => {
                let is_wildcard = first_child_of_kind(node, "asterisk").is_some();
                let ident_node = first_child_of_kind(node, "scoped_identifier")
                    .or_else(|| first_child_of_kind(node, "identifier"));
                let Some(base_path) = ident_node.and_then(|n| extract_clean_ident_chain(n, source)) else {
                    continue;
                };
                let path = if is_wildcard {
                    format!("{base_path}.*")
                } else {
                    base_path
                };
                if path.starts_with("javax.inject.")
                    || path.starts_with("jakarta.inject.")
                    || path.starts_with("dagger.")
                    || path.starts_with("org.koin.")
                {
                    if path.contains("KoinJavaComponent") || path.starts_with("org.koin.java.") {
                        signals.has_consumer_signal = true;
                    } else {
                        signals.has_binding_signal = true;
                    }
                }
                imports.push(DiRawImport {
                    path,
                    alias: None,
                    is_wildcard,
                    span: node_span(syntax, node),
                });
            }
            "marker_annotation" | "annotation" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let short = annotation_short_name(node_text(name_node, source).trim());
                    if matches!(
                        short,
                        "Module"
                            | "Provides"
                            | "Binds"
                            | "BindsInstance"
                            | "BindsOptionalOf"
                            | "Multibinds"
                            | "InstallIn"
                            | "TestInstallIn"
                            | "Inject"
                            | "AssistedInject"
                            | "HiltViewModel"
                            | "HiltWorker"
                            | "AndroidEntryPoint"
                            | "EntryPoint"
                    ) {
                        signals.has_binding_signal = true;
                    }
                }
            }
            "method_invocation" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let mname = node_text(name_node, source).trim();
                    let obj = node
                        .child_by_field_name("object")
                        .map(|o| node_text(o, source).trim())
                        .unwrap_or("");
                    if (mname == "get" || mname == "getOrNull" || mname == "getAll" || mname == "inject")
                        && (obj == "DI"
                            || obj.ends_with(".DI")
                            || obj == "KoinJavaComponent"
                            || obj.ends_with(".KoinJavaComponent"))
                    {
                        signals.has_consumer_signal = true;
                    }
                }
            }
            _ => {}
        }

        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }

    (package_name, imports, signals)
}
