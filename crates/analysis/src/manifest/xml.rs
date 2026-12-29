//! Safe, budget-bounded XML parser for `AndroidManifest.xml` declarations.

use std::collections::BTreeMap;

use roxmltree::{Document, Node, ParsingOptions};

use crate::contracts::{ExtractionOutput, ParseStatus};
use crate::id::DiagnosticId;
use crate::model::manifest::{
    BooleanDeclaration, ChildDirective, DataElement, IntentFilter, ManifestApplication,
    ManifestComponent, ManifestComponentKind, ManifestFileFacts, ManifestUsesPermission,
    MergerAttributeRef, MergerDirectives, MergerNodeAction, ParentRemovalDirective,
    StringAttribute, UriRelativeFilterGroup,
};
use crate::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticScope, DiagnosticSeverity, LineIndex, ReasonCode,
    Span,
};
use crate::source::RepoPath;

pub const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";
pub const TOOLS_NS: &str = "http://schemas.android.com/tools";

pub const MAX_XML_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_XML_DEPTH: usize = 64;
pub const MAX_XML_ELEMENTS: usize = 20_000;
pub const MAX_ATTRS_PER_ELEMENT: usize = 128;
pub const MAX_ATTR_VALUE_BYTES: usize = 16 * 1024;
pub const MAX_XMLNS_URI_BYTES: usize = 2 * 1024;
pub const MAX_EXPANDED_URI_BYTES: usize = 8 * 1024 * 1024;
const ROXMLTREE_NODES_LIMIT: u32 = 500_000;

const UTF8_BOM: &str = "\u{FEFF}";

pub fn extract_xml_manifest(
    path: &RepoPath,
    bytes: &[u8],
    text: &str,
) -> ExtractionOutput<ManifestFileFacts> {
    if bytes.len() > MAX_XML_BYTES {
        return error_output(
            path,
            ReasonCode::MalformedInput,
            "manifest_size_limit_exceeded",
            Span::point(1, 1).expect("1:1 is valid"),
        );
    }

    let bom_len = if text.starts_with(UTF8_BOM) {
        UTF8_BOM.len()
    } else {
        0
    };
    let xml_body = &text[bom_len..];
    if xml_body.starts_with(UTF8_BOM) {
        return error_output(
            path,
            ReasonCode::SourceDecodeError,
            "manifest_multiple_bom",
            Span::point(1, 1).expect("1:1 is valid"),
        );
    }
    let line_index = LineIndex::new(text);

    if let Err(span) = check_xml_declaration_encoding(xml_body) {
        return error_output(
            path,
            ReasonCode::SourceDecodeError,
            "unsupported_encoding",
            span,
        );
    }

    // Enforce element, depth, attribute-count (including `xmlns`), attribute-length, and
    // namespace-URI-length budgets in a single linear pre-scan BEFORE building any DOM tree
    // or triggering `roxmltree`'s quadratic duplicate-attribute check.
    if let Err((msg_key, byte_off)) = prescan_xml_budgets(xml_body) {
        let span = line_index
            .position(byte_off + bom_len)
            .and_then(|(l, c)| Span::point(l, c).ok())
            .unwrap_or_else(|| Span::point(1, 1).expect("1:1 is valid"));
        return error_output(path, ReasonCode::MalformedInput, msg_key, span);
    }

    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: ROXMLTREE_NODES_LIMIT,
        entity_resolver: None,
    };

    let doc = match Document::parse_with_options(xml_body, options) {
        Ok(doc) => doc,
        Err(err) => {
            let (msg_key, span) = classify_roxml_error(&err);
            return error_output(path, ReasonCode::MalformedInput, msg_key, span);
        }
    };

    let root = doc.root_element();
    if root.tag_name().name() != "manifest" || root.tag_name().namespace().is_some() {
        let span = node_span(root, &line_index, bom_len);
        return error_output(
            path,
            ReasonCode::MalformedInput,
            "manifest_root_not_manifest",
            span,
        );
    }

    let mut diagnostics = Vec::new();
    let mut diag_ord = 0usize;
    let mut has_error = false;
    let mut expanded_bytes: usize = 0;

    let manifest_package = root
        .attribute("package")
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut application: Option<ManifestApplication> = None;
    let mut uses_permissions = Vec::new();
    let mut top_level_directives = Vec::new();
    let mut components = Vec::new();

    for child in root.children().filter(|n| n.is_element()) {
        if child.tag_name().namespace().is_some() {
            let merger = parse_merger_directives(
                child,
                path,
                &line_index,
                bom_len,
                &mut diagnostics,
                &mut diag_ord,
                &mut expanded_bytes,
                &mut has_error,
            );
            if has_merger_directives(&merger) {
                top_level_directives.push(ChildDirective {
                    tag: qualified_tag_name(child, &mut expanded_bytes, &mut has_error),
                    name: android_attr(child, "name").map(str::to_string),
                    merger,
                });
            }
            continue;
        }

        match child.tag_name().name() {
            "uses-permission" | "uses-permission-sdk-23" => {
                let merger = parse_merger_directives(
                    child,
                    path,
                    &line_index,
                    bom_len,
                    &mut diagnostics,
                    &mut diag_ord,
                    &mut expanded_bytes,
                    &mut has_error,
                );
                let mut flags: Vec<String> = android_attr(child, "usesPermissionFlags")
                    .map(|raw| {
                        raw.split('|')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                flags.sort();
                flags.dedup();
                uses_permissions.push(ManifestUsesPermission {
                    tag: child.tag_name().name().to_string(),
                    name: classify_string(android_attr(child, "name")),
                    max_sdk_version: android_attr(child, "maxSdkVersion").map(str::to_string),
                    uses_permission_flags: flags,
                    merger,
                });
            }
            "permission" | "permission-group" => {
                let merger = parse_merger_directives(
                    child,
                    path,
                    &line_index,
                    bom_len,
                    &mut diagnostics,
                    &mut diag_ord,
                    &mut expanded_bytes,
                    &mut has_error,
                );
                top_level_directives.push(ChildDirective {
                    tag: child.tag_name().name().to_string(),
                    name: android_attr(child, "name").map(str::to_string),
                    merger,
                });
            }
            "application" => {
                if application.is_some() {
                    let span = node_span(child, &line_index, bom_len);
                    push_diag(
                        &mut diagnostics,
                        &mut diag_ord,
                        path,
                        ReasonCode::DuplicateDeclaration,
                        DiagnosticSeverity::Warning,
                        "manifest_duplicate_application",
                        span,
                    );
                    continue;
                }
                let app = parse_application(
                    child,
                    path,
                    &line_index,
                    bom_len,
                    &mut components,
                    &mut diagnostics,
                    &mut diag_ord,
                    &mut expanded_bytes,
                    &mut has_error,
                );
                application = Some(app);
            }
            tag => {
                let merger = parse_merger_directives(
                    child,
                    path,
                    &line_index,
                    bom_len,
                    &mut diagnostics,
                    &mut diag_ord,
                    &mut expanded_bytes,
                    &mut has_error,
                );
                if has_merger_directives(&merger) {
                    top_level_directives.push(ChildDirective {
                        tag: tag.to_string(),
                        name: android_attr(child, "name").map(str::to_string),
                        merger,
                    });
                }
            }
        }
        if expanded_bytes > MAX_EXPANDED_URI_BYTES {
            return error_output(
                path,
                ReasonCode::MalformedInput,
                "manifest_expansion_limit_exceeded",
                node_span(child, &line_index, bom_len),
            );
        }
    }

    if expanded_bytes > MAX_EXPANDED_URI_BYTES {
        return error_output(
            path,
            ReasonCode::MalformedInput,
            "manifest_expansion_limit_exceeded",
            Span::point(1, 1).expect("1:1 is valid"),
        );
    }

    let parse_status = if has_error {
        ParseStatus::Error
    } else if !diagnostics.is_empty() {
        ParseStatus::Partial
    } else {
        ParseStatus::Ok
    };

    ExtractionOutput {
        facts: ManifestFileFacts {
            manifest_package,
            application,
            uses_permissions,
            top_level_directives,
            components,
            gradle_namespaces: Vec::new(),
            gradle_src_files: Vec::new(),
        },
        parse_status,
        diagnostics,
    }
}

pub fn empty_facts() -> ManifestFileFacts {
    ManifestFileFacts {
        manifest_package: None,
        application: None,
        uses_permissions: Vec::new(),
        top_level_directives: Vec::new(),
        components: Vec::new(),
        gradle_namespaces: Vec::new(),
        gradle_src_files: Vec::new(),
    }
}

/// Checks for a non-UTF-8 encoding declaration in the leading XML declaration (`<?xml ... ?>`).
/// Strictly guarantees forward progress on malformed pseudo-attributes.
fn check_xml_declaration_encoding(xml_body: &str) -> Result<(), Span> {
    let Some(after_open) = xml_body.strip_prefix("<?xml") else {
        return Ok(());
    };
    let Some(first_ch) = after_open.chars().next() else {
        return Ok(());
    };
    if !matches!(first_ch, ' ' | '\t' | '\r' | '\n') {
        return Ok(());
    }
    let Some(close_idx) = after_open.find("?>") else {
        return Ok(());
    };
    let decl_body = &after_open[..close_idx];
    if let Some(enc) = parse_pseudo_attr(decl_body, "encoding")
        && !enc.eq_ignore_ascii_case("utf-8")
    {
        return Err(Span::point(1, 1).expect("1:1 is valid"));
    }
    Ok(())
}

fn parse_pseudo_attr<'a>(decl_body: &'a str, name: &str) -> Option<&'a str> {
    let bytes = decl_body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len()
            && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b'=' | b'"' | b'\'')
        {
            i += 1;
        }
        if i == key_start {
            // Malformed pseudo-attribute token; defer syntax rejection to `roxmltree`.
            return None;
        }
        let key = &decl_body[key_start..i];
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            // Missing `=`; defer syntax rejection to `roxmltree` without looping.
            return None;
        }
        i += 1;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            return None;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let val = &decl_body[val_start..i];
        i += 1;
        if key == name {
            return Some(val);
        }
    }
    None
}

/// Linear single-pass pre-scanner enforcing XML structural budgets strictly BEFORE `roxmltree`
/// parses the document or executes its duplicate-attribute check.
///
/// Malformed syntax (unclosed tags, missing `=`, DTD/DOCTYPE) returns `Ok(())` so `roxmltree`
/// produces the canonical syntax or DTD-rejection error.
fn prescan_xml_budgets(xml_body: &str) -> Result<(), (&'static str, usize)> {
    let bytes = xml_body.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut elements = 0usize;

    while i < bytes.len() {
        let Some(rel_lt) = bytes[i..].iter().position(|&b| b == b'<') else {
            break;
        };
        let tag_start = i + rel_lt;
        i = tag_start + 1;
        if i >= bytes.len() {
            break;
        }

        // Comment: `<!-- ... -->`
        if bytes[i..].starts_with(b"!--") {
            i += 3;
            match find_subslice(&bytes[i..], b"-->") {
                Some(rel) => i += rel + 3,
                None => return Ok(()),
            }
            continue;
        }

        // CDATA: `<![CDATA[ ... ]]>`
        if bytes[i..].starts_with(b"![CDATA[") {
            i += 8;
            match find_subslice(&bytes[i..], b"]]>") {
                Some(rel) => i += rel + 3,
                None => return Ok(()),
            }
            continue;
        }

        // Processing instruction / XML declaration: `<? ... ?>`
        if bytes[i] == b'?' {
            i += 1;
            match find_subslice(&bytes[i..], b"?>") {
                Some(rel) => i += rel + 2,
                None => return Ok(()),
            }
            continue;
        }

        // DTD / DOCTYPE / declaration: let `roxmltree` reject via `allow_dtd: false`.
        if bytes[i] == b'!' {
            return Ok(());
        }

        // Closing tag: `</name>`
        if bytes[i] == b'/' {
            i += 1;
            match bytes[i..].iter().position(|&b| b == b'>') {
                Some(rel) => {
                    i += rel + 1;
                    depth = depth.saturating_sub(1);
                }
                None => return Ok(()),
            }
            continue;
        }

        // Opening or self-closing tag: `<name attrs... >` or `<name attrs... />`
        depth += 1;
        if depth > MAX_XML_DEPTH {
            return Err(("manifest_depth_limit_exceeded", tag_start));
        }
        elements += 1;
        if elements > MAX_XML_ELEMENTS {
            return Err(("manifest_element_limit_exceeded", tag_start));
        }

        // Skip tag name.
        while i < bytes.len()
            && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>')
        {
            i += 1;
        }

        let mut attr_count = 0usize;
        loop {
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
                i += 1;
            }
            if i >= bytes.len() {
                return Ok(());
            }
            if bytes[i] == b'>' {
                i += 1;
                break;
            }
            if bytes[i] == b'/' {
                i += 1;
                depth = depth.saturating_sub(1);
                if i < bytes.len() && bytes[i] == b'>' {
                    i += 1;
                }
                break;
            }

            let attr_start = i;
            while i < bytes.len()
                && !matches!(
                    bytes[i],
                    b' ' | b'\t' | b'\r' | b'\n' | b'=' | b'/' | b'>' | b'"' | b'\''
                )
            {
                i += 1;
            }
            if i == attr_start {
                return Ok(());
            }
            let attr_name = &bytes[attr_start..i];
            let is_xmlns = attr_name == b"xmlns" || attr_name.starts_with(b"xmlns:");

            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] != b'=' {
                return Ok(());
            }
            i += 1;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
                i += 1;
            }
            if i >= bytes.len() {
                return Ok(());
            }
            let quote = bytes[i];
            if quote != b'"' && quote != b'\'' {
                return Ok(());
            }
            i += 1;
            let Some(rel_end) = bytes[i..].iter().position(|&b| b == quote) else {
                return Ok(());
            };
            let val_len = rel_end;
            i += rel_end + 1;

            attr_count += 1;
            if attr_count > MAX_ATTRS_PER_ELEMENT {
                return Err(("manifest_attr_count_limit_exceeded", attr_start));
            }
            if val_len > MAX_ATTR_VALUE_BYTES {
                return Err(("manifest_attr_length_limit_exceeded", attr_start));
            }
            if is_xmlns && val_len > MAX_XMLNS_URI_BYTES {
                return Err(("manifest_xmlns_uri_limit_exceeded", attr_start));
            }
        }
    }

    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0usize;
    let last = haystack.len() - needle.len();
    while i <= last {
        let rel = haystack[i..=last].iter().position(|&b| b == first)?;
        let pos = i + rel;
        if &haystack[pos..pos + needle.len()] == needle {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

fn classify_roxml_error(err: &roxmltree::Error) -> (&'static str, Span) {
    let pos = err.pos();
    let span = Span::point(pos.row.max(1), pos.col.max(1)).expect("clamped >= 1");
    let key = match err {
        roxmltree::Error::DtdDetected => "manifest_dtd_rejected",
        roxmltree::Error::DuplicatedAttribute(_, _) => "manifest_duplicate_attribute",
        roxmltree::Error::NodesLimitReached => "manifest_nodes_limit_exceeded",
        roxmltree::Error::AttributesLimitReached => "manifest_attr_count_limit_exceeded",
        roxmltree::Error::EntityReferenceLoop(_)
        | roxmltree::Error::UnknownEntityReference(_, _)
        | roxmltree::Error::UnexpectedEntityCloseTag(_) => "manifest_entity_rejected",
        _ => "manifest_xml_malformed",
    };
    (key, span)
}

#[allow(clippy::too_many_arguments)]
fn parse_application(
    node: Node<'_, '_>,
    path: &RepoPath,
    line_index: &LineIndex,
    bom_len: usize,
    components: &mut Vec<ManifestComponent>,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ord: &mut usize,
    expanded_bytes: &mut usize,
    has_error: &mut bool,
) -> ManifestApplication {
    let merger = parse_merger_directives(
        node,
        path,
        line_index,
        bom_len,
        diagnostics,
        diag_ord,
        expanded_bytes,
        has_error,
    );
    let parent_directive = match merger.node {
        MergerNodeAction::Remove => Some(ParentRemovalDirective::Remove),
        MergerNodeAction::RemoveAll => Some(ParentRemovalDirective::RemoveAll),
        _ => None,
    };

    let mut child_directives = Vec::new();
    for child in node.children().filter(|n| n.is_element()) {
        if child.tag_name().namespace().is_none() {
            let kind_opt = match child.tag_name().name() {
                "activity" => Some(ManifestComponentKind::Activity),
                "activity-alias" => Some(ManifestComponentKind::ActivityAlias),
                "service" => Some(ManifestComponentKind::Service),
                "receiver" => Some(ManifestComponentKind::Receiver),
                "provider" => Some(ManifestComponentKind::Provider),
                _ => None,
            };
            if let Some(kind) = kind_opt {
                if let Some(comp) = parse_component(
                    child,
                    kind,
                    parent_directive,
                    path,
                    line_index,
                    bom_len,
                    diagnostics,
                    diag_ord,
                    expanded_bytes,
                    has_error,
                ) {
                    components.push(comp);
                }
                continue;
            }
        }

        if *expanded_bytes > MAX_EXPANDED_URI_BYTES {
            break;
        }
        // For `<meta-data>` and `<property>` (and any other non-component children),
        // record merger directives ONLY; never read or persist `android:value`.
        let child_merger = parse_merger_directives(
            child,
            path,
            line_index,
            bom_len,
            diagnostics,
            diag_ord,
            expanded_bytes,
            has_error,
        );
        if has_merger_directives(&child_merger) {
            child_directives.push(ChildDirective {
                tag: qualified_tag_name(child, expanded_bytes, has_error),
                name: android_attr(child, "name").map(str::to_string),
                merger: child_merger,
            });
        }
    }

    ManifestApplication {
        name: android_attr(node, "name")
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        enabled: classify_boolean(android_attr(node, "enabled")),
        permission: classify_string(android_attr(node, "permission")),
        allow_backup: classify_boolean(android_attr(node, "allowBackup")),
        merger,
        child_directives,
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_component(
    node: Node<'_, '_>,
    component_kind: ManifestComponentKind,
    parent_directive: Option<ParentRemovalDirective>,
    path: &RepoPath,
    line_index: &LineIndex,
    bom_len: usize,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ord: &mut usize,
    expanded_bytes: &mut usize,
    has_error: &mut bool,
) -> Option<ManifestComponent> {
    let span = node_span(node, line_index, bom_len);
    let declared_name = match android_attr(node, "name") {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => {
            *has_error = true;
            push_diag(
                diagnostics,
                diag_ord,
                path,
                ReasonCode::MalformedInput,
                DiagnosticSeverity::Error,
                "manifest_component_missing_name",
                span,
            );
            return None;
        }
    };

    let merger = parse_merger_directives(
        node,
        path,
        line_index,
        bom_len,
        diagnostics,
        diag_ord,
        expanded_bytes,
        has_error,
    );

    let target_activity = if component_kind == ManifestComponentKind::ActivityAlias {
        android_attr(node, "targetActivity")
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    } else {
        None
    };

    let (read_permission, write_permission, authorities, grant_uri_permissions) =
        if component_kind == ManifestComponentKind::Provider {
            let mut auth_entries = Vec::new();
            if let Some(raw_auth) = android_attr(node, "authorities") {
                let mut saw_empty = false;
                for seg in raw_auth.split(';') {
                    let trimmed = seg.trim();
                    if trimmed.is_empty() {
                        saw_empty = true;
                    } else {
                        auth_entries.push(trimmed.to_string());
                    }
                }
                if saw_empty {
                    push_diag(
                        diagnostics,
                        diag_ord,
                        path,
                        ReasonCode::MalformedInput,
                        DiagnosticSeverity::Warning,
                        "manifest_empty_authority_entry",
                        span,
                    );
                }
            }
            (
                classify_string(android_attr(node, "readPermission")),
                classify_string(android_attr(node, "writePermission")),
                auth_entries,
                classify_boolean(android_attr(node, "grantUriPermissions")),
            )
        } else {
            (
                StringAttribute::Absent,
                StringAttribute::Absent,
                Vec::new(),
                BooleanDeclaration::Absent,
            )
        };

    let mut intent_filters = Vec::new();
    let mut child_directives = Vec::new();

    for child in node.children().filter(|n| n.is_element()) {
        if child.tag_name().namespace().is_none() && child.tag_name().name() == "intent-filter" {
            intent_filters.push(parse_intent_filter(
                child,
                path,
                line_index,
                bom_len,
                diagnostics,
                diag_ord,
                expanded_bytes,
                has_error,
            ));
            continue;
        }

        if *expanded_bytes > MAX_EXPANDED_URI_BYTES {
            break;
        }
        // Exclude `<meta-data android:value>` unconditionally; record merger directives only.
        let child_merger = parse_merger_directives(
            child,
            path,
            line_index,
            bom_len,
            diagnostics,
            diag_ord,
            expanded_bytes,
            has_error,
        );
        if has_merger_directives(&child_merger) {
            child_directives.push(ChildDirective {
                tag: qualified_tag_name(child, expanded_bytes, has_error),
                name: android_attr(child, "name").map(str::to_string),
                merger: child_merger,
            });
        }
    }

    // Canonical sort preserving multiplicity for distinct identical `<intent-filter>` entries.
    intent_filters.sort_by_cached_key(|f| {
        crate::contracts::canonical_json_bytes(f).unwrap_or_default()
    });

    Some(ManifestComponent {
        component_kind,
        declared_name,
        target_activity,
        declared_exported: classify_boolean(android_attr(node, "exported")),
        declared_enabled: classify_boolean(android_attr(node, "enabled")),
        permission: classify_string(android_attr(node, "permission")),
        read_permission,
        write_permission,
        authorities,
        grant_uri_permissions,
        intent_filters,
        merger,
        parent_directive,
        child_directives,
        span,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_intent_filter(
    node: Node<'_, '_>,
    path: &RepoPath,
    line_index: &LineIndex,
    bom_len: usize,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ord: &mut usize,
    expanded_bytes: &mut usize,
    has_error: &mut bool,
) -> IntentFilter {
    let mut actions = Vec::new();
    let mut categories = Vec::new();
    let mut data = Vec::new();
    let mut relative_filter_groups = Vec::new();

    for child in node.children().filter(|n| n.is_element()) {
        if child.tag_name().namespace().is_some() {
            continue;
        }
        match child.tag_name().name() {
            "action" => {
                if let Some(name) = android_attr(child, "name") {
                    actions.push(name.to_string());
                }
            }
            "category" => {
                if let Some(name) = android_attr(child, "name") {
                    categories.push(name.to_string());
                }
            }
            "data" => {
                data.push(parse_data_element(child, expanded_bytes, has_error));
            }
            "uri-relative-filter-group" => {
                // Preserve document order for both groups and their child `<data>` elements.
                let group_data = child
                    .children()
                    .filter(|n| {
                        n.is_element()
                            && n.tag_name().namespace().is_none()
                            && n.tag_name().name() == "data"
                    })
                    .map(|n| parse_data_element(n, expanded_bytes, has_error))
                    .collect();
                relative_filter_groups.push(UriRelativeFilterGroup {
                    allow: classify_boolean(android_attr(child, "allow")),
                    data: group_data,
                });
            }
            _ => {}
        }
    }

    actions.sort();
    actions.dedup();
    categories.sort();
    categories.dedup();
    data.sort_by_cached_key(|d| crate::contracts::canonical_json_bytes(d).unwrap_or_default());
    data.dedup();

    IntentFilter {
        actions,
        categories,
        auto_verify: classify_boolean(android_attr(node, "autoVerify")),
        priority: classify_string(android_attr(node, "priority")),
        order: classify_string(android_attr(node, "order")),
        data,
        relative_filter_groups,
        merger: parse_merger_directives(
            node,
            path,
            line_index,
            bom_len,
            diagnostics,
            diag_ord,
            expanded_bytes,
            has_error,
        ),
    }
}

fn parse_data_element(
    node: Node<'_, '_>,
    expanded_bytes: &mut usize,
    has_error: &mut bool,
) -> DataElement {
    let mut elem = DataElement::default();
    let mut extra = BTreeMap::new();

    for attr in node.attributes() {
        let val = attr.value().to_string();
        if attr.namespace() == Some(ANDROID_NS) {
            match attr.name() {
                "scheme" => elem.scheme = Some(val),
                "host" => elem.host = Some(val),
                "port" => elem.port = Some(val),
                "path" => elem.path = Some(val),
                "pathPrefix" => elem.path_prefix = Some(val),
                "pathPattern" => elem.path_pattern = Some(val),
                "pathSuffix" => elem.path_suffix = Some(val),
                "pathAdvancedPattern" => elem.path_advanced_pattern = Some(val),
                "ssp" => elem.ssp = Some(val),
                "sspPrefix" => elem.ssp_prefix = Some(val),
                "sspPattern" => elem.ssp_pattern = Some(val),
                "sspSuffix" => elem.ssp_suffix = Some(val),
                "mimeType" => elem.mime_type = Some(val),
                other => {
                    if charge_expanded(expanded_bytes, ANDROID_NS.len() + other.len() + 2, has_error)
                    {
                        extra.insert(format!("{{{ANDROID_NS}}}{other}"), val);
                    }
                }
            }
        } else if let Some(ns) = attr.namespace() {
            if charge_expanded(expanded_bytes, ns.len() + attr.name().len() + 2, has_error) {
                extra.insert(format!("{{{ns}}}{}", attr.name()), val);
            }
        } else {
            extra.insert(attr.name().to_string(), val);
        }
    }

    elem.extra = extra;
    elem
}

#[allow(clippy::too_many_arguments)]
fn parse_merger_directives(
    node: Node<'_, '_>,
    path: &RepoPath,
    line_index: &LineIndex,
    bom_len: usize,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ord: &mut usize,
    expanded_bytes: &mut usize,
    has_error: &mut bool,
) -> MergerDirectives {
    let node_action = match tools_attr(node, "node") {
        None => MergerNodeAction::Absent,
        Some("merge") => MergerNodeAction::Merge,
        Some("mergeOnlyAttributes") => MergerNodeAction::MergeOnlyAttributes,
        Some("replace") => MergerNodeAction::Replace,
        Some("remove") => MergerNodeAction::Remove,
        Some("removeAll") => MergerNodeAction::RemoveAll,
        Some("strict") => MergerNodeAction::Strict,
        Some(other) => {
            let span = node_span(node, line_index, bom_len);
            push_diag(
                diagnostics,
                diag_ord,
                path,
                ReasonCode::UnsupportedExpression,
                DiagnosticSeverity::Warning,
                "manifest_unknown_merger_directive",
                span,
            );
            MergerNodeAction::Unknown {
                raw: other.to_string(),
            }
        }
    };

    MergerDirectives {
        node: node_action,
        replace: parse_merger_attr_list(node, tools_attr(node, "replace"), expanded_bytes, has_error),
        remove: parse_merger_attr_list(node, tools_attr(node, "remove"), expanded_bytes, has_error),
        strict: parse_merger_attr_list(node, tools_attr(node, "strict"), expanded_bytes, has_error),
        selector: tools_attr(node, "selector").map(str::to_string),
    }
}

fn parse_merger_attr_list(
    node: Node<'_, '_>,
    raw_list: Option<&str>,
    expanded_bytes: &mut usize,
    has_error: &mut bool,
) -> Vec<MergerAttributeRef> {
    let Some(raw_list) = raw_list else {
        return Vec::new();
    };
    let mut refs: Vec<MergerAttributeRef> = raw_list
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            if let Some((prefix, local)) = raw.split_once(':') {
                let ns_uri = node
                    .lookup_namespace_uri(Some(prefix))
                    .and_then(|ns| {
                        charge_expanded(expanded_bytes, ns.len(), has_error)
                            .then(|| ns.to_string())
                    });
                MergerAttributeRef {
                    raw: raw.to_string(),
                    namespace_uri: ns_uri,
                    local_name: local.to_string(),
                }
            } else {
                MergerAttributeRef {
                    raw: raw.to_string(),
                    namespace_uri: None,
                    local_name: raw.to_string(),
                }
            }
        })
        .collect();
    refs.sort_by(|a, b| a.raw.cmp(&b.raw));
    refs
}

fn charge_expanded(expanded_bytes: &mut usize, add: usize, has_error: &mut bool) -> bool {
    *expanded_bytes = expanded_bytes.saturating_add(add);
    if *expanded_bytes > MAX_EXPANDED_URI_BYTES {
        *has_error = true;
        false
    } else {
        true
    }
}

pub fn has_merger_directives(m: &MergerDirectives) -> bool {
    !matches!(m.node, MergerNodeAction::Absent)
        || !m.replace.is_empty()
        || !m.remove.is_empty()
        || !m.strict.is_empty()
        || m.selector.is_some()
}

/// Linear check for `${...}` placeholder syntax (stops on first `${` if no `}` follows).
pub fn contains_placeholder(s: &str) -> bool {
    match s.find("${") {
        Some(idx) => s[idx + 2..].contains('}'),
        None => false,
    }
}

/// Classifies a boolean manifest attribute with exact spec precedence:
/// 1. omitted -> `Absent`
/// 2. `""` -> `Invalid`
/// 3. contains `${...}` -> `Placeholder` (before `@` / `?`)
/// 4. starts with `@` or `?` -> `Resource`
/// 5. exact `"true"` / `"false"` -> `Literal`
/// 6. otherwise -> `Invalid`
pub fn classify_boolean(raw: Option<&str>) -> BooleanDeclaration {
    let Some(v) = raw else {
        return BooleanDeclaration::Absent;
    };
    if v.is_empty() {
        return BooleanDeclaration::Invalid { raw: String::new() };
    }
    if contains_placeholder(v) {
        return BooleanDeclaration::Placeholder { raw: v.to_string() };
    }
    if v.starts_with('@') || v.starts_with('?') {
        return BooleanDeclaration::Resource { raw: v.to_string() };
    }
    match v {
        "true" => BooleanDeclaration::Literal { value: true },
        "false" => BooleanDeclaration::Literal { value: false },
        _ => BooleanDeclaration::Invalid { raw: v.to_string() },
    }
}

/// Classifies a string manifest attribute with exact spec precedence:
/// 1. omitted -> `Absent`
/// 2. `""` -> `Empty`
/// 3. contains `${...}` -> `Placeholder` (before `@` / `?`)
/// 4. starts with `@` or `?` -> `Resource`
/// 5. otherwise -> `Literal`
pub fn classify_string(raw: Option<&str>) -> StringAttribute {
    let Some(v) = raw else {
        return StringAttribute::Absent;
    };
    if v.is_empty() {
        return StringAttribute::Empty;
    }
    if contains_placeholder(v) {
        return StringAttribute::Placeholder { raw: v.to_string() };
    }
    if v.starts_with('@') || v.starts_with('?') {
        return StringAttribute::Resource { raw: v.to_string() };
    }
    StringAttribute::Literal {
        value: v.to_string(),
    }
}

fn android_attr<'a>(node: Node<'a, '_>, local: &str) -> Option<&'a str> {
    node.attribute((ANDROID_NS, local))
}

fn tools_attr<'a>(node: Node<'a, '_>, local: &str) -> Option<&'a str> {
    node.attribute((TOOLS_NS, local))
}

fn qualified_tag_name(
    node: Node<'_, '_>,
    expanded_bytes: &mut usize,
    has_error: &mut bool,
) -> String {
    match node.tag_name().namespace() {
        Some(ns) => {
            if charge_expanded(
                expanded_bytes,
                ns.len() + node.tag_name().name().len() + 2,
                has_error,
            ) {
                format!("{{{ns}}}{}", node.tag_name().name())
            } else {
                node.tag_name().name().to_string()
            }
        }
        None => node.tag_name().name().to_string(),
    }
}

fn node_span(node: Node<'_, '_>, line_index: &LineIndex, bom_len: usize) -> Span {
    let range = node.range();
    line_index
        .span(range.start + bom_len, range.end + bom_len)
        .or_else(|| {
            line_index
                .position(range.start + bom_len)
                .and_then(|(l, c)| Span::point(l, c).ok())
        })
        .unwrap_or_else(|| Span::point(1, 1).expect("1:1 is valid"))
}

fn error_output(
    path: &RepoPath,
    reason_code: ReasonCode,
    message_key: &str,
    span: Span,
) -> ExtractionOutput<ManifestFileFacts> {
    ExtractionOutput {
        facts: empty_facts(),
        parse_status: ParseStatus::Error,
        diagnostics: vec![make_file_diag(
            path,
            reason_code,
            DiagnosticSeverity::Error,
            message_key,
            span,
            0,
        )],
    }
}

fn push_diag(
    diagnostics: &mut Vec<Diagnostic>,
    ord: &mut usize,
    path: &RepoPath,
    reason_code: ReasonCode,
    severity: DiagnosticSeverity,
    message_key: &str,
    span: Span,
) {
    diagnostics.push(make_file_diag(
        path,
        reason_code,
        severity,
        message_key,
        span,
        *ord,
    ));
    *ord += 1;
}

fn make_file_diag(
    path: &RepoPath,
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
