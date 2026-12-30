//! Cross-file type, typealias, const, enum, qualifier, map-key, and vararg resolution.

use std::collections::{BTreeMap, BTreeSet};

use super::combine_knowledge;
use super::index::{ConstEntry, ConstLookupCtx, EnumInfo, SymbolIndex, TypeAliasEntry};
use crate::di::types::{
    is_test_source_set, koin_jvm_classifier_name, kotlin_default_import_fqcn, normalize_type_arg,
    parse_kotlin_function_type, sanitize_reason_detail, split_type_and_args_with_suffix,
    strip_balanced_generics,
};
use crate::id::DiRegistrationId;
use crate::model::di::{
    BindingFamily, DiNamedValue, DiRawImport, DiRawKoinScope, DiRawMapKey, DiRawQualifier,
    KoinRegistryKey, KoinScope, QualifierRef,
};
use crate::provenance::{Knowledge, ReasonCode};

const MAX_ALIAS_EXPANSIONS: usize = 64;

#[derive(Clone, Debug)]
pub(super) struct ResolvedType {
    pub lookup_key: String,
    pub classifier_fqcn: Option<String>,
    pub knowledge: Knowledge,
    pub reason_code: Option<ReasonCode>,
    pub reason_detail: Option<String>,
}

#[derive(Clone, Debug)]
pub(super) struct ResolvedQualifier {
    pub qualifier: QualifierRef,
    pub registry_value: Option<String>,
    pub registry_has_colon: bool,
    pub knowledge: Knowledge,
    pub reason_code: Option<ReasonCode>,
    pub reason_detail: Option<String>,
}

pub(super) fn resolve_wrapper_fqcn(
    short: &str,
    imports: &[DiRawImport],
    allow_kotlin_lazy: bool,
) -> Option<String> {
    if matches!(
        short,
        "dagger.Lazy"
            | "javax.inject.Provider"
            | "jakarta.inject.Provider"
            | "dev.zacsweers.metro.Provider"
            | "java.util.Optional"
            | "com.google.common.base.Optional"
    ) || (allow_kotlin_lazy && short == "kotlin.Lazy")
    {
        return Some(short.to_string());
    }
    let mut explicitly_imported = false;
    for imp in imports {
        if imp.is_wildcard {
            continue;
        }
        let eff = imp
            .alias
            .as_deref()
            .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
        if eff == short {
            explicitly_imported = true;
            if matches!(
                imp.path.as_str(),
                "dagger.Lazy"
                    | "javax.inject.Provider"
                    | "jakarta.inject.Provider"
                    | "dev.zacsweers.metro.Provider"
                    | "java.util.Optional"
                    | "com.google.common.base.Optional"
            ) || (allow_kotlin_lazy && imp.path == "kotlin.Lazy")
            {
                return Some(imp.path.clone());
            }
        }
    }
    if allow_kotlin_lazy && !explicitly_imported && short == "Lazy" {
        return Some("kotlin.Lazy".to_string());
    }
    if allow_kotlin_lazy
        && !explicitly_imported
        && short == "Provider"
        && imports
            .iter()
            .any(|i| i.is_wildcard && i.path.trim_end_matches(".*") == "dev.zacsweers.metro")
    {
        return Some("dev.zacsweers.metro.Provider".to_string());
    }
    None
}

pub(super) struct Lookup<'a, 'facts> {
    pub pkg: &'a str,
    pub imports: &'a [DiRawImport],
    pub symbols: &'a SymbolIndex<'facts>,
    pub source_set: &'a str,
    pub type_params: &'a BTreeSet<String>,
}

struct AliasExpansion {
    visiting: BTreeSet<String>,
    remaining: usize,
}

impl AliasExpansion {
    fn new() -> Self {
        Self {
            visiting: BTreeSet::new(),
            remaining: MAX_ALIAS_EXPANSIONS,
        }
    }
}

impl<'a, 'facts> Lookup<'a, 'facts> {
    pub(super) fn resolve_type(&self, raw_type: &str, family: BindingFamily) -> ResolvedType {
        let mut expansion = AliasExpansion::new();
        self.expand_type(raw_type, family, &mut expansion)
    }

    fn expand_type(
        &self,
        raw_type: &str,
        family: BindingFamily,
        expansion: &mut AliasExpansion,
    ) -> ResolvedType {
        let pkg = self.pkg;
        let imports = self.imports;
        let sym = self.symbols;
        let caller_ss = self.source_set;
        let type_params = self.type_params;
        let cleaned = normalize_type_arg(raw_type);
        if cleaned.is_empty()
            || cleaned == "<unresolved>"
            || cleaned == "<untyped>"
            || cleaned.starts_with("<unverified:")
            || cleaned == "*"
        {
            return ResolvedType {
                lookup_key: cleaned.to_string(),
                classifier_fqcn: None,
                knowledge: Knowledge::Unresolved,
                reason_code: Some(ReasonCode::UnresolvedSymbol),
                reason_detail: sanitize_reason_detail("untyped_or_unresolved_type"),
            };
        }

        if let Some(ft) = parse_kotlin_function_type(cleaned) {
            let mut knowledge = Knowledge::Derived;
            let mut reason_code = None;
            let mut reason_detail = None;
            let resolved_recv = if let Some(recv) = ft.receiver {
                let rr = self.expand_type(recv, family, expansion);
                let (k, r, d) = combine_knowledge(
                    (knowledge, reason_code, reason_detail),
                    (rr.knowledge, rr.reason_code, rr.reason_detail),
                );
                knowledge = k;
                reason_code = r;
                reason_detail = d;
                Some(rr.lookup_key)
            } else {
                None
            };
            let mut resolved_params = Vec::with_capacity(ft.params.len());
            for p in &ft.params {
                let pr = self.expand_type(p, family, expansion);
                let (k, r, d) = combine_knowledge(
                    (knowledge, reason_code, reason_detail),
                    (pr.knowledge, pr.reason_code, pr.reason_detail),
                );
                knowledge = k;
                reason_code = r;
                reason_detail = d;
                resolved_params.push(pr.lookup_key);
            }
            let ret_res = self.expand_type(ft.ret, family, expansion);
            let (k, r, d) = combine_knowledge(
                (knowledge, reason_code, reason_detail),
                (ret_res.knowledge, ret_res.reason_code, ret_res.reason_detail),
            );
            knowledge = k;
            reason_code = r;
            reason_detail = d;
            let arity = ft.params.len() + usize::from(ft.receiver.is_some());
            let fn_fqcn = if ft.is_suspend {
                format!("kotlin.coroutines.SuspendFunction{arity}")
            } else {
                format!("kotlin.Function{arity}")
            };
            let lookup_key = if family.is_runtime_ordered() {
                fn_fqcn.clone()
            } else {
                let prefix = if ft.is_suspend { "suspend " } else { "" };
                let recv = resolved_recv
                    .as_deref()
                    .map(|rv| format!("{rv}."))
                    .unwrap_or_default();
                format!("{prefix}{recv}({}) -> {}", resolved_params.join(", "), ret_res.lookup_key)
            };
            return ResolvedType {
                lookup_key,
                classifier_fqcn: Some(fn_fqcn),
                knowledge,
                reason_code,
                reason_detail,
            };
        }

        let (base, args, suffix) = split_type_and_args_with_suffix(cleaned);
        let suffix_clean = if suffix.is_empty() {
            String::new()
        } else {
            strip_balanced_generics(suffix)
        };

        if type_params.contains(base) {
            return ResolvedType {
                lookup_key: format!("typeparam:{base}"),
                classifier_fqcn: None,
                knowledge: Knowledge::Unresolved,
                reason_code: Some(ReasonCode::UnresolvedSymbol),
                reason_detail: sanitize_reason_detail("type_parameter_shadow"),
            };
        }

        // Typealias lookup: check explicit import first, then same-package, filtered by source-set visibility.
        if let Some((alias_key, entry)) = find_visible_type_alias(base, pkg, imports, sym, caller_ss)
        {
            let cycle_id = format!("{}.{}", alias_key.0, alias_key.1);
            if expansion.remaining == 0 {
                return ResolvedType {
                    lookup_key: format!("alias_budget:{cycle_id}"),
                    classifier_fqcn: None,
                    knowledge: Knowledge::Unresolved,
                    reason_code: Some(ReasonCode::UnsupportedExpression),
                    reason_detail: sanitize_reason_detail("typealias_expansion_limit_exceeded"),
                };
            }
            if !expansion.visiting.insert(cycle_id.clone()) {
                return ResolvedType {
                    lookup_key: format!("alias_cycle:{cycle_id}"),
                    classifier_fqcn: None,
                    knowledge: Knowledge::Unresolved,
                    reason_code: Some(ReasonCode::UnresolvedSymbol),
                    reason_detail: sanitize_reason_detail("cyclic_typealias"),
                };
            }
            if entry.is_generic || !args.is_empty() {
                expansion.visiting.remove(&cycle_id);
                return ResolvedType {
                    lookup_key: format!("alias_generic:{cycle_id}"),
                    classifier_fqcn: None,
                    knowledge: Knowledge::Unresolved,
                    reason_code: Some(ReasonCode::UnsupportedExpression),
                    reason_detail: sanitize_reason_detail("generic_typealias_unsupported"),
                };
            }
            expansion.remaining = expansion.remaining.saturating_sub(1);
            // Non-generic alias RHS switches to declaring package/imports and MUST NOT inherit
            // the consumer's generic type parameters, while preserving caller source-set visibility
            // and the shared expansion budget.
            let empty_params = BTreeSet::new();
            let rhs_lookup = Lookup {
                pkg: &entry.decl_pkg,
                imports: entry.file_imports,
                symbols: sym,
                source_set: caller_ss,
                type_params: &empty_params,
            };
            let mut inner_res = rhs_lookup.expand_type(&entry.target, family, expansion);
            expansion.visiting.remove(&cycle_id);
            if inner_res.knowledge == Knowledge::Unresolved {
                if matches!(
                    inner_res.reason_detail.as_deref(),
                    Some(
                        "typealias_expansion_limit_exceeded"
                            | "cyclic_typealias"
                            | "generic_typealias_unsupported"
                    )
                ) {
                    return inner_res;
                }
                return ResolvedType {
                    lookup_key: format!("alias:{cycle_id}"),
                    classifier_fqcn: None,
                    knowledge: Knowledge::Unresolved,
                    reason_code: Some(ReasonCode::UnresolvedSymbol),
                    reason_detail: sanitize_reason_detail("unresolved_typealias"),
                };
            }
            if inner_res.knowledge == Knowledge::Declared {
                inner_res.knowledge = Knowledge::Derived;
            }
            return inner_res;
        }

        let (base_fqcn, mut knowledge, mut reason_code, mut reason_detail) =
            resolve_classifier(base, pkg, imports, sym, caller_ss);

        // Preserve nested classifier suffixes after parameterized outer types (e.g. `Outer<T>.Inner`).
        let full_fqcn = if suffix_clean.is_empty() {
            base_fqcn.clone()
        } else {
            base_fqcn.as_ref().map(|fq| format!("{fq}{suffix_clean}"))
        };

        if family.is_runtime_ordered() {
            let lookup_key = full_fqcn
                .clone()
                .unwrap_or_else(|| format!("{base}{suffix_clean}"));
            return ResolvedType {
                lookup_key,
                classifier_fqcn: full_fqcn,
                knowledge,
                reason_code,
                reason_detail,
            };
        }

        let head = base_fqcn.clone().unwrap_or_else(|| base.to_string());
        if args.is_empty() {
            return ResolvedType {
                lookup_key: format!("{head}{suffix_clean}"),
                classifier_fqcn: full_fqcn,
                knowledge,
                reason_code,
                reason_detail,
            };
        }

        let mut resolved_args = Vec::with_capacity(args.len());
        for arg in args {
            let trimmed_arg = normalize_type_arg(arg);
            // Support verified `java.lang.Class<*>` and Kotlin `kotlin.reflect.KClass<*>`
            // (used by Dagger/Metro `@ClassKey`) without bypassing classifier identity or Koin erasure!
            if trimmed_arg == "*"
                && matches!(
                    base_fqcn.as_deref(),
                    Some("java.lang.Class" | "kotlin.reflect.KClass")
                )
            {
                resolved_args.push("*".to_string());
                continue;
            }
            let ar = self.expand_type(arg, family, expansion);
            let (k, r, d) = combine_knowledge(
                (knowledge, reason_code, reason_detail),
                (ar.knowledge, ar.reason_code, ar.reason_detail),
            );
            knowledge = k;
            reason_code = r;
            reason_detail = d;
            resolved_args.push(ar.lookup_key);
        }
        let mut lookup_key = format!("{head}<{}>", resolved_args.join(","));
        // Recursively resolve generic arguments on every trailing nested classifier segment
        // (e.g., `Outer<User>.Inner<String>` -> `app.Outer<app.User>.Inner<kotlin.String>`)
        // and propagate their knowledge consistently.
        let mut rem_suffix = suffix;
        while !rem_suffix.is_empty() {
            let Some(after_dot) = rem_suffix.strip_prefix('.') else {
                lookup_key.push_str(rem_suffix);
                break;
            };
            let (seg_base, seg_args, next_suffix) = split_type_and_args_with_suffix(after_dot);
            lookup_key.push('.');
            lookup_key.push_str(seg_base);
            if !seg_args.is_empty() {
                let mut seg_resolved = Vec::with_capacity(seg_args.len());
                for arg in seg_args {
                    let ar = self.expand_type(arg, family, expansion);
                    let (k, r, d) = combine_knowledge(
                        (knowledge, reason_code, reason_detail),
                        (ar.knowledge, ar.reason_code, ar.reason_detail),
                    );
                    knowledge = k;
                    reason_code = r;
                    reason_detail = d;
                    seg_resolved.push(ar.lookup_key);
                }
                lookup_key.push('<');
                lookup_key.push_str(&seg_resolved.join(","));
                lookup_key.push('>');
            }
            rem_suffix = next_suffix;
        }
        ResolvedType {
            lookup_key,
            classifier_fqcn: full_fqcn,
            knowledge,
            reason_code,
            reason_detail,
        }
    }

    pub(super) fn qualifier(
        &self,
        raw: Option<&DiRawQualifier>,
        reg_id: &DiRegistrationId,
        const_ctx: &ConstLookupCtx<'_>,
    ) -> ResolvedQualifier {
        let pkg = self.pkg;
        let imports = self.imports;
        let sym = self.symbols;
        let caller_ss = self.source_set;
        let Some(raw) = raw else {
            return ResolvedQualifier {
                qualifier: QualifierRef::Absent,
                registry_value: Some(String::new()),
                registry_has_colon: false,
                knowledge: Knowledge::Declared,
                reason_code: None,
                reason_detail: None,
            };
        };

        match raw {
            DiRawQualifier::Named(nv) => {
                resolve_named_value(nv, reg_id, pkg, imports, sym, caller_ss, const_ctx)
            }
            DiRawQualifier::Type(ty) => {
                let rt = self.resolve_type(ty, BindingFamily::Koin);
                let rv = resolve_jvm_classifier_name(rt.classifier_fqcn.as_deref(), sym);
                let reg_has_colon = rv.as_deref().is_some_and(|v| v.contains(':'));
                ResolvedQualifier {
                    qualifier: QualifierRef::Known {
                        key: "TypeQualifier".to_string(),
                        args: vec![rt.lookup_key],
                    },
                    registry_value: rv,
                    registry_has_colon: reg_has_colon,
                    knowledge: rt.knowledge,
                    reason_code: rt.reason_code,
                    reason_detail: rt.reason_detail,
                }
            }
            DiRawQualifier::Dynamic(_) => ResolvedQualifier {
                qualifier: QualifierRef::Unresolved {
                    reg_id: reg_id.clone(),
                },
                registry_value: None,
                registry_has_colon: false,
                knowledge: Knowledge::Unresolved,
                reason_code: Some(ReasonCode::UnsupportedExpression),
                reason_detail: sanitize_reason_detail("dynamic_qualifier_expression"),
            },
            DiRawQualifier::CandidateAnnotations {
                annotations,
                known_named,
            } => {
                let mut matched_qual: Option<ResolvedQualifier> = None;
                let mut has_unknown = false;
                for ann in annotations {
                    let (ann_fqcn, cls_know, cls_rsn, cls_detail) =
                        resolve_classifier(&ann.name, pkg, imports, sym, caller_ss);
                    if let Some(ref fq) = ann_fqcn {
                        if is_builtin_hilt_qualifier_fqcn(fq)
                            || is_visible_ann(&sym.qualifier_fqcns, fq, caller_ss)
                        {
                            let args: Vec<String> = ann
                                .args
                                .iter()
                                .map(|a| resolve_ann_arg_token(a, imports))
                                .collect();
                            let (qk, qr, qd) = if cls_know == Knowledge::Derived {
                                (Knowledge::Declared, None, None)
                            } else {
                                (cls_know, cls_rsn, cls_detail)
                            };
                            matched_qual = Some(ResolvedQualifier {
                                qualifier: QualifierRef::Known {
                                    key: fq.clone(),
                                    args,
                                },
                                registry_value: None,
                                registry_has_colon: false,
                                knowledge: qk,
                                reason_code: qr,
                                reason_detail: qd,
                            });
                            continue;
                        }
                        if is_visible_ann(&sym.scope_fqcns, fq, caller_ss)
                            || visible_map_key_unwrap(&sym.map_key_fqcns, fq, caller_ss).is_some()
                            || is_proven_non_di_annotation(sym, fq, caller_ss)
                        {
                            continue;
                        }
                    }
                    has_unknown = true;
                }
                if let Some(nv) = known_named {
                    matched_qual = Some(resolve_named_value(
                        nv, reg_id, pkg, imports, sym, caller_ss, const_ctx,
                    ));
                }
                // NEVER collapse an unindexed candidate annotation into `QualifierRef::Absent`!
                if has_unknown {
                    return ResolvedQualifier {
                        qualifier: QualifierRef::Unresolved {
                            reg_id: reg_id.clone(),
                        },
                        registry_value: None,
                        registry_has_colon: false,
                        knowledge: Knowledge::Unresolved,
                        reason_code: Some(ReasonCode::UnresolvedSymbol),
                        reason_detail: sanitize_reason_detail(
                            "unindexed_annotation_may_be_qualifier",
                        ),
                    };
                }
                if let Some(q) = matched_qual {
                    return q;
                }
                // All candidate annotations were verified cross-file `@Scope`/`@MapKey` (no qualifier).
                ResolvedQualifier {
                    qualifier: QualifierRef::Absent,
                    registry_value: Some(String::new()),
                    registry_has_colon: false,
                    knowledge: Knowledge::Declared,
                    reason_code: None,
                    reason_detail: None,
                }
            }
        }
    }

    /// Returns `(KoinScope, independently_derived_scope_registry_value, has_colon_collision)`.
    pub(super) fn koin_scope(
        &self,
        raw: Option<&DiRawKoinScope>,
        reg_id: &DiRegistrationId,
        const_ctx: &ConstLookupCtx<'_>,
    ) -> (KoinScope, Option<String>, bool) {
        let Some(raw) = raw else {
            return (KoinScope::Root, Some("_root_".to_string()), false);
        };
        match raw {
            DiRawKoinScope::Unknown | DiRawKoinScope::Inherited => {
                (KoinScope::Unknown, None, false)
            }
            DiRawKoinScope::Qualifier(q) => {
                let rq = self.qualifier(Some(q), reg_id, const_ctx);
                match rq.qualifier {
                    QualifierRef::Absent => (KoinScope::Root, Some("_root_".to_string()), false),
                    q => (
                        KoinScope::Qualified { qualifier: q },
                        rq.registry_value,
                        rq.registry_has_colon,
                    ),
                }
            }
        }
    }
}

fn resolve_named_value(
    nv: &DiNamedValue,
    reg_id: &DiRegistrationId,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &SymbolIndex<'_>,
    caller_ss: &str,
    const_ctx: &ConstLookupCtx<'_>,
) -> ResolvedQualifier {
    match nv {
        DiNamedValue::Literal(s) => ResolvedQualifier {
            qualifier: QualifierRef::Known {
                key: "Named".to_string(),
                args: vec![s.clone()],
            },
            registry_value: Some(s.clone()),
            registry_has_colon: s.contains(':'),
            knowledge: Knowledge::Declared,
            reason_code: None,
            reason_detail: None,
        },
        DiNamedValue::Const(cname) => {
            resolve_named_const_qualifier(cname, reg_id, pkg, imports, sym, caller_ss, const_ctx)
        }
        DiNamedValue::EnumOrNested(enum_expr) => {
            if let Some((enum_type, entry)) = enum_expr.rsplit_once('.') {
                let (enum_fqcn, cls_know, cls_rsn, cls_detail) =
                    resolve_classifier(enum_type, pkg, imports, sym, caller_ss);
                let mut enum_entry_verified = false;
                let mut enum_overrides_to_string = false;
                let enum_reg_val = enum_fqcn.as_ref().and_then(|fq| {
                    let infos = sym.enums.get(fq)?;
                    let visible: Vec<&EnumInfo> = infos
                        .iter()
                        .filter(|i| is_source_set_visible(&i.source_set, caller_ss))
                        .collect();
                    if visible.len() != 1 {
                        return None;
                    }
                    let info = visible[0];
                    if info.entries.contains(entry) {
                        enum_entry_verified = true;
                        if !info.overrides_to_string {
                            // Full Unicode lowercase matching JVM `Locale.ROOT`.
                            Some(entry.to_lowercase())
                        } else {
                            enum_overrides_to_string = true;
                            None
                        }
                    } else {
                        None
                    }
                });
                if enum_entry_verified {
                    let reg_has_colon = enum_reg_val.as_deref().is_some_and(|v| v.contains(':'));
                    let key = enum_fqcn.unwrap_or_else(|| enum_type.to_string());
                    let (know, rsn, detail) = if enum_overrides_to_string {
                        (
                            Knowledge::Heuristic,
                            Some(ReasonCode::UnresolvedSymbol),
                            sanitize_reason_detail("enum_qualifier_unverified_to_string"),
                        )
                    } else {
                        (cls_know, cls_rsn, cls_detail)
                    };
                    return ResolvedQualifier {
                        qualifier: QualifierRef::Known {
                            key,
                            args: vec![entry.to_string()],
                        },
                        registry_value: enum_reg_val,
                        registry_has_colon: reg_has_colon,
                        knowledge: know,
                        reason_code: rsn,
                        reason_detail: detail,
                    };
                }
                let const_match = enum_fqcn.as_ref().and_then(|fq| {
                    let (cpkgs, crel) = if !pkg.is_empty() && fq.starts_with(pkg) {
                        fq.strip_prefix(pkg)
                            .and_then(|r| r.strip_prefix('.'))
                            .map(|rel| (pkg.to_string(), rel.to_string()))?
                    } else {
                        fq.rsplit_once('.')
                            .map(|(p, r)| (p.to_string(), r.to_string()))?
                    };
                    let entries = sym.consts_by_pkg.get(&(cpkgs, entry.to_string()))?;
                    let matched: Vec<_> = entries
                        .iter()
                        .filter(|e| {
                            e.owner_rel.as_deref() == Some(crel.as_str())
                                && is_source_set_visible(&e.source_set, caller_ss)
                                && (!e.is_private || e.file_path == const_ctx.file_path)
                        })
                        .collect();
                    if matched.len() == 1 {
                        matched[0]
                            .value
                            .clone()
                            .map(|v| (v, matched[0].has_colon))
                    } else {
                        None
                    }
                });
                if let Some((v, has_colon)) = const_match {
                    return ResolvedQualifier {
                        qualifier: QualifierRef::Known {
                            key: "Named".to_string(),
                            args: vec![v.clone()],
                        },
                        registry_value: Some(v),
                        registry_has_colon: has_colon,
                        knowledge: Knowledge::Heuristic,
                        reason_code: Some(ReasonCode::UnresolvedSymbol),
                        reason_detail: sanitize_reason_detail("const_val_qualifier_nested"),
                    };
                }
                return ResolvedQualifier {
                    qualifier: QualifierRef::Unresolved {
                        reg_id: reg_id.clone(),
                    },
                    registry_value: None,
                    registry_has_colon: false,
                    knowledge: Knowledge::Unresolved,
                    reason_code: cls_rsn.or(Some(ReasonCode::UnresolvedSymbol)),
                    reason_detail: cls_detail
                        .or_else(|| sanitize_reason_detail("enum_or_const_qualifier_unverified")),
                };
            }
            ResolvedQualifier {
                qualifier: QualifierRef::Unresolved {
                    reg_id: reg_id.clone(),
                },
                registry_value: None,
                registry_has_colon: false,
                knowledge: Knowledge::Unresolved,
                reason_code: Some(ReasonCode::UnresolvedSymbol),
                reason_detail: sanitize_reason_detail("enum_or_const_qualifier_unverified"),
            }
        }
        DiNamedValue::Dynamic(_) => ResolvedQualifier {
            qualifier: QualifierRef::Unresolved {
                reg_id: reg_id.clone(),
            },
            registry_value: None,
            registry_has_colon: false,
            knowledge: Knowledge::Unresolved,
            reason_code: Some(ReasonCode::UnsupportedExpression),
            reason_detail: sanitize_reason_detail("dynamic_qualifier_expression"),
        },
    }
}

fn find_visible_type_alias<'a>(
    base: &str,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &'a SymbolIndex<'a>,
    caller_ss: &str,
) -> Option<((String, String), &'a TypeAliasEntry<'a>)> {
    let pick_visible = |entries: &'a [TypeAliasEntry<'a>]| -> Option<&'a TypeAliasEntry<'a>> {
        if let Some(exact) = entries.iter().find(|e| e.source_set == caller_ss) {
            return Some(exact);
        }
        let visible: Vec<&'a TypeAliasEntry<'a>> = entries
            .iter()
            .filter(|e| is_source_set_visible(&e.source_set, caller_ss))
            .collect();
        if visible.len() == 1 {
            Some(visible[0])
        } else {
            None
        }
    };
    for imp in imports {
        if imp.is_wildcard {
            continue;
        }
        let eff = imp
            .alias
            .as_deref()
            .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
        if eff == base
            && let Some((ipkg, iname)) = imp.path.rsplit_once('.')
        {
            let k = (ipkg.to_string(), iname.to_string());
            if let Some(entries) = sym.type_aliases_by_pkg.get(&k)
                && let Some(chosen) = pick_visible(entries)
            {
                return Some((k, chosen));
            }
        }
    }
    let same = (pkg.to_string(), base.to_string());
    if let Some(entries) = sym.type_aliases_by_pkg.get(&same)
        && let Some(chosen) = pick_visible(entries)
    {
        return Some((same, chosen));
    }
    None
}

pub(super) fn is_source_set_visible(decl_ss: &str, caller_ss: &str) -> bool {
    if decl_ss == caller_ss {
        return true;
    }
    // Non-test callers never see test-only declarations.
    if is_test_source_set(decl_ss) && !is_test_source_set(caller_ss) {
        return false;
    }
    // `main` and `commonMain` are shared base source sets visible to variant/platform source sets.
    if matches!(decl_ss, "main" | "commonMain") {
        return true;
    }
    // Distinct non-base flavor/platform source sets (e.g., `demo` vs `prod`, `debug` vs `release`,
    // `androidMain` vs `jvmMain`) are NOT visible to each other!
    false
}

pub(super) fn resolve_classifier(
    base: &str,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &SymbolIndex<'_>,
    caller_ss: &str,
) -> (Option<String>, Knowledge, Option<ReasonCode>, Option<String>) {
    if base.contains('.')
        && base
            .split('.')
            .next()
            .is_some_and(|first| first.chars().next().is_some_and(|c| c.is_ascii_lowercase()))
    {
        return (Some(base.to_string()), Knowledge::Declared, None, None);
    }

    let (head, tail) = match base.split_once('.') {
        Some((h, t)) => (h, Some(t)),
        None => (base, None),
    };

    // 1. Explicit non-wildcard import or alias.
    for imp in imports {
        if imp.is_wildcard {
            continue;
        }
        let eff = imp
            .alias
            .as_deref()
            .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
        if eff == head {
            let fq = match tail {
                Some(t) => format!("{}.{t}", imp.path),
                None => imp.path.clone(),
            };
            return (Some(fq), Knowledge::Derived, None, None);
        }
    }

    // 2. Same-package declaration (exact relative name + source-set visibility check; NO bare nested match!).
    if let Some(entries) = sym.by_pkg_and_rel.get(&(pkg.to_string(), base.to_string())) {
        let visible: BTreeSet<String> = entries
            .iter()
            .filter(|e| is_source_set_visible(&e.source_set, caller_ss))
            .map(|e| e.fqcn.clone())
            .collect();
        if visible.len() == 1 {
            return (visible.into_iter().next(), Knowledge::Derived, None, None);
        }
        if visible.len() > 1 {
            return (
                None,
                Knowledge::Heuristic,
                Some(ReasonCode::AmbiguousBinding),
                sanitize_reason_detail("ambiguous_same_package_type"),
            );
        }
    }

    // 3. Kotlin spec default imports (`String`, `Int`, `List`, `Map`, `Set`, etc.).
    if tail.is_none()
        && let Some(default_fq) = kotlin_default_import_fqcn(base)
    {
        return (Some(default_fq.to_string()), Knowledge::Derived, None, None);
    }

    // 4. Wildcard imports (strictly Heuristic; respects source-set visibility).
    let wildcard_matches: BTreeSet<String> = imports
        .iter()
        .filter(|i| i.is_wildcard)
        .filter_map(|i| {
            let wp = i.path.trim_end_matches(".*");
            let candidate = format!("{wp}.{base}");
            let ssets = sym.declared_fqcns.get(&candidate)?;
            if ssets.iter().any(|ss| is_source_set_visible(ss, caller_ss)) {
                Some(candidate)
            } else {
                None
            }
        })
        .collect();
    if wildcard_matches.len() == 1 {
        return (
            wildcard_matches.into_iter().next(),
            Knowledge::Heuristic,
            Some(ReasonCode::AmbiguousBinding),
            sanitize_reason_detail("wildcard_import_resolution"),
        );
    }
    if wildcard_matches.len() > 1 {
        return (
            None,
            Knowledge::Heuristic,
            Some(ReasonCode::AmbiguousBinding),
            sanitize_reason_detail("multiple_wildcard_matches"),
        );
    }

    (
        None,
        Knowledge::Unresolved,
        Some(ReasonCode::UnresolvedSymbol),
        sanitize_reason_detail(base),
    )
}

fn resolve_named_const_qualifier(
    cname: &str,
    reg_id: &DiRegistrationId,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &SymbolIndex<'_>,
    caller_ss: &str,
    ctx: &ConstLookupCtx<'_>,
) -> ResolvedQualifier {
    let pick_filtered =
        |entries: &[ConstEntry], predicate: &dyn Fn(&ConstEntry) -> bool| -> Option<(String, bool)> {
            let mut visible: BTreeMap<String, bool> = BTreeMap::new();
            for entry in entries {
                if is_source_set_visible(&entry.source_set, caller_ss) && predicate(entry) {
                    // Any matching declaration whose value could not be evaluated terminates lookup
                    // as unresolved rather than allowing a different candidate to win!
                    let val = entry.value.as_ref()?;
                    visible
                        .entry(val.clone())
                        .and_modify(|hc| *hc |= entry.has_colon)
                        .or_insert(entry.has_colon);
                }
            }
            if visible.len() == 1 {
                visible.into_iter().next()
            } else {
                None
            }
        };
    let is_accessible_top_level = |entry: &ConstEntry| -> bool {
        entry.owner_rel.is_none() && (!entry.is_private || entry.file_path == ctx.file_path)
    };

    // 1. Same-file enclosing scopes (innermost outward) shadow imports and package-level consts.
    if let (Some(owner_rel), Some(entries)) =
        (ctx.owner_rel, sym.consts_by_pkg.get(&(pkg.to_string(), cname.to_string())))
    {
        let mut cur = Some(owner_rel);
        while let Some(scope_rel) = cur {
            let matched: Vec<&ConstEntry> = entries
                .iter()
                .filter(|e| {
                    e.file_path == ctx.file_path && e.owner_rel.as_deref() == Some(scope_rel)
                })
                .collect();
            if !matched.is_empty() {
                if matched.iter().any(|e| e.value.is_none()) {
                    return ResolvedQualifier {
                        qualifier: QualifierRef::Unresolved {
                            reg_id: reg_id.clone(),
                        },
                        registry_value: None,
                        registry_has_colon: false,
                        knowledge: Knowledge::Unresolved,
                        reason_code: Some(ReasonCode::UnsupportedExpression),
                        reason_detail: sanitize_reason_detail(
                            "unevaluable_enclosing_const_qualifier",
                        ),
                    };
                }
                let mut distinct: BTreeMap<String, bool> = BTreeMap::new();
                for e in matched {
                    let v = e.value.as_ref().expect("checked non-None");
                    distinct
                        .entry(v.clone())
                        .and_modify(|hc| *hc |= e.has_colon)
                        .or_insert(e.has_colon);
                }
                if distinct.len() == 1 {
                    let (v, has_colon) = distinct.into_iter().next().unwrap();
                    return ResolvedQualifier {
                        qualifier: QualifierRef::Known {
                            key: "Named".to_string(),
                            args: vec![v.clone()],
                        },
                        registry_value: Some(v),
                        registry_has_colon: has_colon,
                        knowledge: Knowledge::Heuristic,
                        reason_code: Some(ReasonCode::UnresolvedSymbol),
                        reason_detail: sanitize_reason_detail("const_val_qualifier_enclosing"),
                    };
                }
                return ResolvedQualifier {
                    qualifier: QualifierRef::Unresolved {
                        reg_id: reg_id.clone(),
                    },
                    registry_value: None,
                    registry_has_colon: false,
                    knowledge: Knowledge::Unresolved,
                    reason_code: Some(ReasonCode::AmbiguousBinding),
                    reason_detail: sanitize_reason_detail("ambiguous_enclosing_const_qualifier"),
                };
            }
            cur = scope_rel.rsplit_once('.').map(|(parent, _)| parent);
        }
    }

    // 2. Explicit import takes precedence over same-package constant per Kotlin spec and is FINAL:
    // if an explicit import matches `cname`, never fall through to a same-package decoy!
    let matching_imports: Vec<&DiRawImport> = imports
        .iter()
        .filter(|imp| {
            !imp.is_wildcard
                && imp
                    .alias
                    .as_deref()
                    .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()))
                    == cname
        })
        .collect();
    if !matching_imports.is_empty() {
        if matching_imports.len() > 1 {
            return ResolvedQualifier {
                qualifier: QualifierRef::Unresolved {
                    reg_id: reg_id.clone(),
                },
                registry_value: None,
                registry_has_colon: false,
                knowledge: Knowledge::Unresolved,
                reason_code: Some(ReasonCode::AmbiguousBinding),
                reason_detail: sanitize_reason_detail("ambiguous_const_import"),
            };
        }
        let imp = matching_imports[0];
        if let Some((imp_pkg, imp_name)) = imp.path.rsplit_once('.')
            && let Some(entries) = sym
                .consts_by_pkg
                .get(&(imp_pkg.to_string(), imp_name.to_string()))
            && let Some((v, has_colon)) = pick_filtered(entries, &is_accessible_top_level)
        {
            return ResolvedQualifier {
                qualifier: QualifierRef::Known {
                    key: "Named".to_string(),
                    args: vec![v.clone()],
                },
                registry_value: Some(v),
                registry_has_colon: has_colon,
                knowledge: Knowledge::Heuristic,
                reason_code: Some(ReasonCode::UnresolvedSymbol),
                reason_detail: sanitize_reason_detail("const_val_qualifier_imported"),
            };
        }
        return ResolvedQualifier {
            qualifier: QualifierRef::Unresolved {
                reg_id: reg_id.clone(),
            },
            registry_value: None,
            registry_has_colon: false,
            knowledge: Knowledge::Unresolved,
            reason_code: Some(ReasonCode::UnresolvedSymbol),
            reason_detail: sanitize_reason_detail("unresolved_imported_const_qualifier"),
        };
    }

    // 3. Same-package top-level accessible constant within matching module ownership (when known).
    if let Some((owner_part, const_part)) = cname.rsplit_once('.') {
        let (owner_fq, _, _, _) =
            resolve_classifier(owner_part, pkg, imports, sym, caller_ss);
        let target_pkg_and_rel = owner_fq.as_deref().and_then(|fq| {
            if !pkg.is_empty() && fq.starts_with(pkg) {
                fq.strip_prefix(pkg)
                    .and_then(|r| r.strip_prefix('.'))
                    .map(|rel| (pkg.to_string(), rel.to_string()))
            } else {
                fq.rsplit_once('.')
                    .map(|(p, r)| (p.to_string(), r.to_string()))
            }
        });
        if let Some((opkg, orel)) = target_pkg_and_rel
            && let Some(entries) = sym.consts_by_pkg.get(&(opkg, const_part.to_string()))
            && let Some((v, has_colon)) = pick_filtered(entries, &|entry| {
                entry.owner_rel.as_deref() == Some(orel.as_str())
                    && (!entry.is_private || entry.file_path == ctx.file_path)
            })
        {
            return ResolvedQualifier {
                qualifier: QualifierRef::Known {
                    key: "Named".to_string(),
                    args: vec![v.clone()],
                },
                registry_value: Some(v),
                registry_has_colon: has_colon,
                knowledge: Knowledge::Heuristic,
                reason_code: Some(ReasonCode::UnresolvedSymbol),
                reason_detail: sanitize_reason_detail("const_val_qualifier_nested"),
            };
        }
    }
    if let Some(entries) = sym.consts_by_pkg.get(&(pkg.to_string(), cname.to_string()))
        && let Some((v, has_colon)) = pick_filtered(entries, &|entry| {
            is_accessible_top_level(entry)
                && match (entry.owner_mod.as_ref(), ctx.owner_mod) {
                    (Some(em), Some(cm)) => em == cm,
                    _ => true,
                }
        })
    {
        return ResolvedQualifier {
            qualifier: QualifierRef::Known {
                key: "Named".to_string(),
                args: vec![v.clone()],
            },
            registry_value: Some(v),
            registry_has_colon: has_colon,
            knowledge: Knowledge::Heuristic,
            reason_code: Some(ReasonCode::UnresolvedSymbol),
            reason_detail: sanitize_reason_detail("const_val_qualifier_syntactic"),
        };
    }
    ResolvedQualifier {
        qualifier: QualifierRef::Unresolved {
            reg_id: reg_id.clone(),
        },
        registry_value: None,
        registry_has_colon: false,
        knowledge: Knowledge::Unresolved,
        reason_code: Some(ReasonCode::UnresolvedSymbol),
        reason_detail: sanitize_reason_detail("unresolved_const_qualifier"),
    }
}

fn resolve_ann_arg_token(token: &str, imports: &[DiRawImport]) -> String {
    let t = token.trim();
    for imp in imports {
        if !imp.is_wildcard {
            let eff = imp
                .alias
                .as_deref()
                .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
            if eff == t {
                return imp.path.clone();
            }
        }
    }
    if let Some((head, tail)) = t.split_once('.') {
        for imp in imports {
            if !imp.is_wildcard {
                let eff = imp
                    .alias
                    .as_deref()
                    .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
                if eff == head {
                    return format!("{}.{tail}", imp.path);
                }
            }
        }
    }
    t.to_string()
}

/// Maps a Kotlin FQCN to its JVM binary name (`Outer$Inner`), returning `None` if nesting
/// cannot be verified from the declaration index or Kotlin stdlib mappings.
fn resolve_jvm_classifier_name(fqcn: Option<&str>, sym: &SymbolIndex<'_>) -> Option<String> {
    let fq = fqcn?;
    if fq.starts_with("kotlin.") {
        return Some(koin_jvm_classifier_name(fq));
    }
    if let Some(jvm) = sym.jvm_binary_names.get(fq) {
        return Some(jvm.clone());
    }
    // Check if the FQCN contains multiple uppercase segments (indicating an unindexed nested class).
    let upper_segments = fq
        .split('.')
        .filter(|seg| seg.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
        .count();
    if upper_segments > 1 {
        // Cannot fabricate JVM `$` nesting without indexed declaration ownership.
        return None;
    }
    Some(fq.to_string())
}

pub(super) fn build_koin_registry_key(
    classifier_fqcn: Option<&str>,
    qualifier_value: Option<&str>,
    qualifier_has_colon: bool,
    scope_registry_value: Option<&str>,
    scope_has_colon: bool,
    sym: &SymbolIndex<'_>,
) -> Option<KoinRegistryKey> {
    let classifier_name = resolve_jvm_classifier_name(classifier_fqcn, sym)?;
    let qual_val = qualifier_value?;
    let scope_val = scope_registry_value?;
    Some(KoinRegistryKey {
        classifier_name,
        qualifier_value: qual_val.to_string(),
        scope_value: scope_val.to_string(),
        delimiter_collision: qualifier_has_colon || scope_has_colon,
    })
}

/// Resolves the aggregate map key type for a Dagger/Metro `@IntoMap` binding.
/// Never fabricates `Any` when the map key annotation is unknown or unverified!
pub(super) fn resolve_map_key_type(
    map_key: Option<&DiRawMapKey>,
    cross_file_fqcn: Option<&str>,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &SymbolIndex<'_>,
    caller_ss: &str,
) -> Option<String> {
    let fq = if let Some(f) = cross_file_fqcn {
        f.to_string()
    } else {
        let mk = map_key?;
        if mk.name_or_fqcn.starts_with("dagger.multibindings.")
            || mk.name_or_fqcn.starts_with("dev.zacsweers.metro.")
        {
            mk.name_or_fqcn.clone()
        } else {
            resolve_classifier(&mk.name_or_fqcn, pkg, imports, sym, caller_ss).0?
        }
    };
    // Consult indexed `@MapKey(unwrapValue = false)` BEFORE built-in names so a custom
    // `com.example.StringKey` is never misclassified as Dagger's/Metro's `StringKey`!
    if visible_map_key_unwrap(&sym.map_key_fqcns, &fq, caller_ss) == Some(false) {
        return Some(fq);
    }
    match fq.as_str() {
        "dagger.multibindings.StringKey" | "dev.zacsweers.metro.StringKey" => {
            Some("kotlin.String".to_string())
        }
        "dagger.multibindings.IntKey" | "dev.zacsweers.metro.IntKey" => {
            Some("kotlin.Int".to_string())
        }
        "dagger.multibindings.LongKey" | "dev.zacsweers.metro.LongKey" => {
            Some("kotlin.Long".to_string())
        }
        "dagger.multibindings.ClassKey" => Some("java.lang.Class<*>".to_string()),
        "dev.zacsweers.metro.ClassKey" => Some("kotlin.reflect.KClass<*>".to_string()),
        _ => None,
    }
}

/// Checks whether `kotlin.Array<T>`'s element type `T` is nullable directly or via a
/// visible non-generic `typealias` chain (e.g., `typealias MaybeInt = Int?`).
pub(super) fn is_nullable_type_or_alias(
    raw_array_type: &str,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &SymbolIndex<'_>,
    caller_ss: &str,
) -> bool {
    let Some(elem) = raw_array_type
        .strip_prefix("kotlin.Array<")
        .and_then(|s| s.strip_suffix('>'))
    else {
        return false;
    };
    let mut cur = elem.trim().to_string();
    let mut cur_pkg = pkg.to_string();
    let mut cur_imports = imports;
    let mut visited = BTreeSet::new();
    for _ in 0..MAX_ALIAS_EXPANSIONS {
        if cur.ends_with('?') {
            return true;
        }
        let Some((key, entry)) =
            find_visible_type_alias(&cur, &cur_pkg, cur_imports, sym, caller_ss)
        else {
            return false;
        };
        let cycle_id = format!("{}.{}", key.0, key.1);
        if !visited.insert(cycle_id) || entry.is_generic {
            return false;
        }
        cur = entry.target.trim().to_string();
        cur_pkg = entry.decl_pkg.clone();
        cur_imports = entry.file_imports;
    }
    false
}

pub(super) fn specialize_primitive_array_lookup(lookup_key: &str) -> Option<&'static str> {
    let inner = lookup_key
        .strip_prefix("kotlin.Array<")
        .and_then(|s| s.strip_suffix('>'))?;
    match inner {
        "kotlin.Boolean" => Some("kotlin.BooleanArray"),
        "kotlin.Byte" => Some("kotlin.ByteArray"),
        "kotlin.Short" => Some("kotlin.ShortArray"),
        "kotlin.Int" => Some("kotlin.IntArray"),
        "kotlin.Long" => Some("kotlin.LongArray"),
        "kotlin.Float" => Some("kotlin.FloatArray"),
        "kotlin.Double" => Some("kotlin.DoubleArray"),
        "kotlin.Char" => Some("kotlin.CharArray"),
        _ => None,
    }
}

pub(super) fn is_builtin_hilt_qualifier_fqcn(fqcn: &str) -> bool {
    matches!(
        fqcn,
        "dagger.hilt.android.qualifiers.ApplicationContext"
            | "dagger.hilt.android.qualifiers.ActivityContext"
    )
}

pub(super) fn is_visible_ann(
    map: &BTreeMap<String, BTreeSet<String>>,
    fqcn: &str,
    caller_ss: &str,
) -> bool {
    map.get(fqcn)
        .is_some_and(|ssets| ssets.iter().any(|ss| is_source_set_visible(ss, caller_ss)))
}

pub(super) fn is_proven_non_di_annotation(
    sym: &SymbolIndex<'_>,
    fqcn: &str,
    caller_ss: &str,
) -> bool {
    is_visible_ann(&sym.declared_annotations, fqcn, caller_ss)
        && !sym.unsafe_annotation_fqcns.contains(fqcn)
        && !is_builtin_hilt_qualifier_fqcn(fqcn)
        && !sym.qualifier_fqcns.contains_key(fqcn)
        && !sym.scope_fqcns.contains_key(fqcn)
        && !sym.map_key_fqcns.contains_key(fqcn)
}

pub(super) fn visible_map_key_unwrap(
    map: &BTreeMap<String, Vec<(bool, String)>>,
    fqcn: &str,
    caller_ss: &str,
) -> Option<bool> {
    let entries = map.get(fqcn)?;
    if let Some((u, _)) = entries.iter().find(|(_, ss)| ss == caller_ss) {
        return Some(*u);
    }
    let visible: BTreeSet<bool> = entries
        .iter()
        .filter(|(_, ss)| is_source_set_visible(ss, caller_ss))
        .map(|(u, _)| *u)
        .collect();
    if visible.len() == 1 {
        visible.into_iter().next()
    } else {
        None
    }
}

pub(super) fn simple_type_name(raw: &str) -> String {
    let cleaned = strip_balanced_generics(raw);
    let cleaned = cleaned.strip_suffix('?').unwrap_or(&cleaned).trim();
    cleaned.rsplit('.').next().unwrap_or(cleaned).to_string()
}
