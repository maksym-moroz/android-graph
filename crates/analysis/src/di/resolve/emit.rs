//! Per-file Phase B emission of DI modules, bindings, exposures, custom calls, and requests.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;

use super::aggregation::{
    ResolvedScopeOption, resolve_koin_extension_targets, resolve_koin_module_target,
    resolve_metro_container_target,
};
use super::index::{ConstLookupCtx, FileOwnership, RepositoryIndex, owner_rel_from_symbol};
use super::lookup::{
    Lookup, build_koin_registry_key, is_builtin_hilt_qualifier_fqcn, is_nullable_type_or_alias,
    is_proven_non_di_annotation, is_visible_ann, resolve_classifier, resolve_map_key_type,
    resolve_wrapper_fqcn, specialize_primitive_array_lookup, visible_map_key_unwrap,
};
use super::{GraphAccumulator, combine_knowledge};
use crate::contracts::ResolutionOptions;
use crate::di::types::{
    make_di_diagnostic, normalize_type_arg, sanitize_reason_detail, split_type_and_args,
    strip_zero_arg_fn_type, unwrap_di_wrapper,
};
use crate::id::{DeclarationId, DiImplId, DiModuleId, DiRegistrationId, DiRequestId, ModuleId, NodeId, pct_enc};
use crate::model::di::{
    BindingFamily, BindingOwner, DaggerOriginTag, DiBindingKind, DiBindingProjection,
    DiBindingVariant, DiExposeProjection, DiFileFacts, DiModuleProjection, DiRawBindingFact,
    DiRawKoinScope, DiRawMapKey, DiRawQualifier, DiRawRequestFact, DiRequestProjection,
    KoinDeclaredOverride, KoinScope, Lifetime, OriginTag, Purpose, QualifierRef, RequestKind,
};
use crate::provenance::{
    DiagnosticLocation, DiagnosticSeverity, DiagnosticValue, Evidence, Knowledge, ReasonCode,
};
use crate::source::RepoPath;

struct BindingExposureMeta<'a> {
    map_key: Option<&'a DiRawMapKey>,
    map_key_fqcn: Option<&'a str>,
    has_unresolved_ann: bool,
    koin_scope_reg_val: Option<&'a str>,
    koin_scope_has_colon: bool,
}

#[derive(Default)]
struct FileOwners {
    modules: BTreeMap<String, (DiModuleId, Purpose)>,
    implementations: BTreeMap<String, (NodeId, BindingFamily)>,
    binding_aliases: BTreeMap<String, Vec<String>>,
    framework_targets: BTreeMap<String, (NodeId, BindingFamily)>,
    binding_type_params: BTreeMap<String, BTreeSet<String>>,
    owner_type_params: BTreeMap<String, BTreeSet<String>>,
    custom_call_requests: Vec<DiRawRequestFact>,
}

pub(super) struct FileResolver<'a, 'facts> {
    pub path: &'a RepoPath,
    pub facts: &'facts DiFileFacts,
    pub owner: &'a FileOwnership,
    pub index: &'a RepositoryIndex<'facts>,
    pub opts: &'a ResolutionOptions,
    pub base_purpose: Purpose,
    pub scope_dsl_caller_scopes: &'a BTreeMap<DiModuleId, Vec<ResolvedScopeOption>>,
    pub graph: &'a mut GraphAccumulator,
}

impl<'a, 'facts> FileResolver<'a, 'facts> {
    fn pkg(&self) -> &'facts str {
        self.facts.package_name.as_deref().unwrap_or("")
    }

    pub(super) fn emit(mut self) {
        let mut owners = FileOwners::default();

        // Emit typed Phase A diagnostics (Koin service locators, Koin custom DSL, Metro contributions).
        // Diagnostic owner keys include file path so identical symbol/reason across variants never collide.
        for (idx, d) in self.facts.diags.iter().enumerate() {
            let params = d
                .params
                .iter()
                .map(|(k, v)| (k.clone(), DiagnosticValue::String(v.clone())))
                .collect();
            self.graph.insert_diag(make_di_diagnostic(
                d.reason_code,
                d.severity,
                &d.message_key,
                &format!("{}:{}", self.path.as_str(), d.owner_symbol),
                idx,
                DiagnosticLocation::Source {
                    path: self.path.clone(),
                    span: d.span,
                },
                params,
            ));
        }

        self.emit_modules(&mut owners);

        let mut binding_ordinals: BTreeMap<String, usize> = BTreeMap::new();
        for b in &self.facts.bindings {
            self.emit_binding(b, &mut owners, &mut binding_ordinals);
        }

        self.emit_custom_calls(&mut owners, &mut binding_ordinals);

        self.emit_framework_targets(&mut owners);

        let mut req_ordinals: BTreeMap<String, usize> = BTreeMap::new();
        for req in &self.facts.requests {
            self.emit_request(req, &owners, &mut req_ordinals);
        }
        for req in &owners.custom_call_requests.clone() {
            self.emit_request(req, &owners, &mut req_ordinals);
        }
    }

    fn emit_custom_calls(
        &mut self,
        owners: &mut FileOwners,
        binding_ordinals: &mut BTreeMap<String, usize>,
    ) {
        let pkg = self.pkg();
        let sym = &self.index.symbols;
        // Start Phase B custom-call diagnostic ordinals after Phase A `facts.diags` so `DiagnosticId`s never collide.
        let mut custom_diag_idx = self.facts.diags.len();

        for (call_idx, call) in self.facts.custom_calls.iter().enumerate() {
            // 1. If no type arg, check indexed `Module`/`ScopeDSL` extensions first (zero config!).
            if call.type_args.is_empty() && call.type_arg.is_none() {
                let targets = resolve_koin_extension_targets(
                    &call.callee,
                    pkg,
                    &self.facts.imports,
                    sym,
                    &self.owner.module_id,
                    &self.owner.source_set,
                );
                if !targets.is_empty()
                    && let Some((mod_id, _)) = owners.modules.get(&call.owner_module_symbol)
                {
                    let is_ambig = targets.len() > 1;
                    let ev = Evidence {
                        path: self.path.clone(),
                        span: call.span,
                        snippet_role: "koin_extension_call".to_string(),
                    };
                    for (t_idx, target_id) in targets.into_iter().enumerate() {
                        let assessment = if is_ambig {
                            (
                                Knowledge::Heuristic,
                                Some(ReasonCode::AmbiguousBinding),
                                sanitize_reason_detail("multiple_variant_extensions"),
                            )
                        } else {
                            (Knowledge::Derived, None, None)
                        };
                        self.graph.record_edge(
                            "includes",
                            (mod_id.as_node_id(), target_id.as_node_id()),
                            &format!("ext_call:{call_idx}:{t_idx}"),
                            assessment,
                            json!({"extension": call.callee}),
                            ev.clone(),
                        );
                    }
                    continue;
                }
            }

            // 2. Check declarative `[di.koin]` `*_type_arg_helpers` (Tier-A self-verifying!).
            let helper_match = if self
                .opts
                .di_koin
                .single_type_arg_helpers
                .contains(&call.callee)
            {
                Some((DiBindingKind::KoinSingle, Lifetime::Singleton))
            } else if self
                .opts
                .di_koin
                .factory_type_arg_helpers
                .contains(&call.callee)
            {
                Some((DiBindingKind::KoinFactory, Lifetime::Transient))
            } else if self
                .opts
                .di_koin
                .scoped_type_arg_helpers
                .contains(&call.callee)
            {
                Some((DiBindingKind::KoinScoped, Lifetime::Scoped))
            } else {
                None
            };
            let single_type_arg = if call.type_args.len() == 1 {
                Some(call.type_args[0].as_str())
            } else if call.type_args.is_empty() {
                call.type_arg.as_deref()
            } else {
                None
            };
            if let Some((binding_kind, lifetime)) = helper_match
                && let Some(raw_ty) = single_type_arg
                && !raw_ty.trim().is_empty()
            {
                let mut sig_parts = vec![format!("{}<{}>", call.callee, raw_ty.trim())];
                if let Some(ref sc) = call.koin_scope {
                    sig_parts.push(format!("sc={}", sc.fingerprint_part()));
                }
                if let Some(ref q) = call.qualifier {
                    sig_parts.push(format!("q={}", q.fingerprint_part()));
                }
                if !call.secondary_types.is_empty() {
                    sig_parts.push(format!("sec={}", call.secondary_types.join(",")));
                }
                let decl_sig = sig_parts.join("|");
                let mut exposures = vec![crate::model::di::DiRawExposureFact {
                    declared_type: raw_ty.trim().to_string(),
                    qualifier: call.qualifier.clone(),
                    is_primary: true,
                    span: call.span,
                }];
                for sec in &call.secondary_types {
                    exposures.push(crate::model::di::DiRawExposureFact {
                        declared_type: sec.clone(),
                        qualifier: call.qualifier.clone(),
                        is_primary: false,
                        span: call.span,
                    });
                }
                let binding = DiRawBindingFact {
                    family: BindingFamily::Koin,
                    origin_tag: OriginTag::Koin,
                    owner_symbol: Some(call.owner_module_symbol.clone()),
                    decl_signature: decl_sig,
                    binding_kind,
                    lifetime: Some(lifetime),
                    scope_label: Some(call.callee.clone()),
                    koin_scope: call.koin_scope.clone(),
                    multibinding_kind: None,
                    source_order: Some(call.source_order),
                    declared_override_raw: call.declared_override_raw,
                    exposures,
                    alias_target: None,
                    alias_qualifier: None,
                    contributes_to: Vec::new(),
                    replaces: Vec::new(),
                    type_params: Vec::new(),
                    has_syntax_error: false,
                    is_primary_heuristic: false,
                    is_deferred_callable: false,
                    is_forwarding_factory: false,
                    is_property_projection: false,
                    is_conditional: false,
                    conditional_candidates: Vec::new(),
                    impl_expr_kind: None,
                    map_key: None,
                    unresolved_annotations: Vec::new(),
                    has_non_null_vararg: false,
                    span: call.span,
                };
                let emitted_keys = self.emit_binding(&binding, owners, binding_ordinals);
                for ek in emitted_keys {
                    for req in &call.requests {
                        let mut remapped = req.clone();
                        remapped.owner_symbol = ek.clone();
                        owners.custom_call_requests.push(remapped);
                    }
                }
                continue;
            }

            // 3. Otherwise fail loud as `koin_custom_dsl` (preserving exact prior behavior).
            let scope_fp = call
                .koin_scope
                .as_ref()
                .map_or_else(|| "root".to_string(), DiRawKoinScope::fingerprint_part);
            let fp = format!(
                "koin_dsl:{}:{}:{}",
                pct_enc(&call.callee),
                pct_enc(call.type_arg.as_deref().unwrap_or("*")),
                pct_enc(&scope_fp)
            );
            let owner_key = format!("{}#{fp}#{call_idx}", call.owner_module_symbol);
            let mut params = BTreeMap::new();
            params.insert("dsl".to_string(), DiagnosticValue::String(call.callee.clone()));
            self.graph.insert_diag(make_di_diagnostic(
                ReasonCode::UnsupportedDsl,
                DiagnosticSeverity::Info,
                "koin_custom_dsl",
                &format!("{}:{owner_key}", self.path.as_str()),
                custom_diag_idx,
                DiagnosticLocation::Source {
                    path: self.path.clone(),
                    span: call.span,
                },
                params,
            ));
            custom_diag_idx += 1;
        }
    }

    fn emit_modules(&mut self, owners: &mut FileOwners) {
        let pkg = self.pkg();
        let sym = &self.index.symbols;
        for (m_idx, m) in self.facts.modules.iter().enumerate() {
            let Some(mod_id) = self
                .index
                .module_ids
                .get(&(self.path.as_str().to_string(), m_idx))
                .cloned()
            else {
                continue;
            };

            let purpose = if m.is_test_install_in {
                Purpose::TestReplacement
            } else {
                self.base_purpose
            };
            owners.modules.insert(m.symbol.clone(), (mod_id.clone(), purpose));
            if !m.type_params.is_empty() {
                owners
                    .owner_type_params
                    .insert(m.symbol.clone(), m.type_params.iter().cloned().collect());
            }

            let implements_expect_id = if m.is_actual && m.family == BindingFamily::Koin {
                sym.expect_modules.get(&m.symbol).cloned()
            } else {
                None
            };

            let (mod_knowledge, mod_reason, mod_detail) = if m.has_syntax_error {
                (
                    Knowledge::Heuristic,
                    Some(ReasonCode::MalformedInput),
                    sanitize_reason_detail("syntax_error_in_module"),
                )
            } else {
                (Knowledge::Declared, None, None)
            };

            let ev = Evidence {
                path: self.path.clone(),
                span: m.span,
                snippet_role: "module_decl".to_string(),
            };
            let sem = json!({
                "binding_family": m.family.as_str(),
                "kind": m.kind.as_str(),
                "symbol": m.symbol,
                "source_set": self.owner.source_set,
                "purpose": purpose.as_str(),
                "installed_in": m.installed_in,
                "replaces": m.replaces,
                "scopes": m.scopes,
                "excludes": m.excludes,
                "is_actual": m.is_actual,
            });
            self.graph.record_node(
                mod_id.as_node_id(),
                "di_module",
                &m.symbol,
                mod_knowledge,
                mod_reason,
                mod_detail,
                sem,
                ev.clone(),
            );

            self.graph.di_modules.insert(
                mod_id.as_str().to_string(),
                DiModuleProjection {
                    node_id: mod_id.clone(),
                    binding_family: m.family,
                    kind: m.kind,
                    build_id: self.owner.build_id.clone(),
                    gradle_project_id: self.owner.module_id.clone(),
                    source_set: self.owner.source_set.clone(),
                    purpose,
                    installed_in: m.installed_in.clone(),
                    replaces: m.replaces.clone(),
                    scopes: m.scopes.clone(),
                    excludes: m.excludes.clone(),
                    implements_expect_id: implements_expect_id.clone(),
                },
            );

            if let Some(exp_id) = implements_expect_id {
                self.graph.record_edge(
                    "implements_expect",
                    (mod_id.as_node_id(), exp_id.as_node_id()),
                    "",
                    (Knowledge::Derived, None, None),
                    json!({"source_set": self.owner.source_set}),
                    ev.clone(),
                );
            }

            for (inc_idx, inc_ref) in m.includes.iter().enumerate() {
                match m.family {
                    BindingFamily::Koin => {
                        if let Some((target_id, know, rsn)) = resolve_koin_module_target(
                            inc_ref,
                            pkg,
                            &self.facts.imports,
                            sym,
                            &self.owner.module_id,
                            &self.owner.source_set,
                        ) {
                            self.graph.record_edge(
                                "includes",
                                (mod_id.as_node_id(), target_id.as_node_id()),
                                &inc_idx.to_string(),
                                (know, rsn, rsn.and_then(|_| sanitize_reason_detail(inc_ref))),
                                json!({"ref": inc_ref}),
                                ev.clone(),
                            );
                        } else {
                            self.graph.insert_diag(make_di_diagnostic(
                                ReasonCode::UnresolvedSymbol,
                                DiagnosticSeverity::Warning,
                                "koin_unresolved_include",
                                &format!("{}:{}:include", self.path.as_str(), m.symbol),
                                inc_idx,
                                DiagnosticLocation::Source {
                                    path: self.path.clone(),
                                    span: m.span,
                                },
                                BTreeMap::from([(
                                    "target".to_string(),
                                    DiagnosticValue::String(inc_ref.clone()),
                                )]),
                            ));
                        }
                    }
                    BindingFamily::Metro => {
                        if let Some((target_id, know, rsn)) = resolve_metro_container_target(
                            inc_ref,
                            pkg,
                            &self.facts.imports,
                            sym,
                            &self.owner.module_id,
                            &self.owner.source_set,
                        ) {
                            self.graph.record_edge(
                                "includes",
                                (mod_id.as_node_id(), target_id.as_node_id()),
                                &inc_idx.to_string(),
                                (know, rsn, rsn.and_then(|_| sanitize_reason_detail(inc_ref))),
                                json!({"ref": inc_ref}),
                                ev.clone(),
                            );
                        } else {
                            self.graph.insert_diag(make_di_diagnostic(
                                ReasonCode::UnresolvedSymbol,
                                DiagnosticSeverity::Warning,
                                "metro_unresolved_include",
                                &format!("{}:{}:include", self.path.as_str(), m.symbol),
                                inc_idx,
                                DiagnosticLocation::Source {
                                    path: self.path.clone(),
                                    span: m.span,
                                },
                                BTreeMap::from([(
                                    "target".to_string(),
                                    DiagnosticValue::String(inc_ref.clone()),
                                )]),
                            ));
                        }
                    }
                    BindingFamily::Dagger => {}
                }
            }
        }
    }

    fn emit_binding(
        &mut self,
        b: &DiRawBindingFact,
        owners: &mut FileOwners,
        binding_ordinals: &mut BTreeMap<String, usize>,
    ) -> Vec<String> {
        let owner_sym = b.owner_symbol.as_deref().unwrap_or("");
        let orig_req_owner_key = format!("{owner_sym}#{}", b.decl_signature);
        if b.family == BindingFamily::Koin
            && matches!(b.koin_scope, Some(DiRawKoinScope::Inherited))
        {
            let resolved_scopes = owners
                .modules
                .get(owner_sym)
                .and_then(|(mod_id, _)| self.scope_dsl_caller_scopes.get(mod_id));
            if let Some(scopes) = resolved_scopes
                && !scopes.is_empty()
            {
                let mut emitted = Vec::with_capacity(scopes.len());
                for opt in scopes.clone() {
                    let eff_sig = format!("{}@scope={}", b.decl_signature, opt.key);
                    let eff_key = format!("{owner_sym}#{eff_sig}");
                    self.emit_binding_inner(
                        b,
                        &eff_sig,
                        Some((opt.scope, opt.reg_val, opt.has_colon)),
                        owners,
                        binding_ordinals,
                    );
                    emitted.push(eff_key);
                }
                owners
                    .binding_aliases
                    .insert(orig_req_owner_key, emitted.clone());
                return emitted;
            }
            // Uncalled `ScopeDSL` extension or unknown caller scope -> KoinScope::Unknown (never Root).
            self.emit_binding_inner(
                b,
                &b.decl_signature,
                Some((KoinScope::Unknown, None, false)),
                owners,
                binding_ordinals,
            );
            return vec![orig_req_owner_key];
        }
        self.emit_binding_inner(b, &b.decl_signature, None, owners, binding_ordinals);
        vec![orig_req_owner_key]
    }

    fn emit_binding_inner(
        &mut self,
        b: &DiRawBindingFact,
        eff_decl_signature: &str,
        scope_override: Option<(KoinScope, Option<String>, bool)>,
        owners: &mut FileOwners,
        binding_ordinals: &mut BTreeMap<String, usize>,
    ) {
        let pkg = self.pkg();
        let sym = &self.index.symbols;
        let owner_sym = b.owner_symbol.as_deref().unwrap_or("");
        let req_owner_key = format!("{owner_sym}#{eff_decl_signature}");

        let (binding_owner, purpose) =
            if let Some((mod_id, mod_purpose)) = owners.modules.get(owner_sym) {
                (BindingOwner::Module { id: mod_id.clone() }, *mod_purpose)
            } else {
                let proj_mod = self
                    .owner
                    .module_id
                    .clone()
                    .unwrap_or_else(|| ModuleId::new(&self.owner.build_id, ":root"));
                let decl_id = DeclarationId::new(&proj_mod, self.path.as_str(), owner_sym, 0);
                self.graph.record_node(
                    decl_id.as_node_id(),
                    "di_class_owner",
                    owner_sym,
                    Knowledge::Declared,
                    None,
                    None,
                    json!({"symbol": owner_sym, "source_set": self.owner.source_set}),
                    Evidence {
                        path: self.path.clone(),
                        span: b.span,
                        snippet_role: "owner_class".to_string(),
                    },
                );
                (BindingOwner::Class { id: decl_id }, self.base_purpose)
            };

        let owner_node_id = binding_owner.node_id();
        let ord = *binding_ordinals
            .entry(format!("{}|{}", owner_node_id.as_str(), eff_decl_signature))
            .and_modify(|v| *v += 1)
            .or_insert(0);
        let reg_id = DiRegistrationId::new(owner_node_id.as_str(), eff_decl_signature, ord);

        let binding_type_params: BTreeSet<String> = b.type_params.iter().cloned().collect();
        if !binding_type_params.is_empty() {
            owners
                .binding_type_params
                .insert(req_owner_key.clone(), binding_type_params.clone());
        }
        let lookup = Lookup {
            pkg,
            imports: &self.facts.imports,
            symbols: sym,
            source_set: &self.owner.source_set,
            type_params: &binding_type_params,
        };

        let ev = Evidence {
            path: self.path.clone(),
            span: b.span,
            snippet_role: "binding_decl".to_string(),
        };

        let binding_const_ctx = ConstLookupCtx {
            file_path: self.path.as_str(),
            owner_rel: owner_rel_from_symbol(b.owner_symbol.as_deref(), pkg),
            owner_mod: self.owner.module_id.as_ref(),
        };
        let (koin_scope, koin_scope_reg_val, koin_scope_has_colon) =
            if let Some((ks, sv, shc)) = scope_override {
                (Some(ks), sv, shc)
            } else if b.family == BindingFamily::Koin {
                let (ks, sv, shc) =
                    lookup.koin_scope(b.koin_scope.as_ref(), &reg_id, &binding_const_ctx);
                (Some(ks), sv, shc)
            } else {
                (None, None, false)
            };

        let variant = match b.family {
            BindingFamily::Dagger => DiBindingVariant::Dagger {
                origin_tag: match b.origin_tag {
                    OriginTag::Hilt => DaggerOriginTag::Hilt,
                    OriginTag::Dagger => DaggerOriginTag::Dagger,
                    OriginTag::Jsr330 | OriginTag::Koin | OriginTag::Metro => {
                        DaggerOriginTag::Jsr330
                    }
                },
            },
            BindingFamily::Koin => DiBindingVariant::Koin {
                koin_scope: koin_scope.unwrap_or(KoinScope::Root),
                source_order: b.source_order,
                declared_override: match b.declared_override_raw {
                    Some(true) => KoinDeclaredOverride::ExplicitTrue,
                    Some(false) => KoinDeclaredOverride::ExplicitFalse,
                    None => KoinDeclaredOverride::Omitted,
                },
            },
            BindingFamily::Metro => DiBindingVariant::Metro,
        };

        let mut resolved_lifetime = b.lifetime;
        let mut resolved_scope_label = b.scope_label.clone();
        let mut map_key_info = b
            .map_key
            .as_ref()
            .map(|mk| format!("{}({})", mk.name_or_fqcn, mk.args.join(",")));
        let mut map_key_fqcn_opt: Option<String> = None;
        let mut has_unresolved_ann = false;
        for ann in &b.unresolved_annotations {
            let (fq_opt, _, _, _) =
                resolve_classifier(&ann.name, pkg, &self.facts.imports, sym, &self.owner.source_set);
            let is_qual = fq_opt.as_ref().is_some_and(|fq| {
                is_builtin_hilt_qualifier_fqcn(fq)
                    || is_visible_ann(&sym.qualifier_fqcns, fq, &self.owner.source_set)
            });
            let is_scope = fq_opt
                .as_ref()
                .is_some_and(|fq| is_visible_ann(&sym.scope_fqcns, fq, &self.owner.source_set));
            let is_map_key = fq_opt.as_ref().is_some_and(|fq| {
                visible_map_key_unwrap(&sym.map_key_fqcns, fq, &self.owner.source_set).is_some()
            });
            if is_scope && resolved_lifetime == Some(Lifetime::Transient) {
                resolved_lifetime = Some(Lifetime::Scoped);
                resolved_scope_label = Some(
                    ann.name
                        .rsplit('.')
                        .next()
                        .unwrap_or(ann.name.as_str())
                        .to_string(),
                );
            } else if is_map_key && let Some(ref fq) = fq_opt {
                map_key_fqcn_opt = Some(fq.clone());
                map_key_info = Some(format!("{fq}({})", ann.args.join(",")));
            } else if !is_qual
                && !is_scope
                && !is_map_key
                && !fq_opt
                    .as_ref()
                    .is_some_and(|fq| is_proven_non_di_annotation(sym, fq, &self.owner.source_set))
            {
                has_unresolved_ann = true;
            }
        }

        let (reg_knowledge, reg_reason, reg_detail) = if b.has_syntax_error {
            (
                Knowledge::Heuristic,
                Some(ReasonCode::MalformedInput),
                sanitize_reason_detail("syntax_error_in_binding"),
            )
        } else if has_unresolved_ann {
            (
                Knowledge::Unresolved,
                Some(ReasonCode::UnresolvedSymbol),
                sanitize_reason_detail("unindexed_annotation_on_binding"),
            )
        } else {
            (Knowledge::Declared, None, None)
        };

        let mut reg_sem = json!({
            "binding_family": b.family.as_str(),
            "origin_tag": b.origin_tag.as_str(),
            "binding_kind": b.binding_kind.as_str(),
            "lifetime": resolved_lifetime.map(|l| l.as_str()),
            "scope_label": resolved_scope_label,
            "multibinding_kind": b.multibinding_kind,
            "map_key": map_key_info,
            "source_set": self.owner.source_set,
            "purpose": purpose.as_str(),
            "deferred_callable": b.is_deferred_callable,
            "forwarding_factory": b.is_forwarding_factory,
            "property_projection": b.is_property_projection,
            "conditional_candidates": b.conditional_candidates,
        });
        if !b.contributes_to.is_empty()
            && let Some(obj) = reg_sem.as_object_mut()
        {
            obj.insert("contributes_to".to_string(), json!(b.contributes_to));
        }
        if !b.replaces.is_empty()
            && let Some(obj) = reg_sem.as_object_mut()
        {
            obj.insert("replaces".to_string(), json!(b.replaces));
        }
        self.graph.record_node(
            reg_id.as_node_id(),
            "di_registration",
            eff_decl_signature,
            reg_knowledge,
            reg_reason,
            reg_detail,
            reg_sem,
            ev.clone(),
        );

        self.graph.di_bindings.insert(
            reg_id.as_str().to_string(),
            DiBindingProjection {
                node_id: reg_id.clone(),
                variant,
                owner: binding_owner,
                gradle_project_id: self.owner.module_id.clone(),
                build_id: self.owner.build_id.clone(),
                source_set: self.owner.source_set.clone(),
                purpose,
                binding_kind: b.binding_kind,
                lifetime: resolved_lifetime,
                scope_label: resolved_scope_label,
                multibinding_kind: b.multibinding_kind.clone(),
            },
        );

        self.graph.record_edge(
            "owns_reg",
            (owner_node_id, reg_id.as_node_id()),
            "",
            (Knowledge::Declared, None, None),
            json!({}),
            ev.clone(),
        );

        // Implementation node: NONE for `@Binds` (`binding_kind == DiBindingKind::Alias`).
        if b.binding_kind != DiBindingKind::Alias {
            let impl_id = DiImplId::new(&reg_id);
            let impl_expr_kind = b.impl_expr_kind.as_deref().unwrap_or(match b.binding_kind {
                DiBindingKind::Constructor => "constructor",
                DiBindingKind::Provider => "provider_method",
                DiBindingKind::MultibindDeclaration => "multibind_declaration",
                DiBindingKind::OptionalBinding => "optional_binding",
                DiBindingKind::InstanceBinding => "instance_binding",
                DiBindingKind::ContributesBinding => "object_instance",
                _ if b.is_deferred_callable => "callable_ref",
                _ => "koin_lambda",
            });

            let (impl_know, impl_rsn, impl_detail) = if b.is_deferred_callable {
                (
                    Knowledge::Heuristic,
                    Some(ReasonCode::UnsupportedExpression),
                    sanitize_reason_detail("cross_file_callable_deferred"),
                )
            } else if b.is_conditional {
                (
                    Knowledge::Heuristic,
                    Some(ReasonCode::ConditionalBranch),
                    sanitize_reason_detail("conditional_return_candidates"),
                )
            } else {
                (Knowledge::Declared, None, None)
            };

            self.graph.record_node(
                impl_id.as_node_id(),
                "di_impl",
                impl_expr_kind,
                impl_know,
                impl_rsn,
                impl_detail,
                json!({
                    "kind": impl_expr_kind,
                    "is_forwarding_factory": b.is_forwarding_factory,
                    "is_property_projection": b.is_property_projection,
                    "return_candidates": b.conditional_candidates,
                    "deferred_callable": b.is_deferred_callable,
                }),
                ev.clone(),
            );
            self.graph.record_edge(
                "implements",
                (reg_id.as_node_id(), impl_id.as_node_id()),
                "",
                (impl_know, impl_rsn, None),
                json!({}),
                ev.clone(),
            );
            owners
                .implementations
                .insert(req_owner_key, (impl_id.as_node_id(), b.family));
        }

        self.emit_binding_exposures(
            b,
            &reg_id,
            &lookup,
            &binding_const_ctx,
            &BindingExposureMeta {
                map_key: b.map_key.as_ref(),
                map_key_fqcn: map_key_fqcn_opt.as_deref(),
                has_unresolved_ann,
                koin_scope_reg_val: koin_scope_reg_val.as_deref(),
                koin_scope_has_colon,
            },
        );

        if b.binding_kind == DiBindingKind::Alias
            && let Some(ref alias_target) = b.alias_target
        {
            let res_alias_t = lookup.resolve_type(alias_target, b.family);
            let res_alias_q = lookup.qualifier(
                b.alias_qualifier.as_ref(),
                &reg_id,
                &binding_const_ctx,
            );
            let qk = res_alias_q.qualifier.qualifier_key();
            let alias_assessment = combine_knowledge(
                (
                    res_alias_t.knowledge,
                    res_alias_t.reason_code,
                    res_alias_t.reason_detail.clone(),
                ),
                (
                    res_alias_q.knowledge,
                    res_alias_q.reason_code,
                    res_alias_q.reason_detail,
                ),
            );
            let target_svc_id = self.graph.record_service(
                b.family,
                alias_target,
                &res_alias_t,
                &qk,
                alias_assessment.clone(),
                ev.clone(),
            );
            self.graph.record_edge(
                "aliases",
                (reg_id.as_node_id(), target_svc_id.as_node_id()),
                "",
                alias_assessment,
                json!({"alias_target": alias_target}),
                ev,
            );
        }
    }

    fn emit_binding_exposures(
        &mut self,
        b: &DiRawBindingFact,
        reg_id: &DiRegistrationId,
        lookup: &Lookup<'_, 'facts>,
        binding_const_ctx: &ConstLookupCtx<'_>,
        exp_meta: &BindingExposureMeta<'_>,
    ) {
        let pkg = self.pkg();
        let sym = &self.index.symbols;
        let is_common_main = self.owner.source_set == "commonMain";

        for (exp_idx, exp) in b.exposures.iter().enumerate() {
            let mut map_key_unresolved = false;
            let raw_type = if b.family.is_annotation_driven() {
                match b.multibinding_kind.as_deref() {
                    Some("into_set") => format!("kotlin.collections.Set<{}>", exp.declared_type),
                    Some("elements_into_set") => exp.declared_type.clone(),
                    Some("into_map") => {
                        if let Some(kt) = resolve_map_key_type(
                            exp_meta.map_key,
                            exp_meta.map_key_fqcn,
                            pkg,
                            &self.facts.imports,
                            sym,
                            &self.owner.source_set,
                        ) {
                            format!("kotlin.collections.Map<{kt}, {}>", exp.declared_type)
                        } else {
                            map_key_unresolved = true;
                            format!("kotlin.collections.Map<<unresolved>, {}>", exp.declared_type)
                        }
                    }
                    _ => exp.declared_type.clone(),
                }
            } else {
                exp.declared_type.clone()
            };

            let mut res_t = lookup.resolve_type(&raw_type, b.family);
            // Apply the same Phase B primitive vararg specialization to `@BindsInstance`
            // exposures as dependency requests (never specializing nullable elements!).
            if b.family.is_annotation_driven()
                && b.binding_kind == DiBindingKind::InstanceBinding
                && b.has_non_null_vararg
                && !is_nullable_type_or_alias(
                    &raw_type,
                    pkg,
                    &self.facts.imports,
                    sym,
                    &self.owner.source_set,
                )
                && let Some(prim_arr) = specialize_primitive_array_lookup(&res_t.lookup_key)
            {
                res_t.lookup_key = prim_arr.to_string();
                res_t.classifier_fqcn = Some(prim_arr.to_string());
            }
            if map_key_unresolved {
                res_t.knowledge = Knowledge::Unresolved;
                res_t.reason_code = Some(ReasonCode::UnsupportedExpression);
                res_t.reason_detail = sanitize_reason_detail("map_key_unresolved");
            }
            if exp.is_primary && b.is_primary_heuristic && res_t.knowledge != Knowledge::Unresolved
            {
                res_t.knowledge = Knowledge::Heuristic;
                if res_t.reason_code.is_none() {
                    res_t.reason_code = Some(if b.is_deferred_callable {
                        ReasonCode::UnsupportedExpression
                    } else {
                        ReasonCode::AmbiguousBinding
                    });
                    res_t.reason_detail = sanitize_reason_detail(if b.is_deferred_callable {
                        "callable_ref_primary_heuristic"
                    } else {
                        "inferred_primary_type"
                    });
                }
            }

            let res_q = lookup.qualifier(exp.qualifier.as_ref(), reg_id, binding_const_ctx);
            let qual_key = res_q.qualifier.qualifier_key();

            let exp_ev = Evidence {
                path: self.path.clone(),
                span: exp.span,
                snippet_role: if exp.is_primary {
                    "primary_exposure".to_string()
                } else {
                    "secondary_exposure".to_string()
                },
            };

            let exp_assessment = if exp_meta.has_unresolved_ann {
                (
                    Knowledge::Unresolved,
                    Some(ReasonCode::UnresolvedSymbol),
                    sanitize_reason_detail("unindexed_annotation_may_be_qualifier"),
                )
            } else {
                combine_knowledge(
                    (res_t.knowledge, res_t.reason_code, res_t.reason_detail.clone()),
                    (res_q.knowledge, res_q.reason_code, res_q.reason_detail.clone()),
                )
            };

            let service_id = self.graph.record_service(
                b.family,
                &raw_type,
                &res_t,
                &qual_key,
                exp_assessment.clone(),
                exp_ev.clone(),
            );

            // Derive Koin 4.x `KoinRegistryKey` (strictly `None` on KMP `commonMain`).
            let registry_key = if b.family == BindingFamily::Koin && !is_common_main {
                build_koin_registry_key(
                    res_t.classifier_fqcn.as_deref(),
                    res_q.registry_value.as_deref(),
                    res_q.registry_has_colon,
                    exp_meta.koin_scope_reg_val,
                    exp_meta.koin_scope_has_colon,
                    sym,
                )
            } else {
                None
            };

            if let Some(ref rk) = registry_key
                && rk.has_delimiter_collision()
            {
                self.graph.insert_diag(make_di_diagnostic(
                    ReasonCode::AmbiguousBinding,
                    DiagnosticSeverity::Warning,
                    "koin_registry_delimiter_collision",
                    &format!("{}:{}", self.path.as_str(), reg_id.as_str()),
                    exp_idx,
                    DiagnosticLocation::Source {
                        path: self.path.clone(),
                        span: exp.span,
                    },
                    BTreeMap::new(),
                ));
            }

            let exp_disc = if exp.is_primary {
                "primary".to_string()
            } else {
                format!("sec_{exp_idx}")
            };
            let expose_edge_id = self.graph.record_edge(
                "exposes",
                (service_id.as_node_id(), reg_id.as_node_id()),
                &exp_disc,
                exp_assessment,
                json!({
                    "is_primary": exp.is_primary,
                    "declared_type": raw_type,
                    "type_lookup_key": res_t.lookup_key,
                    "qualifier_key": qual_key,
                }),
                exp_ev,
            );
            self.graph.di_exposes.insert(
                expose_edge_id.as_str().to_string(),
                DiExposeProjection {
                    edge_id: expose_edge_id,
                    service_id,
                    reg_id: reg_id.clone(),
                    is_primary: exp.is_primary,
                    type_lookup_key: res_t.lookup_key,
                    qualifier_key: qual_key,
                    registry_key,
                    declared_type: raw_type,
                    declared_qualifier: res_q.qualifier,
                },
            );
        }
    }

    fn emit_framework_targets(&mut self, owners: &mut FileOwners) {
        for target in &self.facts.non_reg_targets {
            let proj_mod = self
                .owner
                .module_id
                .clone()
                .unwrap_or_else(|| ModuleId::new(&self.owner.build_id, ":root"));
            let decl_id = DeclarationId::new(&proj_mod, self.path.as_str(), &target.symbol, 0);
            self.graph.record_node(
                decl_id.as_node_id(),
                "di_framework_target",
                &target.symbol,
                Knowledge::Declared,
                None,
                None,
                json!({
                    "symbol": target.symbol,
                    "target_kind": target.target_kind.as_str(),
                    "source_set": self.owner.source_set,
                }),
                Evidence {
                    path: self.path.clone(),
                    span: target.span,
                    snippet_role: "framework_target".to_string(),
                },
            );
            owners
                .framework_targets
                .insert(target.symbol.clone(), (decl_id.as_node_id(), target.family));
            if !target.type_params.is_empty() {
                owners.owner_type_params.insert(
                    target.symbol.clone(),
                    target.type_params.iter().cloned().collect(),
                );
            }
        }
    }

    fn emit_request(
        &mut self,
        req: &DiRawRequestFact,
        owners: &FileOwners,
        req_ordinals: &mut BTreeMap<String, usize>,
    ) {
        if let Some(aliases) = owners.binding_aliases.get(&req.owner_symbol) {
            for alias_key in aliases {
                let mut cloned = req.clone();
                cloned.owner_symbol = alias_key.clone();
                self.emit_request_inner(&cloned, owners, req_ordinals);
            }
            return;
        }
        self.emit_request_inner(req, owners, req_ordinals);
    }

    fn emit_request_inner(
        &mut self,
        req: &DiRawRequestFact,
        owners: &FileOwners,
        req_ordinals: &mut BTreeMap<String, usize>,
    ) {
        let pkg = self.pkg();
        let sym = &self.index.symbols;
        let (owner_node_id, req_family) =
            if let Some((impl_id, fam)) = owners.implementations.get(&req.owner_symbol) {
                (impl_id.clone(), *fam)
            } else if let Some((mod_id, _)) = owners.modules.get(&req.owner_symbol)
                && let Some(mod_proj) = self.graph.di_modules.get(mod_id.as_str())
            {
                (mod_id.as_node_id(), mod_proj.binding_family)
            } else if let Some((ft_id, ft_fam)) = owners.framework_targets.get(&req.owner_symbol) {
                (ft_id.clone(), *ft_fam)
            } else {
                let proj_mod = self
                    .owner
                    .module_id
                    .clone()
                    .unwrap_or_else(|| ModuleId::new(&self.owner.build_id, ":root"));
                let decl_id =
                    DeclarationId::new(&proj_mod, self.path.as_str(), &req.owner_symbol, 0);
                self.graph.record_node(
                    decl_id.as_node_id(),
                    "di_framework_target",
                    &req.owner_symbol,
                    Knowledge::Declared,
                    None,
                    None,
                    json!({"symbol": req.owner_symbol, "target_kind": req.owner_kind.as_str()}),
                    Evidence {
                        path: self.path.clone(),
                        span: req.span,
                        snippet_role: "request_owner".to_string(),
                    },
                );
                (decl_id.as_node_id(), req.family)
            };

        let empty_params = BTreeSet::new();
        let type_params = owners
            .binding_type_params
            .get(&req.owner_symbol)
            .or_else(|| owners.owner_type_params.get(&req.owner_symbol))
            .unwrap_or(&empty_params);
        let lookup = Lookup {
            pkg,
            imports: &self.facts.imports,
            symbols: sym,
            source_set: &self.owner.source_set,
            type_params,
        };

        let is_metro_req = req_family == BindingFamily::Metro;
        let (mut eff_req_kind, mut eff_lookup_raw, eff_optional_lookup) =
            if req_family.is_annotation_driven() {
                if req.request_kind == RequestKind::Direct {
                    unwrap_di_wrapper(&req.requested_type, is_metro_req, is_metro_req, |short| {
                        resolve_wrapper_fqcn(short, &self.facts.imports, is_metro_req)
                    })
                } else {
                    (
                        req.request_kind,
                        req.requested_type.clone(),
                        req.is_optional_lookup,
                    )
                }
            } else {
                (
                    req.request_kind,
                    req.requested_type.clone(),
                    req.is_optional_lookup,
                )
            };
        // Preserve the top-level unwrapped request type (so `Lazy<Call.Factory>` reports
        // `Call.Factory` while `Map<String, Provider<Handler>>` stays verbatim).
        let display_requested_type = eff_lookup_raw.clone();

        // Normalize `Map<K, Provider<V>>` (and Metro `Map<K, () -> V>`) ONLY after verifying the
        // map classifier FQCN is genuinely `kotlin.collections.Map` or `java.util.Map`.
        let mut unsupported_aggregate_reason: Option<(ReasonCode, String)> = None;
        if req_family.is_annotation_driven() {
            let (base, args) = split_type_and_args(&eff_lookup_raw);
            let (base_fq, _, _, _) =
                resolve_classifier(base, pkg, &self.facts.imports, sym, &self.owner.source_set);
            let is_std_map = matches!(
                base_fq.as_deref(),
                Some("kotlin.collections.Map" | "java.util.Map")
            );
            if is_std_map && args.len() == 2 {
                let norm_val = normalize_type_arg(args[1]);
                if is_metro_req && let Some(fn_ret) = strip_zero_arg_fn_type(norm_val) {
                    eff_req_kind = RequestKind::Provider;
                    eff_lookup_raw = format!(
                        "kotlin.collections.Map<{}, {}>",
                        args[0].trim(),
                        normalize_type_arg(fn_ret)
                    );
                } else {
                    let (vb, vargs) = split_type_and_args(norm_val);
                    if vargs.len() == 1 {
                        if let Some(wfq) =
                            resolve_wrapper_fqcn(vb, &self.facts.imports, is_metro_req)
                        {
                            if matches!(
                                wfq.as_str(),
                                "javax.inject.Provider"
                                    | "jakarta.inject.Provider"
                                    | "dev.zacsweers.metro.Provider"
                            ) {
                                eff_req_kind = RequestKind::Provider;
                                eff_lookup_raw = format!(
                                    "kotlin.collections.Map<{}, {}>",
                                    args[0].trim(),
                                    normalize_type_arg(vargs[0])
                                );
                            } else {
                                unsupported_aggregate_reason = Some((
                                    ReasonCode::UnsupportedExpression,
                                    "unsupported_map_value_wrapper".to_string(),
                                ));
                            }
                        } else if vb == "Provider" || vb == "Lazy" {
                            unsupported_aggregate_reason = Some((
                                ReasonCode::UnsupportedExpression,
                                "unverified_map_value_wrapper".to_string(),
                            ));
                        }
                    }
                }
            }
        }

        let mut res_t = lookup.resolve_type(&eff_lookup_raw, req_family);
        // Specialize `vararg counts: Count` where non-null `typealias Count = Int` -> `kotlin.IntArray`.
        // NEVER specialize nullable `Int?` or `typealias MaybeInt = Int?`!
        if req_family.is_annotation_driven()
            && req.is_non_null_vararg
            && !is_nullable_type_or_alias(
                &eff_lookup_raw,
                pkg,
                &self.facts.imports,
                sym,
                &self.owner.source_set,
            )
            && let Some(prim_arr) = specialize_primitive_array_lookup(&res_t.lookup_key)
        {
            res_t.lookup_key = prim_arr.to_string();
            res_t.classifier_fqcn = Some(prim_arr.to_string());
        }
        if let Some((rc, detail)) = unsupported_aggregate_reason {
            res_t.knowledge = Knowledge::Unresolved;
            res_t.reason_code = Some(rc);
            res_t.reason_detail = sanitize_reason_detail(&detail);
        }

        let req_role = if req.is_collection {
            "get_all"
        } else if eff_optional_lookup {
            "optional"
        } else {
            eff_req_kind.as_str()
        };

        let qual_fp = req
            .qualifier
            .as_ref()
            .map(DiRawQualifier::fingerprint_part)
            .unwrap_or_default();
        let provisional_role = format!(
            "{req_role}:{}:{}",
            pct_enc(&res_t.lookup_key),
            pct_enc(&qual_fp)
        );
        let dummy_reg = DiRegistrationId::new(owner_node_id.as_str(), &provisional_role, 0);
        let req_const_ctx = ConstLookupCtx {
            file_path: self.path.as_str(),
            owner_rel: owner_rel_from_symbol(Some(req.owner_symbol.as_str()), pkg),
            owner_mod: self.owner.module_id.as_ref(),
        };
        let mut res_q = lookup.qualifier(req.qualifier.as_ref(), &dummy_reg, &req_const_ctx);
        let req_sig = if req.requested_type == "<untyped>" {
            req_role.to_string()
        } else {
            let qk_for_id = match &res_q.qualifier {
                QualifierRef::Unresolved { .. } => {
                    if qual_fp.is_empty() {
                        "unresolved".to_string()
                    } else {
                        qual_fp
                    }
                }
                _ => res_q.qualifier.qualifier_key(),
            };
            format!(
                "{req_role}:{}:{}",
                pct_enc(&res_t.lookup_key),
                pct_enc(&qk_for_id)
            )
        };
        let dup_idx = *req_ordinals
            .entry(format!("{}|{req_sig}", owner_node_id.as_str()))
            .and_modify(|v| *v += 1)
            .or_insert(0);
        let req_id = DiRequestId::new(owner_node_id.as_str(), &req_sig, dup_idx);
        if matches!(res_q.qualifier, QualifierRef::Unresolved { .. }) {
            res_q.qualifier = QualifierRef::Unresolved {
                reg_id: DiRegistrationId::new(owner_node_id.as_str(), req_id.as_str(), 0),
            };
        }
        let qk = res_q.qualifier.qualifier_key();

        let req_assessment = combine_knowledge(
            (res_t.knowledge, res_t.reason_code, res_t.reason_detail.clone()),
            (res_q.knowledge, res_q.reason_code, res_q.reason_detail),
        );
        let req_ev = Evidence {
            path: self.path.clone(),
            span: req.span,
            snippet_role: "dependency_request".to_string(),
        };

        self.graph.record_node(
            req_id.as_node_id(),
            "di_request",
            &req.requested_type,
            req_assessment.0,
            req_assessment.1,
            req_assessment.2.clone(),
            json!({
                "owner_kind": req.owner_kind.as_str(),
                "request_kind": eff_req_kind.as_str(),
                "request_context": req.request_context.as_str(),
                "is_conditional": req.is_conditional,
                "is_collection": req.is_collection,
                "is_optional_lookup": eff_optional_lookup,
                "requested_type": display_requested_type,
                "type_lookup_key": res_t.lookup_key,
                "qualifier_key": qk,
                "parameter_hint": req.parameter_hint,
            }),
            req_ev.clone(),
        );

        let service_id = if res_t.knowledge != Knowledge::Unresolved {
            let sid = self.graph.record_service(
                req_family,
                &eff_lookup_raw,
                &res_t,
                &qk,
                req_assessment.clone(),
                req_ev.clone(),
            );
            let edge_kind = if req_family.is_runtime_ordered() {
                "resolves"
            } else {
                "depends_on"
            };
            self.graph.record_edge(
                edge_kind,
                (req_id.as_node_id(), sid.as_node_id()),
                "",
                req_assessment,
                json!({}),
                req_ev,
            );
            Some(sid)
        } else {
            None
        };

        self.graph.di_requests.insert(
            req_id.as_str().to_string(),
            DiRequestProjection {
                node_id: req_id,
                owner_node_id,
                owner_kind: req.owner_kind,
                request_kind: eff_req_kind,
                request_context: req.request_context,
                is_conditional: req.is_conditional,
                is_collection: req.is_collection,
                is_optional_lookup: eff_optional_lookup,
                requested_type: display_requested_type,
                type_lookup_key: res_t.lookup_key,
                qualifier_key: qk,
                service_id,
            },
        );
    }
}
