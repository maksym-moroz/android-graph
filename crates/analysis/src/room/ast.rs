//! Tree-sitter AST extractor for Kotlin and Java Room declarations.
//!
//! Extracts `@Database`, `AutoMigrationSpec` (`@RenameTable`, `@RenameColumn`, `@DeleteTable`,
//! `@DeleteColumn` including `.Entries(...)`), `@Entity`, `@Fts4`, `@Fts3`, `@DatabaseView`,
//! `@Dao` (`@Query`, `@Insert`, `@Update`, `@Delete`, `@Upsert`, `@Transaction`, `@RawQuery`),
//! and DTO `@Embedded` / `@Relation` / `@Junction` structures.

use std::collections::{BTreeMap, BTreeSet};

use tree_sitter::Node;

use crate::model::room::{
    AutoMigrationSpecKind, AutoMigrationSpecRef, RoomAccessKind, RoomAutoMigrationSpecFact,
    RoomDaoFact, RoomDaoMethodFact, RoomDatabaseSourceFact, RoomEntityFact, RoomFileFacts,
};
use crate::provenance::{LineIndex, Span};
use crate::room::dao_sql;
use crate::syntax::{ParsedSyntax, SyntaxGrammar};

const ROOM_ANNOTATIONS: &[&str] = &[
    "Database",
    "Entity",
    "Fts3",
    "Fts4",
    "Dao",
    "Query",
    "Insert",
    "Update",
    "Delete",
    "Upsert",
    "Transaction",
    "RawQuery",
    "DatabaseView",
    "ColumnInfo",
    "Ignore",
    "Embedded",
    "Relation",
    "Junction",
    "AutoMigration",
    "RenameTable",
    "RenameColumn",
    "DeleteTable",
    "DeleteColumn",
];

const SCALAR_RETURN_TYPES: &[&str] = &[
    "Unit",
    "Void",
    "void",
    "Boolean",
    "boolean",
    "Byte",
    "byte",
    "Short",
    "short",
    "Int",
    "int",
    "Integer",
    "Long",
    "long",
    "Float",
    "float",
    "Double",
    "double",
    "String",
    "CharSequence",
    "ByteArray",
    "Cursor",
    "kotlin.Unit",
    "kotlin.Boolean",
    "kotlin.Byte",
    "kotlin.Short",
    "kotlin.Int",
    "kotlin.Long",
    "kotlin.Float",
    "kotlin.Double",
    "kotlin.String",
    "kotlin.ByteArray",
    "java.lang.Void",
    "java.lang.Boolean",
    "java.lang.Byte",
    "java.lang.Short",
    "java.lang.Integer",
    "java.lang.Long",
    "java.lang.Float",
    "java.lang.Double",
    "java.lang.String",
];

#[derive(Clone, Debug, Eq, PartialEq)]
enum ColumnNameOutcome {
    Name(String),
    NotAColumn,
    Unresolved,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AnnotationMatch {
    Exact,
    Ambiguous,
    NoMatch,
}

impl AnnotationMatch {
    fn is_exact(self) -> bool {
        self == Self::Exact
    }

    fn is_candidate(self) -> bool {
        matches!(self, Self::Exact | Self::Ambiguous)
    }
}

/// Bounds flattened column expansion per DTO type so adversarial distinct-prefix diamond
/// hierarchies (e.g. `a_`/`b_` through `D25` = 33M columns) terminate quickly with `incomplete_coverage = true`.
const MAX_FLATTENED_COLS_PER_TYPE: usize = 4_096;

/// Extracted `@Embedded` property inside a Room DTO.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DtoEmbeddedFact {
    pub property_name: String,
    pub target_type_fqn: String,
    pub prefix: Option<String>,
    pub prefix_unresolved: bool,
    pub span: Span,
}

/// Extracted `@Relation` (with optional `associateBy = Junction(...)`) property inside a Room DTO.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DtoRelationFact {
    pub property_name: String,
    /// The entity table class queried by Room (explicit `entity = Foo::class` or inferred from property type).
    pub entity_type_fqn: String,
    /// The projected property type (e.g. `UserWithRoles` when `entity = User::class`),
    /// used when recursing into nested `@Relation` / `@Embedded` DTOs.
    pub property_type_fqn: String,
    pub junction_type_fqn: Option<String>,
    pub span: Span,
}

/// Extracted Room DTO containing `@Embedded` and/or `@Relation` properties.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DtoFact {
    pub class_fqn: String,
    pub embedded: Vec<DtoEmbeddedFact>,
    pub relations: Vec<DtoRelationFact>,
    pub span: Span,
}

/// Complete Kotlin/Java Room AST extraction bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoomAstBundle {
    pub facts: RoomFileFacts,
    pub dtos: Vec<DtoFact>,
    /// Map `(dao_fqn, method_name, param_types)` -> unwrapped return type FQN candidate.
    pub dao_return_types: BTreeMap<(String, String, Vec<String>), String>,
    pub unsupported_auto_migration_spans: Vec<Span>,
    pub has_syntax_errors: bool,
}

/// Extracts complete Room declarations from a parsed Kotlin or Java syntax tree.
pub fn extract_room_ast(source: &str, syntax: &ParsedSyntax) -> RoomAstBundle {
    let line_index = syntax.line_index();
    let root = syntax.tree().root_node();
    let mut ctx = ExtractCtx {
        source,
        line_index,
        grammar: syntax.grammar(),
        package: String::new(),
        imports: ImportTable::default(),
        local_int_consts: BTreeMap::new(),
        local_str_consts: BTreeMap::new(),
        local_types: BTreeSet::new(),
        local_annotation_names: BTreeSet::new(),
        type_fields: BTreeMap::new(),
        unresolved_field_types: BTreeSet::new(),
        databases: Vec::new(),
        entities: Vec::new(),
        daos: Vec::new(),
        auto_migration_specs: Vec::new(),
        dtos: Vec::new(),
        dao_return_types: BTreeMap::new(),
        dao_unwrapped_return_failed: BTreeSet::new(),
        unsupported_auto_migration_spans: Vec::new(),
    };

    ctx.collect_header(root);
    ctx.collect_local_declarations(root);
    ctx.walk_type_declarations(root, &[], &BTreeSet::new());

    let entity_tables: BTreeMap<String, String> = ctx
        .entities
        .iter()
        .filter_map(|e| e.table_name.as_ref().map(|t| (e.class_fqn.clone(), t.clone())))
        .collect();
    let known_entity_fqns: BTreeSet<String> = ctx
        .entities
        .iter()
        .map(|e| e.class_fqn.clone())
        .collect();
    let known_dto_fqns: BTreeSet<String> = ctx.dtos.iter().map(|d| d.class_fqn.clone()).collect();

    if !ctx.dtos.is_empty() && !ctx.daos.is_empty() {
        resolve_dao_dto_accesses_with_fields(
            &mut ctx.daos,
            &ctx.dao_return_types,
            &ctx.dtos,
            &entity_tables,
            &ctx.type_fields,
            &ctx.unresolved_field_types,
            &known_entity_fqns,
        );
    }

    // Honestly mark incomplete_coverage for @Query methods returning an unsupported wrapper
    // (e.g. `Map<User, List<Role>>`) OR an unresolved non-scalar, non-same-file-entity,
    // non-same-file-DTO type (e.g. split-file DTO like `PopulatedNewsResource`).
    for dao in &mut ctx.daos {
        for method in &mut dao.methods {
            if method.sql_literals.is_empty() {
                continue;
            }
            let key = (
                dao.class_fqn.clone(),
                method.method_name.clone(),
                method.param_types.clone(),
            );
            if ctx.dao_unwrapped_return_failed.contains(&key) {
                method.incomplete_coverage = true;
                continue;
            }
            if let Some(ret_fqn) = ctx.dao_return_types.get(&key) {
                let simple = ret_fqn.rsplit('.').next().unwrap_or(ret_fqn);
                let is_scalar = SCALAR_RETURN_TYPES.contains(&ret_fqn.as_str())
                    || SCALAR_RETURN_TYPES.contains(&simple);
                let is_known_entity = known_entity_fqns.contains(ret_fqn);
                let is_known_dto = known_dto_fqns.contains(ret_fqn);
                if (!is_scalar && !is_known_entity && !is_known_dto)
                    || ctx.unresolved_field_types.contains(ret_fqn)
                {
                    method.incomplete_coverage = true;
                }
            }
        }
    }

    RoomAstBundle {
        facts: RoomFileFacts {
            package_name: (!ctx.package.is_empty()).then_some(ctx.package),
            json_candidate: None,
            databases: ctx.databases,
            entities: ctx.entities,
            daos: ctx.daos,
            auto_migration_specs: ctx.auto_migration_specs,
        },
        dtos: ctx.dtos,
        dao_return_types: ctx.dao_return_types,
        unsupported_auto_migration_spans: ctx.unsupported_auto_migration_spans,
        has_syntax_errors: syntax.has_errors(),
    }
}

type FlatColsMemo = BTreeMap<String, (BTreeSet<String>, bool)>;

#[allow(clippy::too_many_arguments)]
fn resolve_dao_dto_accesses_with_fields(
    daos: &mut [RoomDaoFact],
    return_types: &BTreeMap<(String, String, Vec<String>), String>,
    dtos: &[DtoFact],
    entity_tables: &BTreeMap<String, String>,
    type_fields: &BTreeMap<String, Vec<String>>,
    unresolved_field_types: &BTreeSet<String>,
    known_entities: &BTreeSet<String>,
) {
    let dto_map: BTreeMap<&str, &DtoFact> = dtos.iter().map(|d| (d.class_fqn.as_str(), d)).collect();
    let mut flat_memo: FlatColsMemo = BTreeMap::new();

    for dao in daos {
        for method in &mut dao.methods {
            let key = (
                dao.class_fqn.clone(),
                method.method_name.clone(),
                method.param_types.clone(),
            );
            let Some(ret_fqn) = return_types.get(&key) else {
                continue;
            };
            let (extra, incomplete) = collect_reachable_dto_accesses(
                ret_fqn,
                &dto_map,
                entity_tables,
                type_fields,
                unresolved_field_types,
                known_entities,
                &mut flat_memo,
            );
            if incomplete {
                method.incomplete_coverage = true;
            }
            for access in extra {
                if !method.accesses.contains(&access) {
                    method.accesses.push(access);
                }
            }
        }
    }
}

/// Strictly `O(V + E)` iterative DTO reachability + 3-color cycle detection.
/// Visits each reachable DTO node AT MOST ONCE regardless of cyclic diamonds!
#[allow(clippy::too_many_arguments)]
fn collect_reachable_dto_accesses(
    root_fqn: &str,
    dto_map: &BTreeMap<&str, &DtoFact>,
    entity_tables: &BTreeMap<String, String>,
    type_fields: &BTreeMap<String, Vec<String>>,
    unresolved_field_types: &BTreeSet<String>,
    known_entities: &BTreeSet<String>,
    flat_memo: &mut FlatColsMemo,
) -> (Vec<(RoomAccessKind, String)>, bool) {
    let mut accesses: BTreeSet<(RoomAccessKind, String)> = BTreeSet::new();
    let mut incomplete = false;

    // 3-color DFS state: 1 = visiting (on active stack), 2 = done.
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<(&str, bool)> = vec![(root_fqn, false)];

    while let Some((cur, exiting)) = stack.pop() {
        if exiting {
            color.insert(cur, 2);
            continue;
        }
        match color.get(cur).copied() {
            Some(1) => {
                // Back-edge -> cycle detected!
                incomplete = true;
                continue;
            }
            Some(2) => continue,
            _ => {}
        }

        let Some(dto) = dto_map.get(cur) else {
            if unresolved_field_types.contains(cur) {
                incomplete = true;
            }
            color.insert(cur, 2);
            continue;
        };

        color.insert(cur, 1);
        stack.push((cur, true));

        // Check flattened column collisions / budgets (memoized & bounded by MAX_FLATTENED_COLS_PER_TYPE).
        let mut flat_active = BTreeSet::new();
        let (_cols, flat_inc, _flat_cyc) = compute_relative_flattened_cols(
            cur,
            dto_map,
            type_fields,
            unresolved_field_types,
            known_entities,
            &mut flat_active,
            flat_memo,
        );
        if flat_inc {
            incomplete = true;
        }

        for emb in &dto.embedded {
            if emb.prefix_unresolved {
                incomplete = true;
            }
            stack.push((emb.target_type_fqn.as_str(), false));
        }

        for rel in &dto.relations {
            if let Some(junc_fqn) = &rel.junction_type_fqn {
                let target = if let Some(t) = entity_tables.get(junc_fqn) {
                    t.clone()
                } else {
                    incomplete = true;
                    junc_fqn.clone()
                };
                accesses.insert((RoomAccessKind::JunctionRead, target));
            }
            let target = if let Some(t) = entity_tables.get(&rel.entity_type_fqn) {
                t.clone()
            } else {
                incomplete = true;
                rel.entity_type_fqn.clone()
            };
            accesses.insert((RoomAccessKind::RelationRead, target));

            let prop_is_known_local = dto_map.contains_key(rel.property_type_fqn.as_str())
                || known_entities.contains(&rel.property_type_fqn)
                || type_fields.contains_key(&rel.property_type_fqn);
            if !prop_is_known_local || unresolved_field_types.contains(&rel.property_type_fqn) {
                incomplete = true;
            }
            stack.push((rel.property_type_fqn.as_str(), false));
        }
    }

    (accesses.into_iter().collect(), incomplete)
}

/// Computes memoized relative flattened column sets per type iteratively, short-circuiting
/// immediately on the first collision, cycle, or unresolved column/prefix (prevents both
/// 2^N diamond blowup and stack overflow on deep acyclic DTO chains).
fn compute_relative_flattened_cols<'a>(
    root_type_fqn: &'a str,
    dto_map: &BTreeMap<&'a str, &'a DtoFact>,
    type_fields: &BTreeMap<String, Vec<String>>,
    unresolved_field_types: &BTreeSet<String>,
    known_entities: &BTreeSet<String>,
    active_path: &mut BTreeSet<String>,
    memo: &mut FlatColsMemo,
) -> (BTreeSet<String>, bool, bool) {
    struct Frame<'a> {
        type_fqn: &'a str,
        cols: BTreeSet<String>,
        incomplete: bool,
        hit_cycle: bool,
        next_emb: usize,
        pending_prefix: Option<&'a str>,
    }

    let init_frame = |fqn: &'a str,
                      active: &mut BTreeSet<String>,
                      memo: &FlatColsMemo|
     -> Result<Frame<'a>, (BTreeSet<String>, bool, bool)> {
        if let Some((cached, inc)) = memo.get(fqn) {
            return Err((cached.clone(), *inc, false));
        }
        let is_local_dto = dto_map.contains_key(fqn);
        let is_local_entity = known_entities.contains(fqn);
        let is_local_pojo = type_fields.contains_key(fqn);
        if !is_local_dto && !is_local_entity && !is_local_pojo {
            return Err((BTreeSet::new(), true, false));
        }
        if !active.insert(fqn.to_string()) {
            return Err((BTreeSet::new(), true, true));
        }
        let mut cols = BTreeSet::new();
        let mut incomplete = unresolved_field_types.contains(fqn);
        if !incomplete
            && let Some(fields) = type_fields.get(fqn)
        {
            if fields.len() > MAX_FLATTENED_COLS_PER_TYPE {
                incomplete = true;
            } else {
                for f in fields {
                    if !cols.insert(f.clone()) {
                        incomplete = true;
                        cols.clear();
                        break;
                    }
                }
            }
        }
        Ok(Frame {
            type_fqn: fqn,
            cols,
            incomplete,
            hit_cycle: false,
            next_emb: 0,
            pending_prefix: None,
        })
    };

    let mut frames = match init_frame(root_type_fqn, active_path, memo) {
        Ok(f) => vec![f],
        Err(res) => return res,
    };

    loop {
        let mut child_to_enter: Option<&'a str> = None;
        let top = frames.last_mut().expect("frame stack non-empty");
        let finished = if !top.incomplete
            && let Some(dto) = dto_map.get(top.type_fqn)
            && top.next_emb < dto.embedded.len()
        {
            let emb = &dto.embedded[top.next_emb];
            top.next_emb += 1;
            if emb.prefix_unresolved {
                top.incomplete = true;
                top.cols.clear();
                true
            } else {
                top.pending_prefix = Some(emb.prefix.as_deref().unwrap_or(""));
                child_to_enter = Some(emb.target_type_fqn.as_str());
                false
            }
        } else {
            true
        };

        let mut delivered: Option<(BTreeSet<String>, bool, bool)> = None;
        if let Some(child_fqn) = child_to_enter {
            match init_frame(child_fqn, active_path, memo) {
                Ok(child_frame) => {
                    frames.push(child_frame);
                    continue;
                }
                Err(res) => delivered = Some(res),
            }
        } else if finished {
            let done = frames.pop().expect("top frame exists");
            active_path.remove(done.type_fqn);
            if !done.hit_cycle {
                memo.insert(done.type_fqn.to_string(), (done.cols.clone(), done.incomplete));
            }
            delivered = Some((done.cols, done.incomplete, done.hit_cycle));
        }

        while let Some((sub_cols, sub_inc, sub_cyc)) = delivered.take() {
            let Some(parent) = frames.last_mut() else {
                return (sub_cols, sub_inc, sub_cyc);
            };
            let pfx = parent
                .pending_prefix
                .take()
                .expect("pending_prefix set before entering child");
            if sub_cyc {
                parent.hit_cycle = true;
            }
            if sub_inc || parent.cols.len().saturating_add(sub_cols.len()) > MAX_FLATTENED_COLS_PER_TYPE
            {
                parent.incomplete = true;
                parent.cols.clear();
            } else {
                for sc in sub_cols {
                    let flat = if pfx.is_empty() {
                        sc
                    } else {
                        format!("{pfx}{sc}")
                    };
                    if !parent.cols.insert(flat) {
                        parent.incomplete = true;
                        parent.cols.clear();
                        break;
                    }
                }
            }
            if parent.incomplete {
                let done = frames.pop().expect("parent frame exists");
                active_path.remove(done.type_fqn);
                if !done.hit_cycle {
                    memo.insert(done.type_fqn.to_string(), (done.cols.clone(), done.incomplete));
                }
                delivered = Some((done.cols, done.incomplete, done.hit_cycle));
            }
        }
    }
}

#[derive(Default)]
struct ImportTable {
    explicit: BTreeMap<String, String>,
    wildcards: Vec<String>,
}

impl ImportTable {
    fn resolve_spec_ref(
        &self,
        raw: &str,
        current_pkg: &str,
        local_types: &BTreeSet<String>,
        type_params: &BTreeSet<String>,
    ) -> AutoMigrationSpecRef {
        let trimmed = raw.trim().trim_end_matches('?').trim();
        if let Some((head, tail)) = trimmed.split_once('.')
            && !type_params.contains(trimmed)
        {
            if let Some(expanded) = self.explicit.get(head) {
                return AutoMigrationSpecRef::Resolved {
                    fqn: format!("{expanded}.{tail}"),
                };
            }
            if local_types.contains(head) {
                let fqn = if current_pkg.is_empty() {
                    trimmed.to_string()
                } else {
                    format!("{current_pkg}.{trimmed}")
                };
                return AutoMigrationSpecRef::Resolved { fqn };
            }
            return AutoMigrationSpecRef::DottedUnimported {
                raw: trimmed.to_string(),
            };
        }
        AutoMigrationSpecRef::Resolved {
            fqn: self.resolve(raw, current_pkg, local_types, type_params),
        }
    }

    fn resolve(
        &self,
        raw: &str,
        current_pkg: &str,
        local_types: &BTreeSet<String>,
        type_params: &BTreeSet<String>,
    ) -> String {
        let trimmed = raw.trim().trim_end_matches('?').trim();
        if trimmed.is_empty() {
            return String::new();
        }
        if type_params.contains(trimmed) {
            // Unresolved generic type parameter — never prepend package name.
            return trimmed.to_string();
        }
        if let Some((head, tail)) = trimmed.split_once('.') {
            // Expand explicit import alias or imported outer class (e.g. `DatabaseMigrations.Schema2to3`).
            if let Some(expanded) = self.explicit.get(head) {
                return format!("{expanded}.{tail}");
            }
            // Prefix local nested type only if `head` is declared in this file.
            if local_types.contains(head) {
                return if current_pkg.is_empty() {
                    trimmed.to_string()
                } else {
                    format!("{current_pkg}.{trimmed}")
                };
            }
            // Already-qualified FQN (e.g. `com.app.model.User`): do NOT blindly prepend `current_pkg`!
            return trimmed.to_string();
        }
        if let Some(expanded) = self.explicit.get(trimmed) {
            return expanded.clone();
        }
        if ROOM_ANNOTATIONS.contains(&trimmed) && self.has_room_wildcard() {
            return format!("androidx.room.{trimmed}");
        }
        if !current_pkg.is_empty() {
            format!("{current_pkg}.{trimmed}")
        } else {
            trimmed.to_string()
        }
    }

    fn has_room_wildcard(&self) -> bool {
        self.wildcards.iter().any(|w| w == "androidx.room")
    }

    fn has_competing_wildcard(&self) -> bool {
        self.wildcards
            .iter()
            .any(|w| w != "androidx.room" && !w.starts_with("androidx.room."))
    }

    fn resolve_room_annotation(
        &self,
        ann_name: &str,
        short_name: &str,
        local_annotation_names: &BTreeSet<String>,
    ) -> AnnotationMatch {
        let clean = ann_name.trim().trim_start_matches('@');
        if clean == format!("androidx.room.{short_name}")
            || clean == format!("androidx.room.migration.{short_name}")
        {
            return AnnotationMatch::Exact;
        }
        if let Some(expanded) = self.explicit.get(clean) {
            return if *expanded == format!("androidx.room.{short_name}")
                || *expanded == format!("androidx.room.migration.{short_name}")
            {
                AnnotationMatch::Exact
            } else {
                AnnotationMatch::NoMatch
            };
        }
        if let Some((outer, inner)) = clean.split_once('.')
            && let Some(exp) = self.explicit.get(outer)
        {
            return if format!("{exp}.{inner}") == format!("androidx.room.{short_name}")
                || format!("{exp}.{inner}") == format!("androidx.room.migration.{short_name}")
            {
                AnnotationMatch::Exact
            } else {
                AnnotationMatch::NoMatch
            };
        }
        if clean == short_name {
            let outer = short_name.split('.').next().unwrap_or(short_name);
            if local_annotation_names.contains(outer) || self.explicit.contains_key(outer) {
                return AnnotationMatch::NoMatch;
            }
            if !self.has_room_wildcard() {
                return AnnotationMatch::NoMatch;
            }
            return if self.has_competing_wildcard() {
                AnnotationMatch::Ambiguous
            } else {
                AnnotationMatch::Exact
            };
        }
        AnnotationMatch::NoMatch
    }

    fn is_room_annotation(
        &self,
        ann_name: &str,
        short_name: &str,
        local_annotation_names: &BTreeSet<String>,
    ) -> bool {
        self.resolve_room_annotation(ann_name, short_name, local_annotation_names)
            .is_exact()
    }

    fn is_auto_migration_spec_supertype(&self, raw: &str, local_types: &BTreeSet<String>) -> bool {
        let clean = raw
            .trim()
            .split('(')
            .next()
            .unwrap_or(raw)
            .split('<')
            .next()
            .unwrap_or(raw)
            .trim();
        if clean == "androidx.room.migration.AutoMigrationSpec" {
            return true;
        }
        if let Some(exp) = self.explicit.get(clean) {
            return exp == "androidx.room.migration.AutoMigrationSpec";
        }
        if clean == "AutoMigrationSpec" && !local_types.contains("AutoMigrationSpec") {
            return self
                .wildcards
                .iter()
                .any(|w| w == "androidx.room.migration")
                && self
                    .wildcards
                    .iter()
                    .all(|w| w == "androidx.room.migration" || w == "androidx.room");
        }
        false
    }
}

#[derive(Clone, Debug)]
struct ParsedAnnotation {
    name: String,
    args: Vec<ParsedArg>,
    span: Span,
}

#[derive(Clone, Debug)]
struct ParsedArg {
    name: Option<String>,
    raw_value: String,
}

struct ExtractCtx<'a> {
    source: &'a str,
    line_index: &'a LineIndex,
    grammar: SyntaxGrammar,
    package: String,
    imports: ImportTable,
    local_types: BTreeSet<String>,
    local_annotation_names: BTreeSet<String>,
    local_int_consts: BTreeMap<(String, bool, String), Option<i32>>,
    local_str_consts: BTreeMap<(String, bool, String), Option<String>>,
    type_fields: BTreeMap<String, Vec<String>>,
    unresolved_field_types: BTreeSet<String>,
    databases: Vec<RoomDatabaseSourceFact>,
    entities: Vec<RoomEntityFact>,
    daos: Vec<RoomDaoFact>,
    auto_migration_specs: Vec<RoomAutoMigrationSpecFact>,
    dtos: Vec<DtoFact>,
    dao_return_types: BTreeMap<(String, String, Vec<String>), String>,
    dao_unwrapped_return_failed: BTreeSet<(String, String, Vec<String>)>,
    unsupported_auto_migration_spans: Vec<Span>,
}

impl<'a> ExtractCtx<'a> {
    fn text(&self, node: Node<'_>) -> &'a str {
        &self.source[node.start_byte()..node.end_byte()]
    }

    fn span(&self, node: Node<'_>) -> Span {
        self.line_index
            .span(node.start_byte(), node.end_byte())
            .or_else(|| Span::point(1, 1).ok())
            .expect("valid fallback span")
    }

    fn collect_header(&mut self, root: Node<'_>) {
        let mut cursor = root.walk();
        for child in root.children(&mut cursor) {
            match child.kind() {
                "package_header" | "package_declaration" => {
                    if let Some(pkg) = extract_clean_package_name(child, self.source) {
                        self.package = pkg;
                    }
                }
                "import" | "import_declaration" => {
                    self.parse_import_line(self.text(child));
                }
                "import_list" => {
                    let mut ic = child.walk();
                    for imp in child.children(&mut ic) {
                        self.parse_import_line(self.text(imp));
                    }
                }
                _ => {}
            }
        }
    }

    fn record_int_const(&mut self, owner_chain: &str, is_companion: bool, name: String, val: Option<i32>) {
        self.local_int_consts
            .entry((owner_chain.to_string(), is_companion, name))
            .and_modify(|existing| {
                if *existing != val {
                    *existing = None;
                }
            })
            .or_insert(val);
    }

    fn record_str_const(&mut self, owner_chain: &str, is_companion: bool, name: String, val: Option<String>) {
        self.local_str_consts
            .entry((owner_chain.to_string(), is_companion, name))
            .and_modify(|existing| {
                if *existing != val {
                    *existing = None;
                }
            })
            .or_insert(val);
    }

    fn record_kotlin_const_property(&mut self, prop: Node<'_>, owners: &[(String, bool)]) {
        let mut cursor = prop.walk();
        let mut has_const = false;
        let mut has_val = false;
        let mut name: Option<String> = None;
        let mut rhs_node: Option<Node<'_>> = None;
        let mut saw_eq = false;
        for ch in prop.children(&mut cursor) {
            if matches!(ch.kind(), "line_comment" | "block_comment" | "comment") {
                continue;
            }
            match ch.kind() {
                "modifiers" => {
                    let mtext = self.text(ch);
                    if mtext.split_whitespace().any(|t| t == "const") {
                        has_const = true;
                    }
                }
                "val" => has_val = true,
                "binding_pattern_kind" => {
                    if self.text(ch).trim() == "val" {
                        has_val = true;
                    }
                }
                "variable_declaration" => {
                    if let Some(id_node) = child_of_kind(ch, "identifier")
                        .or_else(|| child_of_kind(ch, "simple_identifier"))
                    {
                        name = Some(self.text(id_node).trim().to_string());
                    }
                }
                "=" => saw_eq = true,
                _ if saw_eq && ch.is_named() => {
                    rhs_node = Some(ch);
                    break;
                }
                _ => {}
            }
        }
        if !has_const || !has_val {
            return;
        }
        let Some(const_name) = name.filter(|n| !n.is_empty()) else {
            return;
        };
        let rhs_text = rhs_node.map(|n| self.text(n));
        let val = rhs_text.and_then(|t| parse_const_int_literal(t, false));
        let sval = rhs_text.and_then(|t| decode_string_literal_for(t, false));
        let owner_names: Vec<&str> = owners.iter().map(|(n, _)| n.as_str()).collect();
        let in_companion = owners.last().is_some_and(|(_, is_c)| *is_c);
        self.record_int_const(&owner_names.join("."), in_companion, const_name.clone(), val);
        if sval.is_some() {
            self.record_str_const(&owner_names.join("."), in_companion, const_name.clone(), sval.clone());
        }
        if in_companion && owner_names.len() >= 2 {
            // Also index under enclosing class name so `MyDb.VERSION` resolves for both
            // unnamed and named companion objects!
            self.record_int_const(
                &owner_names[..owner_names.len() - 1].join("."),
                true,
                const_name.clone(),
                val,
            );
            if sval.is_some() {
                self.record_str_const(
                    &owner_names[..owner_names.len() - 1].join("."),
                    true,
                    const_name,
                    sval,
                );
            }
        }
    }

    fn record_java_const_field(&mut self, field: Node<'_>, owners: &[(String, bool)]) {
        let mut has_static = false;
        let mut has_final = false;
        let mut is_int = false;
        let mut is_string = false;
        let mut cursor = field.walk();
        let children: Vec<Node<'_>> = field.children(&mut cursor).collect();
        for ch in &children {
            match ch.kind() {
                "modifiers" => {
                    let toks: Vec<&str> = self.text(*ch).split_whitespace().collect();
                    has_static = toks.contains(&"static");
                    has_final = toks.contains(&"final");
                }
                "integral_type" => {
                    is_int = self.text(*ch).trim() == "int";
                }
                "type_identifier" | "scoped_type_identifier" => {
                    let t = self.text(*ch).trim();
                    is_string = t == "String" || t == "java.lang.String";
                }
                _ => {}
            }
        }
        if !has_static || !has_final || (!is_int && !is_string) {
            return;
        }
        let owner_names: Vec<&str> = owners.iter().map(|(n, _)| n.as_str()).collect();
        let owner_key = owner_names.join(".");
        for ch in children {
            if ch.kind() == "variable_declarator" {
                let Some(id_node) = child_of_kind(ch, "identifier") else {
                    continue;
                };
                let const_name = self.text(id_node).trim().to_string();
                let mut vc = ch.walk();
                let mut saw_eq = false;
                let mut rhs = None;
                for vch in ch.children(&mut vc) {
                    if matches!(vch.kind(), "line_comment" | "block_comment" | "comment") {
                        continue;
                    }
                    if vch.kind() == "=" {
                        saw_eq = true;
                    } else if saw_eq && vch.is_named() {
                        rhs = Some(vch);
                        break;
                    }
                }
                if is_int {
                    let val = rhs.and_then(|n| parse_const_int_literal(self.text(n), true));
                    self.record_int_const(&owner_key, false, const_name.clone(), val);
                }
                if is_string {
                    let sval = rhs.and_then(|n| decode_string_literal_for(self.text(n), true));
                    self.record_str_const(&owner_key, false, const_name, sval);
                }
            }
        }
    }

    fn collect_local_declarations(&mut self, root_parent: Node<'_>) {
        let mut stack: Vec<(Node<'_>, Vec<(String, bool)>)> = vec![(root_parent, Vec::new())];
        while let Some((parent, owners)) = stack.pop() {
            let mut cursor = parent.walk();
            let children: Vec<Node<'_>> = parent.children(&mut cursor).collect();
            for child in children.into_iter().rev() {
                match child.kind() {
                    "class_member_declaration" => {
                        stack.push((child, owners.clone()));
                    }
                    "property_declaration" => {
                        self.record_kotlin_const_property(child, &owners);
                    }
                    "field_declaration" => {
                        self.record_java_const_field(child, &owners);
                    }
                    "class_declaration"
                    | "object_declaration"
                    | "interface_declaration"
                    | "annotation_type_declaration" => {
                        let mut next_owners = owners.clone();
                        if let Some(name_node) = find_type_name(child) {
                            let name = self.text(name_node).trim().to_string();
                            if !name.is_empty() {
                                self.local_types.insert(name.clone());
                                let is_ann = child.kind() == "annotation_type_declaration"
                                    || has_annotation_modifier(child, self.source);
                                if is_ann {
                                    self.local_annotation_names.insert(name.clone());
                                }
                                next_owners.push((name, false));
                            }
                        }
                        if let Some(body) = child_of_kind(child, "class_body")
                            .or_else(|| child_of_kind(child, "interface_body"))
                        {
                            stack.push((body, next_owners));
                        }
                    }
                    "companion_object" => {
                        let mut next_owners = owners.clone();
                        let comp_name = find_type_name(child)
                            .map(|n| self.text(n).trim().to_string())
                            .filter(|n| !n.is_empty())
                            .unwrap_or_else(|| "Companion".to_string());
                        next_owners.push((comp_name, true));
                        if let Some(body) = child_of_kind(child, "class_body") {
                            stack.push((body, next_owners));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn parse_import_line(&mut self, raw: &str) {
        let after_imp = raw.trim().strip_prefix("import").unwrap_or(raw).trim();
        let line = after_imp
            .strip_prefix("static")
            .unwrap_or(after_imp)
            .trim()
            .trim_end_matches(';')
            .trim();
        if line.is_empty() {
            return;
        }
        if let Some(pkg) = line.strip_suffix(".*") {
            self.imports.wildcards.push(pkg.to_string());
        } else if let Some((fqn, alias)) = line.split_once(" as ") {
            self.imports
                .explicit
                .insert(alias.trim().to_string(), fqn.trim().to_string());
        } else if let Some((_, simple)) = line.rsplit_once('.') {
            self.imports
                .explicit
                .insert(simple.to_string(), line.to_string());
        }
    }

    fn walk_type_declarations<'tree>(
        &mut self,
        root_parent: Node<'tree>,
        initial_enclosing: &[String],
        initial_type_params: &BTreeSet<String>,
    ) {
        enum WalkFrame<'tree> {
            EnterChildren(Node<'tree>),
            VisitTypeDecl(Node<'tree>),
            ExitTypeDecl(Vec<String>),
        }

        let mut enclosing_types = initial_enclosing.to_vec();
        let mut enclosing_type_params = initial_type_params.clone();
        let mut stack = vec![WalkFrame::EnterChildren(root_parent)];

        while let Some(frame) = stack.pop() {
            match frame {
                WalkFrame::EnterChildren(parent) => {
                    let mut cursor = parent.walk();
                    let children: Vec<Node<'tree>> = parent.children(&mut cursor).collect();
                    for child in children.into_iter().rev() {
                        match child.kind() {
                            "class_declaration"
                            | "object_declaration"
                            | "interface_declaration" => {
                                stack.push(WalkFrame::VisitTypeDecl(child));
                            }
                            "companion_object" => {
                                if let Some(body) = child_of_kind(child, "class_body") {
                                    stack.push(WalkFrame::EnterChildren(body));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                WalkFrame::ExitTypeDecl(added_params) => {
                    enclosing_types.pop();
                    for tp in added_params {
                        enclosing_type_params.remove(&tp);
                    }
                }
                WalkFrame::VisitTypeDecl(node) => {
                    if let Some((body, added_params)) =
                        self.visit_type_decl(node, &mut enclosing_types, &mut enclosing_type_params)
                    {
                        if let Some(body_node) = body {
                            stack.push(WalkFrame::ExitTypeDecl(added_params));
                            stack.push(WalkFrame::EnterChildren(body_node));
                        } else {
                            enclosing_types.pop();
                            for tp in added_params {
                                enclosing_type_params.remove(&tp);
                            }
                        }
                    }
                }
            }
        }
    }

    fn visit_type_decl<'tree>(
        &mut self,
        node: Node<'tree>,
        enclosing_types: &mut Vec<String>,
        enclosing_type_params: &mut BTreeSet<String>,
    ) -> Option<(Option<Node<'tree>>, Vec<String>)> {
        let name_node = find_type_name(node)?;
        let simple_name = self.text(name_node).trim().to_string();
        if simple_name.is_empty() {
            return None;
        }

        let mut added_params = Vec::new();
        let mut node_params = BTreeSet::new();
        self.collect_type_parameters(node, &mut node_params);
        for tp in node_params {
            if enclosing_type_params.insert(tp.clone()) {
                added_params.push(tp);
            }
        }

        enclosing_types.push(simple_name.clone());
        let class_fqn = if self.package.is_empty() {
            enclosing_types.join(".")
        } else {
            format!("{}.{}", self.package, enclosing_types.join("."))
        };
        let decl_span = self.span(node);
        let annotations = self.extract_annotations(node);
        let supertypes = self.extract_supertypes(node);

        // 1. @Database
        if let Some(db_ann) = annotations.iter().find(|a| {
            self.imports
                .is_room_annotation(&a.name, "Database", &self.local_annotation_names)
        }) {
            self.process_database(&class_fqn, decl_span, db_ann, enclosing_type_params);
        }

        // 2. @Entity / @Fts4 / @Fts3 (only default to class name when tableName arg is ABSENT).
        let entity_ann = annotations.iter().find(|a| {
            self.imports
                .is_room_annotation(&a.name, "Entity", &self.local_annotation_names)
        });
        let fts_ann = annotations.iter().find(|a| {
            self.imports
                .is_room_annotation(&a.name, "Fts4", &self.local_annotation_names)
                || self
                    .imports
                    .is_room_annotation(&a.name, "Fts3", &self.local_annotation_names)
        });
        if entity_ann.is_some() || fts_ann.is_some() {
            let is_java = self.grammar == SyntaxGrammar::Java;
            let owner_rel = if !self.package.is_empty() && class_fqn.starts_with(&self.package) {
                class_fqn
                    .strip_prefix(&self.package)
                    .and_then(|r| r.strip_prefix('.'))
                    .unwrap_or(&class_fqn)
            } else {
                &class_fqn
            };
            let table_name = match entity_ann.and_then(|a| find_arg_value(a, "tableName")) {
                None => Some(simple_name.clone()),
                Some(raw) => resolve_str_const_scoped(&raw, owner_rel, is_java, &self.local_str_consts)
                    .filter(|s| !s.is_empty()),
            };
            self.entities.push(RoomEntityFact {
                class_fqn: class_fqn.clone(),
                table_name,
                is_fts: fts_ann.is_some(),
                span: decl_span,
            });
        }

        // 3. AutoMigrationSpec declarations — require verified AutoMigrationSpec supertype!
        // Retain even operation-free callback specs (`override fun onPostMigrate(...)`) so they
        // are neither falsely reported unresolved nor dropped before duplicate detection.
        let implements_spec = supertypes
            .iter()
            .any(|s| self.imports.is_auto_migration_spec_supertype(s, &self.local_types));
        if implements_spec {
            let spec_ops = self.extract_auto_migration_ops(&annotations);
            self.auto_migration_specs.push(RoomAutoMigrationSpecFact {
                class_fqn: class_fqn.clone(),
                operations: spec_ops,
                span: decl_span,
            });
        }

        // 5. @Dao (preserve even if bodyless OR matched under competing wildcard as incomplete).
        let dao_match = annotations
            .iter()
            .map(|a| {
                self.imports
                    .resolve_room_annotation(&a.name, "Dao", &self.local_annotation_names)
            })
            .find(|m| m.is_candidate());
        if let Some(dm) = dao_match {
            self.process_dao(
                &class_fqn,
                decl_span,
                node,
                &supertypes,
                enclosing_type_params,
                dm == AnnotationMatch::Ambiguous,
            );
        }

        // 6. DTO @Embedded / @Relation / @Junction properties.
        self.process_dto(&class_fqn, decl_span, node, enclosing_type_params);

        // Iteratively descend into nested classes/objects (e.g. DatabaseMigrations.Schema2to3).
        let body = child_of_kind(node, "class_body")
            .or_else(|| child_of_kind(node, "interface_body"));
        Some((body, added_params))
    }

    fn collect_type_parameters(&self, node: Node<'_>, out: &mut BTreeSet<String>) {
        if let Some(tp_list) = child_of_kind(node, "type_parameters") {
            let mut c = tp_list.walk();
            for tp in tp_list.children(&mut c) {
                if tp.kind() == "type_parameter"
                    && let Some(id) = child_of_kind(tp, "identifier")
                        .or_else(|| child_of_kind(tp, "type_identifier"))
                {
                    let name = self.text(id).trim();
                    if !name.is_empty() {
                        out.insert(name.to_string());
                    }
                }
            }
        }
    }

    fn extract_supertypes(&self, node: Node<'_>) -> Vec<String> {
        let mut out = Vec::new();
        match self.grammar {
            SyntaxGrammar::Kotlin => {
                if let Some(ds) = child_of_kind(node, "delegation_specifiers") {
                    let mut c = ds.walk();
                    for child in ds.children(&mut c) {
                        if child.kind() == "delegation_specifier" {
                            let raw = self.text(child).trim();
                            if !raw.is_empty() {
                                out.push(raw.to_string());
                            }
                        }
                    }
                }
            }
            SyntaxGrammar::Java => {
                for field in ["superclass", "interfaces"] {
                    if let Some(s) = child_of_kind(node, field)
                        .or_else(|| node.child_by_field_name(field))
                    {
                        let raw = self
                            .text(s)
                            .trim()
                            .strip_prefix("extends")
                            .or_else(|| self.text(s).trim().strip_prefix("implements"))
                            .unwrap_or_else(|| self.text(s).trim());
                        for (_, _, part) in split_top_level_commas(raw) {
                            let p = part.trim();
                            if !p.is_empty() {
                                out.push(p.to_string());
                            }
                        }
                    }
                }
                if let Some(ext) = child_of_kind(node, "extends_interfaces") {
                    let raw = self.text(ext).trim();
                    let body = raw.strip_prefix("extends").unwrap_or(raw);
                    for (_, _, part) in split_top_level_commas(body) {
                        let p = part.trim();
                        if !p.is_empty() {
                            out.push(p.to_string());
                        }
                    }
                }
            }
            SyntaxGrammar::Groovy => {}
        }
        out
    }

    fn process_database(
        &mut self,
        class_fqn: &str,
        decl_span: Span,
        ann: &ParsedAnnotation,
        type_params: &BTreeSet<String>,
    ) {
        let owner_rel = if !self.package.is_empty() && class_fqn.starts_with(&self.package) {
            class_fqn
                .strip_prefix(&self.package)
                .and_then(|r| r.strip_prefix('.'))
                .unwrap_or(class_fqn)
        } else {
            class_fqn
        };
        let is_java = self.grammar == SyntaxGrammar::Java;
        let version = find_arg_value(ann, "version")
            .and_then(|v| resolve_db_version_scoped(&v, owner_rel, is_java, &self.local_int_consts));
        let export_schema = find_arg_value(ann, "exportSchema").and_then(|v| match v.trim() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        });
        let entity_refs = find_arg_value(ann, "entities")
            .map(|raw| {
                extract_class_refs(&raw)
                    .into_iter()
                    .map(|r| {
                        self.imports
                            .resolve(&r, &self.package, &self.local_types, type_params)
                    })
                    .collect()
            })
            .unwrap_or_default();

        let auto_migrations = find_arg_value(ann, "autoMigrations")
            .map(|raw| self.parse_auto_migrations(&raw, owner_rel, ann.span, type_params))
            .unwrap_or_default();

        self.databases.push(RoomDatabaseSourceFact {
            class_fqn: class_fqn.to_string(),
            version,
            export_schema,
            entity_refs,
            auto_migrations,
            span: decl_span,
        });
    }

    fn parse_auto_migrations(
        &mut self,
        raw: &str,
        owner_rel: &str,
        span: Span,
        type_params: &BTreeSet<String>,
    ) -> Vec<(i32, i32, Option<AutoMigrationSpecRef>, Span)> {
        let is_java = self.grammar == SyntaxGrammar::Java;
        let mut out = Vec::new();
        for (call_name, call_inner) in extract_all_nested_calls(raw) {
            if !self
                .imports
                .is_room_annotation(&call_name, "AutoMigration", &self.local_annotation_names)
            {
                continue;
            }
            let pos_args: Vec<&str> = split_top_level_commas(&call_inner)
                .into_iter()
                .map(|(_, _, s)| s.trim())
                .filter(|s| !s.is_empty() && !s.contains('='))
                .collect();
            let from_raw = find_kv_in_call(&call_inner, "from")
                .or_else(|| pos_args.first().map(|s| (*s).to_string()));
            let to_raw = find_kv_in_call(&call_inner, "to")
                .or_else(|| pos_args.get(1).map(|s| (*s).to_string()));
            let spec_raw = find_kv_in_call(&call_inner, "spec")
                .or_else(|| pos_args.get(2).map(|s| (*s).to_string()));
            let from = from_raw
                .as_deref()
                .and_then(|v| resolve_db_version_scoped(v, owner_rel, is_java, &self.local_int_consts));
            let to = to_raw
                .as_deref()
                .and_then(|v| resolve_db_version_scoped(v, owner_rel, is_java, &self.local_int_consts));
            let spec = spec_raw
                .as_deref()
                .and_then(extract_single_class_ref)
                .map(|r| {
                    self.imports
                        .resolve_spec_ref(&r, &self.package, &self.local_types, type_params)
                });
            if from.is_none() || to.is_none() || (spec_raw.is_some() && spec.is_none()) {
                self.unsupported_auto_migration_spans.push(span);
            }
            if let (Some(f), Some(t)) = (from, to) {
                out.push((f, t, spec, span));
            }
        }
        out
    }

    fn extract_auto_migration_ops(
        &self,
        annotations: &[ParsedAnnotation],
    ) -> Vec<(AutoMigrationSpecKind, Span)> {
        let mut ops = Vec::new();
        for ann in annotations {
            if self
                .imports
                .is_room_annotation(&ann.name, "RenameTable", &self.local_annotation_names)
            {
                if let Some(op) = parse_rename_table_args(&ann.args) {
                    ops.push((op, ann.span));
                }
            } else if self.imports.is_room_annotation(
                &ann.name,
                "RenameTable.Entries",
                &self.local_annotation_names,
            ) {
                for arg in &ann.args {
                    for (cname, inner) in extract_all_nested_calls(&arg.raw_value) {
                        if self.imports.is_room_annotation(
                            &cname,
                            "RenameTable",
                            &self.local_annotation_names,
                        ) && let Some(op) = parse_rename_table_kv(&inner)
                        {
                            ops.push((op, ann.span));
                        }
                    }
                }
            } else if self.imports.is_room_annotation(
                &ann.name,
                "RenameColumn",
                &self.local_annotation_names,
            ) {
                if let Some(op) = parse_rename_column_args(&ann.args) {
                    ops.push((op, ann.span));
                }
            } else if self.imports.is_room_annotation(
                &ann.name,
                "RenameColumn.Entries",
                &self.local_annotation_names,
            ) {
                for arg in &ann.args {
                    for (cname, inner) in extract_all_nested_calls(&arg.raw_value) {
                        if self.imports.is_room_annotation(
                            &cname,
                            "RenameColumn",
                            &self.local_annotation_names,
                        ) && let Some(op) = parse_rename_column_kv(&inner)
                        {
                            ops.push((op, ann.span));
                        }
                    }
                }
            } else if self.imports.is_room_annotation(
                &ann.name,
                "DeleteTable",
                &self.local_annotation_names,
            ) {
                if let Some(op) = parse_delete_table_args(&ann.args) {
                    ops.push((op, ann.span));
                }
            } else if self.imports.is_room_annotation(
                &ann.name,
                "DeleteTable.Entries",
                &self.local_annotation_names,
            ) {
                for arg in &ann.args {
                    for (cname, inner) in extract_all_nested_calls(&arg.raw_value) {
                        if self.imports.is_room_annotation(
                            &cname,
                            "DeleteTable",
                            &self.local_annotation_names,
                        ) && let Some(op) = parse_delete_table_kv(&inner)
                        {
                            ops.push((op, ann.span));
                        }
                    }
                }
            } else if self.imports.is_room_annotation(
                &ann.name,
                "DeleteColumn",
                &self.local_annotation_names,
            ) {
                if let Some(op) = parse_delete_column_args(&ann.args) {
                    ops.push((op, ann.span));
                }
            } else if self.imports.is_room_annotation(
                &ann.name,
                "DeleteColumn.Entries",
                &self.local_annotation_names,
            ) {
                for arg in &ann.args {
                    for (cname, inner) in extract_all_nested_calls(&arg.raw_value) {
                        if self.imports.is_room_annotation(
                            &cname,
                            "DeleteColumn",
                            &self.local_annotation_names,
                        ) && let Some(op) = parse_delete_column_kv(&inner)
                        {
                            ops.push((op, ann.span));
                        }
                    }
                }
            }
        }
        ops
    }

    fn process_dao(
        &mut self,
        class_fqn: &str,
        decl_span: Span,
        node: Node<'_>,
        supertypes: &[String],
        class_type_params: &BTreeSet<String>,
        dao_ann_ambiguous: bool,
    ) {
        let mut methods = Vec::new();
        let has_inheritance = !supertypes.is_empty();

        if let Some(body) =
            child_of_kind(node, "class_body").or_else(|| child_of_kind(node, "interface_body"))
        {
            let mut cursor = body.walk();
            for member in body.children(&mut cursor) {
                if !matches!(member.kind(), "function_declaration" | "method_declaration") {
                    continue;
                }
                if let Some(mut method_fact) =
                    self.process_dao_method(class_fqn, member, class_type_params)
                {
                    if dao_ann_ambiguous {
                        // Withhold SQL-derived accesses, sql_literals, AND return-type DTO
                        // enrichment mapping so ambiguous DAOs never emit inferred Room accesses.
                        method_fact.incomplete_coverage = true;
                        method_fact.sql_literals.clear();
                        method_fact.accesses.clear();
                        self.dao_return_types.remove(&(
                            class_fqn.to_string(),
                            method_fact.method_name.clone(),
                            method_fact.param_types.clone(),
                        ));
                    }
                    methods.push(method_fact);
                }
            }
        }

        // Report unresolved inheritance independently of locally declared methods (H8).
        if has_inheritance {
            methods.push(RoomDaoMethodFact {
                method_name: "<inherited>".to_string(),
                param_types: Vec::new(),
                sql_literals: Vec::new(),
                accesses: Vec::new(),
                incomplete_coverage: true,
                span: decl_span,
            });
        }

        self.daos.push(RoomDaoFact {
            class_fqn: class_fqn.to_string(),
            methods,
            span: decl_span,
        });
    }

    fn process_dao_method(
        &mut self,
        dao_fqn: &str,
        node: Node<'_>,
        class_type_params: &BTreeSet<String>,
    ) -> Option<RoomDaoMethodFact> {
        let anns = self.extract_annotations(node);
        let query_match = anns
            .iter()
            .map(|a| {
                self.imports
                    .resolve_room_annotation(&a.name, "Query", &self.local_annotation_names)
            })
            .find(|m| m.is_candidate());
        let has_query = query_match.is_some();
        let write_match = anns
            .iter()
            .flat_map(|a| {
                ["Insert", "Update", "Delete", "Upsert"]
                    .into_iter()
                    .map(|short| {
                        self.imports.resolve_room_annotation(
                            &a.name,
                            short,
                            &self.local_annotation_names,
                        )
                    })
            })
            .find(|m| m.is_candidate());
        let has_write_ann = write_match.is_some();
        let raw_query_match = anns
            .iter()
            .map(|a| {
                self.imports
                    .resolve_room_annotation(&a.name, "RawQuery", &self.local_annotation_names)
            })
            .find(|m| m.is_candidate());
        let has_raw_query = raw_query_match.is_some();
        let txn_match = anns
            .iter()
            .map(|a| {
                self.imports.resolve_room_annotation(
                    &a.name,
                    "Transaction",
                    &self.local_annotation_names,
                )
            })
            .find(|m| m.is_candidate());
        let has_transaction = txn_match.is_some();

        if !has_query && !has_write_ann && !has_raw_query && !has_transaction {
            return None;
        }

        let any_ambiguous = query_match == Some(AnnotationMatch::Ambiguous)
            || write_match == Some(AnnotationMatch::Ambiguous)
            || raw_query_match == Some(AnnotationMatch::Ambiguous)
            || txn_match == Some(AnnotationMatch::Ambiguous);

        let mut method_type_params = class_type_params.clone();
        self.collect_type_parameters(node, &mut method_type_params);

        let name_node = find_method_name(node)?;
        let method_name = self.text(name_node).trim().to_string();
        let (param_types, missing_param_type) = self.extract_method_param_types(node);
        let span = self.span(node);

        // Register return type for DTO enrichment ONLY when the method has an exact, unambiguous
        // projection-producing Room operation (`@Query` or `@RawQuery`). Never enrich ambiguous
        // operations or standalone `@Transaction` methods!
        let eligible_for_dto_enrichment = !any_ambiguous
            && (query_match == Some(AnnotationMatch::Exact)
                || raw_query_match == Some(AnnotationMatch::Exact));
        if eligible_for_dto_enrichment && let Some(ret_type) = self.extract_method_return_type(node) {
            if let Some(unwrapped) = unwrap_container_type(&ret_type) {
                let resolved_ret = self.imports.resolve(
                    &unwrapped,
                    &self.package,
                    &self.local_types,
                    &method_type_params,
                );
                if !resolved_ret.is_empty() {
                    self.dao_return_types.insert(
                        (dao_fqn.to_string(), method_name.clone(), param_types.clone()),
                        resolved_ret,
                    );
                }
            } else {
                // Unsupported wrapper return type (e.g. `Map<User, List<Role>>`) -> incomplete coverage.
                self.dao_unwrapped_return_failed.insert((
                    dao_fqn.to_string(),
                    method_name.clone(),
                    param_types.clone(),
                ));
            }
        }

        let mut sql_literals = Vec::new();
        let mut accesses = Vec::new();
        let mut incomplete_coverage = any_ambiguous;

        // @Query — never persist raw SQL literals when annotation ownership is ambiguous (H6)!
        if query_match == Some(AnnotationMatch::Exact) {
            for ann in &anns {
                if self
                    .imports
                    .is_room_annotation(&ann.name, "Query", &self.local_annotation_names)
                {
                    let raw_sql_arg = find_arg_value(ann, "value").or_else(|| {
                        ann.args
                            .first()
                            .filter(|a| a.name.is_none())
                            .map(|a| a.raw_value.clone())
                    });
                    let is_java = self.grammar == SyntaxGrammar::Java;
                    match raw_sql_arg.and_then(|r| decode_static_sql_expr(&r, is_java)) {
                        Some(sql) => {
                            let analysis = dao_sql::analyze_sql(&sql);
                            if analysis.incomplete_coverage {
                                incomplete_coverage = true;
                            }
                            for acc in analysis.accesses {
                                if !accesses.contains(&acc) {
                                    accesses.push(acc);
                                }
                            }
                            sql_literals.push(sql);
                        }
                        None => {
                            incomplete_coverage = true;
                        }
                    }
                }
            }
        }

        // @Insert / @Update / @Delete / @Upsert
        for ann in &anns {
            if self
                .imports
                .is_room_annotation(&ann.name, "Insert", &self.local_annotation_names)
                || self
                    .imports
                    .is_room_annotation(&ann.name, "Update", &self.local_annotation_names)
                || self
                    .imports
                    .is_room_annotation(&ann.name, "Delete", &self.local_annotation_names)
                || self
                    .imports
                    .is_room_annotation(&ann.name, "Upsert", &self.local_annotation_names)
            {
                if let Some(entity_raw) = find_arg_value(ann, "entity") {
                    if let Some(entity_ref) = extract_single_class_ref(&entity_raw) {
                        let fqn = self.imports.resolve(
                            &entity_ref,
                            &self.package,
                            &self.local_types,
                            &method_type_params,
                        );
                        if method_type_params.contains(&fqn) {
                            incomplete_coverage = true;
                        } else {
                            let acc = (RoomAccessKind::SqlWrite, fqn);
                            if !accesses.contains(&acc) {
                                accesses.push(acc);
                            }
                        }
                    } else {
                        incomplete_coverage = true;
                    }
                } else {
                    if missing_param_type || param_types.is_empty() {
                        incomplete_coverage = true;
                    }
                    for pt in &param_types {
                        if let Some(unwrapped) = unwrap_container_type(pt) {
                            if method_type_params.contains(&unwrapped) {
                                incomplete_coverage = true;
                                continue;
                            }
                            let fqn = self.imports.resolve(
                                &unwrapped,
                                &self.package,
                                &self.local_types,
                                &method_type_params,
                            );
                            let acc = (RoomAccessKind::SqlWrite, fqn);
                            if !accesses.contains(&acc) {
                                accesses.push(acc);
                            }
                        } else {
                            incomplete_coverage = true;
                        }
                    }
                }
            }
        }

        // @RawQuery(observedEntities = [...])
        for ann in &anns {
            if self
                .imports
                .is_room_annotation(&ann.name, "RawQuery", &self.local_annotation_names)
            {
                incomplete_coverage = true;
                if let Some(obs_raw) = find_arg_value(ann, "observedEntities") {
                    for ent_ref in extract_class_refs(&obs_raw) {
                        let fqn = self.imports.resolve(
                            &ent_ref,
                            &self.package,
                            &self.local_types,
                            &method_type_params,
                        );
                        let acc = (RoomAccessKind::InvalidationDependency, fqn);
                        if !accesses.contains(&acc) {
                            accesses.push(acc);
                        }
                    }
                }
            }
        }

        // Standalone @Transaction method without direct Room op.
        if has_transaction && !has_query && !has_write_ann && !has_raw_query {
            incomplete_coverage = true;
        }

        Some(RoomDaoMethodFact {
            method_name,
            param_types,
            sql_literals,
            accesses,
            incomplete_coverage,
            span,
        })
    }

    fn process_dto(
        &mut self,
        class_fqn: &str,
        decl_span: Span,
        node: Node<'_>,
        type_params: &BTreeSet<String>,
    ) {
        let mut embedded = Vec::new();
        let mut relations = Vec::new();
        let mut declared_fields = Vec::new();

        if let Some(ctor) = child_of_kind(node, "primary_constructor") {
            let params_container = child_of_kind(ctor, "class_parameters").unwrap_or(ctor);
            let mut cursor = params_container.walk();
            for cp in params_container.children(&mut cursor) {
                if cp.kind() == "class_parameter" {
                    match self.extract_effective_column_name(cp) {
                        ColumnNameOutcome::Name(col_name) => declared_fields.push(col_name),
                        ColumnNameOutcome::Unresolved => {
                            self.unresolved_field_types.insert(class_fqn.to_string());
                        }
                        ColumnNameOutcome::NotAColumn => {}
                    }
                    self.extract_dto_member(cp, type_params, &mut embedded, &mut relations);
                }
            }
        }

        if let Some(body) = child_of_kind(node, "class_body") {
            let mut cursor = body.walk();
            for member in body.children(&mut cursor) {
                if matches!(member.kind(), "property_declaration" | "field_declaration") {
                    match self.extract_effective_column_name(member) {
                        ColumnNameOutcome::Name(col_name) => declared_fields.push(col_name),
                        ColumnNameOutcome::Unresolved => {
                            self.unresolved_field_types.insert(class_fqn.to_string());
                        }
                        ColumnNameOutcome::NotAColumn => {}
                    }
                    self.extract_dto_member(member, type_params, &mut embedded, &mut relations);
                }
            }
        }

        if !declared_fields.is_empty() {
            self.type_fields
                .insert(class_fqn.to_string(), declared_fields);
        }

        if !embedded.is_empty() || !relations.is_empty() {
            self.dtos.push(DtoFact {
                class_fqn: class_fqn.to_string(),
                embedded,
                relations,
                span: decl_span,
            });
        }
    }

    /// Resolves the effective SQLite column name for a DTO/entity property, strictly separating
    /// intentionally ignored/wrapper fields (`NotAColumn`) from non-literal `@ColumnInfo(name = CONST)`
    /// expressions (`Unresolved`).
    fn extract_effective_column_name(&self, member: Node<'_>) -> ColumnNameOutcome {
        let anns = self.extract_annotations(member);
        if anns.iter().any(|a| {
            self.imports
                .is_room_annotation(&a.name, "Embedded", &self.local_annotation_names)
                || self
                    .imports
                    .is_room_annotation(&a.name, "Relation", &self.local_annotation_names)
                || self
                    .imports
                    .is_room_annotation(&a.name, "Ignore", &self.local_annotation_names)
        }) {
            return ColumnNameOutcome::NotAColumn;
        }
        if let Some(ci) = anns.iter().find(|a| {
            self.imports
                .is_room_annotation(&a.name, "ColumnInfo", &self.local_annotation_names)
        }) && let Some(raw) = find_arg_value(ci, "name")
        {
            return match decode_string_literal(&raw) {
                Some(name) => ColumnNameOutcome::Name(name),
                None => ColumnNameOutcome::Unresolved,
            };
        }
        match self.extract_property_name(member) {
            Some(n) => ColumnNameOutcome::Name(n),
            None => ColumnNameOutcome::Unresolved,
        }
    }

    fn extract_dto_member(
        &self,
        member: Node<'_>,
        type_params: &BTreeSet<String>,
        embedded: &mut Vec<DtoEmbeddedFact>,
        relations: &mut Vec<DtoRelationFact>,
    ) {
        let anns = self.extract_annotations(member);
        if anns.is_empty() {
            return;
        }
        let prop_name = self.extract_property_name(member).unwrap_or_default();
        let prop_type = self.extract_property_type(member).unwrap_or_default();
        let unwrapped_type = unwrap_container_type(&prop_type).unwrap_or_else(|| prop_type.clone());
        let property_type_fqn =
            self.imports
                .resolve(&unwrapped_type, &self.package, &self.local_types, type_params);
        let span = self.span(member);

        if let Some(emb_ann) = anns.iter().find(|a| {
            self.imports
                .is_room_annotation(&a.name, "Embedded", &self.local_annotation_names)
        }) {
            let (prefix, prefix_unresolved) = match find_arg_value(emb_ann, "prefix") {
                None => (None, false),
                Some(r) => match decode_string_literal(&r) {
                    Some(p) => (Some(p), false),
                    None => (None, true),
                },
            };
            embedded.push(DtoEmbeddedFact {
                property_name: prop_name.clone(),
                target_type_fqn: property_type_fqn.clone(),
                prefix,
                prefix_unresolved,
                span,
            });
        }

        if let Some(rel_ann) = anns.iter().find(|a| {
            self.imports
                .is_room_annotation(&a.name, "Relation", &self.local_annotation_names)
        }) {
            let explicit_entity =
                find_arg_value(rel_ann, "entity").and_then(|r| extract_single_class_ref(&r));
            let entity_type_fqn = match explicit_entity {
                Some(ref r) => {
                    self.imports
                        .resolve(r, &self.package, &self.local_types, type_params)
                }
                None => property_type_fqn.clone(),
            };

            let junction_type_fqn = find_arg_value(rel_ann, "associateBy")
                .and_then(|raw| {
                    extract_all_nested_calls(&raw).into_iter().find(|(cname, _)| {
                        self.imports.is_room_annotation(
                            cname,
                            "Junction",
                            &self.local_annotation_names,
                        )
                    })
                })
                .and_then(|(_, call)| {
                    find_kv_in_call(&call, "value")
                        .or_else(|| first_positional_arg(&call))
                        .and_then(|v| extract_single_class_ref(&v))
                })
                .map(|r| {
                    self.imports
                        .resolve(&r, &self.package, &self.local_types, type_params)
                });

            relations.push(DtoRelationFact {
                property_name: prop_name,
                entity_type_fqn,
                property_type_fqn,
                junction_type_fqn,
                span,
            });
        }
    }

    fn extract_annotations(&self, node: Node<'_>) -> Vec<ParsedAnnotation> {
        let mut out = Vec::new();
        let Some(mods) = child_of_kind(node, "modifiers") else {
            return out;
        };
        let mut cursor = mods.walk();
        for child in mods.children(&mut cursor) {
            if matches!(child.kind(), "annotation" | "marker_annotation")
                && let Some(ann) = self.parse_annotation_node(child)
            {
                out.push(ann);
            }
        }
        out
    }

    fn parse_annotation_node(&self, node: Node<'_>) -> Option<ParsedAnnotation> {
        let span = self.span(node);
        let raw = self.text(node).trim();
        let mut stripped = raw.strip_prefix('@').unwrap_or(raw).trim();
        for target in [
            "field", "param", "get", "set", "property", "delegate", "receiver", "setparam",
        ] {
            if let Some(rest) = stripped.strip_prefix(target)
                && let Some(after_colon) = rest.trim_start().strip_prefix(':')
            {
                stripped = after_colon.trim_start();
                break;
            }
        }
        let (name_part, args) = match stripped.find('(') {
            Some(idx) => {
                let name = stripped[..idx].trim().to_string();
                let rest = &stripped[idx..];
                let args = parse_balanced_args(rest);
                (name, args)
            }
            None => (stripped.to_string(), Vec::new()),
        };
        if name_part.is_empty() {
            None
        } else {
            Some(ParsedAnnotation {
                name: name_part,
                args,
                span,
            })
        }
    }

    /// Returns `(param_types, had_unextractable_param)`.
    fn extract_method_param_types(&self, node: Node<'_>) -> (Vec<String>, bool) {
        let mut out = Vec::new();
        let mut missing = false;
        match self.grammar {
            SyntaxGrammar::Kotlin => {
                if let Some(params) = child_of_kind(node, "function_value_parameters") {
                    let mut c = params.walk();
                    for p in params.children(&mut c) {
                        if p.kind() == "parameter" {
                            if let Some(ty_node) = find_kotlin_type_child(p) {
                                out.push(self.text(ty_node).trim().to_string());
                            } else {
                                missing = true;
                            }
                        }
                    }
                }
            }
            SyntaxGrammar::Java => {
                if let Some(params) = child_of_kind(node, "formal_parameters") {
                    let mut c = params.walk();
                    for p in params.children(&mut c) {
                        match p.kind() {
                            "formal_parameter" => {
                                if let Some(ty_node) = p.child_by_field_name("type") {
                                    out.push(self.text(ty_node).trim().to_string());
                                } else {
                                    missing = true;
                                }
                            }
                            // tree-sitter-java's `spread_parameter` has NO `type` field —
                            // locate the first type child directly!
                            "spread_parameter" => {
                                if let Some(ty_node) = find_java_type_child(p) {
                                    out.push(self.text(ty_node).trim().to_string());
                                } else {
                                    missing = true;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            SyntaxGrammar::Groovy => {}
        }
        (out, missing)
    }

    fn extract_method_return_type(&self, node: Node<'_>) -> Option<String> {
        match self.grammar {
            SyntaxGrammar::Kotlin => {
                let mut seen_params = false;
                let mut c = node.walk();
                for child in node.children(&mut c) {
                    if child.kind() == "function_value_parameters" {
                        seen_params = true;
                        continue;
                    }
                    if seen_params && is_kotlin_type_kind(child.kind()) {
                        return Some(self.text(child).trim().to_string());
                    }
                    if seen_params && child.kind() == "function_body" {
                        break;
                    }
                }
                None
            }
            SyntaxGrammar::Java => node
                .child_by_field_name("type")
                .map(|n| self.text(n).trim().to_string()),
            SyntaxGrammar::Groovy => None,
        }
    }

    fn extract_property_name(&self, node: Node<'_>) -> Option<String> {
        match self.grammar {
            SyntaxGrammar::Kotlin => {
                if node.kind() == "class_parameter" {
                    node.child_by_field_name("name")
                        .or_else(|| child_of_kind(node, "identifier"))
                        .map(|n| self.text(n).trim().to_string())
                } else {
                    child_of_kind(node, "variable_declaration")
                        .and_then(|vd| child_of_kind(vd, "identifier"))
                        .map(|n| self.text(n).trim().to_string())
                }
            }
            SyntaxGrammar::Java => child_of_kind(node, "variable_declarator")
                .and_then(|vd| vd.child_by_field_name("name"))
                .map(|n| self.text(n).trim().to_string()),
            SyntaxGrammar::Groovy => None,
        }
    }

    fn extract_property_type(&self, node: Node<'_>) -> Option<String> {
        match self.grammar {
            SyntaxGrammar::Kotlin => {
                if node.kind() == "class_parameter" {
                    find_kotlin_type_child(node).map(|n| self.text(n).trim().to_string())
                } else {
                    let vd = child_of_kind(node, "variable_declaration")?;
                    find_kotlin_type_child(vd).map(|n| self.text(n).trim().to_string())
                }
            }
            SyntaxGrammar::Java => node
                .child_by_field_name("type")
                .map(|n| self.text(n).trim().to_string()),
            SyntaxGrammar::Groovy => None,
        }
    }
}

fn has_annotation_modifier(node: Node<'_>, source: &str) -> bool {
    let Some(mods) = child_of_kind(node, "modifiers") else {
        return false;
    };
    let mut c = mods.walk();
    mods.children(&mut c).any(|m| {
        m.kind() == "class_modifier"
            && source[m.start_byte()..m.end_byte()].trim() == "annotation"
    })
}

fn is_kotlin_type_kind(kind: &str) -> bool {
    matches!(
        kind,
        "user_type"
            | "nullable_type"
            | "non_nullable_type"
            | "parenthesized_type"
            | "function_type"
            | "type"
    )
}

fn find_kotlin_type_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .find(|c| is_kotlin_type_kind(c.kind()))
}

fn find_java_type_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).find(|c| {
        matches!(
            c.kind(),
            "type_identifier"
                | "scoped_type_identifier"
                | "generic_type"
                | "array_type"
                | "integral_type"
                | "floating_point_type"
                | "boolean_type"
                | "annotated_type"
        )
    })
}

fn child_of_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).find(|c| c.kind() == kind)
}

fn find_type_name(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("name")
        .or_else(|| child_of_kind(node, "identifier"))
        .or_else(|| child_of_kind(node, "type_identifier"))
}

fn find_method_name(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("name")
        .or_else(|| child_of_kind(node, "identifier"))
}

fn find_arg_value(ann: &ParsedAnnotation, name: &str) -> Option<String> {
    ann.args
        .iter()
        .find(|a| a.name.as_deref() == Some(name))
        .map(|a| a.raw_value.clone())
}

fn parse_rename_table_args(args: &[ParsedArg]) -> Option<AutoMigrationSpecKind> {
    let from = args
        .iter()
        .find(|a| a.name.as_deref() == Some("fromTableName"))
        .and_then(|a| decode_string_literal(&a.raw_value))?;
    let to = args
        .iter()
        .find(|a| a.name.as_deref() == Some("toTableName"))
        .and_then(|a| decode_string_literal(&a.raw_value))?;
    Some(AutoMigrationSpecKind::RenameTable {
        from_table_name: from,
        to_table_name: to,
    })
}

fn parse_rename_table_kv(call: &str) -> Option<AutoMigrationSpecKind> {
    Some(AutoMigrationSpecKind::RenameTable {
        from_table_name: decode_string_literal(&find_kv_in_call(call, "fromTableName")?)?,
        to_table_name: decode_string_literal(&find_kv_in_call(call, "toTableName")?)?,
    })
}

fn parse_rename_column_args(args: &[ParsedArg]) -> Option<AutoMigrationSpecKind> {
    let table = args
        .iter()
        .find(|a| a.name.as_deref() == Some("tableName"))
        .and_then(|a| decode_string_literal(&a.raw_value))?;
    let from = args
        .iter()
        .find(|a| a.name.as_deref() == Some("fromColumnName"))
        .and_then(|a| decode_string_literal(&a.raw_value))?;
    let to = args
        .iter()
        .find(|a| a.name.as_deref() == Some("toColumnName"))
        .and_then(|a| decode_string_literal(&a.raw_value))?;
    Some(AutoMigrationSpecKind::RenameColumn {
        table_name: table,
        from_column_name: from,
        to_column_name: to,
    })
}

fn parse_rename_column_kv(call: &str) -> Option<AutoMigrationSpecKind> {
    Some(AutoMigrationSpecKind::RenameColumn {
        table_name: decode_string_literal(&find_kv_in_call(call, "tableName")?)?,
        from_column_name: decode_string_literal(&find_kv_in_call(call, "fromColumnName")?)?,
        to_column_name: decode_string_literal(&find_kv_in_call(call, "toColumnName")?)?,
    })
}

fn parse_delete_table_args(args: &[ParsedArg]) -> Option<AutoMigrationSpecKind> {
    let table = args
        .iter()
        .find(|a| a.name.as_deref() == Some("tableName"))
        .and_then(|a| decode_string_literal(&a.raw_value))?;
    Some(AutoMigrationSpecKind::DeleteTable { table_name: table })
}

fn parse_delete_table_kv(call: &str) -> Option<AutoMigrationSpecKind> {
    Some(AutoMigrationSpecKind::DeleteTable {
        table_name: decode_string_literal(&find_kv_in_call(call, "tableName")?)?,
    })
}

fn parse_delete_column_args(args: &[ParsedArg]) -> Option<AutoMigrationSpecKind> {
    let table = args
        .iter()
        .find(|a| a.name.as_deref() == Some("tableName"))
        .and_then(|a| decode_string_literal(&a.raw_value))?;
    let column = args
        .iter()
        .find(|a| a.name.as_deref() == Some("columnName"))
        .and_then(|a| decode_string_literal(&a.raw_value))?;
    Some(AutoMigrationSpecKind::DeleteColumn {
        table_name: table,
        column_name: column,
    })
}

fn parse_delete_column_kv(call: &str) -> Option<AutoMigrationSpecKind> {
    Some(AutoMigrationSpecKind::DeleteColumn {
        table_name: decode_string_literal(&find_kv_in_call(call, "tableName")?)?,
        column_name: decode_string_literal(&find_kv_in_call(call, "columnName")?)?,
    })
}

fn parse_balanced_args(text: &str) -> Vec<ParsedArg> {
    let trimmed = text.trim();
    let Some(inner) = strip_outer_parens(trimmed) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (_, _, segment) in split_top_level_commas(inner) {
        let seg = segment.trim();
        if seg.is_empty() {
            continue;
        }
        if let Some((k, v)) = split_top_level_equals(seg) {
            out.push(ParsedArg {
                name: Some(k.trim().to_string()),
                raw_value: v.trim().to_string(),
            });
        } else {
            out.push(ParsedArg {
                name: None,
                raw_value: seg.to_string(),
            });
        }
    }
    out
}

fn strip_outer_parens(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'(') {
        return None;
    }
    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(next) = skip_string_or_comment(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[1..i]);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<(usize, usize, &str)> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_or_comment(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b',' if paren == 0 && bracket == 0 && brace == 0 => {
                out.push((start, i, &s[start..i]));
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < s.len() {
        out.push((start, s.len(), &s[start..]));
    }
    out
}

fn split_top_level_equals(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_or_comment(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'=' if paren == 0 && bracket == 0 && brace == 0 => {
                let lhs = s[..i].trim();
                if lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && !lhs.is_empty() {
                    return Some((lhs, &s[i + 1..]));
                }
                return None;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn skip_string_or_comment(bytes: &[u8], i: usize) -> Option<usize> {
    if i + 2 < bytes.len() && &bytes[i..i + 3] == b"\"\"\"" {
        let mut j = i + 3;
        while j + 2 < bytes.len() {
            if &bytes[j..j + 3] == b"\"\"\"" {
                return Some(j + 3);
            }
            j += 1;
        }
        return Some(bytes.len());
    }
    if bytes[i] == b'"' {
        let mut j = i + 1;
        while j < bytes.len() {
            if bytes[j] == b'\\' {
                j += 2;
                continue;
            }
            if bytes[j] == b'"' {
                return Some(j + 1);
            }
            j += 1;
        }
        return Some(bytes.len());
    }
    if i + 1 < bytes.len() && &bytes[i..i + 2] == b"//" {
        let mut j = i + 2;
        while j < bytes.len() && bytes[j] != b'\n' {
            j += 1;
        }
        return Some(j);
    }
    if i + 1 < bytes.len() && &bytes[i..i + 2] == b"/*" {
        let mut j = i + 2;
        while j + 1 < bytes.len() {
            if &bytes[j..j + 2] == b"*/" {
                return Some(j + 2);
            }
            j += 1;
        }
        return Some(bytes.len());
    }
    None
}

/// Extracts all top-level `(callee_name, balanced_arg_inner)` pairs strictly using UTF-8-safe
/// byte-boundary checks (never slices `&str` on an arbitrary byte index!).
fn extract_all_nested_calls(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_or_comment(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i] == b'(' {
            // Scan backward strictly over ASCII identifier / `.` / `@` bytes (safe char boundaries).
            let mut end = i;
            while end > 0 && bytes[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            let mut start = end;
            while start > 0
                && (bytes[start - 1].is_ascii_alphanumeric()
                    || matches!(bytes[start - 1], b'_' | b'.' | b'@'))
            {
                start -= 1;
            }
            if start < end {
                let callee = raw[start..end].trim_start_matches('@').to_string();
                if let Some(inner) = strip_outer_parens(&raw[i..]) {
                    out.push((callee, inner.to_string()));
                    i += inner.len() + 2;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn find_kv_in_call(call_inner: &str, key: &str) -> Option<String> {
    for (_, _, seg) in split_top_level_commas(call_inner) {
        if let Some((k, v)) = split_top_level_equals(seg.trim())
            && k.trim() == key
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn first_positional_arg(call_inner: &str) -> Option<String> {
    let (_, _, seg) = split_top_level_commas(call_inner).into_iter().next()?;
    let t = seg.trim();
    if split_top_level_equals(t).is_some() || t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn decode_static_sql_expr(raw: &str, is_java: bool) -> Option<String> {
    let mut acc = String::new();
    let mut saw_part = false;
    let parts = split_top_level_plus(raw)?;
    for part in parts {
        let cleaned = strip_leading_trailing_comments(part);
        let s = decode_string_literal_for(cleaned, is_java)?;
        acc.push_str(&s);
        saw_part = true;
    }
    if saw_part { Some(acc) } else { None }
}

fn strip_leading_trailing_comments(mut s: &str) -> &str {
    loop {
        s = s.trim();
        if let Some(rest) = s.strip_prefix("/*") {
            let Some(end) = rest.find("*/") else {
                break;
            };
            s = &rest[end + 2..];
        } else if let Some(rest) = s.strip_prefix("//") {
            match rest.find('\n') {
                Some(nl) => s = &rest[nl + 1..],
                None => return "",
            }
        } else {
            break;
        }
    }
    loop {
        s = s.trim_end();
        if let Some(open) = s.rfind("/*")
            && s.ends_with("*/")
            && open + 2 <= s.len() - 2
        {
            s = &s[..open];
        } else {
            break;
        }
    }
    s.trim()
}

fn split_top_level_plus(s: &str) -> Option<Vec<&str>> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_or_comment(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(&s[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    out.push(&s[start..]);
    Some(out)
}

fn decode_string_literal(raw: &str) -> Option<String> {
    decode_string_literal_for(raw, false)
}

fn decode_string_literal_for(raw: &str, is_java: bool) -> Option<String> {
    let s = raw.trim();
    if s.starts_with("\"\"\"") && s.ends_with("\"\"\"") && s.len() >= 6 {
        let inner = &s[3..s.len() - 3];
        if !is_java && inner.contains('$') {
            return None;
        }
        return Some(inner.to_string());
    }
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        let inner = &s[1..s.len() - 1];
        if !is_java && contains_unescaped_dollar(inner) {
            return None;
        }
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next()? {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\'' => out.push('\''),
                    '\\' => out.push('\\'),
                    '$' => out.push('$'),
                    _ => return None,
                }
            } else {
                out.push(ch);
            }
        }
        return Some(out);
    }
    None
}

fn contains_unescaped_dollar(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'$' {
            return true;
        }
        i += 1;
    }
    false
}

fn extract_single_class_ref(raw: &str) -> Option<String> {
    let refs = extract_class_refs(raw);
    if refs.len() == 1 {
        refs.into_iter().next()
    } else {
        None
    }
}

fn extract_class_refs(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("arrayOf(")
        .and_then(|s| s.strip_suffix(')'))
    {
        trimmed = inner.trim();
    }
    trimmed = trimmed
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_start_matches('{')
        .trim_end_matches('}');
    for (_, _, seg) in split_top_level_commas(trimmed) {
        let t = seg.trim();
        let cleaned = t
            .strip_suffix("::class")
            .or_else(|| t.strip_suffix("::class.java"))
            .or_else(|| t.strip_suffix(".class"))
            .map(str::trim);
        if let Some(c) = cleaned
            && !c.is_empty()
        {
            out.push(c.to_string());
        }
    }
    out
}

fn unwrap_container_type(raw: &str) -> Option<String> {
    let mut cur = raw.trim().trim_end_matches('?').trim();
    for _ in 0..4 {
        cur = cur
            .strip_prefix("out ")
            .or_else(|| cur.strip_prefix("in "))
            .or_else(|| cur.strip_prefix("? extends "))
            .or_else(|| cur.strip_prefix("? super "))
            .map(str::trim)
            .unwrap_or(cur);
        let Some((outer, inner_rest)) = cur.split_once('<') else {
            break;
        };
        let outer_simple = outer.rsplit('.').next().unwrap_or(outer).trim();
        if matches!(
            outer_simple,
            "Flow"
                | "LiveData"
                | "List"
                | "MutableList"
                | "Set"
                | "MutableSet"
                | "Collection"
                | "Iterable"
                | "Array"
                | "Single"
                | "Maybe"
                | "Observable"
                | "Flowable"
                | "PagingSource"
                | "Optional"
        ) && let Some(close) = inner_rest.rfind('>')
        {
            let inside = inner_rest[..close].trim();
            let selected = if outer_simple == "PagingSource" {
                let parts = split_top_level_commas(inside);
                if parts.len() == 2 {
                    parts[1].2.trim()
                } else {
                    return None;
                }
            } else {
                inside
            };
            cur = selected.trim_end_matches('?').trim();
            continue;
        }
        return None;
    }
    let cur = cur
        .strip_prefix("out ")
        .or_else(|| cur.strip_prefix("in "))
        .or_else(|| cur.strip_prefix("? extends "))
        .or_else(|| cur.strip_prefix("? super "))
        .map(str::trim)
        .unwrap_or(cur);
    let cleaned = cur
        .trim_start_matches("vararg ")
        .trim_end_matches("[]")
        .trim_end_matches("...")
        .trim_end_matches('?')
        .trim();
    if cleaned.is_empty() || cleaned.contains('<') {
        None
    } else {
        Some(cleaned.to_string())
    }
}

fn extract_clean_package_name(node: Node<'_>, source: &str) -> Option<String> {
    let mut segments = Vec::new();
    let mut stack = Vec::new();
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if matches!(ch.kind(), "qualified_identifier" | "scoped_identifier" | "identifier" | "simple_identifier") {
            stack.push(ch);
            break;
        }
    }
    while let Some(curr) = stack.pop() {
        if matches!(curr.kind(), "line_comment" | "block_comment" | "comment") {
            continue;
        }
        match curr.kind() {
            "identifier" | "simple_identifier" => {
                let raw = source.get(curr.byte_range())?.trim();
                if raw.is_empty()
                    || raw.starts_with('`')
                    || raw.ends_with('`')
                    || !raw.chars().all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '$')
                {
                    return None;
                }
                segments.push(raw.to_string());
            }
            "qualified_identifier" | "scoped_identifier" => {
                let mut children = Vec::new();
                let mut cc = curr.walk();
                for ch in curr.children(&mut cc) {
                    if !matches!(ch.kind(), "line_comment" | "block_comment" | "comment" | ".") {
                        children.push(ch);
                    }
                }
                for ch in children.into_iter().rev() {
                    stack.push(ch);
                }
            }
            _ => return None,
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("."))
    }
}

fn parse_const_int_literal(raw: &str, is_java: bool) -> Option<i32> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (neg, body) = match s.strip_prefix('-') {
        Some(rest) => (true, rest.trim()),
        None => (false, s),
    };
    if body.is_empty() || body.starts_with('_') || body.ends_with('_') {
        return None;
    }
    let (radix, digits) = if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        (16, h)
    } else if let Some(b) = body.strip_prefix("0b").or_else(|| body.strip_prefix("0B")) {
        (2, b)
    } else if is_java && body.len() > 1 && body.starts_with('0') && body.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
        (8, &body[1..])
    } else {
        (10, body)
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return None;
    }
    let cleaned = digits.replace('_', "");
    let unsigned = u32::from_str_radix(&cleaned, radix).ok()?;
    if neg {
        if unsigned == (i32::MAX as u32) + 1 {
            Some(i32::MIN)
        } else {
            i32::try_from(unsigned).ok().map(|v| -v)
        }
    } else {
        i32::try_from(unsigned).ok()
    }
}

fn resolve_db_version_scoped(
    raw: &str,
    owner_rel: &str,
    is_java: bool,
    consts: &BTreeMap<(String, bool, String), Option<i32>>,
) -> Option<i32> {
    if let Some(v) = parse_const_int_literal(raw, is_java) {
        return Some(v);
    }
    let key = raw.trim();
    if let Some((owner_part, name_part)) = key.rsplit_once('.') {
        // Explicit qualified reference (`MyDb.VERSION`, `MyDb.Companion.VERSION`, `Consts.VERSION`).
        if let Some(v) = consts.get(&(owner_part.to_string(), false, name_part.to_string())) {
            return *v;
        }
        if let Some(v) = consts.get(&(owner_part.to_string(), true, name_part.to_string())) {
            return *v;
        }
        let qualified = if owner_rel.is_empty() {
            owner_part.to_string()
        } else {
            format!("{owner_rel}.{owner_part}")
        };
        if let Some(v) = consts.get(&(qualified.clone(), false, name_part.to_string())) {
            return *v;
        }
        if let Some(v) = consts.get(&(qualified, true, name_part.to_string())) {
            return *v;
        }
        return None;
    }
    // Unqualified lookup: enclosing companion/class -> enclosing scopes -> file top-level.
    let mut scope = owner_rel;
    loop {
        if let Some(v) = consts.get(&(scope.to_string(), true, key.to_string())) {
            return *v;
        }
        if let Some(v) = consts.get(&(scope.to_string(), false, key.to_string())) {
            return *v;
        }
        if scope.is_empty() {
            break;
        }
        scope = scope.rsplit_once('.').map(|(p, _)| p).unwrap_or("");
    }
    None
}

fn resolve_str_const_scoped(
    raw: &str,
    owner_rel: &str,
    is_java: bool,
    consts: &BTreeMap<(String, bool, String), Option<String>>,
) -> Option<String> {
    if let Some(s) = decode_string_literal_for(raw, is_java) {
        return Some(s);
    }
    let key = raw.trim();
    if let Some((owner_part, name_part)) = key.rsplit_once('.') {
        if let Some(v) = consts.get(&(owner_part.to_string(), false, name_part.to_string())) {
            return v.clone();
        }
        if let Some(v) = consts.get(&(owner_part.to_string(), true, name_part.to_string())) {
            return v.clone();
        }
        let qualified = if owner_rel.is_empty() {
            owner_part.to_string()
        } else {
            format!("{owner_rel}.{owner_part}")
        };
        if let Some(v) = consts.get(&(qualified.clone(), false, name_part.to_string())) {
            return v.clone();
        }
        if let Some(v) = consts.get(&(qualified, true, name_part.to_string())) {
            return v.clone();
        }
        return None;
    }
    let mut scope = owner_rel;
    loop {
        if let Some(v) = consts.get(&(scope.to_string(), true, key.to_string())) {
            return v.clone();
        }
        if let Some(v) = consts.get(&(scope.to_string(), false, key.to_string())) {
            return v.clone();
        }
        if scope.is_empty() {
            break;
        }
        scope = scope.rsplit_once('.').map(|(p, _)| p).unwrap_or("");
    }
    None
}
