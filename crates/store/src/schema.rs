//! Canonical SQLite schema (`STRICT`, 22 tables, 24 indexes, `PRAGMA user_version = 3`),
//! 4-state DB lifecycle inspection, metadata helpers, and error mapping.

use std::collections::{BTreeMap, BTreeSet};

use analysis::contracts::{EXTRACTOR_VERSION, QUERY_SEMANTICS_VERSION, RESOLVER_VERSION};
use analysis::provenance::ReasonCode;
use analysis::source::RepoPath;
use rusqlite::{Connection, ErrorCode, OptionalExtension};

use crate::{SnapshotIdentity, SnapshotMeta, StoreError};

/// Sole physical schema compatibility gate (`PRAGMA user_version`).
pub const SCHEMA_USER_VERSION: i64 = 3;

/// Minimum bundled SQLite version required for WAL-reset corruption safety + `STRICT` tables.
pub const MIN_SQLITE_VERSION: (u32, u32, u32) = (3, 51, 3);

pub const META_EXTRACTOR_VERSION: &str = "extractor_version";
pub const META_RESOLVER_VERSION: &str = "resolver_version";
pub const META_RESOLUTION_OPTIONS_HASH: &str = "resolution_options_hash";
pub const META_REPO_CONFIG_HASH: &str = "repo_config_hash";
pub const META_CONFIG_ASSUMPTIONS_JSON: &str = "config_assumptions_json";
pub const META_DB_INSTANCE_ID: &str = "db_instance_id";
pub const META_CANONICAL_ANALYSIS_ROOT: &str = "canonical_analysis_root";
pub const META_ROOT_PROJECT_NAME: &str = "root_project_name";
pub const META_SETTINGS_PATH_FROM_REPO: &str = "settings_path_from_repo";
pub const META_INPUT_MANIFEST_DIGEST: &str = "input_manifest_digest";
pub const META_CANONICAL_DIGEST: &str = "canonical_digest";
pub const META_WRITE_GENERATION: &str = "write_generation";
pub const META_GIT_COMMIT: &str = "git_commit";
pub const META_GIT_DIRTY: &str = "git_dirty";
pub const META_INDEXED_AT: &str = "indexed_at";

/// Exact list of all 22 `STRICT` tables defined in `MASTER_SPEC.md` §6.
pub const EXPECTED_TABLES: &[&str] = &[
    "meta",
    "files",
    "domain_state",
    "nodes",
    "edges",
    "node_evidence",
    "edge_evidence",
    "diagnostics",
    "gradle_deps",
    "room_schema_histories",
    "room_schema_versions",
    "room_tables",
    "room_columns",
    "room_indices",
    "room_fks",
    "manifest_files",
    "manifest_components",
    "manifest_intent_filters",
    "di_modules",
    "di_bindings",
    "di_exposes",
    "di_requests",
];

/// Exact list of all 24 explicit indexes defined in `MASTER_SPEC.md` §6.
pub const EXPECTED_INDEXES: &[&str] = &[
    "edges_from_kind",
    "edges_to_kind",
    "edges_domain",
    "nodes_domain",
    "nodes_kind_lbl",
    "node_ev_file",
    "edge_ev_file",
    "diag_domain_rsn",
    "diag_file",
    "diag_related_node",
    "gradle_dep_s",
    "room_history_db",
    "room_tbl_lookup",
    "room_col_tbl",
    "room_idx_tbl",
    "room_fk_from",
    "mc_kind_exported",
    "manifest_component_file",
    "mif_comp",
    "di_lookup",
    "di_binding_project",
    "di_expose_registration",
    "di_request_owner",
    "di_request_lookup",
];

/// Mandatory `meta` keys present in every `Published` snapshot.
const REQUIRED_PUBLISHED_META_KEYS: &[&str] = &[
    META_EXTRACTOR_VERSION,
    META_RESOLVER_VERSION,
    META_RESOLUTION_OPTIONS_HASH,
    META_DB_INSTANCE_ID,
    META_CANONICAL_ANALYSIS_ROOT,
    META_INPUT_MANIFEST_DIGEST,
    META_CANONICAL_DIGEST,
    META_WRITE_GENERATION,
    META_INDEXED_AT,
];

/// 4-state database initialization lifecycle (per `MASTER_SPEC.md` §7.1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DbState {
    Uninitialized,
    InitializedUnpublished { db_instance_id: String },
    Published(Box<SnapshotMeta>),
    IncompatibleVersion(i64),
    Inconsistent(String),
}

/// Generates the full canonical DDL script (without surrounding `BEGIN`/`COMMIT`) using
/// [`ReasonCode::sql_check_list`] as the single source of truth for reason-code `CHECK`s.
pub fn ddl_statements_sql() -> String {
    let reasons = ReasonCode::sql_check_list();
    format!(
        r#"
CREATE TABLE meta (
    key   TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE files (
    file_id           INTEGER PRIMARY KEY,
    path              TEXT NOT NULL UNIQUE,
    content_sha256    BLOB NOT NULL CHECK(length(content_sha256) = 32),
    byte_len          INTEGER NOT NULL CHECK(byte_len >= 0),
    parser_kind       TEXT NOT NULL CHECK(parser_kind IN (
                          'kotlin','java','toml','xml','json',
                          'gradle_kts','gradle_groovy','properties'
                      )),
    extractor_version INTEGER NOT NULL,
    parse_status      TEXT NOT NULL CHECK(parse_status IN ('ok','partial','error')),
    facts_hash        BLOB NOT NULL CHECK(length(facts_hash) = 32),
    facts_blob        BLOB NOT NULL
) STRICT;

CREATE TABLE domain_state (
    domain       TEXT PRIMARY KEY NOT NULL CHECK(domain IN ('gradle','room','manifest','di')),
    input_digest BLOB NOT NULL CHECK(length(input_digest) = 32)
) STRICT;

CREATE TABLE nodes (
    id            TEXT PRIMARY KEY NOT NULL,
    domain        TEXT NOT NULL CHECK(domain IN ('gradle','room','manifest','di')),
    kind          TEXT NOT NULL,
    label         TEXT NOT NULL,
    knowledge     TEXT NOT NULL CHECK(knowledge IN ('declared','derived','heuristic','unresolved')),
    reason_code   TEXT CHECK(reason_code IS NULL OR reason_code IN ({reasons})),
    reason_detail TEXT,
    semantic_json TEXT NOT NULL CHECK(json_valid(semantic_json) AND json_type(semantic_json) = 'object'),
    semantic_hash BLOB NOT NULL CHECK(length(semantic_hash) = 32),
    CHECK(
        (knowledge IN ('declared','derived') AND reason_code IS NULL) OR
        (knowledge IN ('heuristic','unresolved') AND reason_code IS NOT NULL)
    )
) STRICT;

CREATE TABLE edges (
    id            TEXT PRIMARY KEY NOT NULL,
    domain        TEXT NOT NULL CHECK(domain IN ('gradle','room','manifest','di')),
    kind          TEXT NOT NULL,
    from_id       TEXT NOT NULL REFERENCES nodes(id) DEFERRABLE INITIALLY DEFERRED,
    to_id         TEXT NOT NULL REFERENCES nodes(id) DEFERRABLE INITIALLY DEFERRED,
    knowledge     TEXT NOT NULL CHECK(knowledge IN ('declared','derived','heuristic','unresolved')),
    reason_code   TEXT CHECK(reason_code IS NULL OR reason_code IN ({reasons})),
    reason_detail TEXT,
    semantic_json TEXT NOT NULL CHECK(json_valid(semantic_json) AND json_type(semantic_json) = 'object'),
    semantic_hash BLOB NOT NULL CHECK(length(semantic_hash) = 32),
    CHECK(
        (knowledge IN ('declared','derived') AND reason_code IS NULL) OR
        (knowledge IN ('heuristic','unresolved') AND reason_code IS NOT NULL)
    )
) STRICT;

CREATE TABLE node_evidence (
    node_id      TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    file_id      INTEGER NOT NULL REFERENCES files(file_id) ON DELETE RESTRICT,
    line         INTEGER NOT NULL CHECK(line >= 1),
    col          INTEGER NOT NULL CHECK(col >= 1),
    end_line     INTEGER CHECK(end_line IS NULL OR end_line >= 1),
    end_col      INTEGER CHECK(end_col IS NULL OR end_col >= 1),
    snippet_role TEXT NOT NULL,
    PRIMARY KEY(node_id, file_id, line, col, snippet_role),
    CHECK(
        (end_line IS NULL AND end_col IS NULL) OR
        (end_line IS NOT NULL AND end_col IS NOT NULL AND (end_line > line OR (end_line = line AND end_col >= col)))
    )
) STRICT;

CREATE TABLE edge_evidence (
    edge_id      TEXT NOT NULL REFERENCES edges(id) ON DELETE CASCADE,
    file_id      INTEGER NOT NULL REFERENCES files(file_id) ON DELETE RESTRICT,
    line         INTEGER NOT NULL CHECK(line >= 1),
    col          INTEGER NOT NULL CHECK(col >= 1),
    end_line     INTEGER CHECK(end_line IS NULL OR end_line >= 1),
    end_col      INTEGER CHECK(end_col IS NULL OR end_col >= 1),
    snippet_role TEXT NOT NULL,
    PRIMARY KEY(edge_id, file_id, line, col, snippet_role),
    CHECK(
        (end_line IS NULL AND end_col IS NULL) OR
        (end_line IS NOT NULL AND end_col IS NOT NULL AND (end_line > line OR (end_line = line AND end_col >= col)))
    )
) STRICT;

CREATE TABLE diagnostics (
    id              TEXT PRIMARY KEY NOT NULL,
    domain          TEXT NOT NULL CHECK(domain IN ('gradle','room','manifest','di','file')),
    severity        TEXT NOT NULL CHECK(severity IN ('error','warning','info')),
    reason_code     TEXT NOT NULL CHECK(reason_code IN ({reasons})),
    message_key     TEXT NOT NULL,
    params_json     TEXT NOT NULL CHECK(json_valid(params_json) AND json_type(params_json) = 'object'),
    semantic_hash   BLOB NOT NULL CHECK(length(semantic_hash) = 32),
    file_id         INTEGER REFERENCES files(file_id) ON DELETE RESTRICT,
    line            INTEGER CHECK(line IS NULL OR line >= 1),
    col             INTEGER CHECK(col IS NULL OR col >= 1),
    end_line        INTEGER CHECK(end_line IS NULL OR end_line >= 1),
    end_col         INTEGER CHECK(end_col IS NULL OR end_col >= 1),
    related_node_id TEXT REFERENCES nodes(id) DEFERRABLE INITIALLY DEFERRED,
    CHECK(domain != 'file' OR file_id IS NOT NULL),
    CHECK(
        (file_id IS NULL AND line IS NULL AND col IS NULL AND end_line IS NULL AND end_col IS NULL) OR
        (file_id IS NOT NULL AND line IS NOT NULL AND col IS NOT NULL)
    ),
    CHECK(
        (line IS NULL AND end_line IS NULL AND end_col IS NULL) OR
        (end_line IS NULL AND end_col IS NULL) OR
        (end_line IS NOT NULL AND end_col IS NOT NULL AND (end_line > line OR (end_line = line AND end_col >= col)))
    )
) STRICT;

CREATE TABLE gradle_deps (
    edge_id                 TEXT PRIMARY KEY NOT NULL REFERENCES edges(id) ON DELETE CASCADE,
    config_name             TEXT NOT NULL,
    component_kind          TEXT NOT NULL CHECK(component_kind IN (
                                'main','unit_test','android_test','test_fixtures',
                                'screenshot_test','lint','baseline_profile','unknown'
                            )),
    dep_role                TEXT NOT NULL CHECK(dep_role IN (
                                'api','implementation','compile_only_api','compile_only',
                                'runtime_only','processor','lint_checks','lint_publish',
                                'baseline_profile','desugaring','android_test_util',
                                'ktlint_ruleset','detekt_plugins','unknown'
                            )),
    target_request          TEXT NOT NULL CHECK(target_request IN (
                                'default','test_fixtures','platform','enforced_platform'
                            )),
    applicability_kind      TEXT NOT NULL CHECK(applicability_kind IN (
                                'global','main','test','android_test','test_fixtures',
                                'screenshot_test','variant_scoped','unknown'
                            )),
    variant_hint            TEXT,
    applicability_json      TEXT NOT NULL CHECK(json_valid(applicability_json) AND json_type(applicability_json) = 'object'),
    source_set              TEXT,
    origin_kind             TEXT NOT NULL CHECK(origin_kind IN ('direct','convention_plugin')),
    plugin_id               TEXT,
    substitution_rule_id    TEXT,
    modifiers_json          TEXT NOT NULL CHECK(json_valid(modifiers_json) AND json_type(modifiers_json) = 'array'),
    guards_json             TEXT NOT NULL CHECK(json_valid(guards_json) AND json_type(guards_json) = 'array'),
    version_source          TEXT NOT NULL CHECK(version_source IN (
                                'not_applicable','inline_literal','catalog_entry','platform_bom',
                                'constraint','unresolved_expr','omitted'
                            )),
    requested_version       TEXT,
    version_constraint_kind TEXT NOT NULL CHECK(version_constraint_kind IN (
                                'none','exact_literal','rich_constraint','unresolved'
                            )),
    CHECK((origin_kind = 'convention_plugin' AND plugin_id IS NOT NULL)
       OR (origin_kind = 'direct' AND plugin_id IS NULL)),
    CHECK((version_source IN ('not_applicable','omitted','unresolved_expr') AND requested_version IS NULL)
       OR (version_source = 'inline_literal' AND requested_version IS NOT NULL)
       OR (version_source IN ('catalog_entry','platform_bom','constraint')))
) STRICT;

CREATE TABLE room_schema_histories (
    node_id             TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    history_id          TEXT NOT NULL UNIQUE,
    export_root         TEXT NOT NULL,
    database_fqn        TEXT NOT NULL,
    db_id               TEXT REFERENCES nodes(id) DEFERRABLE INITIALLY DEFERRED,
    latest_seen_version INTEGER CHECK(latest_seen_version IS NULL OR latest_seen_version BETWEEN 1 AND 2147483647)
) STRICT;

CREATE TABLE room_schema_versions (
    node_id             TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    history_id          TEXT NOT NULL REFERENCES room_schema_histories(history_id) ON DELETE CASCADE,
    schema_version      INTEGER NOT NULL CHECK(schema_version BETWEEN 1 AND 2147483647),
    identity_hash       TEXT NOT NULL,
    format_version      INTEGER NOT NULL CHECK(format_version >= 1),
    setup_queries_json  TEXT NOT NULL CHECK(json_valid(setup_queries_json) AND json_type(setup_queries_json) = 'array'),
    unknown_fields_json TEXT NOT NULL CHECK(json_valid(unknown_fields_json) AND json_type(unknown_fields_json) = 'array'),
    UNIQUE(history_id, schema_version)
) STRICT;

CREATE TABLE room_tables (
    node_id           TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    schema_version_id TEXT NOT NULL REFERENCES room_schema_versions(node_id) ON DELETE CASCADE,
    table_name        TEXT NOT NULL,
    is_virtual        INTEGER NOT NULL CHECK(is_virtual IN (0,1)),
    fts_version       TEXT,
    fts_options_json  TEXT CHECK(fts_options_json IS NULL OR (json_valid(fts_options_json) AND json_type(fts_options_json) = 'object')),
    raw_create_sql    TEXT NOT NULL,
    CHECK(is_virtual = 1 OR (fts_version IS NULL AND fts_options_json IS NULL))
) STRICT;

CREATE TABLE room_columns (
    node_id      TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    table_id     TEXT NOT NULL REFERENCES room_tables(node_id) ON DELETE CASCADE,
    column_name  TEXT NOT NULL,
    field_path   TEXT NOT NULL,
    affinity     TEXT NOT NULL,
    not_null     INTEGER NOT NULL CHECK(not_null IN (0,1)),
    default_kind TEXT NOT NULL CHECK(default_kind IN ('absent','null_literal','expr')),
    default_expr TEXT,
    pk_position  INTEGER CHECK(pk_position IS NULL OR pk_position >= 1),
    CHECK((default_kind = 'expr' AND default_expr IS NOT NULL)
       OR (default_kind != 'expr' AND default_expr IS NULL))
) STRICT;

CREATE TABLE room_indices (
    node_id        TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    table_id       TEXT NOT NULL REFERENCES room_tables(node_id) ON DELETE CASCADE,
    index_name     TEXT NOT NULL,
    is_unique      INTEGER NOT NULL CHECK(is_unique IN (0,1)),
    columns_json   TEXT NOT NULL CHECK(json_valid(columns_json) AND json_type(columns_json) = 'array' AND json_array_length(columns_json) >= 1),
    orders_state   TEXT NOT NULL CHECK(orders_state IN ('omitted','empty','explicit')),
    orders_json    TEXT NOT NULL CHECK(json_valid(orders_json) AND json_type(orders_json) = 'array'),
    raw_create_sql TEXT NOT NULL,
    CHECK((orders_state = 'explicit' AND json_array_length(orders_json) = json_array_length(columns_json))
       OR (orders_state IN ('omitted','empty') AND json_array_length(orders_json) = 0))
) STRICT;

CREATE TABLE room_fks (
    edge_id          TEXT PRIMARY KEY NOT NULL REFERENCES edges(id) ON DELETE CASCADE,
    from_table_id    TEXT NOT NULL REFERENCES room_tables(node_id) ON DELETE CASCADE,
    to_table_name    TEXT NOT NULL,
    columns_json     TEXT NOT NULL CHECK(json_valid(columns_json) AND json_type(columns_json) = 'array'),
    ref_columns_json TEXT NOT NULL CHECK(json_valid(ref_columns_json) AND json_type(ref_columns_json) = 'array'),
    on_delete        TEXT NOT NULL,
    on_update        TEXT NOT NULL,
    is_deferrable    TEXT NOT NULL CHECK(is_deferrable IN ('true','false','unknown')),
    CHECK(json_array_length(columns_json) >= 1 AND json_array_length(columns_json) = json_array_length(ref_columns_json))
) STRICT;

CREATE TABLE manifest_files (
    node_id                          TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    path                             TEXT NOT NULL,
    physical_module_dir              TEXT,
    source_directory                 TEXT,
    registered_source_sets_json      TEXT NOT NULL CHECK(json_valid(registered_source_sets_json) AND json_type(registered_source_sets_json) = 'array'),
    has_unresolved_source_set_config INTEGER NOT NULL CHECK(has_unresolved_source_set_config IN (0,1)),
    namespace_status                 TEXT NOT NULL CHECK(namespace_status IN (
                                         'resolved_gradle','resolved_agreed','legacy_manifest_only',
                                         'conflict','ambiguous_multiple','unresolved'
                                     )),
    namespace_resolved               TEXT,
    application_json                 TEXT CHECK(application_json IS NULL OR (json_valid(application_json) AND json_type(application_json) = 'object')),
    uses_permissions_json            TEXT NOT NULL CHECK(json_valid(uses_permissions_json) AND json_type(uses_permissions_json) = 'array'),
    top_level_directives_json        TEXT NOT NULL CHECK(json_valid(top_level_directives_json) AND json_type(top_level_directives_json) = 'array'),
    CHECK((namespace_status IN ('resolved_gradle','resolved_agreed','legacy_manifest_only') AND namespace_resolved IS NOT NULL)
       OR (namespace_status IN ('conflict','ambiguous_multiple','unresolved') AND namespace_resolved IS NULL))
) STRICT;

CREATE TABLE manifest_components (
    node_id               TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    manifest_file_id      TEXT NOT NULL REFERENCES manifest_files(node_id) ON DELETE CASCADE,
    component_kind        TEXT NOT NULL CHECK(component_kind IN ('activity','activity_alias','service','receiver','provider')),
    declared_name         TEXT NOT NULL,
    resolved_fqcn         TEXT,
    target_activity       TEXT,
    declared_exported     TEXT NOT NULL CHECK(declared_exported IN ('absent','true','false','resource','placeholder','invalid')),
    declared_enabled      TEXT NOT NULL CHECK(declared_enabled IN ('absent','true','false','resource','placeholder','invalid')),
    merge_directive       TEXT NOT NULL CHECK(merge_directive IN ('absent','merge','merge_only_attributes','replace','remove','remove_all','strict','unknown')),
    parent_directive      TEXT CHECK(parent_directive IS NULL OR parent_directive IN ('remove','remove_all')),
    permission            TEXT,
    read_permission       TEXT,
    write_permission      TEXT,
    authorities_json      TEXT NOT NULL CHECK(json_valid(authorities_json) AND json_type(authorities_json) = 'array'),
    child_directives_json TEXT NOT NULL CHECK(json_valid(child_directives_json) AND json_type(child_directives_json) = 'array'),
    CHECK(component_kind = 'activity_alias' OR target_activity IS NULL)
) STRICT;

CREATE TABLE manifest_intent_filters (
    node_id                     TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    component_id                TEXT NOT NULL REFERENCES manifest_components(node_id) ON DELETE CASCADE,
    ordinal                     INTEGER NOT NULL CHECK(ordinal >= 0),
    auto_verify                 TEXT NOT NULL CHECK(auto_verify IN ('absent','true','false','resource','placeholder','invalid')),
    priority_raw                TEXT,
    order_raw                   TEXT,
    actions_json                TEXT NOT NULL CHECK(json_valid(actions_json) AND json_type(actions_json) = 'array'),
    categories_json             TEXT NOT NULL CHECK(json_valid(categories_json) AND json_type(categories_json) = 'array'),
    data_json                   TEXT NOT NULL CHECK(json_valid(data_json) AND json_type(data_json) = 'array'),
    relative_filter_groups_json TEXT NOT NULL CHECK(json_valid(relative_filter_groups_json) AND json_type(relative_filter_groups_json) = 'array'),
    merger_json                 TEXT NOT NULL CHECK(json_valid(merger_json) AND json_type(merger_json) = 'object')
) STRICT;

CREATE TABLE di_modules (
    node_id              TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    binding_family       TEXT NOT NULL CHECK(binding_family IN ('dagger','koin','metro')),
    kind                 TEXT NOT NULL CHECK(kind IN (
                             'dagger_module','koin_module','koin_module_extension','expect_module_ref',
                             'metro_graph','metro_graph_extension','metro_binding_container'
                         )),
    build_id             TEXT NOT NULL,
    gradle_project_id    TEXT REFERENCES nodes(id) DEFERRABLE INITIALLY DEFERRED,
    source_set           TEXT NOT NULL,
    purpose              TEXT NOT NULL CHECK(purpose IN ('production','test_support','test','test_replacement','unknown')),
    installed_in_json    TEXT NOT NULL CHECK(json_valid(installed_in_json) AND json_type(installed_in_json) = 'array'),
    replaces_json        TEXT NOT NULL CHECK(json_valid(replaces_json) AND json_type(replaces_json) = 'array'),
    scopes_json          TEXT NOT NULL CHECK(json_valid(scopes_json) AND json_type(scopes_json) = 'array'),
    excludes_json        TEXT NOT NULL CHECK(json_valid(excludes_json) AND json_type(excludes_json) = 'array'),
    implements_expect_id TEXT REFERENCES nodes(id) DEFERRABLE INITIALLY DEFERRED,
    CHECK(
        (binding_family = 'dagger' AND kind = 'dagger_module')
     OR (binding_family = 'koin' AND kind IN ('koin_module','koin_module_extension','expect_module_ref'))
     OR (binding_family = 'metro' AND kind IN ('metro_graph','metro_graph_extension','metro_binding_container'))
    )
) STRICT;

CREATE TABLE di_bindings (
    node_id           TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    binding_family    TEXT NOT NULL CHECK(binding_family IN ('dagger','koin','metro')),
    origin_tag        TEXT NOT NULL CHECK(origin_tag IN ('hilt','dagger','jsr330','koin','metro')),
    owner_kind        TEXT NOT NULL CHECK(owner_kind IN ('module','class')),
    owner_id          TEXT NOT NULL REFERENCES nodes(id) DEFERRABLE INITIALLY DEFERRED,
    gradle_project_id TEXT REFERENCES nodes(id) DEFERRABLE INITIALLY DEFERRED,
    build_id          TEXT NOT NULL,
    source_set        TEXT NOT NULL,
    purpose           TEXT NOT NULL CHECK(purpose IN ('production','test_support','test','test_replacement','unknown')),
    binding_kind      TEXT NOT NULL CHECK(
                          binding_kind IN (
                              'constructor','provider','alias','instance_binding',
                              'multibind_declaration','optional_binding','contributes_binding',
                              'koin_single','koin_factory','koin_scoped','koin_viewModel','koin_worker',
                              'koin_singleOf','koin_factoryOf','koin_scopedOf','koin_viewModelOf','koin_workerOf'
                          )
                      ),
    lifetime          TEXT CHECK(lifetime IS NULL OR lifetime IN ('singleton','scoped','transient')),
    scope_label       TEXT,
    koin_scope_kind   TEXT CHECK(koin_scope_kind IS NULL OR koin_scope_kind IN ('root','qualified','unknown')),
    multibinding_kind TEXT,
    source_order      INTEGER CHECK(source_order IS NULL OR source_order >= 0),
    declared_override TEXT NOT NULL CHECK(declared_override IN ('not_applicable','explicit_true','explicit_false','omitted')),
    CHECK(
        (binding_family = 'koin' AND origin_tag = 'koin' AND koin_scope_kind IS NOT NULL AND declared_override != 'not_applicable')
     OR (binding_family = 'dagger' AND origin_tag IN ('hilt','dagger','jsr330') AND koin_scope_kind IS NULL AND declared_override = 'not_applicable' AND source_order IS NULL)
     OR (binding_family = 'metro' AND origin_tag = 'metro' AND koin_scope_kind IS NULL AND declared_override = 'not_applicable' AND source_order IS NULL)
    ),
    CHECK(
        (binding_family = 'koin' AND binding_kind IN (
            'koin_single','koin_factory','koin_scoped','koin_viewModel','koin_worker',
            'koin_singleOf','koin_factoryOf','koin_scopedOf','koin_viewModelOf','koin_workerOf'
        ))
     OR (binding_family IN ('dagger','metro') AND binding_kind IN (
            'constructor','provider','alias','instance_binding',
            'multibind_declaration','optional_binding','contributes_binding'
        ))
    )
) STRICT;

CREATE TABLE di_exposes (
    edge_id                 TEXT PRIMARY KEY NOT NULL REFERENCES edges(id) ON DELETE CASCADE,
    service_id              TEXT NOT NULL REFERENCES nodes(id) DEFERRABLE INITIALLY DEFERRED,
    reg_id                  TEXT NOT NULL REFERENCES di_bindings(node_id) ON DELETE CASCADE,
    is_primary              INTEGER NOT NULL CHECK(is_primary IN (0,1)),
    type_lookup_key         TEXT NOT NULL,
    qualifier_key           TEXT NOT NULL,
    registry_key            TEXT,
    declared_type           TEXT NOT NULL,
    declared_qualifier_json TEXT NOT NULL CHECK(json_valid(declared_qualifier_json) AND json_type(declared_qualifier_json) = 'object')
) STRICT;

CREATE TABLE di_requests (
    node_id            TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    owner_node_id      TEXT NOT NULL REFERENCES nodes(id) DEFERRABLE INITIALLY DEFERRED,
    owner_kind         TEXT NOT NULL CHECK(owner_kind IN ('implementation','members_injection','managed_view_model','assisted_target','entry_point')),
    request_kind       TEXT NOT NULL CHECK(request_kind IN ('direct','lazy','provider','provider_of_lazy','optional')),
    request_context    TEXT NOT NULL CHECK(request_context IN ('factory_body','nested_lambda')),
    is_conditional     INTEGER NOT NULL CHECK(is_conditional IN (0,1)),
    is_collection      INTEGER NOT NULL CHECK(is_collection IN (0,1)),
    is_optional_lookup INTEGER NOT NULL CHECK(is_optional_lookup IN (0,1)),
    requested_type     TEXT NOT NULL,
    type_lookup_key    TEXT NOT NULL,
    qualifier_key      TEXT NOT NULL,
    service_id         TEXT REFERENCES nodes(id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE INDEX edges_from_kind         ON edges(from_id, kind, to_id);
CREATE INDEX edges_to_kind           ON edges(to_id, kind, from_id);
CREATE INDEX edges_domain            ON edges(domain, kind, knowledge);
CREATE INDEX nodes_domain            ON nodes(domain, kind, knowledge);
CREATE INDEX nodes_kind_lbl          ON nodes(kind, label COLLATE BINARY);
CREATE INDEX node_ev_file            ON node_evidence(file_id);
CREATE INDEX edge_ev_file            ON edge_evidence(file_id);
CREATE INDEX diag_domain_rsn         ON diagnostics(domain, reason_code);
CREATE INDEX diag_file               ON diagnostics(file_id);
CREATE INDEX diag_related_node       ON diagnostics(related_node_id);
CREATE INDEX gradle_dep_s            ON gradle_deps(component_kind, dep_role, applicability_kind);
CREATE INDEX room_history_db         ON room_schema_histories(db_id);
CREATE INDEX room_tbl_lookup         ON room_tables(schema_version_id, table_name);
CREATE INDEX room_col_tbl            ON room_columns(table_id, column_name);
CREATE INDEX room_idx_tbl            ON room_indices(table_id, index_name);
CREATE INDEX room_fk_from            ON room_fks(from_table_id);
CREATE INDEX mc_kind_exported        ON manifest_components(component_kind, declared_exported);
CREATE INDEX manifest_component_file ON manifest_components(manifest_file_id);
CREATE INDEX mif_comp                ON manifest_intent_filters(component_id, ordinal);
CREATE INDEX di_lookup               ON di_exposes(type_lookup_key, qualifier_key, reg_id);
CREATE INDEX di_binding_project      ON di_bindings(gradle_project_id, binding_family);
CREATE INDEX di_expose_registration  ON di_exposes(reg_id);
CREATE INDEX di_request_owner        ON di_requests(owner_node_id);
CREATE INDEX di_request_lookup       ON di_requests(type_lookup_key, qualifier_key);

INSERT INTO meta(key, value) VALUES('db_instance_id', lower(hex(randomblob(16))));
PRAGMA user_version = {SCHEMA_USER_VERSION};
"#
    )
}

/// Installs the complete schema inside an active write transaction.
pub fn install_schema_in_tx(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(&ddl_statements_sql())
        .map_err(map_sqlite_error)
}

/// Validates SQLite runtime version >= `3.51.3`.
pub fn check_sqlite_version(conn: &Connection) -> Result<(), StoreError> {
    let version: String = conn
        .query_row("SELECT sqlite_version()", [], |r| r.get(0))
        .map_err(map_sqlite_error)?;
    let parts: Vec<u32> = version.split('.').filter_map(|p| p.parse().ok()).collect();
    if parts.len() < 3 || (parts[0], parts[1], parts[2]) < MIN_SQLITE_VERSION {
        return Err(StoreError::IncompatibleSchema(format!(
            "SQLite {version} < required {}.{}.{}",
            MIN_SQLITE_VERSION.0, MIN_SQLITE_VERSION.1, MIN_SQLITE_VERSION.2
        )));
    }
    Ok(())
}

/// Reads `PRAGMA user_version`.
pub fn read_user_version(conn: &Connection) -> Result<i64, StoreError> {
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(map_sqlite_error)
}

/// Inspects the database and classifies it strictly into the 4-state lifecycle.
pub fn inspect_db_state(conn: &Connection) -> Result<DbState, StoreError> {
    let user_version = read_user_version(conn)?;
    if user_version == 0 {
        let object_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' AND type IN ('table','view','index','trigger')",
                [],
                |r| r.get(0),
            )
            .map_err(map_sqlite_error)?;
        if object_count == 0 {
            return Ok(DbState::Uninitialized);
        }
        return Ok(DbState::Inconsistent(
            "user_version is 0 but database already contains schema objects".to_string(),
        ));
    }
    if user_version != SCHEMA_USER_VERSION {
        return Ok(DbState::IncompatibleVersion(user_version));
    }

    if let Some(msg) = verify_schema_objects(conn)? {
        return Ok(DbState::Inconsistent(msg));
    }

    let meta_map = read_meta_map(conn)?;
    let db_instance_id = match meta_map.get(META_DB_INSTANCE_ID) {
        Some(id) if is_valid_db_instance_id(id) => id.clone(),
        Some(_) => {
            return Ok(DbState::Inconsistent(
                "invalid db_instance_id format in meta".to_string(),
            ));
        }
        None => {
            return Ok(DbState::Inconsistent(
                "missing db_instance_id in meta".to_string(),
            ));
        }
    };

    if !meta_map.contains_key(META_WRITE_GENERATION) {
        if meta_map.len() != 1 {
            return Ok(DbState::Inconsistent(
                "unpublished database has unexpected extra meta keys".to_string(),
            ));
        }
        if has_any_graph_rows(conn)? {
            return Ok(DbState::Inconsistent(
                "unpublished database contains graph or file rows".to_string(),
            ));
        }
        return Ok(DbState::InitializedUnpublished { db_instance_id });
    }

    match parse_published_meta(&meta_map) {
        Ok(meta) => Ok(DbState::Published(Box::new(meta))),
        Err(msg) => Ok(DbState::Inconsistent(msg)),
    }
}

fn verify_schema_objects(conn: &Connection) -> Result<Option<String>, StoreError> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*'")
        .map_err(map_sqlite_error)?;
    let tables: BTreeSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(map_sqlite_error)?
        .collect::<Result<_, _>>()
        .map_err(map_sqlite_error)?;
    for required in EXPECTED_TABLES {
        if !tables.contains(*required) {
            return Ok(Some(format!("missing required table '{required}'")));
        }
    }
    let mut idx_stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT GLOB 'sqlite_*'")
        .map_err(map_sqlite_error)?;
    let indexes: BTreeSet<String> = idx_stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(map_sqlite_error)?
        .collect::<Result<_, _>>()
        .map_err(map_sqlite_error)?;
    for required in EXPECTED_INDEXES {
        if !indexes.contains(*required) {
            return Ok(Some(format!("missing required index '{required}'")));
        }
    }
    Ok(None)
}

fn has_any_graph_rows(conn: &Connection) -> Result<bool, StoreError> {
    for table in ["files", "domain_state", "nodes", "edges", "diagnostics"] {
        let sql = format!("SELECT EXISTS(SELECT 1 FROM {table} LIMIT 1)");
        let exists: i64 = conn
            .query_row(&sql, [], |r| r.get(0))
            .map_err(map_sqlite_error)?;
        if exists != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn read_meta_map(conn: &Connection) -> Result<BTreeMap<String, String>, StoreError> {
    let mut stmt = conn
        .prepare("SELECT key, value FROM meta")
        .map_err(map_sqlite_error)?;
    let mut map = BTreeMap::new();
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(map_sqlite_error)?;
    for row in rows {
        let (k, v) = row.map_err(map_sqlite_error)?;
        map.insert(k, v);
    }
    Ok(map)
}

pub fn read_meta_value(conn: &Connection, key: &str) -> Result<Option<String>, StoreError> {
    conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
        .optional()
        .map_err(map_sqlite_error)
}

pub fn upsert_meta_value(conn: &Connection, key: &str, value: &str) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [key, value],
    )
    .map_err(map_sqlite_error)?;
    Ok(())
}

pub fn delete_meta_value(conn: &Connection, key: &str) -> Result<(), StoreError> {
    conn.execute("DELETE FROM meta WHERE key = ?1", [key])
        .map_err(map_sqlite_error)?;
    Ok(())
}

pub fn set_optional_meta(conn: &Connection, key: &str, value: Option<&str>) -> Result<(), StoreError> {
    match value {
        Some(v) => upsert_meta_value(conn, key, v),
        None => delete_meta_value(conn, key),
    }
}

fn parse_published_meta(map: &BTreeMap<String, String>) -> Result<SnapshotMeta, String> {
    for key in REQUIRED_PUBLISHED_META_KEYS {
        if !map.contains_key(*key) {
            return Err(format!("missing required meta key '{key}'"));
        }
    }
    let db_instance_id = map[META_DB_INSTANCE_ID].clone();
    if !is_valid_db_instance_id(&db_instance_id) {
        return Err("invalid db_instance_id".to_string());
    }
    let write_generation: u64 = map[META_WRITE_GENERATION]
        .parse()
        .map_err(|_| "invalid write_generation".to_string())?;
    if write_generation == 0 {
        return Err("write_generation must be >= 1 for published snapshot".to_string());
    }
    let canonical_digest = decode_hex32(&map[META_CANONICAL_DIGEST])
        .ok_or_else(|| "invalid canonical_digest hex".to_string())?;
    let input_manifest_digest = decode_hex32(&map[META_INPUT_MANIFEST_DIGEST])
        .ok_or_else(|| "invalid input_manifest_digest hex".to_string())?;
    let resolution_options_hash = decode_hex32(&map[META_RESOLUTION_OPTIONS_HASH])
        .ok_or_else(|| "invalid resolution_options_hash hex".to_string())?;
    let repo_config_hash = match map.get(META_REPO_CONFIG_HASH) {
        Some(s) => Some(
            decode_hex32(s).ok_or_else(|| "invalid repo_config_hash hex".to_string())?,
        ),
        None => None,
    };
    let config_assumptions = match map.get(META_CONFIG_ASSUMPTIONS_JSON) {
        Some(s) => serde_json::from_str::<Vec<analysis::contracts::ConfigAssumption>>(s)
            .map_err(|_| "invalid config_assumptions_json".to_string())?,
        None => Vec::new(),
    };
    let extractor_version: u32 = map[META_EXTRACTOR_VERSION]
        .parse()
        .map_err(|_| "invalid extractor_version".to_string())?;
    let resolver_version: u32 = map[META_RESOLVER_VERSION]
        .parse()
        .map_err(|_| "invalid resolver_version".to_string())?;
    let settings_path_from_repo = match map.get(META_SETTINGS_PATH_FROM_REPO) {
        Some(s) => Some(
            RepoPath::new_non_empty(s.clone())
                .map_err(|_| "invalid settings_path_from_repo".to_string())?,
        ),
        None => None,
    };
    let git_dirty = match map.get(META_GIT_DIRTY) {
        Some(s) => match s.as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => return Err("invalid git_dirty value".to_string()),
        },
        None => None,
    };
    Ok(SnapshotMeta {
        identity: SnapshotIdentity {
            db_instance_id,
            write_generation,
            canonical_digest,
        },
        extractor_version,
        resolver_version,
        query_semantics_version: QUERY_SEMANTICS_VERSION,
        resolution_options_hash,
        repo_config_hash,
        config_assumptions,
        canonical_analysis_root: map[META_CANONICAL_ANALYSIS_ROOT].clone(),
        root_project_name: map.get(META_ROOT_PROJECT_NAME).cloned(),
        settings_path_from_repo,
        input_manifest_digest,
        git_commit: map.get(META_GIT_COMMIT).cloned(),
        git_dirty,
        indexed_at: map[META_INDEXED_AT].clone(),
    })
}

/// Checks `meta` analysis versions against compiled crate constants.
pub fn check_analysis_versions(meta: &SnapshotMeta) -> Result<(), StoreError> {
    if meta.extractor_version != EXTRACTOR_VERSION {
        return Err(StoreError::IncompatibleAnalysisVersion(format!(
            "extractor_version {} != expected {EXTRACTOR_VERSION}",
            meta.extractor_version
        )));
    }
    if meta.resolver_version != RESOLVER_VERSION {
        return Err(StoreError::IncompatibleAnalysisVersion(format!(
            "resolver_version {} != expected {RESOLVER_VERSION}",
            meta.resolver_version
        )));
    }
    Ok(())
}

pub fn is_valid_db_instance_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn encode_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Maps `rusqlite::Error` into structured [`StoreError`] variants.
pub fn map_sqlite_error(err: rusqlite::Error) -> StoreError {
    if let rusqlite::Error::SqliteFailure(ffi_err, ref msg) = err {
        let detail = msg.clone().unwrap_or_else(|| err.to_string());
        return match ffi_err.code {
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => StoreError::IndexBusy,
            ErrorCode::CannotOpen | ErrorCode::PermissionDenied | ErrorCode::ReadOnly => {
                StoreError::IndexInaccessible
            }
            ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt => StoreError::CorruptIndex(detail),
            ErrorCode::ConstraintViolation => {
                // SQLITE_CONSTRAINT_FOREIGNKEY = 787 (extended codes may not be enabled on every handle).
                if ffi_err.extended_code.get() == 787
                    || detail.eq_ignore_ascii_case("FOREIGN KEY constraint failed")
                {
                    StoreError::ForeignKeyViolation(detail)
                } else {
                    StoreError::Sqlite(detail)
                }
            }
            _ => StoreError::Sqlite(detail),
        };
    }
    StoreError::Sqlite(err.to_string())
}

/// Helper to read a 32-byte SHA-256 BLOB column strictly.
pub fn blob_to_array32(bytes: Vec<u8>, label: &str) -> Result<[u8; 32], StoreError> {
    <[u8; 32]>::try_from(bytes)
        .map_err(|_| StoreError::CorruptIndex(format!("{label} blob length != 32")))
}
