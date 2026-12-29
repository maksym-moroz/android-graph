//! CLI `query` execution and deterministic `text` / `json` / `markdown` formatters.
//!
//! JSON output on CLI is intentionally unbounded (no 32 KiB MCP wire byte cap) and lossless.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use analysis::contracts::{
    DomainKind, EXTRACTOR_VERSION, QUERY_SEMANTICS_VERSION, RESOLVER_VERSION, canonical_json_bytes,
};
use analysis::model::room::{RoomDiffReport, RoomExportIssue};
use serde::Serialize;
use sha2::{Digest, Sha256};
use store::diff::{SnapshotDiffKind, SnapshotDiffReport};
use store::query::{
    BlastRadiusItem, BlastRadiusRequest, BlastRadiusResponse, Completeness, DiBindingItem,
    DiCoverage, FindDiBindingRequest, FindDiBindingResponse, GraphStatusRequest,
    GraphStatusStoreData, KeyedItem, LookupOutcome, ManifestEntrypointItem,
    ManifestEntrypointsRequest, QueryEngine, QueryError, RoomDiffQueryRequest, TracePathRequest,
    TracePathResponse, encode_cursor,
};
use store::{PublicSnapshotMeta, SnapshotIdentity};

use crate::cli::{
    BlastRadiusArgs, DiArgs, DiffOutputFormat, ManifestArgs, OutputFormat, QueryArgs,
    QuerySubcommand, RoomDiffArgs, StatusArgs, TraceArgs,
};
use crate::doctor::DoctorReport;
use crate::indexer::IndexSummary;
use crate::room_query::RoomSchemaDiffResponse;
use crate::source::SourceIoError;
use crate::types::{AppError, Freshness, FreshnessOptions, FreshnessState, default_db_path};

/// Must match `store::query::MAX_BLAST_RELAXATIONS` so emitted cursors bind cleanly.
const BLAST_BUDGET_KEY: &str = "relax:200000";

/// Result of executing a CLI `query` command (rendered text or lossless JSON string).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueryOutput {
    pub rendered: String,
    pub exit_code: i32,
}

/// Wrapper for paginated CLI JSON output (no `cursor_key` noise, includes `next_cursor` & `freshness`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CliBlastRadiusJson {
    pub meta: PublicSnapshotMeta,
    pub freshness: Freshness,
    pub completeness: Completeness,
    pub summary: store::query::BlastRadiusSummary,
    pub items: Vec<BlastRadiusItem>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CliDiJson {
    pub meta: PublicSnapshotMeta,
    pub freshness: Freshness,
    pub completeness: Completeness,
    pub lookup_outcome: LookupOutcome,
    pub distinct_match_count: usize,
    pub possible_match_count: usize,
    pub blocker_count: usize,
    pub excluded_test_count: usize,
    pub coverage: DiCoverage,
    pub items: Vec<DiBindingItem>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CliRoomDiffJson {
    pub freshness: Freshness,
    #[serde(flatten)]
    pub response: RoomSchemaDiffResponse,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CliManifestJson {
    pub meta: PublicSnapshotMeta,
    pub freshness: Freshness,
    pub manifest_view: &'static str,
    pub completeness: Completeness,
    pub items: Vec<ManifestEntrypointItem>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CliTraceJson {
    pub freshness: Freshness,
    #[serde(flatten)]
    pub response: TracePathResponse,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CliStatusJson {
    pub status: String,
    pub meta: Option<PublicSnapshotMeta>,
    pub indexed_root: Option<String>,
    pub requested_root: String,
    pub db_path: String,
    pub freshness: Option<Freshness>,
    pub stored_file_count: Option<usize>,
    pub node_counts_by_domain: BTreeMap<DomainKind, u64>,
    pub edge_counts_by_domain: BTreeMap<DomainKind, u64>,
    pub knowledge_counts: BTreeMap<String, u64>,
    pub top_unresolved_reasons: Vec<store::query::LimitationCount>,
}

/// Resolves canonical repo directory root and effective DB path for query commands.
pub fn resolve_query_paths(args: &QueryArgs) -> Result<(String, std::path::PathBuf), AppError> {
    let canonical = std::fs::canonicalize(&args.repo).map_err(|_| SourceIoError::RootInaccessible)?;
    if !canonical.is_dir() {
        return Err(SourceIoError::RootInaccessible.into());
    }
    let canonical_root = canonical
        .to_str()
        .ok_or_else(|| AppError::Unsupported("repository root path is not valid UTF-8".into()))?
        .to_string();
    let db_path = match &args.db {
        Some(p) => p.clone(),
        None => default_db_path(&canonical_root)?,
    };
    Ok((canonical_root, db_path))
}

/// Loads metadata + stored files from `qe`, strictly drops `qe` BEFORE invoking
/// [`crate::freshness::assess_freshness`], guarantees same-snapshot binding by checking
/// `status_data.meta.identity == query_identity`, and propagates operational store errors.
fn assess_same_snapshot_freshness(
    qe: QueryEngine,
    query_identity: &SnapshotIdentity,
    canonical_root: &str,
) -> Result<Freshness, AppError> {
    let started = now_utc_rfc3339();
    let status_res = qe.graph_status(&GraphStatusRequest {
        verify: false,
        include_top_unresolved: false,
        unresolved_limit: 0,
    });
    // Strictly close the SQLite read handle BEFORE running any filesystem freshness check.
    drop(qe);

    resolve_freshness_from_status(query_identity, status_res, canonical_root, started)
}

fn resolve_freshness_from_status(
    query_identity: &SnapshotIdentity,
    status_res: Result<GraphStatusStoreData, QueryError>,
    canonical_root: &str,
    started: String,
) -> Result<Freshness, AppError> {
    match status_res {
        Ok(data) if &data.meta.identity == query_identity => Ok(crate::freshness::assess_freshness(
            Path::new(canonical_root),
            &data.meta,
            &data.stored_files,
            &FreshnessOptions::default(),
        )),
        Ok(_) => Ok(unknown_freshness(
            "SNAPSHOT_ROTATED_DURING_FRESHNESS_CHECK",
            started,
            now_utc_rfc3339(),
        )),
        Err(e) => Err(e.into()),
    }
}

fn unknown_freshness(reason: &str, started: String, finished: String) -> Freshness {
    Freshness {
        state: FreshnessState::Unknown,
        check: "metadata".to_string(),
        checked_started_at: started,
        checked_finished_at: finished,
        reason: Some(reason.to_string()),
    }
}

/// Formats current UTC time as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) without extra dependencies.
fn now_utc_rfc3339() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Dispatches a `query` subcommand after clap has already validated syntactic arguments.
pub fn execute_query(args: &QueryArgs) -> Result<QueryOutput, AppError> {
    let (canonical_root, db_path) = resolve_query_paths(args)?;

    match &args.subcommand {
        QuerySubcommand::BlastRadius(b) => {
            let req = build_blast_request(b);
            let qe = QueryEngine::open(&db_path, &canonical_root, args.allow_relocated)?;
            let resp = qe.module_blast_radius(&req)?;
            let freshness =
                assess_same_snapshot_freshness(qe, &resp.page.meta.identity, &canonical_root)?;
            let next_cursor = compute_next_cursor(
                &resp.page.meta.identity,
                "module_blast_radius",
                &serde_json::json!({
                    "target": req.target,
                    "target_kind": req.target_kind,
                    "max_depth": req.max_depth,
                    "section": req.section,
                    "include_tests": req.include_tests,
                    "include_unresolved": req.include_unresolved,
                }),
                Some(BLAST_BUDGET_KEY),
                &resp.page.items,
                resp.page.has_more_in_store,
            )?;
            let rendered = format_blast_radius(&resp, &freshness, next_cursor, args.format)?;
            Ok(QueryOutput {
                rendered,
                exit_code: 0,
            })
        }
        QuerySubcommand::Di(d) => {
            let req = build_di_request(d);
            let qe = QueryEngine::open(&db_path, &canonical_root, args.allow_relocated)?;
            let resp = qe.find_di_binding(&req)?;
            let freshness =
                assess_same_snapshot_freshness(qe, &resp.page.meta.identity, &canonical_root)?;
            let effective_mode = match req.match_mode.as_str() {
                "auto" => {
                    if req.type_query.contains('.') {
                        "exact_fqn"
                    } else {
                        "simple_name"
                    }
                }
                other => other,
            };
            let next_cursor = compute_next_cursor(
                &resp.page.meta.identity,
                "find_di_binding",
                &serde_json::json!({
                    "type_query": req.type_query,
                    "match_mode": effective_mode,
                    "qualifier_filter": req.qualifier_filter,
                    "build_id": req.build_id,
                    "gradle_project": req.gradle_project,
                    "source_set": req.source_set,
                    "family": req.family,
                    "include_tests": req.include_tests,
                    "include_multibindings": req.include_multibindings,
                    "include_unresolved": req.include_unresolved,
                }),
                None,
                &resp.page.items,
                resp.page.has_more_in_store,
            )?;
            let rendered = format_di(&resp, &freshness, next_cursor, args.format)?;
            Ok(QueryOutput {
                rendered,
                exit_code: 0,
            })
        }
        QuerySubcommand::RoomDiff(r) => {
            let req = build_room_diff_request(r);
            let qe = QueryEngine::open(&db_path, &canonical_root, args.allow_relocated)?;
            let resp = crate::room_query::execute_room_schema_diff(&qe, &req)?;
            let freshness =
                assess_same_snapshot_freshness(qe, &resp.meta.identity, &canonical_root)?;
            let rendered = format_room_diff(&resp, &freshness, args.format)?;
            Ok(QueryOutput {
                rendered,
                exit_code: 0,
            })
        }
        QuerySubcommand::Manifest(m) => {
            let req = build_manifest_request(m);
            let qe = QueryEngine::open(&db_path, &canonical_root, args.allow_relocated)?;
            let page = qe.manifest_entrypoints(&req)?;
            let freshness =
                assess_same_snapshot_freshness(qe, &page.meta.identity, &canonical_root)?;
            let next_cursor = compute_next_cursor(
                &page.meta.identity,
                "manifest_entrypoints",
                &serde_json::json!({
                    "view": req.view,
                    "component_id": req.component_id,
                    "module": req.module,
                    "source_set": req.source_set,
                    "component_kind": req.component_kind,
                    "exported_only": req.exported_only,
                    "action": req.action,
                    "scheme": req.scheme,
                    "host": req.host,
                    "port": req.port,
                    "mime_type": req.mime_type,
                    "path_prefix": req.path_prefix,
                    "permission": req.permission,
                    "include_unresolved": req.include_unresolved,
                }),
                None,
                &page.items,
                page.has_more_in_store,
            )?;
            let rendered = format_manifest(&page, &freshness, next_cursor, args.format)?;
            Ok(QueryOutput {
                rendered,
                exit_code: 0,
            })
        }
        QuerySubcommand::Trace(t) => {
            let req = build_trace_request(t);
            let qe = QueryEngine::open(&db_path, &canonical_root, args.allow_relocated)?;
            let resp = qe.trace_dependency_path(&req)?;
            let freshness =
                assess_same_snapshot_freshness(qe, &resp.meta.identity, &canonical_root)?;
            let rendered = format_trace(&resp, &freshness, args.format)?;
            Ok(QueryOutput {
                rendered,
                exit_code: 0,
            })
        }
        QuerySubcommand::Status(s) => {
            let status_out = execute_status(&db_path, &canonical_root, args.allow_relocated, s)?;
            let rendered = format_status(&status_out, args.format)?;
            Ok(QueryOutput {
                rendered,
                exit_code: 0,
            })
        }
    }
}

/// Runs `query status`, strictly dropping `QueryEngine` (closing its SQLite read handle)
/// BEFORE invoking [`crate::freshness::assess_freshness`].
pub fn execute_status(
    db_path: &Path,
    canonical_root: &str,
    allow_relocated: bool,
    args: &StatusArgs,
) -> Result<CliStatusJson, AppError> {
    let req = GraphStatusRequest {
        verify: args.verify,
        include_top_unresolved: !args.no_top_unresolved,
        unresolved_limit: args.unresolved_limit as usize,
    };

    // Open, query, and DROP `QueryEngine` before any filesystem freshness check runs.
    let loaded: Result<GraphStatusStoreData, QueryError> = (|| {
        let qe = QueryEngine::open(db_path, canonical_root, allow_relocated)?;
        let data = qe.graph_status(&req)?;
        drop(qe);
        Ok(data)
    })();

    let db_path_str = db_path.to_string_lossy().into_owned();
    let data = match loaded {
        Ok(d) => d,
        Err(QueryError::IndexMissing) => {
            return Ok(CliStatusJson {
                status: "missing_index".to_string(),
                meta: None,
                indexed_root: None,
                requested_root: canonical_root.to_string(),
                db_path: db_path_str,
                freshness: None,
                stored_file_count: None,
                node_counts_by_domain: BTreeMap::new(),
                edge_counts_by_domain: BTreeMap::new(),
                knowledge_counts: BTreeMap::new(),
                top_unresolved_reasons: Vec::new(),
            });
        }
        Err(e) => return Err(e.into()),
    };

    // SQLite handle is now strictly closed.
    let freshness = crate::freshness::assess_freshness(
        Path::new(canonical_root),
        &data.meta,
        &data.stored_files,
        &FreshnessOptions::for_verify(args.verify),
    );
    let status = match freshness.state {
        FreshnessState::Stale => "stale",
        FreshnessState::Fresh | FreshnessState::Unknown => "ok",
    };

    Ok(CliStatusJson {
        status: status.to_string(),
        meta: Some(data.meta.to_public()),
        indexed_root: Some(data.meta.canonical_analysis_root),
        requested_root: canonical_root.to_string(),
        db_path: db_path_str,
        freshness: Some(freshness),
        stored_file_count: Some(data.stored_files.len()),
        node_counts_by_domain: data.node_counts_by_domain,
        edge_counts_by_domain: data.edge_counts_by_domain,
        knowledge_counts: data.knowledge_counts,
        top_unresolved_reasons: data.top_unresolved_reasons,
    })
}

fn build_blast_request(b: &BlastRadiusArgs) -> BlastRadiusRequest {
    BlastRadiusRequest {
        target: b.target.clone(),
        target_kind: b.target_kind.as_str().to_string(),
        max_depth: b.max_depth,
        section: b.section.as_store_str().to_string(),
        include_tests: b.include_tests,
        include_unresolved: !b.no_unresolved,
        limit: b.limit as usize,
        cursor: b.cursor.clone(),
    }
}

fn build_di_request(d: &DiArgs) -> FindDiBindingRequest {
    FindDiBindingRequest {
        type_query: d.type_query.clone(),
        match_mode: d.match_mode.as_store_str().to_string(),
        qualifier_filter: d.qualifier.clone(),
        build_id: d.build_id.clone(),
        gradle_project: d.module.clone(),
        source_set: d.source_set.clone(),
        family: d.family.map(Into::into),
        include_tests: d.include_tests,
        include_multibindings: !d.no_multibindings,
        include_unresolved: !d.no_unresolved,
        limit: d.limit as usize,
        cursor: d.cursor.clone(),
    }
}

fn build_room_diff_request(r: &RoomDiffArgs) -> RoomDiffQueryRequest {
    RoomDiffQueryRequest {
        history_id: r.history_id.clone(),
        export_root: r.export_root.clone(),
        database_fqn: r.database_fqn.clone(),
        from_version: r.from_version,
        to_version: r.to_version,
    }
}

fn build_manifest_request(m: &ManifestArgs) -> ManifestEntrypointsRequest {
    ManifestEntrypointsRequest {
        view: m.view.as_store_str().to_string(),
        component_id: m.component_id.clone(),
        module: m.module.clone(),
        source_set: m.source_set.clone(),
        component_kind: m.component_kind.map(Into::into),
        exported_only: m.exported_only,
        action: m.action.clone(),
        scheme: m.scheme.clone(),
        host: m.host.clone(),
        port: m.port.clone(),
        mime_type: m.mime_type.clone(),
        path_prefix: m.path_prefix.clone(),
        permission: m.permission.clone(),
        include_unresolved: !m.no_unresolved,
        limit: m.limit as usize,
        cursor: m.cursor.clone(),
    }
}

fn build_trace_request(t: &TraceArgs) -> TracePathRequest {
    TracePathRequest {
        from: t.from.clone(),
        to: t.to.clone(),
        to_kind: t.to_kind.as_str().to_string(),
        max_hops: t.max_hops as u32,
        include_tests: t.include_tests,
        include_unresolved: !t.no_unresolved,
    }
}

fn compute_next_cursor<T>(
    snapshot: &SnapshotIdentity,
    tool: &str,
    params: &serde_json::Value,
    budget_key: Option<&str>,
    items: &[KeyedItem<T>],
    has_more_in_store: bool,
) -> Result<Option<String>, AppError> {
    if !has_more_in_store {
        return Ok(None);
    }
    let Some(last) = items.last() else {
        return Err(QueryError::CorruptIndex("has_more_in_store set on empty page".to_string()).into());
    };
    let bytes = canonical_json_bytes(params)
        .map_err(|e| AppError::Io(format!("failed to hash query parameters: {e}")))?;
    let params_hash: [u8; 32] = Sha256::digest(&bytes).into();
    Ok(Some(encode_cursor(
        snapshot,
        tool,
        params_hash,
        budget_key,
        &last.cursor_key,
    )))
}

fn to_json_string<T: Serialize>(value: &T) -> Result<String, AppError> {
    serde_json::to_string_pretty(value)
        .map_err(|e| AppError::Io(format!("JSON serialization failed: {e}")))
}

fn short_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(12);
    for b in &digest[..6] {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Formats a value safely as a GFM inline-code table cell, escaping `|`, `\r`, `\n`,
/// and choosing a backtick fence longer than any backtick run inside the value.
fn md_code_cell(s: &str) -> String {
    let sanitized = s.replace('|', "\\|").replace(['\r', '\n'], " ");
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for ch in sanitized.chars() {
        if ch == '`' {
            cur += 1;
            max_run = max_run.max(cur);
        } else {
            cur = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if sanitized.starts_with('`') || sanitized.ends_with('`') || sanitized.starts_with(' ') || sanitized.ends_with(' ') {
        format!("{fence} {sanitized} {fence}")
    } else {
        format!("{fence}{sanitized}{fence}")
    }
}

fn fmt_freshness(out: &mut String, f: &Freshness) {
    let _ = writeln!(
        out,
        "Freshness: {:?} (check={} reason={})",
        f.state,
        f.check,
        f.reason.as_deref().unwrap_or("-")
    );
}

fn fmt_completeness(out: &mut String, c: &Completeness) {
    let _ = writeln!(
        out,
        "Completeness: analysis={} search={} delivery={}",
        c.analysis, c.search, c.delivery
    );
    if !c.limitations.is_empty() {
        out.push_str("Limitations:\n");
        for lim in &c.limitations {
            let _ = writeln!(out, "  - {}: {}", lim.code, lim.count);
        }
    }
}

pub fn format_blast_radius(
    resp: &BlastRadiusResponse,
    freshness: &Freshness,
    next_cursor: Option<String>,
    format: OutputFormat,
) -> Result<String, AppError> {
    if format == OutputFormat::Json {
        let payload = CliBlastRadiusJson {
            meta: resp.page.meta.clone(),
            freshness: freshness.clone(),
            completeness: resp.page.completeness.clone(),
            summary: resp.summary.clone(),
            items: resp.page.items.iter().map(|k| k.item.clone()).collect(),
            next_cursor,
        };
        return to_json_string(&payload);
    }

    let s = &resp.summary;
    let mut out = String::new();
    let _ = writeln!(out, "Blast radius (truth_boundary={})", s.truth_boundary);
    let _ = writeln!(
        out,
        "Snapshot: gen={} digest={}",
        resp.page.meta.identity.write_generation,
        short_hex(&resp.page.meta.identity.canonical_digest)
    );
    fmt_freshness(&mut out, freshness);
    let _ = writeln!(
        out,
        "Distinct affected modules: {}{}",
        s.distinct_affected_modules,
        if s.count_is_lower_bound {
            " (lower bound)"
        } else {
            ""
        }
    );
    let _ = writeln!(
        out,
        "Summary buckets: compile_abi={} runtime={}",
        s.compile_abi_impact, s.runtime_impact
    );
    let _ = writeln!(
        out,
        "Channels: owner_compile={} owner_runtime={} export_compile={} export_runtime={}",
        s.channels.owner_compile,
        s.channels.owner_runtime,
        s.channels.export_compile,
        s.channels.export_runtime
    );
    if !s.test_codegen_impact.is_empty() {
        out.push_str("Test/codegen impact:\n");
        for (k, v) in &s.test_codegen_impact {
            let _ = writeln!(out, "  - {k}: {v}");
        }
    }
    let _ = writeln!(
        out,
        "Unresolved cone: on_blast_cone={} candidate_incoming={} unattributed_global={}",
        s.unresolved_cone.on_blast_cone,
        s.unresolved_cone.candidate_incoming,
        s.unresolved_cone.unattributed_global
    );
    for r in &s.unresolved_cone.reasons {
        let _ = writeln!(out, "  - {}: {}", r.code, r.count);
    }
    fmt_completeness(&mut out, &resp.page.completeness);
    if !resp.page.items.is_empty() {
        out.push_str("\nMODULE\tCOMPONENT\tVARIANT\tBUCKET\tDEPTH\tKNOWLEDGE\n");
        for k in &resp.page.items {
            let i = &k.item;
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}",
                i.module_id,
                i.component_kind,
                i.variant_scope,
                i.bucket,
                i.depth,
                i.knowledge.as_str()
            );
        }
    }
    if let Some(cur) = next_cursor {
        let _ = writeln!(out, "\nNext cursor: {cur}");
    }
    Ok(out)
}

pub fn format_di(
    resp: &FindDiBindingResponse,
    freshness: &Freshness,
    next_cursor: Option<String>,
    format: OutputFormat,
) -> Result<String, AppError> {
    if format == OutputFormat::Json {
        let payload = CliDiJson {
            meta: resp.page.meta.clone(),
            freshness: freshness.clone(),
            completeness: resp.page.completeness.clone(),
            lookup_outcome: resp.lookup_outcome,
            distinct_match_count: resp.distinct_match_count,
            possible_match_count: resp.possible_match_count,
            blocker_count: resp.blocker_count,
            excluded_test_count: resp.excluded_test_count,
            coverage: resp.coverage.clone(),
            items: resp.page.items.iter().map(|k| k.item.clone()).collect(),
            next_cursor,
        };
        return to_json_string(&payload);
    }

    let mut out = String::new();
    let outcome = match resp.lookup_outcome {
        LookupOutcome::Unique => "unique",
        LookupOutcome::Multiple => "multiple",
        LookupOutcome::Missing => "missing",
        LookupOutcome::Indeterminate => "indeterminate",
    };
    let _ = writeln!(
        out,
        "DI lookup: outcome={outcome} matches={} possible={} blockers={} excluded_tests={}",
        resp.distinct_match_count,
        resp.possible_match_count,
        resp.blocker_count,
        resp.excluded_test_count
    );
    fmt_freshness(&mut out, freshness);
    let _ = writeln!(
        out,
        "Coverage: kotlin_bindings={} java_bindings={} java_consumers={} koin_delegated={} koin_compose={} koin_locators={} single_of_deps={} variant_selection={}",
        resp.coverage.kotlin_bindings,
        resp.coverage.java_bindings,
        resp.coverage.java_consumers,
        resp.coverage.koin_delegated_injection,
        resp.coverage.koin_compose_injection,
        resp.coverage.koin_service_locators,
        resp.coverage.single_of_deps,
        resp.coverage.variant_selection
    );
    fmt_completeness(&mut out, &resp.page.completeness);
    if !resp.page.items.is_empty() {
        out.push_str(
            "\nREG_ID\tFAMILY\tKIND\tTYPE\tQUALIFIER\tPURPOSE\tSOURCE_SET\tKNOWLEDGE\tLOCATION\n",
        );
        for k in &resp.page.items {
            let i = &k.item;
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{:?}\t{}\t{}\t{}:{}:{}",
                i.reg_id,
                i.family.as_str(),
                i.binding_kind,
                i.declared_type,
                i.qualifier_key,
                i.purpose,
                i.source_set,
                i.knowledge.as_str(),
                i.path.as_str(),
                i.span.line(),
                i.span.col()
            );
        }
    }
    if let Some(cur) = next_cursor {
        let _ = writeln!(out, "\nNext cursor: {cur}");
    }
    Ok(out)
}

pub fn format_room_diff(
    resp: &RoomSchemaDiffResponse,
    freshness: &Freshness,
    format: OutputFormat,
) -> Result<String, AppError> {
    if format == OutputFormat::Json {
        let payload = CliRoomDiffJson {
            freshness: freshness.clone(),
            response: resp.clone(),
        };
        return to_json_string(&payload);
    }

    let mut out = String::new();
    let _ = writeln!(out, "Room schema diff: mode={}", resp.mode);
    fmt_freshness(&mut out, freshness);
    if let Some(ref hid) = resp.history_id {
        let _ = writeln!(out, "History: {hid}");
    }
    if let Some(ref fqn) = resp.database_fqn {
        let _ = writeln!(out, "Database: {fqn}");
    }
    if let Some(ref root) = resp.export_root {
        let _ = writeln!(out, "Export root: {root}");
    }
    if let Some(v) = resp.single_version {
        match resp.table_count {
            Some(cnt) => {
                let _ = writeln!(out, "Single version: {v} (tables={cnt})");
            }
            None => {
                let _ = writeln!(out, "Single version: {v}");
            }
        }
    }
    if let Some(ref report) = resp.report {
        fmt_room_diff_report(&mut out, report);
    }
    if resp.skipped_versions_total > 0 {
        let _ = writeln!(
            out,
            "Skipped intermediate versions: {} (preview={:?})",
            resp.skipped_versions_total, resp.skipped_versions_preview
        );
    }
    if !resp.absent_version_ranges.is_empty() {
        out.push_str("Absent version ranges:\n");
        for r in &resp.absent_version_ranges {
            let _ = writeln!(out, "  - {}..={}", r.start, r.end_inclusive);
        }
    }
    if !resp.issues.is_empty() {
        fmt_room_issues(&mut out, &resp.issues);
    }
    Ok(out)
}

fn fmt_room_diff_report(out: &mut String, r: &RoomDiffReport) {
    let _ = writeln!(
        out,
        "Comparison: v{} -> v{} (downgrade={} potential_data_loss={} coverage_incomplete={})",
        r.from_version, r.to_version, r.is_downgrade, r.potential_data_loss, r.coverage_incomplete
    );
    if !r.structural_changes.is_empty() {
        out.push_str("\nCODE\tSEVERITY\tOBJECT\tTABLE\tSPEC\n");
        for c in &r.structural_changes {
            let _ = writeln!(
                out,
                "{}\t{:?}\t{}\t{}\t{}",
                c.change_code,
                c.severity,
                c.object_key,
                c.table_name.as_deref().unwrap_or("-"),
                c.declared_by_spec
            );
        }
    }
    if !r.interpreted_findings.is_empty() {
        out.push_str("\nInterpreted findings:\n");
        for f in &r.interpreted_findings {
            let _ = writeln!(out, "  - {} ({:?}): {}", f.change_code, f.severity, f.object_key);
        }
    }
    if !r.raw_ddl_changed_objects.is_empty() {
        let _ = writeln!(
            out,
            "Raw DDL changed objects: {}",
            r.raw_ddl_changed_objects.join(", ")
        );
    }
}

fn fmt_room_issues(out: &mut String, issues: &[RoomExportIssue]) {
    out.push_str("Export issues:\n");
    for i in issues {
        let _ = writeln!(out, "  - {:?} ({}): {}", i.kind, i.path.as_str(), i.message_key);
    }
}

pub fn format_manifest(
    page: &store::query::IndexedPage<ManifestEntrypointItem>,
    freshness: &Freshness,
    next_cursor: Option<String>,
    format: OutputFormat,
) -> Result<String, AppError> {
    if format == OutputFormat::Json {
        let payload = CliManifestJson {
            meta: page.meta.clone(),
            freshness: freshness.clone(),
            manifest_view: "source",
            completeness: page.completeness.clone(),
            items: page.items.iter().map(|k| k.item.clone()).collect(),
            next_cursor,
        };
        return to_json_string(&payload);
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "Manifest entrypoints (source view): {} item(s)",
        page.items.len()
    );
    fmt_freshness(&mut out, freshness);
    fmt_completeness(&mut out, &page.completeness);
    if !page.items.is_empty() {
        out.push('\n');
        for k in &page.items {
            match &k.item {
                ManifestEntrypointItem::Component {
                    component_id,
                    manifest_path,
                    component_kind,
                    declared_name,
                    resolved_fqcn,
                    exported_state,
                    launcher_only,
                    intent_filter_count,
                    span,
                } => {
                    let _ = writeln!(
                        out,
                        "{}\t{}\t{}\texported={:?}\tlauncher_only={}\tfilters={}\t{}:{}:{}",
                        component_id,
                        component_kind.as_str(),
                        resolved_fqcn.as_deref().unwrap_or(declared_name),
                        exported_state,
                        launcher_only,
                        intent_filter_count,
                        manifest_path.as_str(),
                        span.line(),
                        span.col()
                    );
                }
                ManifestEntrypointItem::IntentFilter {
                    filter_id,
                    component_id,
                    ordinal,
                    manifest_path,
                    filter,
                    span,
                } => {
                    let _ = writeln!(
                        out,
                        "{}\tcomponent={}\tordinal={}\tactions=[{}]\tcategories=[{}]\tdata={}\t{}:{}:{}",
                        filter_id,
                        component_id,
                        ordinal,
                        filter.actions.join(","),
                        filter.categories.join(","),
                        filter.data.len(),
                        manifest_path.as_str(),
                        span.line(),
                        span.col()
                    );
                }
            }
        }
    }
    if let Some(cur) = next_cursor {
        let _ = writeln!(out, "\nNext cursor: {cur}");
    }
    Ok(out)
}

pub fn format_trace(
    resp: &TracePathResponse,
    freshness: &Freshness,
    format: OutputFormat,
) -> Result<String, AppError> {
    if format == OutputFormat::Json {
        let payload = CliTraceJson {
            freshness: freshness.clone(),
            response: resp.clone(),
        };
        return to_json_string(&payload);
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "Trace: found={} length={} stop_reason={} coverage={} truncated={}",
        resp.found,
        resp.shortest_length
            .map_or_else(|| "-".to_string(), |v| v.to_string()),
        resp.stop_reason,
        resp.coverage,
        resp.truncated
    );
    fmt_freshness(&mut out, freshness);
    fmt_completeness(&mut out, &resp.completeness);
    if !resp.hops.is_empty() {
        out.push_str("\nHOP\tFROM\tTO\tKIND\tKNOWLEDGE\tEDGE_ID\n");
        for (idx, h) in resp.hops.iter().enumerate() {
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}",
                idx + 1,
                h.from_id,
                h.to_id,
                h.kind,
                h.knowledge.as_str(),
                h.edge_id
            );
        }
    }
    Ok(out)
}

pub fn format_status(s: &CliStatusJson, format: OutputFormat) -> Result<String, AppError> {
    if format == OutputFormat::Json {
        return to_json_string(s);
    }

    let mut out = String::new();
    let _ = writeln!(out, "Status: {}", s.status);
    let _ = writeln!(out, "DB path: {}", s.db_path);
    match &s.indexed_root {
        Some(indexed) if indexed != &s.requested_root => {
            let _ = writeln!(out, "Indexed root: {indexed}");
            let _ = writeln!(out, "Checked root: {}", s.requested_root);
        }
        Some(indexed) => {
            let _ = writeln!(out, "Canonical root: {indexed}");
        }
        None => {
            let _ = writeln!(out, "Requested root: {}", s.requested_root);
        }
    }
    if let Some(ref meta) = s.meta {
        let _ = writeln!(
            out,
            "Snapshot: db_instance={} gen={} digest={}",
            meta.identity.db_instance_id,
            meta.identity.write_generation,
            short_hex(&meta.identity.canonical_digest)
        );
        let _ = writeln!(
            out,
            "Versions: extractor={} resolver={} query_semantics={}",
            meta.extractor_version, meta.resolver_version, meta.query_semantics_version
        );
        if let Some(ref name) = meta.root_project_name {
            let _ = writeln!(out, "Project: {name}");
        }
        if let Some(ref commit) = meta.git_commit {
            let _ = writeln!(
                out,
                "Git: commit={} dirty={}",
                commit,
                meta.git_dirty
                    .map_or("unknown", |d| if d { "true" } else { "false" })
            );
        }
        let _ = writeln!(out, "Indexed at: {}", meta.indexed_at);
    }
    if let Some(ref f) = s.freshness {
        fmt_freshness(&mut out, f);
    }
    if let Some(cnt) = s.stored_file_count {
        let _ = writeln!(out, "Stored files: {cnt}");
    }
    if !s.node_counts_by_domain.is_empty() || !s.edge_counts_by_domain.is_empty() {
        out.push_str("\nDOMAIN\tNODES\tEDGES\n");
        for dom in DomainKind::ALL {
            let nodes = s.node_counts_by_domain.get(dom).copied().unwrap_or(0);
            let edges = s.edge_counts_by_domain.get(dom).copied().unwrap_or(0);
            if nodes > 0 || edges > 0 {
                let _ = writeln!(out, "{}\t{}\t{}", dom.as_str(), nodes, edges);
            }
        }
    }
    if !s.knowledge_counts.is_empty() {
        out.push_str("\nKnowledge breakdown:\n");
        for (k, v) in &s.knowledge_counts {
            let _ = writeln!(out, "  - {k}: {v}");
        }
    }
    if !s.top_unresolved_reasons.is_empty() {
        out.push_str("\nTop unresolved reasons:\n");
        for r in &s.top_unresolved_reasons {
            let _ = writeln!(out, "  - {}: {}", r.code, r.count);
        }
    }
    Ok(out)
}

pub fn format_index_summary(
    summary: &IndexSummary,
    format: OutputFormat,
) -> Result<String, AppError> {
    if format == OutputFormat::Json {
        return to_json_string(summary);
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Index: {} (gen={} digest={} elapsed={}ms)",
        if summary.was_noop {
            "no-op"
        } else {
            "published"
        },
        summary.identity.write_generation,
        short_hex(&summary.identity.canonical_digest),
        summary.elapsed_ms
    );
    let _ = writeln!(out, "DB path: {}", summary.db_path);
    let _ = writeln!(
        out,
        "Files: total={} reparsed={} removed={}",
        summary.total_files, summary.reparsed_files, summary.removed_files
    );
    let _ = writeln!(
        out,
        "Versions: extractor={} resolver={} query_semantics={}",
        EXTRACTOR_VERSION, RESOLVER_VERSION, QUERY_SEMANTICS_VERSION
    );
    if !summary.domains_recomputed.is_empty() {
        let names: Vec<&str> = summary
            .domains_recomputed
            .iter()
            .map(|d| d.as_str())
            .collect();
        let _ = writeln!(out, "Domains recomputed: {}", names.join(", "));
    }
    if !summary.node_counts_by_domain.is_empty() || !summary.edge_counts_by_domain.is_empty() {
        out.push_str("\nDOMAIN\tNODES\tEDGES\n");
        for dom in DomainKind::ALL {
            let nodes = summary.node_counts_by_domain.get(dom).copied().unwrap_or(0);
            let edges = summary.edge_counts_by_domain.get(dom).copied().unwrap_or(0);
            if nodes > 0 || edges > 0 {
                let _ = writeln!(out, "{}\t{}\t{}", dom.as_str(), nodes, edges);
            }
        }
    }
    let _ = writeln!(
        out,
        "Unresolved diagnostics: {}",
        summary.unresolved_diagnostics
    );
    Ok(out)
}

fn diff_kind_str(kind: SnapshotDiffKind) -> &'static str {
    match kind {
        SnapshotDiffKind::Added => "ADDED",
        SnapshotDiffKind::Removed => "REMOVED",
        SnapshotDiffKind::Modified => "MODIFIED",
        SnapshotDiffKind::UnknownDueToCoverageRegression => "UNKNOWN_DUE_TO_COVERAGE_REGRESSION",
    }
}

pub fn format_diff_report(
    report: &SnapshotDiffReport,
    format: DiffOutputFormat,
) -> Result<String, AppError> {
    if format == DiffOutputFormat::Json {
        return to_json_string(report);
    }

    let mut added = 0usize;
    let mut removed = 0usize;
    let mut modified = 0usize;
    let mut unknown = 0usize;
    for e in &report.entries {
        match e.change {
            SnapshotDiffKind::Added => added += 1,
            SnapshotDiffKind::Removed => removed += 1,
            SnapshotDiffKind::Modified => modified += 1,
            SnapshotDiffKind::UnknownDueToCoverageRegression => unknown += 1,
        }
    }

    let mut out = String::new();
    match format {
        DiffOutputFormat::Text => {
            let _ = writeln!(
                out,
                "Snapshot diff: base(gen={} digest={}) -> head(gen={} digest={})",
                report.base.identity.write_generation,
                short_hex(&report.base.identity.canonical_digest),
                report.head.identity.write_generation,
                short_hex(&report.head.identity.canonical_digest)
            );
            if report.project_identity_unverified {
                out.push_str("Warning: PROJECT_IDENTITY_UNVERIFIED\n");
            }
            if report.project_name_changed {
                out.push_str("Warning: PROJECT_NAME_CHANGED\n");
            }
            let _ = writeln!(
                out,
                "Summary: added={added} removed={removed} modified={modified} unknown_coverage_regression={unknown}"
            );
            if !report.entries.is_empty() {
                out.push_str("\nCHANGE\tCLASS\tDOMAIN\tKIND\tID\n");
                for e in &report.entries {
                    let _ = writeln!(
                        out,
                        "{}\t{}\t{}\t{}\t{}",
                        diff_kind_str(e.change),
                        e.item_class,
                        e.domain.map_or("-", DomainKind::as_str),
                        e.kind,
                        e.id
                    );
                }
            }
        }
        DiffOutputFormat::Markdown => {
            out.push_str("## Snapshot Diff\n\n");
            let _ = writeln!(
                out,
                "- **Base:** gen `{}` (digest `{}`)",
                report.base.identity.write_generation,
                short_hex(&report.base.identity.canonical_digest)
            );
            let _ = writeln!(
                out,
                "- **Head:** gen `{}` (digest `{}`)",
                report.head.identity.write_generation,
                short_hex(&report.head.identity.canonical_digest)
            );
            if report.project_identity_unverified {
                out.push_str("- **Warning:** `PROJECT_IDENTITY_UNVERIFIED`\n");
            }
            if report.project_name_changed {
                out.push_str("- **Warning:** `PROJECT_NAME_CHANGED`\n");
            }
            let _ = writeln!(
                out,
                "- **Summary:** added `{added}`, removed `{removed}`, modified `{modified}`, unknown (coverage regression) `{unknown}`\n"
            );
            if report.entries.is_empty() {
                out.push_str("No differences.\n");
            } else {
                out.push_str("| Change | Class | Domain | Kind | ID |\n");
                out.push_str("| --- | --- | --- | --- | --- |\n");
                for e in &report.entries {
                    let _ = writeln!(
                        out,
                        "| `{}` | {} | `{}` | {} | {} |",
                        diff_kind_str(e.change),
                        md_code_cell(&e.item_class),
                        e.domain.map_or("-", DomainKind::as_str),
                        md_code_cell(&e.kind),
                        md_code_cell(&e.id)
                    );
                }
            }
        }
        DiffOutputFormat::Json => unreachable!(),
    }
    Ok(out)
}

pub fn format_doctor_report(
    report: &DoctorReport,
    format: OutputFormat,
) -> Result<String, AppError> {
    if format == OutputFormat::Json {
        return to_json_string(report);
    }
    let mut out = String::new();
    let _ = writeln!(out, "Doctor: {}", if report.ok { "ok" } else { "failed" });
    if let Some(ref f) = report.freshness {
        fmt_freshness(&mut out, f);
    }
    if let Some(total) = report.unresolved_total {
        let _ = writeln!(out, "Unresolved diagnostics: {total}");
    }
    if !report.checks.is_empty() {
        out.push_str("\nCHECK\tSTATUS\tDETAIL\n");
        for c in &report.checks {
            let _ = writeln!(out, "{}\t{}\t{}", c.name, c.status, c.detail);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use analysis::contracts::{
        DomainKind, DomainOutput, DomainProjections, EXTRACTOR_VERSION, EdgeRecord, IntrinsicFile,
        NodeRecord, ParseStatus, ParsedFileFacts, ParserKind, compute_facts_hash,
    };
    use analysis::id::{
        BuildId, DiModuleId, DiRegistrationId, DiServiceId, EdgeId, ManifestComponentId,
        ManifestFileId, ManifestIntentFilterId, ModuleId,
    };
    use analysis::model::di::{
        BindingFamily, BindingOwner, DaggerOriginTag, DiBindingProjection, DiBindingVariant,
        DiExposeProjection, DiModuleKind, DiModuleProjection, DiProjections, Purpose, QualifierRef,
    };
    use analysis::model::gradle::{
        ApplicabilityKind, ComponentKind, DepOrigin, DepRole, DepVersionSpec, GradleDepProjection,
        GradleProjections, TargetRequest, VersionConstraintKind,
    };
    use analysis::model::manifest::{
        BooleanDeclaration, IntentFilter, ManifestComponent, ManifestComponentKind,
        ManifestComponentProjection, ManifestFileProjection, ManifestProjections,
        MergerDirectives, MergerNodeAction, NamespaceEvidence, NamespaceResolution,
        SourceSetRegistration, SourceSetRegistrationOrigin, StringAttribute,
    };
    use analysis::provenance::{Evidence, Knowledge, Span};
    use analysis::source::RepoPath;
    use clap::Parser;
    use store::PublicationPlan;
    use store::diff::{SnapshotDiffEntry, SnapshotDiffOptions, diff_snapshots};
    use store::index::{open_writer, publish};

    use super::*;
    use crate::cli::Cli;
    use crate::doctor::DoctorCheck;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agm-cli-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn ev(path: &str, line: u32) -> Evidence {
        Evidence {
            path: RepoPath::new_non_empty(path).unwrap(),
            span: Span::new(line, 1, Some(line), Some(2)).unwrap(),
            snippet_role: "decl".to_string(),
        }
    }

    fn mk_file(path: &str, kind: ParserKind, byte: u8) -> IntrinsicFile {
        let rp = RepoPath::new_non_empty(path).unwrap();
        let facts = ParsedFileFacts::default();
        let facts_hash = compute_facts_hash(kind, ParseStatus::Ok, &facts, &[]).unwrap();
        IntrinsicFile {
            path: rp,
            content_sha256: [byte; 32],
            byte_len: 42,
            parser_kind: kind,
            extractor_version: EXTRACTOR_VERSION,
            parse_status: ParseStatus::Ok,
            facts_hash,
            facts,
            file_diagnostics: Vec::new(),
        }
    }

    fn publish_sample_db(db_path: &Path, root: &str, include_extra_dep: bool) {
        publish_sample_db_sized(db_path, root, include_extra_dep, 0);
    }

    fn publish_sample_db_sized(
        db_path: &Path,
        root: &str,
        include_extra_dep: bool,
        extra_large_modules: usize,
    ) {
        let mut writer = open_writer(db_path, root).unwrap();
        let b = BuildId::root();
        let m_core = ModuleId::new(&b, ":core");
        let m_feat = ModuleId::new(&b, ":feat");
        let m_app = ModuleId::new(&b, ":app");
        let empty: BTreeMap<String, String> = BTreeMap::new();

        let mk_mod = |m: &ModuleId, lbl: &str, p: &str| {
            NodeRecord::new_source_backed(
                m.as_node_id(),
                DomainKind::Gradle,
                "module",
                lbl,
                Knowledge::Declared,
                None,
                None,
                &empty,
                vec![ev(p, 1)],
            )
            .unwrap()
        };

        let mk_dep = |from: &ModuleId, to: &ModuleId, cfg: &str, role: DepRole, p: &str| {
            let eid = EdgeId::new("depends_on", &from.as_node_id(), &to.as_node_id(), cfg);
            let edge = EdgeRecord::new_source_backed(
                eid.clone(),
                DomainKind::Gradle,
                "depends_on",
                from.as_node_id(),
                to.as_node_id(),
                Knowledge::Declared,
                None,
                None,
                &empty,
                vec![ev(p, 5)],
            )
            .unwrap();
            let proj = GradleDepProjection {
                edge_id: eid,
                config_name: cfg.to_string(),
                component_kind: ComponentKind::Main,
                dep_role: role,
                target_request: TargetRequest::Default,
                applicability_kind: ApplicabilityKind::Main,
                variant_hint: None,
                applicability_json: "{}".to_string(),
                source_set: None,
                origin: DepOrigin::Direct,
                substitution_rule_id: None,
                modifiers: Vec::new(),
                guards: Vec::new(),
                version_spec: DepVersionSpec::NotApplicable,
                version_constraint_kind: VersionConstraintKind::None,
            };
            (edge, proj)
        };

        let mut nodes = vec![
            mk_mod(&m_core, ":core", "core/build.gradle.kts"),
            mk_mod(&m_feat, ":feat", "feat/build.gradle.kts"),
            mk_mod(&m_app, ":app", "app/build.gradle.kts"),
        ];
        let (e1, p1) = mk_dep(&m_feat, &m_core, "api", DepRole::Api, "feat/build.gradle.kts");
        let (e2, p2) = mk_dep(
            &m_app,
            &m_feat,
            "implementation",
            DepRole::Implementation,
            "app/build.gradle.kts",
        );
        let mut edges = vec![e1, e2];
        let mut deps = vec![p1, p2];
        if include_extra_dep {
            let (e3, p3) = mk_dep(
                &m_app,
                &m_core,
                "implementation",
                DepRole::Implementation,
                "app/build.gradle.kts",
            );
            edges.push(e3);
            deps.push(p3);
        }
        // Optional large module chain to produce >32 KiB unbounded CLI JSON output.
        for i in 0..extra_large_modules {
            let seg = format!(":very_long_feature_module_segment_{i:03}_{}", "x".repeat(800));
            let m = ModuleId::new(&b, &seg);
            nodes.push(mk_mod(&m, &seg, "app/build.gradle.kts"));
            let (ei, pi) = mk_dep(&m, &m_core, "api", DepRole::Api, "app/build.gradle.kts");
            edges.push(ei);
            deps.push(pi);
        }

        let gradle_out = DomainOutput {
            domain: DomainKind::Gradle,
            input_digest: [if include_extra_dep { 2 } else { 1 }; 32],
            nodes,
            edges,
            diagnostics: Vec::new(),
            projections: DomainProjections::Gradle(GradleProjections {
                deps,
                inclusions: Vec::new(),
                declarations: Vec::new(),
            }),
        };

        // Two DI bindings for pagination round-trip tests (`simple_name` and dotted `auto`).
        let di_mod = DiModuleId::new("hilt", &b, ":app", "main", "AppModule", 0);
        let di_reg1 = DiRegistrationId::new(di_mod.as_str(), "provideRepoA", 0);
        let di_reg2 = DiRegistrationId::new(di_mod.as_str(), "provideRepoB", 0);
        let di_svc = DiServiceId::new("dagger", "com.example.Repo", "absent");
        let di_exp1 = EdgeId::new("exposes", &di_svc.as_node_id(), &di_reg1.as_node_id(), "");
        let di_exp2 = EdgeId::new("exposes", &di_svc.as_node_id(), &di_reg2.as_node_id(), "");
        let di_out = DomainOutput {
            domain: DomainKind::Di,
            input_digest: [3u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(
                    di_mod.as_node_id(),
                    DomainKind::Di,
                    "di_module",
                    "AppModule",
                    Knowledge::Declared,
                    None,
                    None,
                    &empty,
                    vec![ev("app/src/main/AppModule.kt", 1)],
                )
                .unwrap(),
                NodeRecord::new_source_backed(
                    di_reg1.as_node_id(),
                    DomainKind::Di,
                    "di_binding",
                    "provideRepoA",
                    Knowledge::Declared,
                    None,
                    None,
                    &empty,
                    vec![ev("app/src/main/AppModule.kt", 4)],
                )
                .unwrap(),
                NodeRecord::new_source_backed(
                    di_reg2.as_node_id(),
                    DomainKind::Di,
                    "di_binding",
                    "provideRepoB",
                    Knowledge::Declared,
                    None,
                    None,
                    &empty,
                    vec![ev("app/src/main/AppModule.kt", 8)],
                )
                .unwrap(),
                NodeRecord::new_source_backed(
                    di_svc.as_node_id(),
                    DomainKind::Di,
                    "di_service",
                    "com.example.Repo",
                    Knowledge::Declared,
                    None,
                    None,
                    &empty,
                    vec![ev("app/src/main/AppModule.kt", 4)],
                )
                .unwrap(),
            ],
            edges: vec![
                EdgeRecord::new_source_backed(
                    di_exp1.clone(),
                    DomainKind::Di,
                    "exposes",
                    di_svc.as_node_id(),
                    di_reg1.as_node_id(),
                    Knowledge::Declared,
                    None,
                    None,
                    &empty,
                    vec![ev("app/src/main/AppModule.kt", 4)],
                )
                .unwrap(),
                EdgeRecord::new_source_backed(
                    di_exp2.clone(),
                    DomainKind::Di,
                    "exposes",
                    di_svc.as_node_id(),
                    di_reg2.as_node_id(),
                    Knowledge::Declared,
                    None,
                    None,
                    &empty,
                    vec![ev("app/src/main/AppModule.kt", 8)],
                )
                .unwrap(),
            ],
            diagnostics: Vec::new(),
            projections: DomainProjections::Di(DiProjections {
                modules: vec![DiModuleProjection {
                    node_id: di_mod.clone(),
                    binding_family: BindingFamily::Dagger,
                    kind: DiModuleKind::DaggerModule,
                    build_id: b.clone(),
                    gradle_project_id: Some(m_app.clone()),
                    source_set: "main".to_string(),
                    purpose: Purpose::Production,
                    installed_in: Vec::new(),
                    replaces: Vec::new(),
                    implements_expect_id: None,
                }],
                bindings: vec![
                    DiBindingProjection {
                        node_id: di_reg1.clone(),
                        owner: BindingOwner::Module { id: di_mod.clone() },
                        gradle_project_id: Some(m_app.clone()),
                        build_id: b.clone(),
                        source_set: "main".to_string(),
                        purpose: Purpose::Production,
                        binding_kind: "provides".to_string(),
                        lifetime: None,
                        scope_label: None,
                        multibinding_kind: None,
                        variant: DiBindingVariant::Dagger {
                            origin_tag: DaggerOriginTag::Hilt,
                        },
                    },
                    DiBindingProjection {
                        node_id: di_reg2.clone(),
                        owner: BindingOwner::Module { id: di_mod },
                        gradle_project_id: Some(m_app.clone()),
                        build_id: b.clone(),
                        source_set: "main".to_string(),
                        purpose: Purpose::Production,
                        binding_kind: "provides".to_string(),
                        lifetime: None,
                        scope_label: None,
                        multibinding_kind: None,
                        variant: DiBindingVariant::Dagger {
                            origin_tag: DaggerOriginTag::Hilt,
                        },
                    },
                ],
                exposes: vec![
                    DiExposeProjection {
                        edge_id: di_exp1,
                        service_id: di_svc.clone(),
                        reg_id: di_reg1,
                        is_primary: true,
                        type_lookup_key: "com.example.Repo".to_string(),
                        qualifier_key: "absent".to_string(),
                        registry_key: None,
                        declared_type: "com.example.Repo".to_string(),
                        declared_qualifier: QualifierRef::Absent,
                    },
                    DiExposeProjection {
                        edge_id: di_exp2,
                        service_id: di_svc,
                        reg_id: di_reg2,
                        is_primary: true,
                        type_lookup_key: "com.example.Repo".to_string(),
                        qualifier_key: "absent".to_string(),
                        registry_key: None,
                        declared_type: "com.example.Repo".to_string(),
                        declared_qualifier: QualifierRef::Absent,
                    },
                ],
                requests: Vec::new(),
            }),
        };

        // Two components & two intent filters for manifest pagination round-trip tests.
        let mf_path = RepoPath::new_non_empty("app/src/main/AndroidManifest.xml").unwrap();
        let mf_id = ManifestFileId::try_new(mf_path.as_str()).unwrap();
        let comp_id1 = ManifestComponentId::new(
            &mf_id,
            ManifestComponentKind::Activity.as_str(),
            ".MainActivity",
            0,
        );
        let comp_id2 = ManifestComponentId::new(
            &mf_id,
            ManifestComponentKind::Service.as_str(),
            ".SyncService",
            0,
        );
        let filt_id1 = ManifestIntentFilterId::new(&comp_id1, 0);
        let filt_id2 = ManifestIntentFilterId::new(&comp_id1, 1);
        let filter1 = IntentFilter {
            actions: vec!["android.intent.action.MAIN".to_string()],
            categories: vec!["android.intent.category.LAUNCHER".to_string()],
            auto_verify: BooleanDeclaration::Absent,
            priority: StringAttribute::Absent,
            order: StringAttribute::Absent,
            data: Vec::new(),
            relative_filter_groups: Vec::new(),
            merger: MergerDirectives::default(),
        };
        let filter2 = IntentFilter {
            actions: vec!["android.intent.action.VIEW".to_string()],
            categories: vec!["android.intent.category.DEFAULT".to_string()],
            auto_verify: BooleanDeclaration::Absent,
            priority: StringAttribute::Absent,
            order: StringAttribute::Absent,
            data: Vec::new(),
            relative_filter_groups: Vec::new(),
            merger: MergerDirectives::default(),
        };
        let manifest_out = DomainOutput {
            domain: DomainKind::Manifest,
            input_digest: [4u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(
                    mf_id.as_node_id(),
                    DomainKind::Manifest,
                    "manifest_file",
                    mf_path.as_str(),
                    Knowledge::Declared,
                    None,
                    None,
                    &empty,
                    vec![ev(mf_path.as_str(), 1)],
                )
                .unwrap(),
                NodeRecord::new_source_backed(
                    comp_id1.as_node_id(),
                    DomainKind::Manifest,
                    "manifest_component",
                    "com.example.MainActivity",
                    Knowledge::Declared,
                    None,
                    None,
                    &empty,
                    vec![ev(mf_path.as_str(), 3)],
                )
                .unwrap(),
                NodeRecord::new_source_backed(
                    comp_id2.as_node_id(),
                    DomainKind::Manifest,
                    "manifest_component",
                    "com.example.SyncService",
                    Knowledge::Declared,
                    None,
                    None,
                    &empty,
                    vec![ev(mf_path.as_str(), 10)],
                )
                .unwrap(),
                NodeRecord::new_source_backed(
                    filt_id1.as_node_id(),
                    DomainKind::Manifest,
                    "manifest_intent_filter",
                    "0",
                    Knowledge::Declared,
                    None,
                    None,
                    &empty,
                    vec![ev(mf_path.as_str(), 4)],
                )
                .unwrap(),
                NodeRecord::new_source_backed(
                    filt_id2.as_node_id(),
                    DomainKind::Manifest,
                    "manifest_intent_filter",
                    "1",
                    Knowledge::Declared,
                    None,
                    None,
                    &empty,
                    vec![ev(mf_path.as_str(), 7)],
                )
                .unwrap(),
            ],
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: DomainProjections::Manifest(ManifestProjections {
                files: vec![ManifestFileProjection {
                    node_id: mf_id.clone(),
                    path: mf_path.clone(),
                    physical_module_dir: Some(RepoPath::new_non_empty("app").unwrap()),
                    source_directory: Some("app/src/main".to_string()),
                    registered_source_sets: vec![SourceSetRegistration {
                        owner_build_file: RepoPath::new_non_empty("app/build.gradle.kts").unwrap(),
                        owner_module_id: Some(m_app.clone()),
                        source_set_name: "main".to_string(),
                        origin: SourceSetRegistrationOrigin::Conventional,
                    }],
                    has_unresolved_source_set_config: false,
                    namespace: NamespaceEvidence {
                        resolution: NamespaceResolution::ResolvedGradle("com.example".to_string()),
                        manifest_package: None,
                        observations: Vec::new(),
                    },
                    application: None,
                    uses_permissions: Vec::new(),
                    top_level_directives: Vec::new(),
                }],
                components: vec![
                    ManifestComponentProjection {
                        node_id: comp_id1,
                        manifest_file_id: mf_id.clone(),
                        component: ManifestComponent {
                            component_kind: ManifestComponentKind::Activity,
                            declared_name: ".MainActivity".to_string(),
                            target_activity: None,
                            declared_exported: BooleanDeclaration::Literal { value: true },
                            declared_enabled: BooleanDeclaration::Absent,
                            merger: MergerDirectives {
                                node: MergerNodeAction::Absent,
                                ..MergerDirectives::default()
                            },
                            parent_directive: None,
                            permission: StringAttribute::Absent,
                            read_permission: StringAttribute::Absent,
                            write_permission: StringAttribute::Absent,
                            authorities: Vec::new(),
                            grant_uri_permissions: BooleanDeclaration::Absent,
                            child_directives: Vec::new(),
                            intent_filters: vec![filter1, filter2],
                            span: Span::new(3, 1, Some(3), Some(2)).unwrap(),
                        },
                        resolved_fqcn: Some("com.example.MainActivity".to_string()),
                    },
                    ManifestComponentProjection {
                        node_id: comp_id2,
                        manifest_file_id: mf_id,
                        component: ManifestComponent {
                            component_kind: ManifestComponentKind::Service,
                            declared_name: ".SyncService".to_string(),
                            target_activity: None,
                            declared_exported: BooleanDeclaration::Literal { value: true },
                            declared_enabled: BooleanDeclaration::Absent,
                            merger: MergerDirectives {
                                node: MergerNodeAction::Absent,
                                ..MergerDirectives::default()
                            },
                            parent_directive: None,
                            permission: StringAttribute::Absent,
                            read_permission: StringAttribute::Absent,
                            write_permission: StringAttribute::Absent,
                            authorities: Vec::new(),
                            grant_uri_permissions: BooleanDeclaration::Absent,
                            child_directives: Vec::new(),
                            intent_filters: Vec::new(),
                            span: Span::new(10, 1, Some(10), Some(2)).unwrap(),
                        },
                        resolved_fqcn: Some("com.example.SyncService".to_string()),
                    },
                ],
            }),
        };

        let files = vec![
            mk_file("core/build.gradle.kts", ParserKind::GradleKts, 1),
            mk_file("feat/build.gradle.kts", ParserKind::GradleKts, 2),
            mk_file("app/build.gradle.kts", ParserKind::GradleKts, 3),
            mk_file("app/src/main/AppModule.kt", ParserKind::Kotlin, 4),
            mk_file("app/src/main/AndroidManifest.xml", ParserKind::Xml, 5),
        ];
        publish(
            &mut writer,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: root.to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [if include_extra_dep { 9 } else { 8 }; 32],
                root_project_name: Some("Demo".to_string()),
                settings_path: None,
                git_commit: Some("deadbeef".to_string()),
                git_dirty: Some(false),
                upserted_files: files,
                removed_files: Vec::new(),
                affected_domains: vec![gradle_out, di_out, manifest_out],
            },
            || Ok(()),
        )
        .unwrap();
    }

    fn run_query(argv: Vec<String>) -> Result<QueryOutput, AppError> {
        let cli = Cli::try_parse_from(argv).unwrap();
        let crate::cli::Commands::Query(q) = cli.command else {
            panic!("expected query");
        };
        execute_query(&q)
    }

    #[test]
    fn query_commands_paginate_include_freshness_and_reject_mismatched_cursors() {
        let dir = temp_dir("queries");
        let repo_dir = dir.join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        let canonical = std::fs::canonicalize(&repo_dir).unwrap();
        let root_str = canonical.to_str().unwrap().to_string();
        let db = dir.join("graph.db");
        publish_sample_db(&db, &root_str, false);

        let repo_s = repo_dir.to_string_lossy().into_owned();
        let db_s = db.to_string_lossy().into_owned();

        // 1. Blast radius pagination + freshness present.
        let p1 = run_query(vec![
            "agm".into(), "query".into(), "--repo".into(), repo_s.clone(),
            "--db".into(), db_s.clone(), "--format".into(), "json".into(),
            "blast-radius".into(), ":core".into(), "--section".into(), "runtime".into(),
            "--limit".into(), "1".into(),
        ])
        .unwrap();
        let v1: serde_json::Value = serde_json::from_str(&p1.rendered).unwrap();
        assert!(v1["freshness"]["state"].is_string());
        assert_eq!(v1["summary"]["distinct_affected_modules"], 2);
        let cur = v1["next_cursor"].as_str().expect("blast next_cursor");
        let p2 = run_query(vec![
            "agm".into(), "query".into(), "--repo".into(), repo_s.clone(),
            "--db".into(), db_s.clone(), "--format".into(), "json".into(),
            "blast-radius".into(), ":core".into(), "--section".into(), "runtime".into(),
            "--limit".into(), "1".into(), "--cursor".into(), cur.to_string(),
        ])
        .unwrap();
        let v2: serde_json::Value = serde_json::from_str(&p2.rendered).unwrap();
        assert!(v2["next_cursor"].is_null());
        assert_ne!(v1["items"][0]["module_id"], v2["items"][0]["module_id"]);

        // Changed filter with prior cursor returns InvalidCursor.
        let bad_cur = run_query(vec![
            "agm".into(), "query".into(), "--repo".into(), repo_s.clone(),
            "--db".into(), db_s.clone(), "--format".into(), "json".into(),
            "blast-radius".into(), ":core".into(), "--section".into(), "compile-abi".into(),
            "--limit".into(), "1".into(), "--cursor".into(), cur.to_string(),
        ]);
        assert!(matches!(bad_cur, Err(AppError::Query(QueryError::InvalidCursor))));

        // 2. DI pagination for explicit `simple_name` and dotted `auto` queries.
        for (type_q, mode) in [("Repo", "simple_name"), ("com.example.Repo", "auto")] {
            let d1 = run_query(vec![
                "agm".into(), "query".into(), "--repo".into(), repo_s.clone(),
                "--db".into(), db_s.clone(), "--format".into(), "json".into(),
                "di".into(), type_q.into(), "--match-mode".into(), mode.into(),
                "--limit".into(), "1".into(),
            ])
            .unwrap();
            let dv1: serde_json::Value = serde_json::from_str(&d1.rendered).unwrap();
            assert!(dv1["freshness"]["state"].is_string());
            assert_eq!(dv1["lookup_outcome"], "multiple");
            let dcur = dv1["next_cursor"].as_str().expect("di next_cursor");
            let d2 = run_query(vec![
                "agm".into(), "query".into(), "--repo".into(), repo_s.clone(),
                "--db".into(), db_s.clone(), "--format".into(), "json".into(),
                "di".into(), type_q.into(), "--match-mode".into(), mode.into(),
                "--limit".into(), "1".into(), "--cursor".into(), dcur.to_string(),
            ])
            .unwrap();
            let dv2: serde_json::Value = serde_json::from_str(&d2.rendered).unwrap();
            assert!(dv2["next_cursor"].is_null());
            assert_ne!(dv1["items"][0]["reg_id"], dv2["items"][0]["reg_id"]);
        }

        // 3. Manifest pagination for both `components` and `intent_filters` (with typed component filter).
        let m1 = run_query(vec![
            "agm".into(), "query".into(), "--repo".into(), repo_s.clone(),
            "--db".into(), db_s.clone(), "--format".into(), "json".into(),
            "manifest".into(), "--exported-only".into(), "--limit".into(), "1".into(),
        ])
        .unwrap();
        let mv1: serde_json::Value = serde_json::from_str(&m1.rendered).unwrap();
        assert_eq!(mv1["manifest_view"], "source");
        assert!(mv1["freshness"]["state"].is_string());
        let mcur = mv1["next_cursor"].as_str().expect("manifest next_cursor");
        let m2 = run_query(vec![
            "agm".into(), "query".into(), "--repo".into(), repo_s.clone(),
            "--db".into(), db_s.clone(), "--format".into(), "json".into(),
            "manifest".into(), "--exported-only".into(), "--limit".into(), "1".into(),
            "--cursor".into(), mcur.to_string(),
        ])
        .unwrap();
        let mv2: serde_json::Value = serde_json::from_str(&m2.rendered).unwrap();
        assert!(mv2["next_cursor"].is_null());
        assert_ne!(mv1["items"][0]["component_id"], mv2["items"][0]["component_id"]);

        let comp_id = mv1["items"][0]["component_id"]
            .as_str()
            .or_else(|| mv2["items"][0]["component_id"].as_str())
            .unwrap();
        let main_comp_id = if comp_id.contains("MainActivity") {
            comp_id
        } else {
            mv2["items"][0]["component_id"].as_str().unwrap()
        };
        let f1 = run_query(vec![
            "agm".into(), "query".into(), "--repo".into(), repo_s.clone(),
            "--db".into(), db_s.clone(), "--format".into(), "json".into(),
            "manifest".into(), "--view".into(), "intent_filters".into(),
            "--component-id".into(), main_comp_id.to_string(),
            "--limit".into(), "1".into(),
        ])
        .unwrap();
        let fv1: serde_json::Value = serde_json::from_str(&f1.rendered).unwrap();
        assert_eq!(fv1["manifest_view"], "source");
        let fcur = fv1["next_cursor"].as_str().expect("filter next_cursor");
        let f2 = run_query(vec![
            "agm".into(), "query".into(), "--repo".into(), repo_s.clone(),
            "--db".into(), db_s.clone(), "--format".into(), "json".into(),
            "manifest".into(), "--view".into(), "intent_filters".into(),
            "--component-id".into(), main_comp_id.to_string(),
            "--limit".into(), "1".into(), "--cursor".into(), fcur.to_string(),
        ])
        .unwrap();
        let fv2: serde_json::Value = serde_json::from_str(&f2.rendered).unwrap();
        assert!(fv2["next_cursor"].is_null());
        assert_ne!(fv1["items"][0]["filter_id"], fv2["items"][0]["filter_id"]);

        // 4. Trace includes freshness.
        let tr = run_query(vec![
            "agm".into(), "query".into(), "--repo".into(), repo_s.clone(),
            "--db".into(), db_s.clone(), "--format".into(), "json".into(),
            "trace".into(), ":app".into(), ":core".into(),
        ])
        .unwrap();
        let tv: serde_json::Value = serde_json::from_str(&tr.rendered).unwrap();
        assert_eq!(tv["found"], true);
        assert!(tv["freshness"]["state"].is_string());

        // 5. Status (relocated shows distinct indexed vs checked roots; missing DB reports missing_index).
        let other_repo = dir.join("other_repo");
        std::fs::create_dir_all(&other_repo).unwrap();
        let st_reloc = run_query(vec![
            "agm".into(), "query".into(), "--repo".into(), other_repo.to_string_lossy().into_owned(),
            "--db".into(), db_s.clone(), "--allow-relocated".into(),
            "status".into(),
        ])
        .unwrap();
        assert!(st_reloc.rendered.contains("Indexed root:"));
        assert!(st_reloc.rendered.contains("Checked root:"));

        let missing_db = dir.join("nope.db");
        let st_missing = run_query(vec![
            "agm".into(), "query".into(), "--repo".into(), repo_s,
            "--db".into(), missing_db.to_string_lossy().into_owned(),
            "--format".into(), "json".into(),
            "status".into(),
        ])
        .unwrap();
        let sv: serde_json::Value = serde_json::from_str(&st_missing.rendered).unwrap();
        assert_eq!(sv["status"], "missing_index");

        // 6. Regular file supplied as --repo fails with RootInaccessible (never missing_index).
        let regular_file = dir.join("not_a_dir.txt");
        std::fs::write(&regular_file, b"hello").unwrap();
        let bad_repo = run_query(vec![
            "agm".into(), "query".into(), "--repo".into(), regular_file.to_string_lossy().into_owned(),
            "--db".into(), missing_db.to_string_lossy().into_owned(),
            "status".into(),
        ]);
        assert!(matches!(bad_repo, Err(AppError::SourceIo(SourceIoError::RootInaccessible))));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_json_output_is_not_capped_at_32_kib() {
        let dir = temp_dir("large-json");
        let repo_dir = dir.join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        let canonical = std::fs::canonicalize(&repo_dir).unwrap();
        let root_str = canonical.to_str().unwrap().to_string();
        let db = dir.join("graph.db");
        publish_sample_db_sized(&db, &root_str, false, 45);

        let out = run_query(vec![
            "agm".into(),
            "query".into(),
            "--repo".into(),
            repo_dir.to_string_lossy().into_owned(),
            "--db".into(),
            db.to_string_lossy().into_owned(),
            "--format".into(),
            "json".into(),
            "blast-radius".into(),
            ":core".into(),
            "--section".into(),
            "runtime".into(),
            "--limit".into(),
            "50".into(),
        ])
        .unwrap();
        assert!(out.rendered.len() > 32_768, "expected >32 KiB JSON, got {}", out.rendered.len());
        let parsed: serde_json::Value = serde_json::from_str(&out.rendered).unwrap();
        assert_eq!(parsed["items"].as_array().unwrap().len(), 47);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_markdown_escaping_room_table_count_and_formatters() {
        let dir = temp_dir("formatters");
        let base = dir.join("base.db");
        let head = dir.join("head.db");
        publish_sample_db(&base, "/repo-a", false);
        publish_sample_db(&head, "/repo-b", true);

        let mut report = diff_snapshots(&base, &head, &SnapshotDiffOptions::default()).unwrap();
        report.entries.push(SnapshotDiffEntry {
            item_class: "node".to_string(),
            id: "a|b\rc\nd`e".to_string(),
            domain: Some(DomainKind::Gradle),
            kind: "module".to_string(),
            change: SnapshotDiffKind::Added,
            base_hash: None,
            head_hash: Some([1u8; 32]),
        });
        let md = format_diff_report(&report, DiffOutputFormat::Markdown).unwrap();
        assert!(md.contains("``a\\|b c d`e``"), "unexpected markdown escaping:\n{md}");
        let text = format_diff_report(&report, DiffOutputFormat::Text).unwrap();
        assert!(text.contains("ADDED"));
        let json = format_diff_report(&report, DiffOutputFormat::Json).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(!parsed["entries"].as_array().unwrap().is_empty());

        // Room diff omits `tables=` when `table_count` is None.
        let room_resp = RoomSchemaDiffResponse {
            meta: report.head.clone(),
            mode: "single".to_string(),
            history_id: None,
            database_fqn: None,
            export_root: None,
            single_version: Some(3),
            table_count: None,
            report: None,
            skipped_versions_preview: Vec::new(),
            skipped_versions_total: 0,
            absent_version_ranges: Vec::new(),
            issues: Vec::new(),
        };
        let ts = now_utc_rfc3339();
        assert_eq!(ts.len(), 20);
        assert!(ts.ends_with('Z') && ts.as_bytes()[10] == b'T');
        let rot = unknown_freshness("SNAPSHOT_ROTATED_DURING_FRESHNESS_CHECK", ts.clone(), ts.clone());
        assert_eq!(rot.checked_started_at.len(), 20);
        assert_eq!(rot.checked_finished_at.len(), 20);

        // Operational store errors during freshness metadata load must propagate, never be masked.
        let corrupt_res = resolve_freshness_from_status(
            &report.head.identity,
            Err(QueryError::CorruptIndex("bad files.byte_len".to_string())),
            "/repo-b",
            ts.clone(),
        );
        assert!(matches!(
            corrupt_res,
            Err(AppError::Query(QueryError::CorruptIndex(_)))
        ));

        // Mismatched snapshot identity returns explicit unknown rotation with RFC 3339 timestamps.
        let mut rotated_meta = store::SnapshotMeta {
            identity: report.base.identity.clone(),
            extractor_version: report.base.extractor_version,
            resolver_version: report.base.resolver_version,
            query_semantics_version: report.base.query_semantics_version,
            resolution_options_hash: report.base.resolution_options_hash,
            canonical_analysis_root: "/repo-b".to_string(),
            root_project_name: None,
            settings_path_from_repo: None,
            input_manifest_digest: [0u8; 32],
            git_commit: None,
            git_dirty: None,
            indexed_at: ts.clone(),
        };
        rotated_meta.identity.write_generation = report.head.identity.write_generation + 1;
        let rot_data = GraphStatusStoreData {
            meta: rotated_meta,
            stored_files: Vec::new(),
            node_counts_by_domain: BTreeMap::new(),
            edge_counts_by_domain: BTreeMap::new(),
            knowledge_counts: BTreeMap::new(),
            top_unresolved_reasons: Vec::new(),
        };
        let rot_fresh =
            resolve_freshness_from_status(&report.head.identity, Ok(rot_data), "/repo-b", ts)
                .unwrap();
        assert_eq!(rot_fresh.state, FreshnessState::Unknown);
        assert_eq!(
            rot_fresh.reason.as_deref(),
            Some("SNAPSHOT_ROTATED_DURING_FRESHNESS_CHECK")
        );
        assert_eq!(rot_fresh.checked_started_at.len(), 20);
        assert_eq!(rot_fresh.checked_finished_at.len(), 20);

        let room_txt = format_room_diff(&room_resp, &rot, OutputFormat::Text).unwrap();
        assert!(room_txt.contains("Single version: 3"));
        assert!(!room_txt.contains("tables="));

        let idx = IndexSummary {
            identity: report.head.identity.clone(),
            db_path: "graph.db".to_string(),
            was_noop: false,
            total_files: 5,
            reparsed_files: 2,
            removed_files: 0,
            domains_recomputed: vec![DomainKind::Gradle],
            node_counts_by_domain: BTreeMap::from([(DomainKind::Gradle, 3)]),
            edge_counts_by_domain: BTreeMap::from([(DomainKind::Gradle, 3)]),
            unresolved_diagnostics: 1,
            elapsed_ms: 42,
        };
        assert!(
            format_index_summary(&idx, OutputFormat::Text)
                .unwrap()
                .contains("published")
        );

        let doc = DoctorReport {
            ok: true,
            checks: vec![DoctorCheck {
                name: "sqlite".to_string(),
                status: "ok".to_string(),
                detail: "bundled".to_string(),
            }],
            freshness: None,
            unresolved_total: Some(1),
        };
        assert!(
            format_doctor_report(&doc, OutputFormat::Text)
                .unwrap()
                .contains("Doctor: ok")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
