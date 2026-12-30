//! Parallel incremental & full indexing orchestrator (Wave 2C #1).
//!
//! Two-pass planning lifecycle (`MASTER_SPEC.md` §5.6):
//! 1. `discover_initial()` via [`SafeFsReader`].
//! 2. Phase A parallel extraction (`rayon`), reusing `BaselineSnapshot.cached_files` on exact
//!    `FileCacheKey` + `byte_len` match when `!opts.full`.
//! 3. Collect sanitized [`DeclaredPathRef`]s from extracted Gradle/Manifest facts.
//! 4. `finalize_inventory()` resolving declared refs, Room schema roots (overriding default
//!    `build/` exclude), and referenced missing paths.
//! 5. Extract newly discovered files (repeating steps 3–4 only if a non-terminal source file
//!    was newly discovered; cycle-guarded by seen `RepoPath` set).
//! 6. Phase B conservative domain invalidation (`gradle` -> `{room, manifest, di}`), running
//!    invalidated dependent domains in parallel with `rayon` OUTSIDE `BEGIN IMMEDIATE`.
//! 7. Atomic publication via `store::index::publish` with pre-commit `verify_unchanged`
//!    coherence check and 1 bounded `GenerationConflict` retry.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use analysis::contracts::{
    DomainKind, DomainOutput, EXTRACTOR_VERSION, IntrinsicFile, ParserKind, RESOLVER_VERSION,
    ResolutionOptions, collect_declared_refs, compute_domain_input_digest, file_matches_discovered,
    verify_files_match_inventory,
};
use analysis::dispatch::extract_intrinsic;
use analysis::model::gradle::{GradleContextFacts, GradleFileFacts};
use analysis::source::{
    DeclaredPathKind, DeclaredPathRef, DeclaredResolutionOutcome, DiscoveredFile, RepoInventory,
    RepoPath, SourceFile,
};
use analysis::{di, gradle, manifest, room};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use store::index::{
    open_writer, open_writer_for_full_rebuild, publish, publish_full_rebuild,
    read_full_rebuild_baseline, read_plan_snapshot,
};
use store::query::{GraphStatusRequest, QueryEngine};
use store::{PublicationPlan, SnapshotIdentity, StoreError};

use crate::source::{IndexDiscoveryOptions, SafeFsReader, SourceIoError};
use crate::types::{AppError, IndexOptions, default_db_path};

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct IndexSummary {
    pub identity: SnapshotIdentity,
    pub db_path: String,
    pub was_noop: bool,
    pub total_files: usize,
    pub reparsed_files: usize,
    pub removed_files: usize,
    pub domains_recomputed: Vec<DomainKind>,
    pub node_counts_by_domain: BTreeMap<DomainKind, u64>,
    pub edge_counts_by_domain: BTreeMap<DomainKind, u64>,
    pub unresolved_diagnostics: u64,
    pub elapsed_ms: u64,
}

/// Captured two-pass inventory and extracted Phase A facts.
pub(crate) struct CapturedPlan {
    pub inventory: RepoInventory,
    pub declared_refs: Vec<DeclaredPathRef>,
    pub files: BTreeMap<RepoPath, IntrinsicFile>,
    pub reparsed_paths: BTreeSet<RepoPath>,
}

/// Runs full or incremental indexing against `opts.repo_root` and publishes atomically to SQLite.
pub fn run_index(opts: &IndexOptions) -> Result<IndexSummary, AppError> {
    let started = Instant::now();
    let canonical_root_path = std::fs::canonicalize(&opts.repo_root)
        .map_err(|_| AppError::SourceIo(SourceIoError::RootInaccessible))?;
    let canonical_root = canonical_root_path
        .to_str()
        .ok_or_else(|| AppError::InvalidArgument("repository root path is not valid UTF-8".into()))?
        .to_string();

    let db_path = match &opts.db_path {
        Some(p) => p.clone(),
        None => default_db_path(&canonical_root)?,
    };
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent).map_err(|e| AppError::Io(e.to_string()))?;
    }

    let mut attempt = 0u8;
    loop {
        let mut resolution_opts = ResolutionOptions::v1_default();
        let (repo_cfg, repo_cfg_hash) =
            crate::config::load_repo_config_with_hash(&canonical_root_path)?;
        resolution_opts.apply_repo_config(&repo_cfg);
        resolution_opts.gradle_settings.merge(&opts.gradle_settings);
        let resolution_options_hash = resolution_opts.canonical_hash()?;
        let config_assumptions = resolution_opts.tier_b_assumptions();
        let extra_room_schema_dirs: Vec<String> =
            repo_cfg.room.schema_dirs.iter().cloned().collect();

        let reader = SafeFsReader::open_index(
            &canonical_root_path,
            IndexDiscoveryOptions::with_repo_config(&repo_cfg),
        )?;

        let full_rebuild_baseline = if opts.full {
            read_full_rebuild_baseline(&db_path, &canonical_root)?
        } else {
            None
        };
        let baseline = if opts.full {
            None
        } else {
            read_plan_snapshot(&db_path, &canonical_root)?
        };
        let baseline_identity = if opts.full {
            full_rebuild_baseline.as_ref().map(|b| b.identity.clone())
        } else {
            baseline.as_ref().map(|b| b.identity.clone())
        };
        let cache_ref = baseline.as_ref().map(|b| &b.cached_files);

        let captured = capture_finalized_inventory(&reader, cache_ref, opts.full, &extra_room_schema_dirs)?;
        let input_manifest_digest =
            compute_input_manifest_digest(&captured.inventory, resolution_options_hash);

        let all_files: Vec<&IntrinsicFile> = captured.files.values().collect();
        let baseline_opts_match = !opts.full
            && baseline
                .as_ref()
                .is_some_and(|b| b.resolution_options_hash == resolution_options_hash);
        let prev_digests = baseline.as_ref().map(|b| &b.domain_digests);

        // Compute per-domain input digests (`gradle` upstream -> `{room, manifest, di}`).
        let gradle_files: Vec<&IntrinsicFile> = all_files
            .iter()
            .copied()
            .filter(|f| f.facts.gradle.is_some())
            .collect();
        let gradle_digest = compute_domain_input_digest(
            DomainKind::Gradle,
            RESOLVER_VERSION,
            resolution_options_hash,
            &[],
            &gradle_files,
            &captured.inventory.resolutions,
            &captured.inventory.declared_resolutions,
            &captured.inventory.room_schema_roots,
            &captured.inventory.referenced_missing_paths,
        );
        let gradle_changed = !baseline_opts_match
            || prev_digests.and_then(|d| d.get(&DomainKind::Gradle)) != Some(&gradle_digest);

        let room_files: Vec<&IntrinsicFile> = all_files
            .iter()
            .copied()
            .filter(|f| f.facts.room.is_some())
            .collect();
        let room_digest = compute_domain_input_digest(
            DomainKind::Room,
            RESOLVER_VERSION,
            resolution_options_hash,
            &[gradle_digest],
            &room_files,
            &captured.inventory.resolutions,
            &captured.inventory.declared_resolutions,
            &captured.inventory.room_schema_roots,
            &captured.inventory.referenced_missing_paths,
        );
        let room_changed = !baseline_opts_match
            || prev_digests.and_then(|d| d.get(&DomainKind::Room)) != Some(&room_digest);

        let manifest_files: Vec<&IntrinsicFile> = all_files
            .iter()
            .copied()
            .filter(|f| f.facts.manifest.is_some())
            .collect();
        let manifest_digest = compute_domain_input_digest(
            DomainKind::Manifest,
            RESOLVER_VERSION,
            resolution_options_hash,
            &[gradle_digest],
            &manifest_files,
            &captured.inventory.resolutions,
            &captured.inventory.declared_resolutions,
            &captured.inventory.room_schema_roots,
            &captured.inventory.referenced_missing_paths,
        );
        let manifest_changed = !baseline_opts_match
            || prev_digests.and_then(|d| d.get(&DomainKind::Manifest)) != Some(&manifest_digest);

        let di_files: Vec<&IntrinsicFile> = all_files
            .iter()
            .copied()
            .filter(|f| f.facts.di.is_some())
            .collect();
        let di_digest = compute_domain_input_digest(
            DomainKind::Di,
            RESOLVER_VERSION,
            resolution_options_hash,
            &[gradle_digest],
            &di_files,
            &captured.inventory.resolutions,
            &captured.inventory.declared_resolutions,
            &captured.inventory.room_schema_roots,
            &captured.inventory.referenced_missing_paths,
        );
        let di_changed = !baseline_opts_match
            || prev_digests.and_then(|d| d.get(&DomainKind::Di)) != Some(&di_digest);

        // Phase B resolution strictly OUTSIDE `BEGIN IMMEDIATE`.
        // Always run pure `gradle::resolve` in memory (zero disk I/O) when any domain needs
        // GradleContextFacts or root_project_name / settings_path metadata for true no-op checks.
        let gradle_pairs: Vec<(&IntrinsicFile, &GradleFileFacts)> = gradle_files
            .iter()
            .filter_map(|f| f.facts.gradle.as_ref().map(|g| (*f, g)))
            .collect();
        let (gradle_out, gradle_ctx): (DomainOutput, GradleContextFacts) = gradle::resolve(
            gradle_digest,
            &gradle_pairs,
            &captured.inventory,
            &resolution_opts,
        );
        if gradle_changed {
            gradle_out.validate()?;
        }

        let mut affected_domains: Vec<DomainOutput> = Vec::new();
        let mut domains_recomputed: Vec<DomainKind> = Vec::new();
        if gradle_changed {
            domains_recomputed.push(DomainKind::Gradle);
            affected_domains.push(gradle_out);
        }

        // Run invalidated dependent domains in parallel with `rayon`.
        let mut pending_deps: Vec<(DomainKind, [u8; 32])> = Vec::new();
        if room_changed {
            pending_deps.push((DomainKind::Room, room_digest));
        }
        if manifest_changed {
            pending_deps.push((DomainKind::Manifest, manifest_digest));
        }
        if di_changed {
            pending_deps.push((DomainKind::Di, di_digest));
        }

        let dep_outputs: Vec<Result<DomainOutput, AppError>> = pending_deps
            .par_iter()
            .map(|(dom, digest)| {
                let out = match dom {
                    DomainKind::Room => {
                        let pairs: Vec<_> = room_files
                            .iter()
                            .filter_map(|f| f.facts.room.as_ref().map(|r| (*f, r)))
                            .collect();
                        room::resolve(
                            *digest,
                            &pairs,
                            &captured.inventory,
                            &gradle_ctx,
                            &resolution_opts,
                        )
                    }
                    DomainKind::Manifest => {
                        let pairs: Vec<_> = manifest_files
                            .iter()
                            .filter_map(|f| f.facts.manifest.as_ref().map(|m| (*f, m)))
                            .collect();
                        manifest::resolve(
                            *digest,
                            &pairs,
                            &captured.inventory,
                            &gradle_ctx,
                            &resolution_opts,
                        )
                    }
                    DomainKind::Di => {
                        let pairs: Vec<_> = di_files
                            .iter()
                            .filter_map(|f| f.facts.di.as_ref().map(|d| (*f, d)))
                            .collect();
                        di::resolve(
                            *digest,
                            &pairs,
                            &captured.inventory,
                            &gradle_ctx,
                            &resolution_opts,
                        )
                    }
                    DomainKind::Gradle => unreachable!("handled upstream"),
                };
                out.validate()?;
                Ok(out)
            })
            .collect();

        for res in dep_outputs {
            let out = res?;
            domains_recomputed.push(out.domain);
            affected_domains.push(out);
        }

        // Compute upserted and removed file deltas cleanly.
        let upserted_files: Vec<IntrinsicFile> = if opts.full || baseline.is_none() {
            captured.files.values().cloned().collect()
        } else {
            captured
                .reparsed_paths
                .iter()
                .filter_map(|p| captured.files.get(p).cloned())
                .collect()
        };
        let removed_files: Vec<RepoPath> = if opts.full {
            match &full_rebuild_baseline {
                Some(b) => b
                    .stored_paths
                    .iter()
                    .filter(|p| !captured.files.contains_key(*p))
                    .cloned()
                    .collect(),
                None => Vec::new(),
            }
        } else {
            match &baseline {
                Some(b) => b
                    .cached_files
                    .keys()
                    .filter(|p| !captured.files.contains_key(*p))
                    .cloned()
                    .collect(),
                None => Vec::new(),
            }
        };

        let (git_commit, git_dirty) = capture_git_metadata(&canonical_root_path);

        let plan = PublicationPlan {
            baseline: baseline_identity,
            canonical_analysis_root: canonical_root.clone(),
            resolution_options_hash,
            repo_config_hash: Some(repo_cfg_hash),
            config_assumptions,
            input_manifest_digest,
            root_project_name: gradle_ctx.root_project_name.clone(),
            settings_path: gradle_ctx.settings_path.clone(),
            git_commit,
            git_dirty,
            upserted_files,
            removed_files,
            affected_domains,
        };

        let mut writer = if opts.full {
            open_writer_for_full_rebuild(&db_path, &canonical_root)?
        } else {
            open_writer(&db_path, &canonical_root)?
        };
        let pre_commit = || {
            let (_live_cfg, live_cfg_hash) =
                crate::config::load_repo_config_with_hash(&canonical_root_path)
                    .map_err(|_| StoreError::ConcurrentMutation)?;
            if live_cfg_hash != repo_cfg_hash {
                return Err(StoreError::ConcurrentMutation);
            }
            reader
                .verify_unchanged(&captured.inventory, &captured.declared_refs)
                .map_err(map_source_err_to_store)
        };
        let pub_res = if opts.full {
            publish_full_rebuild(&mut writer, &plan, pre_commit)
        } else {
            publish(&mut writer, &plan, pre_commit)
        };
        drop(writer);

        match pub_res {
            Ok(receipt) => {
                // Read committed summary counts from a short read-only snapshot transaction and
                // verify exact SnapshotIdentity match so counts can never be mixed across generations.
                let qe = QueryEngine::open(&db_path, &canonical_root, false)?;
                let status = qe.graph_status(&GraphStatusRequest {
                    verify: false,
                    include_top_unresolved: true,
                    unresolved_limit: 50,
                })?;
                drop(qe);

                verify_matching_snapshot_identity(&receipt.identity, &status.meta.identity)?;

                let unresolved_diagnostics: u64 = status
                    .top_unresolved_reasons
                    .iter()
                    .map(|l| l.count as u64)
                    .sum();

                return Ok(IndexSummary {
                    identity: receipt.identity,
                    db_path: db_path.display().to_string(),
                    was_noop: receipt.is_noop,
                    total_files: captured.files.len(),
                    reparsed_files: captured.reparsed_paths.len(),
                    removed_files: receipt.removed_files,
                    domains_recomputed,
                    node_counts_by_domain: status.node_counts_by_domain,
                    edge_counts_by_domain: status.edge_counts_by_domain,
                    unresolved_diagnostics,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                });
            }
            Err(StoreError::GenerationConflict) if attempt == 0 => {
                attempt += 1;
                continue;
            }
            Err(e) => return Err(AppError::Store(e)),
        }
    }
}

/// Ensures the post-commit summary snapshot identity matches the publication receipt exactly.
pub(crate) fn verify_matching_snapshot_identity(
    expected: &SnapshotIdentity,
    actual: &SnapshotIdentity,
) -> Result<(), AppError> {
    if expected != actual {
        return Err(AppError::Store(StoreError::GenerationConflict));
    }
    Ok(())
}

/// Ensures every file in `inventory` has matching extracted facts (exact path, SHA-256,
/// byte length, parser kind, and extractor version) with no extra or stale entries.
fn check_files_match_inventory(
    files: &BTreeMap<RepoPath, IntrinsicFile>,
    inventory: &RepoInventory,
) -> Result<(), AppError> {
    verify_files_match_inventory(files, inventory)
        .map_err(|msg| AppError::SourceIo(SourceIoError::ConcurrentMutation(msg)))
}

/// Runs the two-pass discovery, parallel Phase A extraction, and `DeclaredPathRef` finalization.
///
/// Uses `files` itself as the single authoritative seen-path map and verifies exact agreement
/// between extracted facts and the final authoritative inventory on every exit.
pub(crate) fn capture_finalized_inventory(
    reader: &SafeFsReader,
    cached_files: Option<&BTreeMap<RepoPath, IntrinsicFile>>,
    full: bool,
    extra_room_schema_dirs: &[String],
) -> Result<CapturedPlan, AppError> {
    let initial = reader.discover_initial()?;

    let mut files: BTreeMap<RepoPath, IntrinsicFile> = BTreeMap::new();
    let mut reparsed_paths: BTreeSet<RepoPath> = BTreeSet::new();

    extract_batch(
        reader,
        &initial.files,
        cached_files,
        full,
        None,
        &mut files,
        &mut reparsed_paths,
    )?;

    let (inventory, declared_refs) = loop {
        let mut declared_refs = collect_declared_refs(files.values());
        for dir in extra_room_schema_dirs {
            declared_refs.push(DeclaredPathRef::from_raw_literal(
                RepoPath::root(),
                dir,
                DeclaredPathKind::RoomSchemaDir,
            ));
        }
        declared_refs.sort();
        declared_refs.dedup();
        let finalized = reader.finalize_inventory(&initial, &declared_refs)?;

        // Build O(log n) lookup over the authoritative finalized inventory and verify no previously
        // extracted file was modified, deleted, or retargeted between passes.
        let finalized_map: BTreeMap<&RepoPath, &DiscoveredFile> = finalized
            .inventory
            .files
            .iter()
            .map(|df| (&df.path, df))
            .collect();
        for (path, existing) in &files {
            match finalized_map.get(path) {
                Some(df) if cached_matches_discovered(existing, df) => {}
                _ => {
                    return Err(AppError::SourceIo(SourceIoError::ConcurrentMutation(
                        format!("previously extracted file diverged from finalized inventory: {path}"),
                    )));
                }
            }
        }

        let unseen: Vec<DiscoveredFile> = finalized
            .inventory
            .files
            .iter()
            .filter(|df| !files.contains_key(&df.path))
            .cloned()
            .collect();

        if unseen.is_empty() {
            break (finalized.inventory, declared_refs);
        }

        let has_non_terminal = unseen
            .iter()
            .any(|df| !matches!(df.parser_kind, ParserKind::Json | ParserKind::Xml));

        extract_batch(
            reader,
            &unseen,
            cached_files,
            full,
            None,
            &mut files,
            &mut reparsed_paths,
        )?;

        if !has_non_terminal {
            break (finalized.inventory, declared_refs);
        }
    };

    check_files_match_inventory(&files, &inventory)?;
    Ok(CapturedPlan {
        inventory,
        declared_refs,
        files,
        reparsed_paths,
    })
}

/// Captures the finalized [`RepoInventory`] for freshness verification, extracting ONLY file kinds
/// capable of emitting [`DeclaredPathRef`]s (`GradleKts` / `GradleGroovy`).
pub(crate) fn capture_inventory_for_freshness(
    reader: &SafeFsReader,
    deadline: Instant,
    extra_room_schema_dirs: &[String],
) -> Result<RepoInventory, AppError> {
    let dl = Some(deadline);
    check_deadline(dl)?;
    let initial = reader
        .discover_initial_with_deadline(dl)
        .map_err(|e| match e {
            SourceIoError::Io(ref msg) if msg == "freshness_check_timed_out" => {
                AppError::Io("freshness_check_timed_out".to_string())
            }
            other => AppError::SourceIo(other),
        })?;
    check_deadline(dl)?;

    let mut decl_files: BTreeMap<RepoPath, IntrinsicFile> = BTreeMap::new();
    let mut reparsed_paths: BTreeSet<RepoPath> = BTreeSet::new();

    let initial_decl_candidates: Vec<DiscoveredFile> = initial
        .files
        .iter()
        .filter(|df| is_declared_ref_source(df.parser_kind))
        .cloned()
        .collect();
    extract_batch(
        reader,
        &initial_decl_candidates,
        None,
        true,
        dl,
        &mut decl_files,
        &mut reparsed_paths,
    )?;

    let inventory = loop {
        check_deadline(dl)?;
        let mut declared_refs = collect_declared_refs(decl_files.values());
        for dir in extra_room_schema_dirs {
            declared_refs.push(DeclaredPathRef::from_raw_literal(
                RepoPath::root(),
                dir,
                DeclaredPathKind::RoomSchemaDir,
            ));
        }
        declared_refs.sort();
        declared_refs.dedup();
        let finalized = reader
            .finalize_inventory_with_deadline(&initial, &declared_refs, dl)
            .map_err(|e| match e {
                SourceIoError::Io(ref msg) if msg == "freshness_check_timed_out" => {
                    AppError::Io("freshness_check_timed_out".to_string())
                }
                other => AppError::SourceIo(other),
            })?;
        check_deadline(dl)?;

        let finalized_map: BTreeMap<&RepoPath, &DiscoveredFile> = finalized
            .inventory
            .files
            .iter()
            .map(|df| (&df.path, df))
            .collect();
        for (path, existing) in &decl_files {
            match finalized_map.get(path) {
                Some(df) if cached_matches_discovered(existing, df) => {}
                _ => {
                    return Err(AppError::SourceIo(SourceIoError::ConcurrentMutation(
                        format!("declared-ref source diverged during freshness verification: {path}"),
                    )));
                }
            }
        }

        let unseen_decl: Vec<DiscoveredFile> = finalized
            .inventory
            .files
            .iter()
            .filter(|df| is_declared_ref_source(df.parser_kind) && !decl_files.contains_key(&df.path))
            .cloned()
            .collect();

        if unseen_decl.is_empty() {
            break finalized.inventory;
        }

        extract_batch(
            reader,
            &unseen_decl,
            None,
            true,
            dl,
            &mut decl_files,
            &mut reparsed_paths,
        )?;
        check_deadline(dl)?;
    };

    check_deadline(dl)?;
    Ok(inventory)
}

const fn is_declared_ref_source(kind: ParserKind) -> bool {
    matches!(kind, ParserKind::GradleKts | ParserKind::GradleGroovy)
}

fn extract_batch(
    reader: &SafeFsReader,
    batch: &[DiscoveredFile],
    cached_files: Option<&BTreeMap<RepoPath, IntrinsicFile>>,
    full: bool,
    deadline: Option<Instant>,
    out_files: &mut BTreeMap<RepoPath, IntrinsicFile>,
    reparsed_paths: &mut BTreeSet<RepoPath>,
) -> Result<(), AppError> {
    let results: Vec<Result<(IntrinsicFile, bool), AppError>> = batch
        .par_iter()
        .map(|df| {
            check_deadline(deadline)?;
            if !full
                && let Some(cache) = cached_files
                && let Some(cached) = cache.get(&df.path)
                && cached_matches_discovered(cached, df)
            {
                return Ok((cached.clone(), false));
            }
            let (bytes, sha) = reader.read_checked(&df.path)?;
            if sha != df.content_sha256 || bytes.len() as u64 != df.byte_len {
                return Err(AppError::SourceIo(SourceIoError::ConcurrentMutation(
                    format!("file changed between discovery and extraction: {}", df.path),
                )));
            }
            let intrinsic = extract_intrinsic(
                SourceFile {
                    path: &df.path,
                    bytes: &bytes,
                },
                df.parser_kind,
            )?;
            Ok((intrinsic, true))
        })
        .collect();

    for res in results {
        let (intrinsic, was_reparsed) = res?;
        if was_reparsed {
            reparsed_paths.insert(intrinsic.path.clone());
        }
        out_files.insert(intrinsic.path.clone(), intrinsic);
    }
    Ok(())
}

fn cached_matches_discovered(cached: &IntrinsicFile, df: &DiscoveredFile) -> bool {
    file_matches_discovered(cached, df)
}

/// Single authoritative owner of `input_manifest_digest` shared by `indexer` and `freshness`.
///
/// Hashes `EXTRACTOR_VERSION`, `resolution_options_hash`, and every field of [`RepoInventory`]
/// using length-delimited 64-bit tagged framing in deterministic byte order.
pub(crate) fn compute_input_manifest_digest(
    inventory: &RepoInventory,
    resolution_options_hash: [u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    feed_str(&mut h, "agm:input-manifest:v1");
    feed_u64(&mut h, u64::from(EXTRACTOR_VERSION));
    feed_blob(&mut h, &resolution_options_hash);

    let mut sorted_files: Vec<&DiscoveredFile> = inventory.files.iter().collect();
    sorted_files.sort_by(|a, b| {
        (
            a.path.as_str().as_bytes(),
            a.parser_kind,
            a.content_sha256,
            a.byte_len,
        )
            .cmp(&(
                b.path.as_str().as_bytes(),
                b.parser_kind,
                b.content_sha256,
                b.byte_len,
            ))
    });
    sorted_files.dedup();
    feed_u64(&mut h, sorted_files.len() as u64);
    for f in sorted_files {
        feed_str(&mut h, f.path.as_str());
        feed_str(&mut h, f.parser_kind.as_str());
        feed_blob(&mut h, &f.content_sha256);
        feed_u64(&mut h, f.byte_len);
    }

    let mut sorted_res = inventory.resolutions.iter().collect::<Vec<_>>();
    sorted_res.sort();
    sorted_res.dedup();
    feed_u64(&mut h, sorted_res.len() as u64);
    for r in sorted_res {
        feed_str(&mut h, r.logical_path.as_str());
        feed_opt_str(&mut h, r.resolved_path.as_ref().map(RepoPath::as_str));
        feed_str(&mut h, r.outcome.as_str());
    }

    let mut sorted_decl = inventory.declared_resolutions.iter().collect::<Vec<_>>();
    sorted_decl.sort();
    sorted_decl.dedup();
    feed_u64(&mut h, sorted_decl.len() as u64);
    for d in sorted_decl {
        feed_str(&mut h, d.base.as_str());
        feed_str(&mut h, d.kind.as_str());
        feed_blob(&mut h, &d.literal_sha256);
        feed_opt_str(&mut h, d.resolved_path.as_ref().map(RepoPath::as_str));
        feed_opt_str(&mut h, d.target_kind.map(|k| k.as_str()));
        match d.outcome {
            DeclaredResolutionOutcome::Resolved(o) => {
                feed_str(&mut h, "resolved");
                feed_str(&mut h, o.as_str());
            }
            DeclaredResolutionOutcome::WrongTargetKind(actual) => {
                feed_str(&mut h, "wrong_target_kind");
                feed_str(&mut h, actual.as_str());
            }
            DeclaredResolutionOutcome::InvalidOrEscaping => {
                feed_str(&mut h, "invalid_or_escaping");
            }
            DeclaredResolutionOutcome::OutOfScope => {
                feed_str(&mut h, "out_of_scope");
            }
        }
    }

    let mut sorted_roots: Vec<&RepoPath> = inventory.room_schema_roots.iter().collect();
    sorted_roots.sort_by(|a, b| a.as_str().as_bytes().cmp(b.as_str().as_bytes()));
    sorted_roots.dedup();
    feed_u64(&mut h, sorted_roots.len() as u64);
    for p in sorted_roots {
        feed_str(&mut h, p.as_str());
    }

    let mut sorted_missing: Vec<&RepoPath> = inventory.referenced_missing_paths.iter().collect();
    sorted_missing.sort_by(|a, b| a.as_str().as_bytes().cmp(b.as_str().as_bytes()));
    sorted_missing.dedup();
    feed_u64(&mut h, sorted_missing.len() as u64);
    for p in sorted_missing {
        feed_str(&mut h, p.as_str());
    }

    h.finalize().into()
}

fn feed_str(h: &mut Sha256, s: &str) {
    h.update([0x04]);
    h.update((s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

fn feed_opt_str(h: &mut Sha256, s: Option<&str>) {
    match s {
        Some(v) => feed_str(h, v),
        None => h.update([0x00]),
    }
}

fn feed_u64(h: &mut Sha256, v: u64) {
    h.update([0x03]);
    h.update(v.to_be_bytes());
}

fn feed_blob(h: &mut Sha256, bytes: &[u8]) {
    h.update([0x05]);
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

fn check_deadline(deadline: Option<Instant>) -> Result<(), AppError> {
    if let Some(d) = deadline
        && Instant::now() >= d
    {
        return Err(AppError::Io("freshness_check_timed_out".to_string()));
    }
    Ok(())
}

fn map_source_err_to_store(err: SourceIoError) -> StoreError {
    match err {
        SourceIoError::ConcurrentMutation(_) => StoreError::ConcurrentMutation,
        SourceIoError::RootInaccessible => StoreError::IndexInaccessible,
        other => StoreError::Io(other.to_string()),
    }
}

/// Best-effort non-fatal Git commit and dirty-state capture (`--no-optional-locks`).
fn capture_git_metadata(canonical_root: &Path) -> (Option<String>, Option<bool>) {
    if !matches!(canonical_root.join(".git").try_exists(), Ok(true)) {
        return (None, None);
    }

    let git_commit = Command::new("git")
        .args(["--no-optional-locks", "-C"])
        .arg(canonical_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| {
            (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
        });

    let git_dirty = Command::new("git")
        .args(["--no-optional-locks", "-C"])
        .arg(canonical_root)
        .args(["status", "--porcelain"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| !s.trim().is_empty());

    (git_commit, git_dirty)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use analysis::source::{
        DeclaredPathResolution, PathResolutionEntry, ResolutionOutcome, ResolvedTargetKind,
    };

    use super::*;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agm-indexer-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_file(root: &Path, rel: &str, content: &str) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, content).unwrap();
    }

    fn room_schema(version: i32, extra_col: bool) -> String {
        let (cols_sql, extra_field) = if extra_col {
            (
                "`id` INTEGER NOT NULL, `title` TEXT NOT NULL",
                ",\n          { \"fieldPath\": \"title\", \"columnName\": \"title\", \"affinity\": \"TEXT\", \"notNull\": true }",
            )
        } else {
            ("`id` INTEGER NOT NULL", "")
        };
        format!(
            r#"{{
  "formatVersion": 1,
  "database": {{
    "version": {version},
    "identityHash": "hash_v{version}",
    "entities": [
      {{
        "tableName": "items",
        "createSql": "CREATE TABLE IF NOT EXISTS `items` ({cols_sql}, PRIMARY KEY(`id`))",
        "fields": [
          {{ "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true }}{extra_field}
        ],
        "primaryKey": {{ "autoGenerate": false, "columnNames": ["id"] }},
        "indices": [],
        "foreignKeys": []
      }}
    ],
    "views": [],
    "setupQueries": []
  }}
}}"#
        )
    }

    fn seed_multi_domain_repo(root: &Path) {
        write_file(
            root,
            "settings.gradle.kts",
            "rootProject.name = \"MultiDemo\"\ninclude(\":app\", \":core\")\n",
        );
        write_file(
            root,
            "gradle/libs.versions.toml",
            "[libraries]\ncore-util = { module = \"com.example:util\", version = \"1.0.0\" }\n",
        );
        write_file(
            root,
            "app/build.gradle.kts",
            r#"plugins { id("com.android.application") }
dependencies {
    implementation(project(":core"))
}
"#,
        );
        write_file(
            root,
            "core/build.gradle.kts",
            r#"plugins { id("com.android.library") }
dependencies {
    api(libs.core.util)
}
"#,
        );
        write_file(
            root,
            "app/schemas/com.example.AppDb/1.json",
            &room_schema(1, false),
        );
        write_file(
            root,
            "app/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application>
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
    </activity>
  </application>
</manifest>"#,
        );
        write_file(
            root,
            "app/src/main/kotlin/com/example/AppModule.kt",
            r#"package com.example
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
@Module
@InstallIn(SingletonComponent::class)
object AppModule {
    @Provides fun provideGreeting(): String = "hello"
}
"#,
        );
        write_file(
            root,
            "core/src/main/kotlin/com/example/OldHelper.kt",
            "package com.example\nimport javax.inject.Inject\nclass OldHelper @Inject constructor()\n",
        );
        write_file(
            root,
            "core/src/main/kotlin/com/example/Temp.kt",
            "package com.example\nclass Temp\n",
        );
    }

    #[test]
    fn incremental_noop_domain_invalidation_and_full_digest_equivalence() {
        let dir = temp_dir("equiv");
        let repo = dir.join("repo");
        let db_inc = dir.join("inc.db");
        let db_clean = dir.join("clean.db");
        seed_multi_domain_repo(&repo);

        // 1. Initial index across all 4 domains.
        let s1 = run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db_inc.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        assert!(!s1.was_noop);
        assert_eq!(s1.identity.write_generation, 1);
        assert_eq!(s1.domains_recomputed.len(), 4);
        assert!(s1.node_counts_by_domain.contains_key(&DomainKind::Gradle));
        assert!(s1.node_counts_by_domain.contains_key(&DomainKind::Room));
        assert!(s1.node_counts_by_domain.contains_key(&DomainKind::Manifest));
        assert!(s1.node_counts_by_domain.contains_key(&DomainKind::Di));

        // 2. Immediate re-index is a true no-op preserving write_generation and reparsing 0 files.
        let s_noop = run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db_inc.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        assert!(s_noop.was_noop);
        assert_eq!(s_noop.identity.write_generation, 1);
        assert_eq!(s_noop.identity.canonical_digest, s1.identity.canonical_digest);
        assert_eq!(s_noop.reparsed_files, 0);
        assert!(s_noop.domains_recomputed.is_empty());

        // 3. Manifest-only edit recomputes ONLY Manifest domain.
        write_file(
            &repo,
            "app/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application>
    <activity android:name=".MainActivity" android:exported="true" />
    <service android:name=".SyncService" android:exported="false" />
  </application>
</manifest>"#,
        );
        let s_manifest = run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db_inc.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        assert!(!s_manifest.was_noop);
        assert_eq!(s_manifest.identity.write_generation, 2);
        assert_eq!(s_manifest.reparsed_files, 1);
        assert_eq!(s_manifest.domains_recomputed, vec![DomainKind::Manifest]);

        // 4. Multi-domain edit: Gradle + Room + DI + delete + rename.
        write_file(
            &repo,
            "core/build.gradle.kts",
            "plugins { id(\"com.android.library\") }\ndependencies {}\n",
        );
        write_file(
            &repo,
            "app/schemas/com.example.AppDb/2.json",
            &room_schema(2, true),
        );
        write_file(
            &repo,
            "app/src/main/kotlin/com/example/AppModule.kt",
            r#"package com.example
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
@Module
@InstallIn(SingletonComponent::class)
object AppModule {
    @Provides fun provideGreeting(): String = "hi"
    @Provides fun provideCount(): Int = 42
}
"#,
        );
        std::fs::remove_file(repo.join("core/src/main/kotlin/com/example/Temp.kt")).unwrap();
        std::fs::rename(
            repo.join("core/src/main/kotlin/com/example/OldHelper.kt"),
            repo.join("core/src/main/kotlin/com/example/NewHelper.kt"),
        )
        .unwrap();

        let s_inc = run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db_inc.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        assert!(!s_inc.was_noop);
        assert_eq!(s_inc.removed_files, 2);
        assert!(s_inc.reparsed_files < s_inc.total_files);

        // Clean full DB must produce byte-for-byte identical canonical_digest.
        let s_clean = run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db_clean),
            full: true,
            gradle_settings: Default::default(),
        })
        .unwrap();
        assert_eq!(s_inc.identity.canonical_digest, s_clean.identity.canonical_digest);
        assert_eq!(s_inc.node_counts_by_domain, s_clean.node_counts_by_domain);
        assert_eq!(s_inc.edge_counts_by_domain, s_clean.edge_counts_by_domain);

        // Full re-index on an already-published DB succeeds without GenerationConflict.
        let s_full_existing = run_index(&IndexOptions {
            repo_root: repo,
            db_path: Some(db_inc),
            full: true,
            gradle_settings: Default::default(),
        })
        .unwrap();
        assert_eq!(
            s_full_existing.identity.canonical_digest,
            s_clean.identity.canonical_digest
        );
        assert_eq!(s_full_existing.reparsed_files, s_full_existing.total_files);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn input_manifest_digest_is_order_independent_and_tracks_all_inventory_fields() {
        let p_a = RepoPath::new_non_empty("a.kt").unwrap();
        let p_b = RepoPath::new_non_empty("b.kt").unwrap();
        let f_a = DiscoveredFile {
            path: p_a.clone(),
            parser_kind: ParserKind::Kotlin,
            content_sha256: [1u8; 32],
            byte_len: 10,
        };
        let f_b = DiscoveredFile {
            path: p_b.clone(),
            parser_kind: ParserKind::Kotlin,
            content_sha256: [2u8; 32],
            byte_len: 20,
        };
        let opts_hash = [9u8; 32];

        let inv1 = RepoInventory {
            files: vec![f_a.clone(), f_b.clone()],
            resolutions: vec![PathResolutionEntry {
                logical_path: p_a.clone(),
                resolved_path: Some(p_a.clone()),
                outcome: ResolutionOutcome::RegularFile,
            }],
            declared_resolutions: vec![DeclaredPathResolution {
                base: RepoPath::new_non_empty("settings.gradle.kts").unwrap(),
                kind: analysis::source::DeclaredPathKind::BuildInclusion,
                literal_sha256: [3u8; 32],
                resolved_path: None,
                target_kind: Some(ResolvedTargetKind::Directory),
                outcome: DeclaredResolutionOutcome::Resolved(ResolutionOutcome::Missing),
            }],
            room_schema_roots: vec![RepoPath::new_non_empty("app/schemas").unwrap()],
            referenced_missing_paths: vec![RepoPath::new_non_empty("missing").unwrap()],
        };
        let mut inv2 = inv1.clone();
        inv2.files.reverse();

        assert_eq!(
            compute_input_manifest_digest(&inv1, opts_hash),
            compute_input_manifest_digest(&inv2, opts_hash)
        );

        let mut inv_missing = inv1.clone();
        inv_missing.referenced_missing_paths.clear();
        assert_ne!(
            compute_input_manifest_digest(&inv1, opts_hash),
            compute_input_manifest_digest(&inv_missing, opts_hash)
        );

        let mut inv_root = inv1.clone();
        inv_root.room_schema_roots.clear();
        assert_ne!(
            compute_input_manifest_digest(&inv1, opts_hash),
            compute_input_manifest_digest(&inv_root, opts_hash)
        );

        let mut inv_decl = inv1.clone();
        inv_decl.declared_resolutions.clear();
        assert_ne!(
            compute_input_manifest_digest(&inv1, opts_hash),
            compute_input_manifest_digest(&inv_decl, opts_hash)
        );
    }

    #[test]
    fn verify_files_match_inventory_and_identity_guards() {
        let p_a = RepoPath::new_non_empty("a.kt").unwrap();
        let src = SourceFile {
            path: &p_a,
            bytes: b"class A",
        };
        let intrinsic = extract_intrinsic(src, ParserKind::Kotlin).unwrap();
        let df_match = DiscoveredFile {
            path: p_a.clone(),
            parser_kind: ParserKind::Kotlin,
            content_sha256: intrinsic.content_sha256,
            byte_len: intrinsic.byte_len,
        };
        let mut files = BTreeMap::new();
        files.insert(p_a.clone(), intrinsic.clone());

        let mut inv = RepoInventory::empty();
        inv.files.push(df_match.clone());
        assert!(verify_files_match_inventory(&files, &inv).is_ok());

        // Modified content hash between finalizations => ConcurrentMutation.
        let mut inv_changed = inv.clone();
        inv_changed.files[0].content_sha256 = [0xff; 32];
        assert!(matches!(
            check_files_match_inventory(&files, &inv_changed),
            Err(AppError::SourceIo(SourceIoError::ConcurrentMutation(_)))
        ));

        // Deleted file between finalizations => ConcurrentMutation.
        let inv_deleted = RepoInventory::empty();
        assert!(matches!(
            check_files_match_inventory(&files, &inv_deleted),
            Err(AppError::SourceIo(SourceIoError::ConcurrentMutation(_)))
        ));

        // Extra unseen file in finalized inventory => ConcurrentMutation.
        let mut inv_extra = inv.clone();
        inv_extra.files.push(DiscoveredFile {
            path: RepoPath::new_non_empty("b.kt").unwrap(),
            parser_kind: ParserKind::Kotlin,
            content_sha256: [1u8; 32],
            byte_len: 1,
        });
        assert!(matches!(
            check_files_match_inventory(&files, &inv_extra),
            Err(AppError::SourceIo(SourceIoError::ConcurrentMutation(_)))
        ));

        // SnapshotIdentity mismatch (generation or db_instance_id) => GenerationConflict.
        let id1 = SnapshotIdentity {
            db_instance_id: "0123456789abcdef0123456789abcdef".to_string(),
            write_generation: 8,
            canonical_digest: [1u8; 32],
        };
        assert!(verify_matching_snapshot_identity(&id1, &id1).is_ok());

        let mut id_gen = id1.clone();
        id_gen.write_generation = 9;
        assert!(matches!(
            verify_matching_snapshot_identity(&id1, &id_gen),
            Err(AppError::Store(StoreError::GenerationConflict))
        ));

        let mut id_inst = id1.clone();
        id_inst.db_instance_id = "fedcba9876543210fedcba9876543210".to_string();
        assert!(matches!(
            verify_matching_snapshot_identity(&id1, &id_inst),
            Err(AppError::Store(StoreError::GenerationConflict))
        ));
    }

    #[test]
    fn incremental_and_clean_agree_on_query_projections() {
        use store::query::{
            BlastRadiusRequest, FindDiBindingRequest, ManifestEntrypointsRequest,
            RoomDiffQueryRequest,
        };

        let dir = temp_dir("query-equiv");
        let repo = dir.join("repo");
        let db_inc = dir.join("inc.db");
        let db_clean = dir.join("clean.db");
        seed_multi_domain_repo(&repo);

        // Initial index, then incremental multi-domain edits.
        run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db_inc.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        write_file(
            &repo,
            "app/schemas/com.example.AppDb/2.json",
            &room_schema(2, true),
        );
        write_file(
            &repo,
            "app/src/main/AndroidManifest.xml",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application>
    <activity android:name=".MainActivity" android:exported="true" />
    <service android:name=".SyncService" android:exported="false" />
  </application>
</manifest>"#,
        );
        run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db_inc.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db_clean.clone()),
            full: true,
            gradle_settings: Default::default(),
        })
        .unwrap();

        let canon = std::fs::canonicalize(&repo).unwrap();
        let qe_inc = QueryEngine::open(&db_inc, canon.to_str().unwrap(), false).unwrap();
        let qe_clean = QueryEngine::open(&db_clean, canon.to_str().unwrap(), false).unwrap();

        let blast_req = BlastRadiusRequest {
            target: ":core".to_string(),
            target_kind: "module".to_string(),
            max_depth: None,
            section: "summary".to_string(),
            include_tests: false,
            include_unresolved: true,
            limit: 50,
            cursor: None,
        };
        let b_inc = qe_inc.module_blast_radius(&blast_req).unwrap();
        let b_clean = qe_clean.module_blast_radius(&blast_req).unwrap();
        assert_eq!(b_inc.summary, b_clean.summary);
        assert_eq!(b_inc.page.items, b_clean.page.items);

        let di_req = FindDiBindingRequest {
            type_query: "String".to_string(),
            match_mode: "simple_name".to_string(),
            qualifier_filter: None,
            build_id: None,
            gradle_project: None,
            source_set: None,
            family: None,
            include_tests: false,
            include_multibindings: true,
            include_unresolved: true,
            limit: 50,
            cursor: None,
        };
        let d_inc = qe_inc.find_di_binding(&di_req).unwrap();
        let d_clean = qe_clean.find_di_binding(&di_req).unwrap();
        assert_eq!(d_inc.lookup_outcome, d_clean.lookup_outcome);
        assert_eq!(d_inc.distinct_match_count, d_clean.distinct_match_count);
        assert_eq!(d_inc.page.items, d_clean.page.items);

        let m_req = ManifestEntrypointsRequest {
            view: "components".to_string(),
            component_id: None,
            module: None,
            source_set: None,
            component_kind: None,
            exported_only: false,
            action: None,
            scheme: None,
            host: None,
            port: None,
            mime_type: None,
            path_prefix: None,
            permission: None,
            include_unresolved: true,
            limit: 50,
            cursor: None,
        };
        let m_inc = qe_inc.manifest_entrypoints(&m_req).unwrap();
        let m_clean = qe_clean.manifest_entrypoints(&m_req).unwrap();
        assert_eq!(m_inc.items, m_clean.items);

        let r_req = RoomDiffQueryRequest {
            history_id: None,
            export_root: None,
            database_fqn: None,
            from_version: None,
            to_version: None,
        };
        let r_inc = crate::room_query::execute_room_schema_diff(&qe_inc, &r_req).unwrap();
        let r_clean = crate::room_query::execute_room_schema_diff(&qe_clean, &r_req).unwrap();
        assert_eq!(r_inc.mode, r_clean.mode);
        assert_eq!(r_inc.report, r_clean.report);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_dynamic_catalog_diagnostic_publishes_and_replays_cleanly() {
        let dir = temp_dir("settings_file_diag");
        let (repo, db) = (dir.join("repo"), dir.join("graph.db"));
        write_file(
            &repo,
            "settings.gradle.kts",
            "include(\":app\")\ndependencyResolutionManagement { versionCatalogs { create(\"/private/secret\") { from(files(\"gradle/s.versions.toml\")) } } }\n",
        );
        write_file(&repo, "app/build.gradle.kts", "plugins { id(\"com.android.application\") }\n");
        let s1 = run_index(&IndexOptions { repo_root: repo.clone(), db_path: Some(db.clone()), full: false, gradle_settings: Default::default() }).unwrap();
        assert!(!s1.was_noop && s1.identity.write_generation == 1);
        let root = std::fs::canonicalize(&repo).unwrap().to_string_lossy().into_owned();
        let snap = read_plan_snapshot(&db, &root).unwrap().unwrap();
        let sf = snap.cached_files.get(&RepoPath::new_non_empty("settings.gradle.kts").unwrap()).unwrap();
        let d = sf.file_diagnostics.iter().find(|d| d.message_key == "invalid_or_dynamic_catalog_declaration").unwrap();
        assert_eq!(d.domain, analysis::provenance::DiagnosticScope::File);
        let s2 = run_index(&IndexOptions { repo_root: repo, db_path: Some(db), full: false, gradle_settings: Default::default() }).unwrap();
        assert!(s2.was_noop && s2.identity.write_generation == 1 && s2.reparsed_files == 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
