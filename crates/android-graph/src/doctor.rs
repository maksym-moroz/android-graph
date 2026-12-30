//! Repository & environment doctor diagnostics (Wave 2C #1).

use std::collections::BTreeMap;
use std::path::Path;

use analysis::contracts::{ConfigAssumption, ParserKind};
use serde::{Deserialize, Serialize};
use store::query::{GraphStatusRequest, QueryEngine, QueryError};

use crate::freshness::assess_freshness;
use crate::source::{IndexDiscoveryOptions, SafeFsReader, SourceIoError};
use crate::types::{
    AppError, DoctorOptions, Freshness, FreshnessOptions, FreshnessState, default_db_path,
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub checks: Vec<DoctorCheck>,
    pub freshness: Option<Freshness>,
    pub unresolved_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_assumptions: Vec<ConfigAssumption>,
}

/// Runs repository accessibility, discoverability, SQLite index health, observational freshness,
/// and optional `projections` CLI checks.
pub fn run_doctor(opts: &DoctorOptions) -> Result<DoctorReport, AppError> {
    let mut checks = Vec::new();
    let mut freshness = None;
    let mut unresolved_total = None;
    let mut config_assumptions = Vec::new();

    // 1. Repository root accessibility.
    let target_root = opts
        .repo_root
        .clone()
        .unwrap_or_else(|| Path::new(".").to_path_buf());
    let canonical_root_opt = match std::fs::canonicalize(&target_root) {
        Ok(p) if p.is_dir() => match p.to_str() {
            Some(s) => {
                checks.push(DoctorCheck {
                    name: "repo_root".to_string(),
                    status: "pass".to_string(),
                    detail: "repository root is accessible".to_string(),
                });
                Some((p.clone(), s.to_string()))
            }
            None => {
                checks.push(DoctorCheck {
                    name: "repo_root".to_string(),
                    status: "fail".to_string(),
                    detail: "repository root path is not valid UTF-8".to_string(),
                });
                None
            }
        },
        _ => {
            checks.push(DoctorCheck {
                name: "repo_root".to_string(),
                status: "fail".to_string(),
                detail: "repository root is missing or not a directory".to_string(),
            });
            None
        }
    };

    // 2. Load optional `.android-graph.toml` and discover candidates.
    let mut discovery_opts = IndexDiscoveryOptions::default();
    if let Some((ref canonical_path, _)) = canonical_root_opt {
        match crate::config::load_repo_config(canonical_path) {
            Ok(cfg) => {
                discovery_opts = IndexDiscoveryOptions::with_repo_config(&cfg);
                config_assumptions = cfg.tier_b_assumptions();
                if !config_assumptions.is_empty() {
                    checks.push(DoctorCheck {
                        name: "config_assumptions".to_string(),
                        status: "info".to_string(),
                        detail: format!(
                            "{} Tier-B assumption(s) active from .android-graph.toml",
                            config_assumptions.len()
                        ),
                    });
                }
            }
            Err(e) => {
                checks.push(DoctorCheck {
                    name: "repo_config".to_string(),
                    status: "fail".to_string(),
                    detail: e.to_string(),
                });
            }
        }
        match SafeFsReader::open_index(canonical_path, discovery_opts)
            .and_then(|r| r.discover_initial())
        {
            Ok(initial) => {
                let mut counts: BTreeMap<ParserKind, usize> = BTreeMap::new();
                for f in &initial.files {
                    *counts.entry(f.parser_kind).or_insert(0) += 1;
                }
                let gradle_cnt = counts.get(&ParserKind::GradleKts).copied().unwrap_or(0)
                    + counts.get(&ParserKind::GradleGroovy).copied().unwrap_or(0)
                    + counts.get(&ParserKind::Toml).copied().unwrap_or(0)
                    + counts.get(&ParserKind::Properties).copied().unwrap_or(0);
                let room_cnt = counts.get(&ParserKind::Json).copied().unwrap_or(0);
                let manifest_cnt = counts.get(&ParserKind::Xml).copied().unwrap_or(0);
                let di_src_cnt = counts.get(&ParserKind::Kotlin).copied().unwrap_or(0)
                    + counts.get(&ParserKind::Java).copied().unwrap_or(0);
                let status = if initial.files.is_empty() {
                    "warn"
                } else {
                    "pass"
                };
                checks.push(DoctorCheck {
                    name: "discovery".to_string(),
                    status: status.to_string(),
                    detail: format!(
                        "scope=initial_candidates, total={}, gradle={gradle_cnt}, room_json={room_cnt}, manifests={manifest_cnt}, kt_java={di_src_cnt}",
                        initial.files.len()
                    ),
                });
            }
            Err(e) => {
                checks.push(DoctorCheck {
                    name: "discovery".to_string(),
                    status: "fail".to_string(),
                    detail: bounded_source_error_detail(&e).to_string(),
                });
            }
        }
    }

    // 3. SQLite index DB health + observational freshness (strictly outside SQLite read tx).
    let db_path_opt = match (&opts.db_path, &canonical_root_opt) {
        (Some(p), _) => Some(p.clone()),
        (None, Some((_, root_str))) => default_db_path(root_str).ok(),
        (None, None) => None,
    };

    if let (Some(db_path), Some((canonical_path, root_str))) = (db_path_opt, &canonical_root_opt) {
        match QueryEngine::open(&db_path, root_str, false) {
            Ok(qe) => match qe.graph_status(&GraphStatusRequest {
                verify: opts.verify,
                include_top_unresolved: true,
                unresolved_limit: 50,
            }) {
                Ok(status) => {
                    // Close the SQLite read transaction handle BEFORE any filesystem freshness check.
                    drop(qe);
                    let node_total: u64 = status.node_counts_by_domain.values().sum();
                    let edge_total: u64 = status.edge_counts_by_domain.values().sum();
                    let diag_total: u64 = status
                        .top_unresolved_reasons
                        .iter()
                        .map(|l| l.count as u64)
                        .sum();
                    unresolved_total = Some(diag_total);

                    checks.push(DoctorCheck {
                        name: "index_db".to_string(),
                        status: "pass".to_string(),
                        detail: format!(
                            "generation={}, files={}, nodes={node_total}, edges={edge_total}, diagnostics={diag_total}",
                            status.meta.identity.write_generation,
                            status.stored_files.len()
                        ),
                    });

                    let f_opts = FreshnessOptions::for_verify(opts.verify);
                    let f = assess_freshness(
                        canonical_path,
                        &status.meta,
                        &status.stored_files,
                        &f_opts,
                    );
                    let f_status = match f.state {
                        FreshnessState::Fresh => "pass",
                        FreshnessState::Stale | FreshnessState::Unknown => "warn",
                    };
                    let f_detail = match &f.reason {
                        Some(r) => format!("{:?} ({r})", f.state),
                        None => format!("{:?}", f.state),
                    };
                    checks.push(DoctorCheck {
                        name: "freshness".to_string(),
                        status: f_status.to_string(),
                        detail: f_detail,
                    });
                    freshness = Some(f);
                }
                Err(e) => {
                    checks.push(DoctorCheck {
                        name: "index_db".to_string(),
                        status: "fail".to_string(),
                        detail: bounded_query_error_detail(&e).to_string(),
                    });
                }
            },
            Err(QueryError::IndexMissing) => {
                checks.push(DoctorCheck {
                    name: "index_db".to_string(),
                    status: "warn".to_string(),
                    detail: "index database does not exist or is unpublished".to_string(),
                });
            }
            Err(e) => {
                checks.push(DoctorCheck {
                    name: "index_db".to_string(),
                    status: "fail".to_string(),
                    detail: bounded_query_error_detail(&e).to_string(),
                });
            }
        }
    } else if opts.db_path.is_none() {
        checks.push(DoctorCheck {
            name: "index_db".to_string(),
            status: "warn".to_string(),
            detail: "unable to resolve default index database path".to_string(),
        });
    }

    // 4. Optional `projections` CLI presence on PATH (informational only; never fails doctor).
    let (proj_status, proj_detail) = if find_executable_on_path("projections") {
        ("pass", "projections CLI found on PATH")
    } else {
        ("info", "projections CLI not found on PATH (optional)")
    };
    checks.push(DoctorCheck {
        name: "projections_cli".to_string(),
        status: proj_status.to_string(),
        detail: proj_detail.to_string(),
    });

    let ok = checks.iter().all(|c| c.status != "fail");
    Ok(DoctorReport {
        ok,
        checks,
        freshness,
        unresolved_total,
        config_assumptions,
    })
}

fn bounded_source_error_detail(err: &SourceIoError) -> &'static str {
    match err {
        SourceIoError::UnsupportedPlatform => "unsupported platform for symlink-safe discovery",
        SourceIoError::RootInaccessible => "repository root is missing or inaccessible",
        SourceIoError::PathOutsideRepo(_) => "discovery encountered a path outside repository root",
        SourceIoError::SymlinkRejected(_) => "discovery rejected a disallowed symlink",
        SourceIoError::SymlinkCycle(_) => "discovery detected a symlink cycle",
        SourceIoError::FileTooLarge(_) => "discovery encountered a file exceeding size limit",
        _ => "repository discovery failed",
    }
}

fn bounded_query_error_detail(err: &QueryError) -> &'static str {
    match err {
        QueryError::IndexMissing => "index database does not exist or is unpublished",
        QueryError::IndexBusy => "index database is busy",
        QueryError::IndexInaccessible => "index database or WAL sidecars are inaccessible",
        QueryError::IncompatibleSchema => "index schema or environment is incompatible",
        QueryError::IncompatibleAnalysisVersion => {
            "index analysis version is incompatible; rerun index --full to rebuild"
        }
        QueryError::RootMismatch => "index root does not match requested repository",
        QueryError::CorruptIndex(_) => "index database is corrupt or inconsistent",
        _ => "index database query failed",
    }
}

fn find_executable_on_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if is_executable(&candidate) {
            return true;
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{bin}.exe"));
            if is_executable(&exe) {
                return true;
            }
        }
    }
    false
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::indexer::run_index;
    use crate::types::IndexOptions;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agm-doctor-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn doctor_checks_unindexed_fresh_stale_and_missing_root() {
        let dir = temp_dir("checks");
        let repo = dir.join("repo");
        let db = dir.join("graph.db");
        std::fs::create_dir_all(repo.join("app")).unwrap();
        std::fs::write(
            repo.join("settings.gradle.kts"),
            "rootProject.name = \"DoctorDemo\"\ninclude(\":app\")\n",
        )
        .unwrap();
        std::fs::write(
            repo.join("app/build.gradle.kts"),
            "plugins { id(\"com.android.application\") }\n",
        )
        .unwrap();

        // Missing repo root fails doctor.
        let missing = run_doctor(&DoctorOptions {
            repo_root: Some(dir.join("does-not-exist")),
            db_path: Some(db.clone()),
            verify: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        assert!(!missing.ok);

        // Unindexed repo passes with warning on index_db.
        let unindexed = run_doctor(&DoctorOptions {
            repo_root: Some(repo.clone()),
            db_path: Some(db.clone()),
            verify: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        assert!(unindexed.ok);
        assert!(unindexed.freshness.is_none());
        assert_eq!(
            unindexed
                .checks
                .iter()
                .find(|c| c.name == "index_db")
                .unwrap()
                .status,
            "warn"
        );

        // Indexed clean repo with verify=true reports Fresh.
        run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        let fresh = run_doctor(&DoctorOptions {
            repo_root: Some(repo.clone()),
            db_path: Some(db.clone()),
            verify: true,
            gradle_settings: Default::default(),
        })
        .unwrap();
        assert!(fresh.ok);
        assert!(fresh.unresolved_total.is_some());
        assert_eq!(fresh.freshness.unwrap().state, FreshnessState::Fresh);

        // Edit file => doctor reports Stale with warn status.
        std::fs::write(
            repo.join("app/build.gradle.kts"),
            "plugins { id(\"com.android.application\") }\n// edited\n",
        )
        .unwrap();
        let stale = run_doctor(&DoctorOptions {
            repo_root: Some(repo),
            db_path: Some(db),
            verify: true,
            gradle_settings: Default::default(),
        })
        .unwrap();
        assert!(stale.ok);
        assert_eq!(stale.freshness.unwrap().state, FreshnessState::Stale);
        assert_eq!(
            stale
                .checks
                .iter()
                .find(|c| c.name == "freshness")
                .unwrap()
                .status,
            "warn"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn doctor_error_details_never_leak_raw_payloads() {
        let sentinel = "SECRET_DB_PAYLOAD_DO_NOT_LEAK";
        assert!(!bounded_query_error_detail(&QueryError::CorruptIndex(sentinel.to_string()))
            .contains(sentinel));
        assert!(!bounded_query_error_detail(&QueryError::InvalidInput(sentinel.to_string()))
            .contains(sentinel));
        assert!(!bounded_query_error_detail(&QueryError::NotFound(sentinel.to_string()))
            .contains(sentinel));
        assert!(!bounded_source_error_detail(&SourceIoError::Io(sentinel.to_string()))
            .contains(sentinel));
        assert!(!bounded_source_error_detail(&SourceIoError::InvalidPath(
            sentinel.to_string(),
            sentinel.to_string()
        ))
        .contains(sentinel));
    }
}
