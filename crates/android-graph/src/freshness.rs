//! Observational freshness assessment strictly OUTSIDE SQLite read transactions (Wave 2C #1).
//!
//! - When `opts.verify == true`: performs full symlink-safe two-pass inventory capture using the
//!   exact same `DeclaredPathRef` resolution and [`compute_input_manifest_digest`] owner as
//!   [`crate::indexer`], returning `Fresh` iff complete verification finishes with an exact digest
//!   match, `Stale` on any observed divergence, and `Unknown` on timeout or I/O failure.
//! - When `opts.verify == false`: performs a bounded cheap check over `stored_files` returning
//!   `Stale` on any observed divergence and `Unknown` otherwise (never falsely claims `Fresh`
//!   without full verification).

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use analysis::source::{DiscoveredFile, RepoInventory};
use store::SnapshotMeta;

use crate::indexer::{capture_inventory_for_freshness, compute_input_manifest_digest};
use crate::source::{IndexDiscoveryOptions, SafeFsReader, SourceIoError};
use crate::types::{AppError, Freshness, FreshnessOptions, FreshnessState};

/// Assesses observational freshness of `meta` against the live filesystem at `repo_root`.
///
/// Must only be invoked AFTER closing any SQLite read transaction.
pub fn assess_freshness(
    repo_root: &Path,
    meta: &SnapshotMeta,
    stored_files: &[DiscoveredFile],
    opts: &FreshnessOptions,
) -> Freshness {
    let started_at = format_utc_rfc3339(SystemTime::now());
    let deadline = Instant::now() + Duration::from_millis(opts.timeout_ms);
    let check_name = if opts.verify {
        "full_inventory_digest"
    } else {
        "stored_files_bounded"
    };

    let (state, reason) = if opts.verify {
        verify_full(repo_root, meta, stored_files, deadline)
    } else {
        check_stored_files_bounded(repo_root, meta, stored_files, deadline)
    };

    Freshness {
        state,
        check: check_name.to_string(),
        checked_started_at: started_at,
        checked_finished_at: format_utc_rfc3339(SystemTime::now()),
        reason,
    }
}

fn verify_full(
    repo_root: &Path,
    meta: &SnapshotMeta,
    stored_files: &[DiscoveredFile],
    deadline: Instant,
) -> (FreshnessState, Option<String>) {
    if Instant::now() >= deadline {
        return (
            FreshnessState::Unknown,
            Some("freshness_check_timed_out".to_string()),
        );
    }

    let (repo_cfg, live_cfg_hash) = match crate::config::load_repo_config_with_hash(repo_root) {
        Ok(pair) => pair,
        Err(_) => {
            return (
                FreshnessState::Unknown,
                Some("invalid_repo_config".to_string()),
            );
        }
    };
    if meta.repo_config_hash.is_some_and(|stored| stored != live_cfg_hash) {
        return (
            FreshnessState::Stale,
            Some("repo_config_changed".to_string()),
        );
    }
    let reader = match SafeFsReader::open_index(
        repo_root,
        IndexDiscoveryOptions::with_repo_config(&repo_cfg),
    ) {
        Ok(r) => r,
        Err(SourceIoError::UnsupportedPlatform) => {
            return (
                FreshnessState::Unknown,
                Some("unsupported_platform".to_string()),
            );
        }
        Err(_) => {
            return (
                FreshnessState::Unknown,
                Some("repo_root_inaccessible".to_string()),
            );
        }
    };

    // Fast pre-check against stored_files catches edits/deletions without re-parsing sources.
    match check_stored_files_full_with_reader(&reader, stored_files, deadline) {
        QuickOutcome::Diverged(reason) => return (FreshnessState::Stale, Some(reason)),
        QuickOutcome::TimedOut => {
            return (
                FreshnessState::Unknown,
                Some("freshness_check_timed_out".to_string()),
            );
        }
        QuickOutcome::IoError(reason) => return (FreshnessState::Unknown, Some(reason)),
        QuickOutcome::AllMatched => {}
    }

    let extra_room_schema_dirs: Vec<String> = repo_cfg.room.schema_dirs.iter().cloned().collect();
    // Full two-pass finalized inventory (extracting only declared-ref sources) and exact
    // input_manifest_digest comparison.
    match capture_inventory_for_freshness(&reader, deadline, &extra_room_schema_dirs) {
        Ok(inventory) => finalize_freshness_against_inventory(meta, &inventory, deadline),
        Err(AppError::Io(msg)) | Err(AppError::SourceIo(SourceIoError::Io(msg)))
            if msg == "freshness_check_timed_out" =>
        {
            (
                FreshnessState::Unknown,
                Some("freshness_check_timed_out".to_string()),
            )
        }
        Err(AppError::SourceIo(SourceIoError::FileTooLarge(_))) => (
            FreshnessState::Stale,
            Some("oversized_input_discovered_during_verification".to_string()),
        ),
        Err(AppError::SourceIo(
            SourceIoError::ConcurrentMutation(_)
            | SourceIoError::Missing(_)
            | SourceIoError::NonRegularFile(_)
            | SourceIoError::SymlinkRejected(_)
            | SourceIoError::SymlinkCycle(_)
            | SourceIoError::PathOutsideRepo(_),
        )) => (
            FreshnessState::Stale,
            Some("repository_mutated_during_verification".to_string()),
        ),
        Err(_) => (
            FreshnessState::Unknown,
            Some("inventory_verification_failed".to_string()),
        ),
    }
}

fn finalize_freshness_against_inventory(
    meta: &SnapshotMeta,
    inventory: &RepoInventory,
    deadline: Instant,
) -> (FreshnessState, Option<String>) {
    let digest = compute_input_manifest_digest(inventory, meta.resolution_options_hash);
    if Instant::now() >= deadline {
        return (
            FreshnessState::Unknown,
            Some("freshness_check_timed_out".to_string()),
        );
    }
    if digest == meta.input_manifest_digest {
        (FreshnessState::Fresh, None)
    } else {
        (
            FreshnessState::Stale,
            Some("input_manifest_digest_mismatch".to_string()),
        )
    }
}

fn check_stored_files_bounded(
    repo_root: &Path,
    meta: &SnapshotMeta,
    stored_files: &[DiscoveredFile],
    deadline: Instant,
) -> (FreshnessState, Option<String>) {
    if Instant::now() >= deadline {
        return (
            FreshnessState::Unknown,
            Some("freshness_check_timed_out".to_string()),
        );
    }

    let (repo_cfg, live_cfg_hash) = match crate::config::load_repo_config_with_hash(repo_root) {
        Ok(pair) => pair,
        Err(_) => {
            return (
                FreshnessState::Unknown,
                Some("invalid_repo_config".to_string()),
            );
        }
    };
    if meta.repo_config_hash.is_some_and(|stored| stored != live_cfg_hash) {
        return (
            FreshnessState::Stale,
            Some("repo_config_changed".to_string()),
        );
    }
    let reader = match SafeFsReader::open_index(
        repo_root,
        IndexDiscoveryOptions::with_repo_config(&repo_cfg),
    ) {
        Ok(r) => r,
        Err(SourceIoError::UnsupportedPlatform) => {
            return (
                FreshnessState::Unknown,
                Some("unsupported_platform".to_string()),
            );
        }
        Err(_) => {
            return (
                FreshnessState::Unknown,
                Some("repo_root_inaccessible".to_string()),
            );
        }
    };

    match check_stored_files_stat_with_reader(&reader, stored_files, deadline) {
        QuickOutcome::Diverged(reason) => (FreshnessState::Stale, Some(reason)),
        QuickOutcome::TimedOut => (
            FreshnessState::Unknown,
            Some("freshness_check_timed_out".to_string()),
        ),
        QuickOutcome::IoError(reason) => (FreshnessState::Unknown, Some(reason)),
        QuickOutcome::AllMatched => (
            FreshnessState::Unknown,
            Some("unverified_quick_check_no_divergence_observed".to_string()),
        ),
    }
}

/// Fast O(1) config-hash-only freshness check for ordinary CLI read queries.
/// Never scans stored files or reads source bytes.
pub fn assess_config_only(repo_root: &Path, meta: &SnapshotMeta) -> Freshness {
    let started_at = format_utc_rfc3339(SystemTime::now());
    let (state, reason) = match crate::config::load_repo_config_with_hash(repo_root) {
        Ok((_cfg, live_hash)) => {
            if meta.repo_config_hash.is_some_and(|stored| stored != live_hash) {
                (
                    FreshnessState::Stale,
                    Some("repo_config_changed".to_string()),
                )
            } else {
                (
                    FreshnessState::Unknown,
                    Some("verification_not_requested".to_string()),
                )
            }
        }
        Err(_) => (
            FreshnessState::Unknown,
            Some("invalid_repo_config".to_string()),
        ),
    };
    Freshness {
        state,
        check: "config_only".to_string(),
        checked_started_at: started_at,
        checked_finished_at: format_utc_rfc3339(SystemTime::now()),
        reason,
    }
}

enum QuickOutcome {
    AllMatched,
    Diverged(String),
    TimedOut,
    IoError(String),
}

/// Metadata-only quick check (zero file opens, reads, or SHA-256 hashes).
fn check_stored_files_stat_with_reader(
    reader: &SafeFsReader,
    stored_files: &[DiscoveredFile],
    deadline: Instant,
) -> QuickOutcome {
    for sf in stored_files {
        if Instant::now() >= deadline {
            return QuickOutcome::TimedOut;
        }
        if reader.is_file_excluded(&sf.path) {
            return QuickOutcome::Diverged("stored_file_excluded".to_string());
        }
        match reader.stat_checked(&sf.path) {
            Ok(byte_len) => {
                if byte_len != sf.byte_len {
                    return QuickOutcome::Diverged("stored_file_modified".to_string());
                }
            }
            Err(
                SourceIoError::Missing(_)
                | SourceIoError::NonRegularFile(_)
                | SourceIoError::SymlinkRejected(_)
                | SourceIoError::SymlinkCycle(_)
                | SourceIoError::PathOutsideRepo(_),
            ) => {
                return QuickOutcome::Diverged("stored_file_missing_or_retargeted".to_string());
            }
            Err(SourceIoError::FileTooLarge(_)) => {
                return QuickOutcome::Diverged("stored_file_exceeded_size_limit".to_string());
            }
            Err(_) => {
                return QuickOutcome::IoError("stored_file_stat_error".to_string());
            }
        }
    }
    if Instant::now() >= deadline {
        return QuickOutcome::TimedOut;
    }
    QuickOutcome::AllMatched
}

fn check_stored_files_full_with_reader(
    reader: &SafeFsReader,
    stored_files: &[DiscoveredFile],
    deadline: Instant,
) -> QuickOutcome {
    for sf in stored_files {
        if Instant::now() >= deadline {
            return QuickOutcome::TimedOut;
        }
        match reader.read_checked(&sf.path) {
            Ok((bytes, sha)) => {
                if bytes.len() as u64 != sf.byte_len || sha != sf.content_sha256 {
                    return QuickOutcome::Diverged("stored_file_modified".to_string());
                }
            }
            Err(
                SourceIoError::Missing(_)
                | SourceIoError::NonRegularFile(_)
                | SourceIoError::SymlinkRejected(_)
                | SourceIoError::SymlinkCycle(_)
                | SourceIoError::PathOutsideRepo(_),
            ) => {
                return QuickOutcome::Diverged("stored_file_missing_or_retargeted".to_string());
            }
            Err(SourceIoError::FileTooLarge(_)) => {
                // Every accepted stored file was <= MAX_SOURCE_FILE_BYTES; exceeding it proves divergence.
                return QuickOutcome::Diverged("stored_file_exceeded_size_limit".to_string());
            }
            Err(SourceIoError::ConcurrentMutation(_)) => {
                return QuickOutcome::Diverged("concurrent_mutation_observed".to_string());
            }
            Err(_) => {
                return QuickOutcome::IoError("stored_file_read_error".to_string());
            }
        }
    }
    if Instant::now() >= deadline {
        return QuickOutcome::TimedOut;
    }
    QuickOutcome::AllMatched
}

/// Formats `SystemTime` as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`) without extra dependencies.
pub(crate) fn format_utc_rfc3339(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use store::query::{GraphStatusRequest, QueryEngine};

    use super::*;
    use crate::indexer::run_index;
    use crate::types::IndexOptions;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agm-freshness-test-{tag}-{}-{id}",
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

    fn seed_repo(root: &Path) {
        write_file(
            root,
            "settings.gradle.kts",
            "rootProject.name = \"FreshDemo\"\ninclude(\":app\")\n",
        );
        write_file(
            root,
            "app/build.gradle.kts",
            "plugins { id(\"com.android.application\") }\ndependencies {}\n",
        );
        write_file(
            root,
            "app/src/main/kotlin/com/example/App.kt",
            "package com.example\nclass App\n",
        );
    }

    fn load_status(repo: &Path, db: &Path) -> (SnapshotMeta, Vec<DiscoveredFile>) {
        let canon = std::fs::canonicalize(repo).unwrap();
        let qe = QueryEngine::open(db, canon.to_str().unwrap(), false).unwrap();
        let st = qe
            .graph_status(&GraphStatusRequest {
                verify: false,
                include_top_unresolved: false,
                unresolved_limit: 0,
            })
            .unwrap();
        drop(qe);
        (st.meta, st.stored_files)
    }

    #[test]
    fn verify_true_and_false_distinguish_fresh_stale_and_unknown() {
        let dir = temp_dir("states");
        let repo = dir.join("repo");
        let db = dir.join("graph.db");
        seed_repo(&repo);

        run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        let canon = std::fs::canonicalize(&repo).unwrap();
        let (meta, stored) = load_status(&repo, &db);

        // Clean repo: verify=true => Fresh; verify=false => Unknown (never fake Fresh!).
        let f_full = assess_freshness(
            &canon,
            &meta,
            &stored,
            &FreshnessOptions {
                verify: true,
                timeout_ms: 5_000,
            },
        );
        assert_eq!(f_full.state, FreshnessState::Fresh);
        assert!(f_full.checked_started_at.ends_with('Z'));
        assert!(f_full.checked_finished_at.ends_with('Z'));

        let f_quick = assess_freshness(
            &canon,
            &meta,
            &stored,
            &FreshnessOptions {
                verify: false,
                timeout_ms: 5_000,
            },
        );
        assert_eq!(f_quick.state, FreshnessState::Unknown);

        // Timeout 0 => Unknown with timeout reason.
        let f_to = assess_freshness(
            &canon,
            &meta,
            &stored,
            &FreshnessOptions {
                verify: true,
                timeout_ms: 0,
            },
        );
        assert_eq!(f_to.state, FreshnessState::Unknown);
        assert_eq!(f_to.reason.as_deref(), Some("freshness_check_timed_out"));

        // Adding a new untracked source file: verify=true => Stale; verify=false => Unknown.
        write_file(
            &repo,
            "app/src/main/kotlin/com/example/Added.kt",
            "package com.example\nclass Added\n",
        );
        assert_eq!(
            assess_freshness(
                &canon,
                &meta,
                &stored,
                &FreshnessOptions {
                    verify: true,
                    timeout_ms: 5_000,
                },
            )
            .state,
            FreshnessState::Stale
        );
        assert_eq!(
            assess_freshness(
                &canon,
                &meta,
                &stored,
                &FreshnessOptions {
                    verify: false,
                    timeout_ms: 5_000,
                },
            )
            .state,
            FreshnessState::Unknown
        );
        std::fs::remove_file(repo.join("app/src/main/kotlin/com/example/Added.kt")).unwrap();

        // Same-length in-place edit: verify=true detects via SHA-256 (Stale);
        // verify=false is metadata-only so returns Unknown without reading file bytes!
        write_file(
            &repo,
            "app/src/main/kotlin/com/example/App.kt",
            "package com.example\nclass Bpp\n",
        );
        assert_eq!(
            assess_freshness(
                &canon,
                &meta,
                &stored,
                &FreshnessOptions {
                    verify: true,
                    timeout_ms: 5_000,
                },
            )
            .state,
            FreshnessState::Stale
        );
        assert_eq!(
            assess_freshness(
                &canon,
                &meta,
                &stored,
                &FreshnessOptions {
                    verify: false,
                    timeout_ms: 5_000,
                },
            )
            .state,
            FreshnessState::Unknown
        );

        // Creating .android-graph.toml without touching source files: BOTH verify=true and
        // verify=false detect repo_config_changed immediately!
        write_file(
            &repo,
            ".android-graph.toml",
            "[manifest]\nplaceholders = { applicationId = \"com.example.app\" }\n",
        );
        let f_cfg_full = assess_freshness(
            &canon,
            &meta,
            &stored,
            &FreshnessOptions {
                verify: true,
                timeout_ms: 5_000,
            },
        );
        assert_eq!(f_cfg_full.state, FreshnessState::Stale);
        assert_eq!(f_cfg_full.reason.as_deref(), Some("repo_config_changed"));

        let f_cfg_quick = assess_freshness(
            &canon,
            &meta,
            &stored,
            &FreshnessOptions {
                verify: false,
                timeout_ms: 5_000,
            },
        );
        assert_eq!(f_cfg_quick.state, FreshnessState::Stale);
        assert_eq!(f_cfg_quick.reason.as_deref(), Some("repo_config_changed"));
        std::fs::remove_file(repo.join(".android-graph.toml")).unwrap();

        // Length-changing edit: verify=false detects via st_size without reading bytes!
        write_file(
            &repo,
            "app/src/main/kotlin/com/example/App.kt",
            "package com.example\nclass AppRenamed\n",
        );
        let f_size = assess_freshness(
            &canon,
            &meta,
            &stored,
            &FreshnessOptions {
                verify: false,
                timeout_ms: 5_000,
            },
        );
        assert_eq!(f_size.state, FreshnessState::Stale);
        assert_eq!(f_size.reason.as_deref(), Some("stored_file_modified"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn verify_true_detects_symlink_retarget_with_identical_bytes() {
        let dir = temp_dir("symlink");
        let repo = dir.join("repo");
        let db = dir.join("graph.db");
        seed_repo(&repo);
        write_file(
            &repo,
            "app/src/main/kotlin/com/example/TargetA.kt",
            "package com.example\nclass Same\n",
        );
        write_file(
            &repo,
            "app/src/main/kotlin/com/example/TargetB.kt",
            "package com.example\nclass Same\n",
        );
        let link = repo.join("app/src/main/kotlin/com/example/Link.kt");
        std::os::unix::fs::symlink("TargetA.kt", &link).unwrap();

        run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        let canon = std::fs::canonicalize(&repo).unwrap();
        let (meta, stored) = load_status(&repo, &db);

        assert_eq!(
            assess_freshness(
                &canon,
                &meta,
                &stored,
                &FreshnessOptions {
                    verify: true,
                    timeout_ms: 5_000,
                },
            )
            .state,
            FreshnessState::Fresh
        );

        // Retarget symlink to another file with byte-for-byte identical contents.
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("TargetB.kt", &link).unwrap();

        assert_eq!(
            assess_freshness(
                &canon,
                &meta,
                &stored,
                &FreshnessOptions {
                    verify: true,
                    timeout_ms: 5_000,
                },
            )
            .state,
            FreshnessState::Stale
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deadline_elapsed_after_digest_and_oversized_stored_file_and_build_room_dir() {
        let dir = temp_dir("edge-cases");
        let repo = dir.join("repo");
        let db = dir.join("graph.db");
        seed_repo(&repo);
        write_file(
            &repo,
            "app/build.gradle.kts",
            r#"plugins { id("com.android.application") }
room {
    schemaDirectory("build/generated/schemas")
}
"#,
        );
        write_file(
            &repo,
            "app/build/generated/schemas/com.example.AppDb/1.json",
            r#"{
  "formatVersion": 1,
  "database": {
    "version": 1,
    "identityHash": "h1",
    "entities": [],
    "views": [],
    "setupQueries": []
  }
}"#,
        );

        run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        let canon = std::fs::canonicalize(&repo).unwrap();
        let (meta, stored) = load_status(&repo, &db);

        // Explicit build/ Room schema dir is verified Fresh.
        assert_eq!(
            assess_freshness(
                &canon,
                &meta,
                &stored,
                &FreshnessOptions {
                    verify: true,
                    timeout_ms: 5_000,
                },
            )
            .state,
            FreshnessState::Fresh
        );

        // Even with matching inventory, an already-elapsed deadline MUST return Unknown (never Fresh).
        let reader = SafeFsReader::open_index(&canon, IndexDiscoveryOptions::default()).unwrap();
        let inv =
            crate::indexer::capture_inventory_for_freshness(
                &reader,
                Instant::now() + Duration::from_secs(5),
                &[],
            )
                .unwrap();
        let expired = Instant::now() - Duration::from_millis(1);
        let (state, reason) = finalize_freshness_against_inventory(&meta, &inv, expired);
        assert_eq!(state, FreshnessState::Unknown);
        assert_eq!(reason.as_deref(), Some("freshness_check_timed_out"));

        // Editing the explicit build/ Room schema export reports Stale.
        write_file(
            &repo,
            "app/build/generated/schemas/com.example.AppDb/1.json",
            r#"{
  "formatVersion": 1,
  "database": {
    "version": 1,
    "identityHash": "h2",
    "entities": [],
    "views": [],
    "setupQueries": []
  }
}"#,
        );
        assert_eq!(
            assess_freshness(
                &canon,
                &meta,
                &stored,
                &FreshnessOptions {
                    verify: true,
                    timeout_ms: 5_000,
                },
            )
            .state,
            FreshnessState::Stale
        );

        // Restore the Room schema export so stored-file checks actually reach App.kt!
        write_file(
            &repo,
            "app/build/generated/schemas/com.example.AppDb/1.json",
            r#"{
  "formatVersion": 1,
  "database": {
    "version": 1,
    "identityHash": "h1",
    "entities": [],
    "views": [],
    "setupQueries": []
  }
}"#,
        );
        // Replacing a stored file with a sparse > 64 MiB file reports Stale with the exact
        // size-limit divergence reason (not Unknown).
        let oversized = repo.join("app/src/main/kotlin/com/example/App.kt");
        let f = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&oversized)
            .unwrap();
        f.set_len(65 * 1024 * 1024).unwrap();
        drop(f);

        let f_quick_big = assess_freshness(
            &canon,
            &meta,
            &stored,
            &FreshnessOptions {
                verify: false,
                timeout_ms: 5_000,
            },
        );
        assert_eq!(f_quick_big.state, FreshnessState::Stale);
        assert_eq!(
            f_quick_big.reason.as_deref(),
            Some("stored_file_exceeded_size_limit")
        );

        let f_full_big = assess_freshness(
            &canon,
            &meta,
            &stored,
            &FreshnessOptions {
                verify: true,
                timeout_ms: 5_000,
            },
        );
        assert_eq!(f_full_big.state, FreshnessState::Stale);
        assert_eq!(
            f_full_big.reason.as_deref(),
            Some("stored_file_exceeded_size_limit")
        );

        // Newly added oversized eligible file during full verification must report Stale, not Unknown.
        std::fs::remove_file(&oversized).unwrap();
        write_file(&repo, "app/src/main/kotlin/com/example/App.kt", "package com.example\nclass App\n");
        run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        let (meta2, stored2) = load_status(&repo, &db);
        let new_oversized = repo.join("New.kt");
        let f_new = std::fs::File::create(&new_oversized).unwrap();
        f_new.set_len(64 * 1024 * 1024 + 1).unwrap();
        drop(f_new);
        let f_new_big = assess_freshness(
            &canon,
            &meta2,
            &stored2,
            &FreshnessOptions::for_verify(true),
        );
        assert_eq!(f_new_big.state, FreshnessState::Stale);
        assert_eq!(
            f_new_big.reason.as_deref(),
            Some("oversized_input_discovered_during_verification")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
