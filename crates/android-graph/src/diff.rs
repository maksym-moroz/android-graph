//! Snapshot DB-to-DB diff orchestrator (Wave 2C #1).

use store::diff::{SnapshotDiffOptions, SnapshotDiffReport, diff_snapshots};

use crate::types::{AppError, DiffOptions};

/// Compares two published SQLite graph snapshots read-only.
pub fn run_diff(opts: &DiffOptions) -> Result<SnapshotDiffReport, AppError> {
    let options = SnapshotDiffOptions {
        allow_different_project: opts.allow_different_project,
    };
    Ok(diff_snapshots(&opts.base_db, &opts.head_db, &options)?)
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
            "agm-diff-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn run_diff_reports_empty_for_identical_and_changes_after_edit() {
        let dir = temp_dir("smoke");
        let repo = dir.join("repo");
        let base_db = dir.join("base.db");
        let head_db = dir.join("head.db");
        std::fs::create_dir_all(repo.join("app")).unwrap();
        std::fs::write(
            repo.join("settings.gradle.kts"),
            "rootProject.name = \"DiffDemo\"\ninclude(\":app\")\n",
        )
        .unwrap();
        std::fs::write(
            repo.join("app/build.gradle.kts"),
            "plugins { id(\"com.android.application\") }\n",
        )
        .unwrap();

        run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(base_db.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();

        let same = run_diff(&DiffOptions {
            base_db: base_db.clone(),
            head_db: base_db.clone(),
            allow_different_project: false,
        })
        .unwrap();
        assert!(same.entries.is_empty());

        std::fs::create_dir_all(repo.join("core")).unwrap();
        std::fs::write(
            repo.join("settings.gradle.kts"),
            "rootProject.name = \"DiffDemo\"\ninclude(\":app\", \":core\")\n",
        )
        .unwrap();
        std::fs::write(
            repo.join("core/build.gradle.kts"),
            "plugins { id(\"com.android.library\") }\n",
        )
        .unwrap();

        run_index(&IndexOptions {
            repo_root: repo,
            db_path: Some(head_db.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();

        let changed = run_diff(&DiffOptions {
            base_db,
            head_db,
            allow_different_project: false,
        })
        .unwrap();
        assert!(!changed.entries.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
