//! Shared Room schema diff query helper used by both CLI and MCP (Wave 2C #1).

use analysis::model::room::{RoomDiffReport, RoomExportIssue, RoomSelection, VersionRange};
use analysis::room::diff::try_diff_snapshots;
use serde::{Deserialize, Serialize};
use store::PublicSnapshotMeta;
use store::query::{QueryEngine, RoomDiffQueryRequest};

use crate::types::AppError;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomSchemaDiffResponse {
    pub meta: PublicSnapshotMeta,
    pub mode: String,
    pub history_id: Option<String>,
    pub database_fqn: Option<String>,
    pub export_root: Option<String>,
    pub single_version: Option<i32>,
    pub table_count: Option<usize>,
    pub report: Option<RoomDiffReport>,
    pub skipped_versions_preview: Vec<i32>,
    pub skipped_versions_total: usize,
    pub absent_version_ranges: Vec<VersionRange>,
    pub issues: Vec<RoomExportIssue>,
}

/// Loads Room schema diff inputs from SQLite and maps `NoExports` / `Unavailable` / `Single` /
/// `Comparison` cleanly into [`RoomSchemaDiffResponse`].
pub fn execute_room_schema_diff(
    qe: &QueryEngine,
    req: &RoomDiffQueryRequest,
) -> Result<RoomSchemaDiffResponse, AppError> {
    let inputs = qe.load_room_diff_inputs(req)?;
    let meta = inputs.meta;

    match inputs.selection {
        RoomSelection::NoExports => Ok(RoomSchemaDiffResponse {
            meta,
            mode: "no_exports".to_string(),
            history_id: None,
            database_fqn: None,
            export_root: None,
            single_version: None,
            table_count: None,
            report: None,
            skipped_versions_preview: Vec::new(),
            skipped_versions_total: 0,
            absent_version_ranges: Vec::new(),
            issues: Vec::new(),
        }),
        RoomSelection::Unavailable { history_id, issues } => Ok(RoomSchemaDiffResponse {
            meta,
            mode: "unavailable".to_string(),
            history_id: Some(history_id.as_str().to_string()),
            database_fqn: None,
            export_root: None,
            single_version: None,
            table_count: None,
            report: None,
            skipped_versions_preview: Vec::new(),
            skipped_versions_total: 0,
            absent_version_ranges: Vec::new(),
            issues,
        }),
        RoomSelection::Single { snapshot, issues } => Ok(RoomSchemaDiffResponse {
            meta,
            mode: "single".to_string(),
            history_id: Some(snapshot.history_id.as_str().to_string()),
            database_fqn: Some(snapshot.database_fqn),
            export_root: Some(snapshot.export_root.as_str().to_string()),
            single_version: Some(snapshot.version),
            table_count: Some(snapshot.tables.len()),
            report: None,
            skipped_versions_preview: Vec::new(),
            skipped_versions_total: 0,
            absent_version_ranges: Vec::new(),
            issues,
        }),
        RoomSelection::Comparison {
            from,
            to,
            overlay,
            skipped_versions_preview,
            skipped_versions_total,
            absent_version_ranges,
            issues,
        } => {
            let report = match inputs.precomputed_report {
                Some(r) => r,
                None => try_diff_snapshots(&from, &to, &overlay)?,
            };
            Ok(RoomSchemaDiffResponse {
                meta,
                mode: "comparison".to_string(),
                history_id: Some(from.history_id.as_str().to_string()),
                database_fqn: Some(from.database_fqn),
                export_root: Some(from.export_root.as_str().to_string()),
                single_version: None,
                table_count: None,
                report: Some(report),
                skipped_versions_preview,
                skipped_versions_total,
                absent_version_ranges,
                issues,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::indexer::run_index;
    use crate::types::IndexOptions;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agm-room-query-test-{tag}-{}-{id}",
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

    fn req() -> RoomDiffQueryRequest {
        RoomDiffQueryRequest {
            history_id: None,
            export_root: None,
            database_fqn: None,
            from_version: None,
            to_version: None,
        }
    }

    fn schema_v1() -> &'static str {
        r#"{
  "formatVersion": 1,
  "database": {
    "version": 1,
    "identityHash": "hash_v1",
    "entities": [
      {
        "tableName": "notes",
        "createSql": "CREATE TABLE IF NOT EXISTS `notes` (`id` INTEGER NOT NULL, PRIMARY KEY(`id`))",
        "fields": [
          { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
        "indices": [],
        "foreignKeys": []
      }
    ],
    "views": [],
    "setupQueries": []
  }
}"#
    }

    fn schema_v2() -> &'static str {
        r#"{
  "formatVersion": 1,
  "database": {
    "version": 2,
    "identityHash": "hash_v2",
    "entities": [
      {
        "tableName": "notes",
        "createSql": "CREATE TABLE IF NOT EXISTS `notes` (`id` INTEGER NOT NULL, `title` TEXT NOT NULL, PRIMARY KEY(`id`))",
        "fields": [
          { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true },
          { "fieldPath": "title", "columnName": "title", "affinity": "TEXT", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
        "indices": [],
        "foreignKeys": []
      }
    ],
    "views": [],
    "setupQueries": []
  }
}"#
    }

    #[test]
    fn executes_no_exports_single_comparison_and_unavailable() {
        let dir = temp_dir("modes");
        let repo = dir.join("repo");
        let db = dir.join("graph.db");
        write_file(
            &repo,
            "settings.gradle.kts",
            "rootProject.name = \"RoomDemo\"\ninclude(\":app\")\n",
        );
        write_file(
            &repo,
            "app/build.gradle.kts",
            "plugins { id(\"com.android.library\") }\n",
        );

        // 1. NoExports
        run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        let canon = std::fs::canonicalize(&repo).unwrap();
        let qe = QueryEngine::open(&db, canon.to_str().unwrap(), false).unwrap();
        let r0 = execute_room_schema_diff(&qe, &req()).unwrap();
        assert_eq!(r0.mode, "no_exports");
        assert!(r0.report.is_none());
        drop(qe);

        // 2. Single
        write_file(&repo, "app/schemas/com.example.AppDb/1.json", schema_v1());
        run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        let qe = QueryEngine::open(&db, canon.to_str().unwrap(), false).unwrap();
        let r1 = execute_room_schema_diff(&qe, &req()).unwrap();
        assert_eq!(r1.mode, "single");
        assert_eq!(r1.single_version, Some(1));
        assert_eq!(r1.table_count, Some(1));
        assert!(r1.report.is_none());
        drop(qe);

        // 3. Comparison
        write_file(&repo, "app/schemas/com.example.AppDb/2.json", schema_v2());
        run_index(&IndexOptions {
            repo_root: repo.clone(),
            db_path: Some(db.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        let qe = QueryEngine::open(&db, canon.to_str().unwrap(), false).unwrap();
        let r2 = execute_room_schema_diff(&qe, &req()).unwrap();
        assert_eq!(r2.mode, "comparison");
        let report = r2.report.expect("comparison report");
        assert_eq!(report.from_version, 1);
        assert_eq!(report.to_version, 2);
        assert!(!report.structural_changes.is_empty());
        assert!(
            report
                .structural_changes
                .iter()
                .any(|c| c.change_code == "non_null_column_added_without_usable_default")
        );
        drop(qe);

        // 4. Unavailable (malformed latest 3.json must never silently fall back to v1->v2!)
        write_file(&repo, "app/schemas/com.example.AppDb/3.json", "{ broken");
        run_index(&IndexOptions {
            repo_root: repo,
            db_path: Some(db.clone()),
            full: false,
            gradle_settings: Default::default(),
        })
        .unwrap();
        let qe = QueryEngine::open(&db, canon.to_str().unwrap(), false).unwrap();
        let r3 = execute_room_schema_diff(&qe, &req()).unwrap();
        assert_eq!(r3.mode, "unavailable");
        assert!(r3.report.is_none());
        assert!(!r3.issues.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
