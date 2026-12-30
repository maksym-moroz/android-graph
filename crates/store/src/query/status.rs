//! Snapshot health and unresolved-reason summary query (`graph_status`).

use std::collections::BTreeMap;

use analysis::contracts::DomainKind;
use analysis::source::{DiscoveredFile, RepoPath};
use serde::{Deserialize, Serialize};

use super::{LimitationCount, MAX_LIMIT, QueryEngine, QueryError};
use crate::SnapshotMeta;
use crate::schema::{blob_to_array32, map_sqlite_error};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GraphStatusRequest {
    pub verify: bool,
    pub include_top_unresolved: bool,
    pub unresolved_limit: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphStatusStoreData {
    pub meta: SnapshotMeta,
    pub stored_files: Vec<DiscoveredFile>,
    pub node_counts_by_domain: BTreeMap<DomainKind, u64>,
    pub edge_counts_by_domain: BTreeMap<DomainKind, u64>,
    pub knowledge_counts: BTreeMap<String, u64>,
    pub top_unresolved_reasons: Vec<LimitationCount>,
    pub total_diagnostics: u64,
}

impl QueryEngine {
    /// 6. `graph_status` — covering-index counts, confidence breakdown, `top_unresolved_reasons`,
    ///    `SnapshotMeta`, and `stored_files` list (closes read tx before caller runs freshness check!).
    pub fn graph_status(
        &self,
        req: &GraphStatusRequest,
    ) -> Result<GraphStatusStoreData, QueryError> {
        let unresolved_limit = req.unresolved_limit.min(MAX_LIMIT);
        self.with_read_tx(|conn, meta| {
            let mut node_counts_by_domain = BTreeMap::new();
            let mut knowledge_counts: BTreeMap<String, u64> = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT domain, knowledge, COUNT(*) FROM nodes GROUP BY domain, knowledge",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let d_str: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let kn_str: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let count_i64: i64 = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let count = u64::try_from(count_i64).unwrap_or(0);
                    let dom = DomainKind::from_db_str(&d_str)
                        .ok_or_else(|| QueryError::CorruptIndex(format!("unknown domain '{d_str}'")))?;
                    *node_counts_by_domain.entry(dom).or_insert(0) += count;
                    *knowledge_counts.entry(kn_str).or_insert(0) += count;
                }
            }

            let mut edge_counts_by_domain = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare("SELECT domain, COUNT(*) FROM edges GROUP BY domain")
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let d_str: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let count_i64: i64 = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let count = u64::try_from(count_i64).unwrap_or(0);
                    let dom = DomainKind::from_db_str(&d_str)
                        .ok_or_else(|| QueryError::CorruptIndex(format!("unknown domain '{d_str}'")))?;
                    *edge_counts_by_domain.entry(dom).or_insert(0) += count;
                }
            }

            let total_diagnostics: u64 = conn
                .query_row("SELECT COUNT(*) FROM diagnostics", [], |r| r.get::<_, i64>(0))
                .map_err(|e| QueryError::from(map_sqlite_error(e)))
                .map(|c| u64::try_from(c).unwrap_or(0))?;

            let mut top_unresolved_reasons = Vec::new();
            if req.include_top_unresolved && unresolved_limit > 0 {
                let mut stmt = conn
                    .prepare(
                        "SELECT reason_code, COUNT(*) AS cnt
                         FROM diagnostics
                         GROUP BY reason_code
                         ORDER BY cnt DESC, reason_code COLLATE BINARY ASC
                         LIMIT ?1",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let rows = stmt
                    .query_map([i64::try_from(unresolved_limit).unwrap_or(50)], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                    })
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                for row in rows {
                    let (code, cnt) = row.map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    top_unresolved_reasons.push(LimitationCount {
                        code,
                        count: usize::try_from(cnt).unwrap_or(0),
                    });
                }
            }

            let mut stored_files = Vec::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT path, parser_kind, content_sha256, byte_len
                         FROM files
                         ORDER BY path COLLATE BINARY ASC",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let p_str: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let pk_str: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let sha = blob_to_array32(
                        r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?,
                        "files.content_sha256",
                    )?;
                    let byte_len_i64: i64 = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let path = RepoPath::new_non_empty(p_str)
                        .map_err(|e| QueryError::CorruptIndex(e.to_string()))?;
                    let parser_kind = analysis::contracts::ParserKind::from_db_str(&pk_str)
                        .ok_or_else(|| {
                            QueryError::CorruptIndex(format!("unknown parser_kind '{pk_str}'"))
                        })?;
                    let byte_len = u64::try_from(byte_len_i64).map_err(|_| {
                        QueryError::CorruptIndex("negative files.byte_len".to_string())
                    })?;
                    stored_files.push(DiscoveredFile {
                        path,
                        parser_kind,
                        content_sha256: sha,
                        byte_len,
                    });
                }
            }

            Ok(GraphStatusStoreData {
                meta: meta.clone(),
                stored_files,
                node_counts_by_domain,
                edge_counts_by_domain,
                knowledge_counts,
                top_unresolved_reasons,
                total_diagnostics,
            })
        })
    }
}
