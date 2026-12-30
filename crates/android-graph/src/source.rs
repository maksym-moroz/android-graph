//! Symlink-safe, TOCTOU-resistant repository filesystem reader (`openat` on Unix, `linkFree` on Windows).
//!
//! Two explicit policies:
//! - [`SafeFsReader::open_index`]: allows contained in-repo symlinks, traverses all reachable
//!   physical directories globally before symlinked directory aliases, resolves metadata before
//!   opening any regular file, evaluates exclusions against both logical and physical ancestry,
//!   preserves target kind on declared resolutions, and never reads user-global gitignore.
//! - [`SafeFsReader::open_projections`]: authorizes every declared path against `files_list ∪ build_outputs`
//!   and `scope` strictly BEFORE any filesystem access, and forbids ALL symlink traversal.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use analysis::contracts::ParserKind;
use analysis::source::{
    DeclaredLiteral, DeclaredPathKind, DeclaredPathRef, DeclaredPathResolution,
    DeclaredResolutionOutcome, DiscoveredFile, PathResolutionEntry, RepoInventory, RepoPath,
    ResolutionOutcome, ResolvedTargetKind,
};
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use sha2::{Digest, Sha256};

/// Hard single-file read cap (64 MiB) preventing unbounded allocation on huge or sparse files.
const MAX_SOURCE_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum SourceIoError {
    #[error("unsupported platform for symlink-safe standalone repository access")]
    #[cfg_attr(unix, expect(dead_code, reason = "constructed on non-Unix targets"))]
    UnsupportedPlatform,
    #[error("repository root is missing or inaccessible")]
    RootInaccessible,
    #[error("invalid path '{0}': {1}")]
    InvalidPath(String, String),
    #[error("path escapes repository root: {0}")]
    PathOutsideRepo(String),
    #[error("path is outside allowed projections scope: {0}")]
    OutOfScope(String),
    #[error("symlink traversal rejected under current policy: {0}")]
    SymlinkRejected(String),
    #[error("symlink cycle detected at: {0}")]
    SymlinkCycle(String),
    #[error("non-regular file rejected (FIFO/socket/device/dir): {0}")]
    NonRegularFile(String),
    #[error("file exceeds maximum allowed size ({MAX_SOURCE_FILE_BYTES} bytes): {0}")]
    FileTooLarge(String),
    #[error("file missing: {0}")]
    Missing(String),
    #[error("repository input mutated during publication verification: {0}")]
    ConcurrentMutation(String),
    #[error("I/O error: {0}")]
    Io(String),
}

/// Options governing repository discovery in local index mode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexDiscoveryOptions {
    /// Separate default `"build/"` exclusion overridable by [`DeclaredPathKind::RoomSchemaDir`].
    /// Explicit entries in `excludes` (even `"build/"`) are NEVER overridden.
    pub exclude_build_dir_by_default: bool,
    /// Explicit repo-relative exclude patterns (never overridden by `RoomSchemaDir`).
    pub excludes: Vec<String>,
    pub follow_contained_symlinks: bool,
}

impl IndexDiscoveryOptions {
    pub fn with_repo_config(cfg: &analysis::contracts::RepoConfig) -> Self {
        let mut opts = Self::default();
        opts.excludes.extend(cfg.discovery.exclude_paths.iter().cloned());
        opts
    }
}

impl Default for IndexDiscoveryOptions {
    fn default() -> Self {
        Self {
            exclude_build_dir_by_default: true,
            excludes: vec![
                ".android-graph/".to_string(),
                "*.db".to_string(),
                "*.db-wal".to_string(),
                "*.db-shm".to_string(),
                ".gradle/".to_string(),
                "node_modules/".to_string(),
            ],
            follow_contained_symlinks: true,
        }
    }
}

/// Scoped input specification for `githubnext/projections` extraction mode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionInputs {
    pub examined_root: PathBuf,
    pub link_free_root: Option<PathBuf>,
    pub project_dir: RepoPath,
    pub files_list: Vec<RepoPath>,
    pub build_outputs: Vec<RepoPath>,
    /// Resolved scope globs governing file access (`None` = unrestricted, `Some([])` = empty).
    pub scope: Option<Vec<String>>,
}

/// Output of initial discovery preserving both discovered files and observed symlink resolutions/errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitialDiscovery {
    pub files: Vec<DiscoveredFile>,
    pub resolutions: Vec<PathResolutionEntry>,
}

/// Output of two-pass inventory finalization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalizedInventory {
    pub inventory: RepoInventory,
    pub newly_discovered: Vec<DiscoveredFile>,
}

enum Policy {
    Index {
        excludes: ExcludeMatcher,
        follow_contained_symlinks: bool,
    },
    Projections {
        allowed_files: BTreeSet<RepoPath>,
        scope: Option<GlobSet>,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct ExcludeMatcher {
    exclude_build_dir_by_default: bool,
    explicit_dir_globs: GlobSet,
    explicit_dir_prefixes: Vec<String>,
    file_globs: GlobSet,
}

impl ExcludeMatcher {
    pub(crate) fn build(
        exclude_build_dir_by_default: bool,
        patterns: &[String],
    ) -> Result<Self, SourceIoError> {
        let mut dir_builder = GlobSetBuilder::new();
        let mut explicit_dir_prefixes = Vec::new();
        let mut glob_builder = GlobSetBuilder::new();

        dir_builder.add(Glob::new(".git").expect("static glob"));
        dir_builder.add(Glob::new("**/.git").expect("static glob"));
        dir_builder.add(Glob::new(".idea").expect("static glob"));
        dir_builder.add(Glob::new("**/.idea").expect("static glob"));

        for raw in patterns {
            let pat = raw.trim();
            if pat.is_empty() {
                continue;
            }
            if let Some(dir) = pat.strip_suffix('/').or_else(|| pat.strip_suffix("/**")) {
                let dir_clean = dir.trim_start_matches('/').trim_end_matches('/');
                if !dir_clean.is_empty() {
                    let g = GlobBuilder::new(dir_clean)
                        .literal_separator(true)
                        .build()
                        .map_err(|e| SourceIoError::InvalidPath(pat.to_string(), e.to_string()))?;
                    dir_builder.add(g);
                    if !dir_clean.contains('/') {
                        let nested = format!("**/{dir_clean}");
                        let g2 = GlobBuilder::new(&nested)
                            .literal_separator(true)
                            .build()
                            .map_err(|e| SourceIoError::InvalidPath(nested, e.to_string()))?;
                        dir_builder.add(g2);
                    } else if !dir_clean.contains(['*', '?', '[', '{']) {
                        explicit_dir_prefixes.push(dir_clean.to_string());
                    }
                }
            } else {
                let g = GlobBuilder::new(pat)
                    .literal_separator(true)
                    .build()
                    .map_err(|e| SourceIoError::InvalidPath(pat.to_string(), e.to_string()))?;
                glob_builder.add(g);
                if !pat.contains('/') {
                    let nested = format!("**/{pat}");
                    let g2 = GlobBuilder::new(&nested)
                        .literal_separator(true)
                        .build()
                        .map_err(|e| SourceIoError::InvalidPath(nested, e.to_string()))?;
                    glob_builder.add(g2);
                }
            }
        }

        let explicit_dir_globs = dir_builder
            .build()
            .map_err(|e| SourceIoError::Io(format!("dir glob compile failed: {e}")))?;
        let file_globs = glob_builder
            .build()
            .map_err(|e| SourceIoError::Io(format!("file glob compile failed: {e}")))?;

        Ok(Self {
            exclude_build_dir_by_default,
            explicit_dir_globs,
            explicit_dir_prefixes,
            file_globs,
        })
    }

    pub(crate) fn is_excluded_rel(&self, rel: &RepoPath) -> bool {
        self.is_single_file_excluded(rel, true)
    }

    fn is_single_dir_excluded(&self, rel_dir: &RepoPath, allow_default_build_dir: bool) -> bool {
        if rel_dir.is_root() {
            return false;
        }
        let s = rel_dir.as_str();
        if self.explicit_dir_globs.is_match(s) {
            return true;
        }
        for prefix in &self.explicit_dir_prefixes {
            if s == prefix || s.starts_with(&format!("{prefix}/")) {
                return true;
            }
        }
        self.exclude_build_dir_by_default
            && !allow_default_build_dir
            && rel_dir.segments().any(|seg| seg == "build")
    }

    fn is_dir_excluded_any(
        &self,
        logical_dir: &RepoPath,
        resolved_dir: Option<&RepoPath>,
        allow_default_build_dir: bool,
    ) -> bool {
        self.is_path_or_ancestor_dir_excluded(logical_dir, allow_default_build_dir)
            || resolved_dir
                .is_some_and(|r| self.is_path_or_ancestor_dir_excluded(r, allow_default_build_dir))
    }

    fn is_path_or_ancestor_dir_excluded(
        &self,
        rel_path: &RepoPath,
        allow_default_build_dir: bool,
    ) -> bool {
        if self.is_single_dir_excluded(rel_path, allow_default_build_dir) {
            return true;
        }
        let mut cur = rel_path.parent();
        while let Some(dir) = cur {
            if dir.is_root() {
                break;
            }
            if self.is_single_dir_excluded(&dir, allow_default_build_dir) {
                return true;
            }
            cur = dir.parent();
        }
        false
    }

    fn is_file_excluded_any(
        &self,
        logical_file: &RepoPath,
        resolved_file: Option<&RepoPath>,
        allow_default_build_dir: bool,
    ) -> bool {
        if self.is_single_file_excluded(logical_file, allow_default_build_dir) {
            return true;
        }
        resolved_file.is_some_and(|r| self.is_single_file_excluded(r, allow_default_build_dir))
    }

    fn is_single_file_excluded(&self, rel_file: &RepoPath, allow_default_build_dir: bool) -> bool {
        let mut cur = rel_file.parent();
        while let Some(dir) = cur {
            if dir.is_root() {
                break;
            }
            if self.is_single_dir_excluded(&dir, allow_default_build_dir) {
                return true;
            }
            cur = dir.parent();
        }
        self.file_globs.is_match(rel_file.as_str())
    }
}

/// Safe repository reader bound to a physical root handle (Unix) or `linkFree` directory (Windows).
pub struct SafeFsReader {
    #[cfg_attr(unix, expect(dead_code, reason = "read on non-Unix linkFree targets"))]
    canonical_root: PathBuf,
    policy: Policy,
    #[cfg(unix)]
    root_fd: std::os::fd::OwnedFd,
}

impl SafeFsReader {
    /// Opens a repository under index policy (Unix `openat` containment; unsupported on Windows in v1).
    pub fn open_index(root: &Path, opts: IndexDiscoveryOptions) -> Result<Self, SourceIoError> {
        #[cfg(not(unix))]
        {
            let _ = (root, opts);
            Err(SourceIoError::UnsupportedPlatform)
        }
        #[cfg(unix)]
        {
            let (root_fd, canonical_root) = unix_impl::open_verified_root_dir(root)?;
            let excludes = ExcludeMatcher::build(opts.exclude_build_dir_by_default, &opts.excludes)?;
            Ok(Self {
                canonical_root,
                policy: Policy::Index {
                    excludes,
                    follow_contained_symlinks: opts.follow_contained_symlinks,
                },
                root_fd,
            })
        }
    }

    /// Opens a repository under `projections` policy (zero symlink traversal).
    ///
    /// On Windows, `inputs.link_free_root` is mandatory (never falls back to `examined_root`).
    pub fn open_projections(inputs: ProjectionInputs) -> Result<Self, SourceIoError> {
        #[cfg(not(unix))]
        let target_root = inputs
            .link_free_root
            .ok_or(SourceIoError::UnsupportedPlatform)?;

        #[cfg(unix)]
        let target_root = inputs.link_free_root.unwrap_or(inputs.examined_root);

        #[cfg(unix)]
        let (root_fd, canonical_root) = unix_impl::open_verified_root_dir(&target_root)?;
        #[cfg(not(unix))]
        let canonical_root =
            std::fs::canonicalize(&target_root).map_err(|_| SourceIoError::RootInaccessible)?;

        let mut allowed_files = BTreeSet::new();
        for p in inputs.files_list.into_iter().chain(inputs.build_outputs) {
            if !p.is_root() {
                #[cfg(not(unix))]
                p.validate_windows_safe()
                    .map_err(|e| SourceIoError::InvalidPath(p.as_str().to_string(), e.to_string()))?;
                allowed_files.insert(p);
            }
        }

        let scope = match inputs.scope {
            None => None,
            Some(patterns) => {
                let mut builder = GlobSetBuilder::new();
                for pat in patterns {
                    let glob = Glob::new(&pat)
                        .map_err(|e| SourceIoError::InvalidPath(pat, e.to_string()))?;
                    builder.add(glob);
                }
                Some(
                    builder
                        .build()
                        .map_err(|e| SourceIoError::Io(format!("scope glob compile failed: {e}")))?,
                )
            }
        };

        Ok(Self {
            canonical_root,
            policy: Policy::Projections {
                allowed_files,
                scope,
            },
            #[cfg(unix)]
            root_fd,
        })
    }

    /// Performs initial discovery returning BOTH discovered files AND all observed resolutions
    /// (including broken, escaping, and cyclic symlink entries).
    pub fn discover_initial(&self) -> Result<InitialDiscovery, SourceIoError> {
        self.discover_initial_with_deadline(None)
    }

    /// Performs initial discovery aborting early with `Io("freshness_check_timed_out")` once
    /// `deadline` elapses.
    pub fn discover_initial_with_deadline(
        &self,
        deadline: Option<std::time::Instant>,
    ) -> Result<InitialDiscovery, SourceIoError> {
        let mut by_path = BTreeMap::new();
        let mut resolutions = BTreeMap::new();
        match &self.policy {
            Policy::Projections {
                allowed_files,
                scope,
                ..
            } => {
                for rel in allowed_files {
                    if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                        return Err(SourceIoError::Io("freshness_check_timed_out".to_string()));
                    }
                    if let Some(gs) = scope
                        && !gs.is_match(rel.as_str())
                    {
                        continue;
                    }
                    let Some(parser_kind) = classify_initial_parser_kind(rel) else {
                        continue;
                    };
                    let (bytes, sha, entry) = self.read_and_resolve(rel, false)?;
                    resolutions.insert(entry.logical_path.clone(), entry);
                    by_path.insert(
                        rel.clone(),
                        DiscoveredFile {
                            path: rel.clone(),
                            parser_kind,
                            content_sha256: sha,
                            byte_len: bytes.len() as u64,
                        },
                    );
                }
            }
            Policy::Index {
                excludes,
                follow_contained_symlinks,
            } => {
                let mut visited_physical_dirs = BTreeSet::new();
                let no_aliases = BTreeMap::new();
                self.walk_index_roots(
                    &[RepoPath::root()],
                    &no_aliases,
                    excludes,
                    *follow_contained_symlinks,
                    false,
                    false,
                    deadline,
                    &mut visited_physical_dirs,
                    &mut by_path,
                    &mut resolutions,
                )?;
            }
        }
        Ok(InitialDiscovery {
            files: by_path.into_values().collect(),
            resolutions: resolutions.into_values().collect(),
        })
    }

    /// Counts initial candidate files by [`ParserKind`] using metadata ONLY (zero file reads or hashes).
    pub fn discover_candidate_counts(&self) -> Result<BTreeMap<ParserKind, usize>, SourceIoError> {
        let mut counts: BTreeMap<ParserKind, usize> = BTreeMap::new();
        match &self.policy {
            Policy::Projections { .. } => {
                let initial = self.discover_initial()?;
                for f in initial.files {
                    *counts.entry(f.parser_kind).or_insert(0) += 1;
                }
            }
            Policy::Index {
                excludes,
                follow_contained_symlinks,
            } => {
                #[cfg(not(unix))]
                {
                    let _ = (excludes, follow_contained_symlinks);
                    return Err(SourceIoError::UnsupportedPlatform);
                }
                #[cfg(unix)]
                {
                    let mut visited_physical_dirs = BTreeSet::new();
                    let mut seen_paths = BTreeSet::new();
                    let mut physical_queue: VecDeque<(RepoPath, RepoPath, bool)> =
                        VecDeque::from([(RepoPath::root(), RepoPath::root(), false)]);
                    let mut symlink_queue: VecDeque<(RepoPath, RepoPath, bool)> = VecDeque::new();
                    while let Some((logical_dir, resolved_dir, via_symlink)) = physical_queue
                        .pop_front()
                        .or_else(|| symlink_queue.pop_front())
                    {
                        let (dir_fd, dev_ino) =
                            unix_impl::open_dir_for_walk(&self.root_fd, &resolved_dir, false)?;
                        if !visited_physical_dirs.insert(dev_ino) {
                            continue;
                        }
                        for name in unix_impl::list_dir_entries(&dir_fd)? {
                            if name == "." || name == ".." {
                                continue;
                            }
                            let child_logical = logical_dir
                                .join_segment(&name)
                                .map_err(|e| SourceIoError::InvalidPath(name.clone(), e.to_string()))?;
                            let child_resolved = resolved_dir
                                .join_segment(&name)
                                .map_err(|e| SourceIoError::InvalidPath(name.clone(), e.to_string()))?;
                            if let Some((kind, next_dir)) = unix_impl::inspect_dir_child_metadata(
                                &self.root_fd,
                                &dir_fd,
                                &child_logical,
                                &child_resolved,
                                &name,
                                excludes,
                                *follow_contained_symlinks,
                            )? {
                                if let Some(pk) = kind {
                                    if seen_paths.insert(child_logical) {
                                        *counts.entry(pk).or_insert(0) += 1;
                                    }
                                } else if let Some((target, is_sym)) = next_dir {
                                    if via_symlink || is_sym {
                                        symlink_queue.push_back((child_logical, target, true));
                                    } else {
                                        physical_queue.push_back((child_logical, target, false));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(counts)
    }

    /// Resolves source-declared relative path references against the owning directory's real
    /// descriptor stack (no lexical normalization across symlinks), validates required target kinds,
    /// checks exclusions and eligibility before opening any target file, deduplicates accepted
    /// Room schema roots so each distinct root is walked once, and finalizes [`RepoInventory`].
    pub fn finalize_inventory(
        &self,
        initial: &InitialDiscovery,
        refs: &[DeclaredPathRef],
    ) -> Result<FinalizedInventory, SourceIoError> {
        self.finalize_inventory_with_deadline(initial, refs, None)
    }

    pub fn finalize_inventory_with_deadline(
        &self,
        initial: &InitialDiscovery,
        refs: &[DeclaredPathRef],
        deadline: Option<std::time::Instant>,
    ) -> Result<FinalizedInventory, SourceIoError> {
        let mut files: BTreeMap<RepoPath, DiscoveredFile> = initial
            .files
            .iter()
            .map(|f| (f.path.clone(), f.clone()))
            .collect();
        let initial_paths: BTreeSet<RepoPath> = files.keys().cloned().collect();
        let mut resolutions: BTreeMap<RepoPath, PathResolutionEntry> = initial
            .resolutions
            .iter()
            .map(|r| (r.logical_path.clone(), r.clone()))
            .collect();
        let mut declared_resolutions: BTreeSet<DeclaredPathResolution> = BTreeSet::new();
        let mut room_schema_roots: BTreeSet<RepoPath> = BTreeSet::new();
        // Maps each accepted physical Room root to all permitted logical declaration paths
        // so explicit exclusions under a symlink alias (e.g. `app/schemas/PrivateDb/`) are enforced
        // on descendants without reopening duplicate physical traversal.
        let mut room_schema_aliases: BTreeMap<RepoPath, BTreeSet<RepoPath>> = BTreeMap::new();
        let mut missing_paths: BTreeSet<RepoPath> = BTreeSet::new();

        for dref in refs {
            if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                return Err(SourceIoError::Io("freshness_check_timed_out".to_string()));
            }
            let lit_hash = dref.literal_sha256();
            let raw_rel = match &dref.literal {
                DeclaredLiteral::InvalidOrAbsolute { .. } => {
                    declared_resolutions.insert(DeclaredPathResolution {
                        base: dref.base.clone(),
                        kind: dref.kind,
                        literal_sha256: lit_hash,
                        resolved_path: None,
                        target_kind: None,
                        outcome: DeclaredResolutionOutcome::InvalidOrEscaping,
                    });
                    continue;
                }
                DeclaredLiteral::Relative(s) => s.as_str(),
            };

            match &self.policy {
                Policy::Projections {
                    allowed_files,
                    scope,
                    ..
                } => {
                    let Some((candidate, require_dir)) =
                        normalize_pure_logical(&dref.base, raw_rel)
                    else {
                        declared_resolutions.insert(DeclaredPathResolution {
                            base: dref.base.clone(),
                            kind: dref.kind,
                            literal_sha256: lit_hash,
                            resolved_path: None,
                            target_kind: None,
                            outcome: DeclaredResolutionOutcome::InvalidOrEscaping,
                        });
                        continue;
                    };

                    let dir_prefix = if candidate.is_root() {
                        String::new()
                    } else {
                        format!("{}/", candidate.as_str())
                    };
                    let in_allowed_file = !require_dir && allowed_files.contains(&candidate);
                    let in_allowed_dir = allowed_files
                        .iter()
                        .any(|p| p.as_str().starts_with(&dir_prefix));

                    if !in_allowed_file && !in_allowed_dir {
                        declared_resolutions.insert(DeclaredPathResolution {
                            base: dref.base.clone(),
                            kind: dref.kind,
                            literal_sha256: lit_hash,
                            resolved_path: None,
                            target_kind: None,
                            outcome: DeclaredResolutionOutcome::OutOfScope,
                        });
                        continue;
                    }

                    if in_allowed_file {
                        let scoped = scope
                            .as_ref()
                            .is_none_or(|gs| gs.is_match(candidate.as_str()));
                        if !scoped {
                            declared_resolutions.insert(DeclaredPathResolution {
                                base: dref.base.clone(),
                                kind: dref.kind,
                                literal_sha256: lit_hash,
                                resolved_path: None,
                                target_kind: None,
                                outcome: DeclaredResolutionOutcome::OutOfScope,
                            });
                            continue;
                        }
                        if !kind_matches_target(dref.kind, ResolvedTargetKind::File) {
                            declared_resolutions.insert(DeclaredPathResolution {
                                base: dref.base.clone(),
                                kind: dref.kind,
                                literal_sha256: lit_hash,
                                resolved_path: Some(candidate),
                                target_kind: Some(ResolvedTargetKind::File),
                                outcome: DeclaredResolutionOutcome::WrongTargetKind(
                                    ResolvedTargetKind::File,
                                ),
                            });
                            continue;
                        }
                        if let Some(kind) = classify_declared_file_kind(dref.kind) {
                            let (bytes, sha, entry) = self.read_and_resolve(&candidate, false)?;
                            let out = entry.outcome;
                            let res_path = entry.resolved_path.clone();
                            record_resolution(&mut resolutions, entry)?;
                            declared_resolutions.insert(DeclaredPathResolution {
                                base: dref.base.clone(),
                                kind: dref.kind,
                                literal_sha256: lit_hash,
                                resolved_path: res_path,
                                target_kind: Some(ResolvedTargetKind::File),
                                outcome: DeclaredResolutionOutcome::Resolved(out),
                            });
                            record_discovered_file(
                                &mut files,
                                DiscoveredFile {
                                    path: candidate,
                                    parser_kind: kind,
                                    content_sha256: sha,
                                    byte_len: bytes.len() as u64,
                                },
                            )?;
                        } else {
                            declared_resolutions.insert(DeclaredPathResolution {
                                base: dref.base.clone(),
                                kind: dref.kind,
                                literal_sha256: lit_hash,
                                resolved_path: Some(candidate),
                                target_kind: Some(ResolvedTargetKind::File),
                                outcome: DeclaredResolutionOutcome::Resolved(
                                    ResolutionOutcome::RegularFile,
                                ),
                            });
                        }
                    } else {
                        let matching: Vec<RepoPath> = allowed_files
                            .iter()
                            .filter(|p| {
                                p.as_str().starts_with(&dir_prefix)
                                    && scope.as_ref().is_none_or(|gs| gs.is_match(p.as_str()))
                            })
                            .cloned()
                            .collect();
                        if matching.is_empty() {
                            declared_resolutions.insert(DeclaredPathResolution {
                                base: dref.base.clone(),
                                kind: dref.kind,
                                literal_sha256: lit_hash,
                                resolved_path: None,
                                target_kind: None,
                                outcome: DeclaredResolutionOutcome::OutOfScope,
                            });
                            continue;
                        }
                        if !kind_matches_target(dref.kind, ResolvedTargetKind::Directory) {
                            declared_resolutions.insert(DeclaredPathResolution {
                                base: dref.base.clone(),
                                kind: dref.kind,
                                literal_sha256: lit_hash,
                                resolved_path: Some(candidate),
                                target_kind: Some(ResolvedTargetKind::Directory),
                                outcome: DeclaredResolutionOutcome::WrongTargetKind(
                                    ResolvedTargetKind::Directory,
                                ),
                            });
                            continue;
                        }
                        declared_resolutions.insert(DeclaredPathResolution {
                            base: dref.base.clone(),
                            kind: dref.kind,
                            literal_sha256: lit_hash,
                            resolved_path: Some(candidate.clone()),
                            target_kind: Some(ResolvedTargetKind::Directory),
                            outcome: DeclaredResolutionOutcome::Resolved(
                                ResolutionOutcome::Directory,
                            ),
                        });
                        if dref.kind == DeclaredPathKind::RoomSchemaDir {
                            room_schema_roots.insert(candidate);
                            for p in matching {
                                if p.file_name().is_some_and(|n| n.ends_with(".json"))
                                    && !files.contains_key(&p)
                                {
                                    let (bytes, sha, entry) = self.read_and_resolve(&p, false)?;
                                    record_resolution(&mut resolutions, entry)?;
                                    record_discovered_file(
                                        &mut files,
                                        DiscoveredFile {
                                            path: p,
                                            parser_kind: ParserKind::Json,
                                            content_sha256: sha,
                                            byte_len: bytes.len() as u64,
                                        },
                                    )?;
                                }
                            }
                        }
                    }
                }
                Policy::Index {
                    excludes,
                    follow_contained_symlinks,
                } => {
                    let allow_default_build = dref.kind == DeclaredPathKind::RoomSchemaDir;
                    let base_dir = dref.base.parent().unwrap_or_else(RepoPath::root);
                    #[cfg(not(unix))]
                    {
                        let _ = (excludes, follow_contained_symlinks, allow_default_build, base_dir);
                        return Err(SourceIoError::UnsupportedPlatform);
                    }
                    #[cfg(unix)]
                    {
                        // Metadata-only resolution (`open_regular_file = false`) avoids opening excluded/irrelevant targets!
                        let h = unix_impl::resolve_declared_handle(
                            &self.root_fd,
                            &base_dir,
                            raw_rel,
                            *follow_contained_symlinks,
                        )?;
                        if h.outcome == ResolutionOutcome::Missing {
                            declared_resolutions.insert(DeclaredPathResolution {
                                base: dref.base.clone(),
                                kind: dref.kind,
                                literal_sha256: lit_hash,
                                resolved_path: h.resolved_path.clone(),
                                target_kind: None,
                                outcome: DeclaredResolutionOutcome::Resolved(
                                    ResolutionOutcome::Missing,
                                ),
                            });
                            if let Some(mp) = h.resolved_path {
                                missing_paths.insert(mp);
                            }
                            continue;
                        }
                        if matches!(
                            h.outcome,
                            ResolutionOutcome::SymlinkOutsideRepo
                                | ResolutionOutcome::SymlinkBroken
                                | ResolutionOutcome::SymlinkCycle
                        ) {
                            declared_resolutions.insert(DeclaredPathResolution {
                                base: dref.base.clone(),
                                kind: dref.kind,
                                literal_sha256: lit_hash,
                                resolved_path: h.resolved_path,
                                target_kind: None,
                                outcome: DeclaredResolutionOutcome::Resolved(h.outcome),
                            });
                            continue;
                        }
                        let Some(target) = h.resolved_path else {
                            continue;
                        };
                        let tk = h.target_kind;
                        if !kind_matches_target(dref.kind, tk) {
                            declared_resolutions.insert(DeclaredPathResolution {
                                base: dref.base.clone(),
                                kind: dref.kind,
                                literal_sha256: lit_hash,
                                resolved_path: Some(target),
                                target_kind: Some(tk),
                                outcome: DeclaredResolutionOutcome::WrongTargetKind(tk),
                            });
                            continue;
                        }
                        declared_resolutions.insert(DeclaredPathResolution {
                            base: dref.base.clone(),
                            kind: dref.kind,
                            literal_sha256: lit_hash,
                            resolved_path: Some(target.clone()),
                            target_kind: Some(tk),
                            outcome: DeclaredResolutionOutcome::Resolved(h.outcome),
                        });
                        let logical_opt = normalize_pure_logical(&dref.base, raw_rel).map(|(p, _)| p);
                        match tk {
                            ResolvedTargetKind::Directory => {
                                let excluded = logical_opt.as_ref().is_some_and(|lp| {
                                    excludes.is_dir_excluded_any(lp, Some(&target), true)
                                }) || excludes.is_dir_excluded_any(&target, Some(&target), true);
                                if dref.kind == DeclaredPathKind::RoomSchemaDir && !excluded {
                                    room_schema_roots.insert(target.clone());
                                    if let Some(lp) = logical_opt
                                        && lp != target
                                    {
                                        room_schema_aliases.entry(target).or_default().insert(lp);
                                    }
                                }
                            }
                            ResolvedTargetKind::File => {
                                let excluded = logical_opt.as_ref().is_some_and(|lp| {
                                    excludes.is_file_excluded_any(
                                        lp,
                                        Some(&target),
                                        allow_default_build,
                                    )
                                }) || excludes.is_file_excluded_any(
                                    &target,
                                    Some(&target),
                                    allow_default_build,
                                );
                                if !excluded && let Some(kind) = classify_declared_file_kind(dref.kind) {
                                    if let Some(existing) = files.get(&target) {
                                        if existing.parser_kind != kind {
                                            return Err(SourceIoError::InvalidPath(
                                                target.as_str().to_string(),
                                                "conflicting declared parser kinds for target".to_string(),
                                            ));
                                        }
                                    } else if let Some(parent_fd) = h.parent_fd
                                        && let Some(final_name) = h.final_name
                                    {
                                        let bytes = unix_impl::open_and_read_regular_at(
                                            &parent_fd,
                                            &final_name,
                                            target.as_str(),
                                        )?;
                                        let sha = sha256_bytes(&bytes);
                                        record_discovered_file(
                                            &mut files,
                                            DiscoveredFile {
                                                path: target,
                                                parser_kind: kind,
                                                content_sha256: sha,
                                                byte_len: bytes.len() as u64,
                                            },
                                        )?;
                                    }
                                }
                            }
                            ResolvedTargetKind::NonRegular => {}
                        }
                    }
                }
            }
        }

        // Walk all distinct accepted Room schema roots ONCE while preserving every permitted
        // logical alias root for descendant exclusion checks.
        #[cfg(unix)]
        if let Policy::Index {
            excludes,
            follow_contained_symlinks,
        } = &self.policy
            && !room_schema_roots.is_empty()
        {
            let roots: Vec<RepoPath> = room_schema_roots.iter().cloned().collect();
            let mut visited_physical_dirs = BTreeSet::new();
            self.walk_index_roots(
                &roots,
                &room_schema_aliases,
                excludes,
                *follow_contained_symlinks,
                true,
                true,
                deadline,
                &mut visited_physical_dirs,
                &mut files,
                &mut resolutions,
            )?;
        }

        let newly_discovered: Vec<DiscoveredFile> = files
            .values()
            .filter(|f| !initial_paths.contains(&f.path))
            .cloned()
            .collect();

        Ok(FinalizedInventory {
            inventory: RepoInventory {
                files: files.into_values().collect(),
                resolutions: resolutions.into_values().collect(),
                declared_resolutions: declared_resolutions.into_iter().collect(),
                room_schema_roots: room_schema_roots.into_iter().collect(),
                referenced_missing_paths: missing_paths.into_iter().collect(),
            },
            newly_discovered,
        })
    }

    /// Checks whether a repo-relative file matches this reader's explicit exclusion rules
    /// (allowing default `build/` because Room schema dirs may live under `build/`).
    pub fn is_file_excluded(&self, rel: &RepoPath) -> bool {
        match &self.policy {
            Policy::Index { excludes, .. } => excludes.is_excluded_rel(rel),
            Policy::Projections { .. } => false,
        }
    }

    /// Resolves a repo-relative regular file using metadata ONLY (zero file opens, reads, or hashes)
    /// and returns its `st_size` in bytes.
    pub fn stat_checked(&self, rel: &RepoPath) -> Result<u64, SourceIoError> {
        if rel.is_root() {
            return Err(SourceIoError::NonRegularFile(String::new()));
        }
        #[cfg(not(unix))]
        rel.validate_windows_safe()
            .map_err(|e| SourceIoError::InvalidPath(rel.as_str().to_string(), e.to_string()))?;
        if !self.is_allowed_projection_path(rel) {
            return Err(SourceIoError::OutOfScope(rel.as_str().to_string()));
        }
        let follow = matches!(
            self.policy,
            Policy::Index {
                follow_contained_symlinks: true,
                ..
            }
        );
        #[cfg(unix)]
        {
            unix_impl::stat_regular_file(&self.root_fd, rel, follow)
        }
        #[cfg(not(unix))]
        {
            let _ = follow;
            let path = join_validated_path(&self.canonical_root, rel);
            let meta = std::fs::symlink_metadata(&path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    SourceIoError::Missing(rel.as_str().to_string())
                } else {
                    SourceIoError::Io(e.to_string())
                }
            })?;
            if meta.file_type().is_symlink() {
                return Err(SourceIoError::SymlinkRejected(rel.as_str().to_string()));
            }
            if !meta.is_file() {
                return Err(SourceIoError::NonRegularFile(rel.as_str().to_string()));
            }
            let len = meta.len();
            if len > MAX_SOURCE_FILE_BYTES {
                return Err(SourceIoError::FileTooLarge(rel.as_str().to_string()));
            }
            Ok(len)
        }
    }

    /// Reads a validated repo-relative regular file and returns `(bytes, sha256)`.
    pub fn read_checked(&self, rel: &RepoPath) -> Result<(Vec<u8>, [u8; 32]), SourceIoError> {
        let follow = matches!(
            self.policy,
            Policy::Index {
                follow_contained_symlinks: true,
                ..
            }
        );
        let (bytes, sha, _entry) = self.read_and_resolve(rel, follow)?;
        Ok((bytes, sha))
    }

    fn read_and_resolve(
        &self,
        rel: &RepoPath,
        follow_symlinks: bool,
    ) -> Result<(Vec<u8>, [u8; 32], PathResolutionEntry), SourceIoError> {
        if rel.is_root() {
            return Err(SourceIoError::NonRegularFile(String::new()));
        }
        #[cfg(not(unix))]
        rel.validate_windows_safe()
            .map_err(|e| SourceIoError::InvalidPath(rel.as_str().to_string(), e.to_string()))?;
        if !self.is_allowed_projection_path(rel) {
            return Err(SourceIoError::OutOfScope(rel.as_str().to_string()));
        }
        #[cfg(unix)]
        {
            unix_impl::read_regular_file_with_entry(&self.root_fd, rel, follow_symlinks)
        }
        #[cfg(not(unix))]
        {
            use std::io::Read;
            let _ = follow_symlinks;
            let path = join_validated_path(&self.canonical_root, rel);
            let meta = std::fs::symlink_metadata(&path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    SourceIoError::Missing(rel.as_str().to_string())
                } else {
                    SourceIoError::Io(e.to_string())
                }
            })?;
            if meta.file_type().is_symlink() {
                return Err(SourceIoError::SymlinkRejected(rel.as_str().to_string()));
            }
            if !meta.is_file() {
                return Err(SourceIoError::NonRegularFile(rel.as_str().to_string()));
            }
            let file = std::fs::File::open(&path).map_err(|e| SourceIoError::Io(e.to_string()))?;
            let mut buf = Vec::new();
            file.take(MAX_SOURCE_FILE_BYTES + 1)
                .read_to_end(&mut buf)
                .map_err(|e| SourceIoError::Io(e.to_string()))?;
            if buf.len() as u64 > MAX_SOURCE_FILE_BYTES {
                return Err(SourceIoError::FileTooLarge(rel.as_str().to_string()));
            }
            let sha = sha256_bytes(&buf);
            let entry = PathResolutionEntry {
                logical_path: rel.clone(),
                resolved_path: Some(rel.clone()),
                outcome: ResolutionOutcome::RegularFile,
            };
            Ok((buf, sha, entry))
        }
    }

    /// Single authoritative pre-commit coherence check.
    ///
    /// Replays `discover_initial()` + `finalize_inventory(&replayed_initial, refs)` and requires
    /// exact bidirectional equality across every field of [`RepoInventory`].
    pub fn verify_unchanged(
        &self,
        captured: &RepoInventory,
        refs: &[DeclaredPathRef],
    ) -> Result<(), SourceIoError> {
        let replayed_initial = self.discover_initial()?;
        let replayed = self.finalize_inventory(&replayed_initial, refs)?;
        if replayed.inventory != *captured {
            return Err(SourceIoError::ConcurrentMutation(
                "replayed repository inventory differs from captured snapshot".to_string(),
            ));
        }
        Ok(())
    }

    fn is_allowed_projection_path(&self, rel: &RepoPath) -> bool {
        match &self.policy {
            Policy::Index { .. } => true,
            Policy::Projections {
                allowed_files,
                scope,
                ..
            } => {
                if !allowed_files.contains(rel) {
                    return false;
                }
                match scope {
                    None => true,
                    Some(gs) => gs.is_match(rel.as_str()),
                }
            }
        }
    }

    /// Two-phase global BFS traversal ensuring every reachable physical directory across the
    /// entire repository takes deterministic precedence over symlinked directory aliases.
    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    fn walk_index_roots(
        &self,
        roots: &[RepoPath],
        alias_roots: &BTreeMap<RepoPath, BTreeSet<RepoPath>>,
        excludes: &ExcludeMatcher,
        follow_contained_symlinks: bool,
        allow_default_build_dir: bool,
        room_json_only: bool,
        deadline: Option<std::time::Instant>,
        visited_physical_dirs: &mut BTreeSet<(u64, u64)>,
        out: &mut BTreeMap<RepoPath, DiscoveredFile>,
        resolutions: &mut BTreeMap<RepoPath, PathResolutionEntry>,
    ) -> Result<(), SourceIoError> {
        struct WalkDirItem {
            logical: RepoPath,
            resolved: RepoPath,
            via_symlink: bool,
            aliases: Vec<(RepoPath, RepoPath)>,
        }

        let mut physical_queue: VecDeque<WalkDirItem> = roots
            .iter()
            .map(|r| {
                let aliases = alias_roots
                    .get(r)
                    .into_iter()
                    .flat_map(|set| set.iter().cloned().map(|a| (r.clone(), a)))
                    .collect();
                WalkDirItem {
                    logical: r.clone(),
                    resolved: r.clone(),
                    via_symlink: false,
                    aliases,
                }
            })
            .collect();
        let mut symlink_queue: VecDeque<WalkDirItem> = VecDeque::new();

        while let Some(item) = physical_queue
            .pop_front()
            .or_else(|| symlink_queue.pop_front())
        {
            if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                return Err(SourceIoError::Io("freshness_check_timed_out".to_string()));
            }
            let WalkDirItem {
                logical: logical_dir,
                resolved: resolved_dir,
                via_symlink: dir_via_symlink,
                aliases: dir_aliases,
            } = item;
            let (dir_fd, dev_ino) =
                unix_impl::open_dir_for_walk(&self.root_fd, &resolved_dir, false)?;
            if !visited_physical_dirs.insert(dev_ino) {
                continue;
            }

            let entries = unix_impl::list_dir_entries(&dir_fd)?;
            for name in entries {
                if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                    return Err(SourceIoError::Io("freshness_check_timed_out".to_string()));
                }
                if name == "." || name == ".." {
                    continue;
                }
                let child_logical = logical_dir
                    .join_segment(&name)
                    .map_err(|e| SourceIoError::InvalidPath(name.clone(), e.to_string()))?;
                let child_resolved = resolved_dir
                    .join_segment(&name)
                    .map_err(|e| SourceIoError::InvalidPath(name.clone(), e.to_string()))?;
                let child_alias_paths: Vec<RepoPath> = dir_aliases
                    .iter()
                    .filter_map(|(phys_root, alias_root)| {
                        map_under_alias(phys_root, alias_root, &child_logical)
                    })
                    .collect();

                let step = unix_impl::inspect_dir_child(
                    &self.root_fd,
                    &dir_fd,
                    &child_logical,
                    &child_resolved,
                    &child_alias_paths,
                    dir_via_symlink,
                    &name,
                    excludes,
                    allow_default_build_dir,
                    room_json_only,
                    follow_contained_symlinks,
                )?;

                match step {
                    unix_impl::ChildStep::Skip => {}
                    unix_impl::ChildStep::RecordedLinkIssue(entry) => {
                        record_resolution(resolutions, entry)?;
                    }
                    unix_impl::ChildStep::RegularDir { logical, resolved } => {
                        if dir_via_symlink {
                            record_resolution(
                                resolutions,
                                PathResolutionEntry {
                                    logical_path: logical.clone(),
                                    resolved_path: Some(resolved.clone()),
                                    outcome: ResolutionOutcome::SymlinkInRepo,
                                },
                            )?;
                        }
                        physical_queue.push_back(WalkDirItem {
                            logical,
                            resolved,
                            via_symlink: dir_via_symlink,
                            aliases: dir_aliases.clone(),
                        });
                    }
                    unix_impl::ChildStep::SymlinkDir { entry, resolved } => {
                        record_resolution(resolutions, entry)?;
                        let nested_aliases = child_alias_paths
                            .into_iter()
                            .map(|ap| (child_logical.clone(), ap))
                            .collect();
                        symlink_queue.push_back(WalkDirItem {
                            logical: child_logical,
                            resolved,
                            via_symlink: true,
                            aliases: nested_aliases,
                        });
                    }
                    unix_impl::ChildStep::File {
                        parser_kind,
                        bytes,
                        sha,
                        entry,
                    } => {
                        record_resolution(resolutions, entry)?;
                        record_discovered_file(
                            out,
                            DiscoveredFile {
                                path: child_logical,
                                parser_kind,
                                content_sha256: sha,
                                byte_len: bytes.len() as u64,
                            },
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}

fn record_discovered_file(
    map: &mut BTreeMap<RepoPath, DiscoveredFile>,
    file: DiscoveredFile,
) -> Result<(), SourceIoError> {
    if let Some(existing) = map.get(&file.path) {
        if existing != &file {
            return Err(SourceIoError::ConcurrentMutation(format!(
                "file changed during finalization: {}",
                file.path
            )));
        }
        return Ok(());
    }
    map.insert(file.path.clone(), file);
    Ok(())
}

fn record_resolution(
    map: &mut BTreeMap<RepoPath, PathResolutionEntry>,
    entry: PathResolutionEntry,
) -> Result<(), SourceIoError> {
    if let Some(existing) = map.get(&entry.logical_path) {
        if existing != &entry {
            return Err(SourceIoError::ConcurrentMutation(format!(
                "resolution changed during finalization: {}",
                entry.logical_path
            )));
        }
        return Ok(());
    }
    map.insert(entry.logical_path.clone(), entry);
    Ok(())
}

#[cfg(unix)]
fn map_under_alias(phys_root: &RepoPath, alias_root: &RepoPath, phys_child: &RepoPath) -> Option<RepoPath> {
    let suffix = if phys_root.is_root() {
        phys_child.as_str()
    } else {
        let prefix = format!("{}/", phys_root.as_str());
        phys_child.as_str().strip_prefix(&prefix)?
    };
    let mut out = alias_root.clone();
    for seg in suffix.split('/').filter(|s| !s.is_empty()) {
        out = out.join_segment(seg).ok()?;
    }
    Some(out)
}

fn kind_matches_target(kind: DeclaredPathKind, target: ResolvedTargetKind) -> bool {
    match kind {
        DeclaredPathKind::BuildInclusion | DeclaredPathKind::RoomSchemaDir => {
            target == ResolvedTargetKind::Directory
        }
        DeclaredPathKind::CatalogFile | DeclaredPathKind::ManifestSrcFile => {
            target == ResolvedTargetKind::File
        }
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

#[cfg(not(unix))]
fn join_validated_path(root: &Path, rel: &RepoPath) -> PathBuf {
    let mut out = root.to_path_buf();
    for seg in rel.segments() {
        out.push(seg);
    }
    out
}

/// Pure logical normalization used strictly for link-free `ProjectionsPolicy` inventory lookup.
fn normalize_pure_logical(base: &RepoPath, literal: &str) -> Option<(RepoPath, bool)> {
    let require_dir = literal.ends_with('/') || literal.ends_with("/.") || literal == ".";
    let mut stack: Vec<String> = match base.parent() {
        Some(p) => p.segments().map(str::to_string).collect(),
        None => Vec::new(),
    };
    for seg in literal.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop()?;
        } else {
            stack.push(seg.to_string());
        }
    }
    let path = RepoPath::new(stack.join("/")).ok()?;
    Some((path, require_dir))
}

fn classify_initial_parser_kind(rel: &RepoPath) -> Option<ParserKind> {
    let name = rel.file_name()?;
    if name.ends_with(".gradle.kts") {
        Some(ParserKind::GradleKts)
    } else if name.ends_with(".gradle") {
        Some(ParserKind::GradleGroovy)
    } else if name.ends_with(".versions.toml") {
        Some(ParserKind::Toml)
    } else if name.ends_with(".kt") {
        if is_non_compiled_source_resource(rel) {
            None
        } else {
            Some(ParserKind::Kotlin)
        }
    } else if name.ends_with(".java") {
        if is_non_compiled_source_resource(rel) {
            None
        } else {
            Some(ParserKind::Java)
        }
    } else if name == "AndroidManifest.xml" {
        Some(ParserKind::Xml)
    } else if name == "gradle.properties" {
        Some(ParserKind::Properties)
    } else if name.ends_with(".json") && is_candidate_room_json_path(rel) {
        Some(ParserKind::Json)
    } else {
        None
    }
}

fn is_non_compiled_source_resource(rel: &RepoPath) -> bool {
    let mut prev2 = None;
    let mut prev1 = None;
    for seg in rel.segments() {
        if prev2 == Some("src") && seg == "resources" {
            return true;
        }
        prev2 = prev1;
        prev1 = Some(seg);
    }
    false
}

fn is_candidate_room_json_path(rel: &RepoPath) -> bool {
    if rel.segments().any(|s| s == "schemas") {
        return true;
    }
    if let Some(stem) = rel.file_name().and_then(|n| n.strip_suffix(".json")) {
        return !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn classify_declared_file_kind(kind: DeclaredPathKind) -> Option<ParserKind> {
    match kind {
        DeclaredPathKind::CatalogFile => Some(ParserKind::Toml),
        DeclaredPathKind::ManifestSrcFile => Some(ParserKind::Xml),
        DeclaredPathKind::BuildInclusion | DeclaredPathKind::RoomSchemaDir => None,
    }
}

#[cfg(unix)]
mod unix_impl {
    use std::ffi::{CStr, CString};
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
    use std::path::{Path, PathBuf};

    use analysis::contracts::ParserKind;
    use analysis::source::{PathResolutionEntry, RepoPath, ResolutionOutcome, ResolvedTargetKind};

    use super::{
        ExcludeMatcher, MAX_SOURCE_FILE_BYTES, SourceIoError, classify_initial_parser_kind,
        sha256_bytes,
    };

    const MAX_SYMLINK_HOPS: usize = 40;
    const INITIAL_READ_CAP_BYTES: usize = 1024 * 1024;

    pub(super) enum ChildStep {
        Skip,
        RecordedLinkIssue(PathResolutionEntry),
        RegularDir {
            logical: RepoPath,
            resolved: RepoPath,
        },
        SymlinkDir {
            entry: PathResolutionEntry,
            resolved: RepoPath,
        },
        File {
            parser_kind: ParserKind,
            bytes: Vec<u8>,
            sha: [u8; 32],
            entry: PathResolutionEntry,
        },
    }

    pub(super) struct ResolvedHandle {
        pub(super) parent_fd: Option<OwnedFd>,
        pub(super) final_name: Option<String>,
        pub(super) fd: Option<OwnedFd>,
        pub(super) resolved_path: Option<RepoPath>,
        pub(super) outcome: ResolutionOutcome,
        pub(super) target_kind: ResolvedTargetKind,
    }

    fn cstr_component(seg: &str) -> Result<CString, SourceIoError> {
        CString::new(seg)
            .map_err(|_| SourceIoError::InvalidPath(seg.to_string(), "NUL byte".to_string()))
    }

    fn last_errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    fn set_errno(val: i32) -> Result<(), SourceIoError> {
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        {
            unsafe {
                *libc::__error() = val;
            }
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            unsafe {
                *libc::__errno_location() = val;
            }
            Ok(())
        }
        #[cfg(target_os = "android")]
        {
            unsafe {
                *libc::__errno() = val;
            }
            Ok(())
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "linux",
            target_os = "android"
        )))]
        {
            let _ = val;
            Err(SourceIoError::UnsupportedPlatform)
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const SEARCH_FALLBACK_FLAG: libc::c_int = libc::O_PATH;
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    const SEARCH_FALLBACK_FLAG: libc::c_int = libc::O_SEARCH;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd"
    )))]
    const SEARCH_FALLBACK_FLAG: libc::c_int = libc::O_RDONLY;

    pub(super) fn open_verified_root_dir(root: &Path) -> Result<(OwnedFd, PathBuf), SourceIoError> {
        let bytes = root.as_os_str().as_encoded_bytes();
        let cpath = CString::new(bytes).map_err(|_| SourceIoError::RootInaccessible)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        let raw_fd = unsafe { libc::open(cpath.as_ptr(), flags) };
        if raw_fd < 0 {
            return Err(SourceIoError::RootInaccessible);
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let opened_st = fstat_fd(fd.as_raw_fd()).map_err(|_| SourceIoError::RootInaccessible)?;
        let canonical = std::fs::canonicalize(root).map_err(|_| SourceIoError::RootInaccessible)?;
        let canon_bytes = canonical.as_os_str().as_encoded_bytes();
        let ccanon = CString::new(canon_bytes).map_err(|_| SourceIoError::RootInaccessible)?;
        let mut canon_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::stat(ccanon.as_ptr(), &mut canon_st) } != 0
            || canon_st.st_dev != opened_st.st_dev
            || canon_st.st_ino != opened_st.st_ino
        {
            return Err(SourceIoError::RootInaccessible);
        }
        Ok((fd, canonical))
    }

    fn open_subdir_nofollow(parent_fd: RawFd, seg: &str) -> Result<OwnedFd, i32> {
        let cseg = cstr_component(seg).map_err(|_| libc::EINVAL)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = unsafe { libc::openat(parent_fd, cseg.as_ptr(), flags) };
        if fd >= 0 {
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let err = last_errno();
        if err == libc::EACCES {
            let search_flags =
                SEARCH_FALLBACK_FLAG | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            let sfd = unsafe { libc::openat(parent_fd, cseg.as_ptr(), search_flags) };
            if sfd >= 0 {
                return Ok(unsafe { OwnedFd::from_raw_fd(sfd) });
            }
            return Err(last_errno());
        }
        Err(err)
    }

    fn dup_cloexec_fd(fd: RawFd) -> Result<OwnedFd, SourceIoError> {
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(SourceIoError::Io(format!(
                "F_DUPFD_CLOEXEC failed: errno {}",
                last_errno()
            )));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(dup) })
    }

    fn open_independent_dir_handle(dir_fd: RawFd) -> Result<OwnedFd, SourceIoError> {
        let dot = c".";
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = unsafe { libc::openat(dir_fd, dot.as_ptr(), flags) };
        if fd < 0 {
            return Err(SourceIoError::Io(format!(
                "openat '.' failed: errno {}",
                last_errno()
            )));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn fstat_fd(fd: RawFd) -> Result<libc::stat, i32> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } == 0 {
            Ok(st)
        } else {
            Err(last_errno())
        }
    }

    fn lstat_at(dir_fd: RawFd, seg: &str) -> Result<libc::stat, i32> {
        let cseg = cstr_component(seg).map_err(|_| libc::EINVAL)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, cseg.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0
        {
            Ok(st)
        } else {
            Err(last_errno())
        }
    }

    fn readlink_at(dir_fd: RawFd, seg: &str) -> Result<String, SourceIoError> {
        let cseg = cstr_component(seg)?;
        let mut buf = vec![0u8; 4096];
        let n = unsafe {
            libc::readlinkat(
                dir_fd,
                cseg.as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(SourceIoError::Io(std::io::Error::last_os_error().to_string()));
        }
        let n = n as usize;
        if n == buf.len() {
            return Err(SourceIoError::InvalidPath(
                seg.to_string(),
                "symlink target too long".to_string(),
            ));
        }
        buf.truncate(n);
        String::from_utf8(buf).map_err(|_| {
            SourceIoError::InvalidPath(seg.to_string(), "non-UTF-8 symlink target".to_string())
        })
    }

    fn has_trailing_dir_marker(raw: &str) -> bool {
        raw.ends_with('/') || raw.ends_with("/.") || raw == "."
    }

    enum PendingToken {
        Segment { name: String, from_symlink: bool },
        ExitSymlink(String),
    }

    /// Walks relative path tokens step-by-step against the real descriptor stack.
    ///
    /// When `open_regular_file == false`, regular files and non-regular entries are inspected
    /// via metadata ONLY and NEVER opened — callers apply exclusions and parser eligibility first,
    /// then invoke [`open_and_read_regular_at`] against the returned `parent_fd`.
    fn resolve_tokens(
        root_fd: &OwnedFd,
        logical_label: &str,
        initial_segments: Vec<String>,
        initial_require_dir: bool,
        follow_symlinks: bool,
        open_regular_file: bool,
    ) -> Result<ResolvedHandle, SourceIoError> {
        let mut resolved_stack: Vec<String> = Vec::new();
        let mut dir_stack: Vec<OwnedFd> = Vec::new();
        let mut pending: Vec<PendingToken> = initial_segments
            .into_iter()
            .rev()
            .map(|name| PendingToken::Segment {
                name,
                from_symlink: false,
            })
            .collect();
        let mut saw_symlink = false;
        let mut require_dir = initial_require_dir;
        let mut require_dir_from_symlink = false;
        let mut hops = 0usize;
        let mut active_symlinks: Vec<String> = Vec::new();

        while let Some(tok) = pending.pop() {
            let (seg, from_symlink) = match tok {
                PendingToken::ExitSymlink(link_key) => {
                    active_symlinks.retain(|k| k != &link_key);
                    continue;
                }
                PendingToken::Segment { name, from_symlink } => (name, from_symlink),
            };

            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if resolved_stack.pop().is_none() {
                    return Ok(ResolvedHandle {
                        parent_fd: None,
                        final_name: None,
                        fd: None,
                        resolved_path: None,
                        outcome: ResolutionOutcome::SymlinkOutsideRepo,
                        target_kind: ResolvedTargetKind::NonRegular,
                    });
                }
                dir_stack.pop();
                continue;
            }

            let cur_dir_fd = dir_stack.last().map_or(root_fd.as_raw_fd(), AsRawFd::as_raw_fd);
            let st = match lstat_at(cur_dir_fd, &seg) {
                Ok(s) => s,
                Err(libc::ENOENT) | Err(libc::ENOTDIR) => {
                    let outcome = if from_symlink {
                        ResolutionOutcome::SymlinkBroken
                    } else {
                        ResolutionOutcome::Missing
                    };
                    let missing_path = if outcome == ResolutionOutcome::Missing {
                        let mut full = resolved_stack.clone();
                        full.push(seg);
                        RepoPath::new(full.join("/")).ok()
                    } else {
                        None
                    };
                    return Ok(ResolvedHandle {
                        parent_fd: None,
                        final_name: None,
                        fd: None,
                        resolved_path: missing_path,
                        outcome,
                        target_kind: ResolvedTargetKind::NonRegular,
                    });
                }
                Err(err) => {
                    return Err(SourceIoError::Io(format!(
                        "fstatat failed on {logical_label}: errno {err}"
                    )));
                }
            };

            let file_type = st.st_mode & libc::S_IFMT;
            if file_type == libc::S_IFLNK {
                if !follow_symlinks {
                    return Err(SourceIoError::SymlinkRejected(logical_label.to_string()));
                }
                saw_symlink = true;
                hops += 1;
                let link_key = if resolved_stack.is_empty() {
                    seg.clone()
                } else {
                    format!("{}/{}", resolved_stack.join("/"), seg)
                };
                if hops > MAX_SYMLINK_HOPS || active_symlinks.iter().any(|k| k == &link_key) {
                    return Ok(ResolvedHandle {
                        parent_fd: None,
                        final_name: None,
                        fd: None,
                        resolved_path: None,
                        outcome: ResolutionOutcome::SymlinkCycle,
                        target_kind: ResolvedTargetKind::NonRegular,
                    });
                }
                let target = readlink_at(cur_dir_fd, &seg)?;
                if target.starts_with('/') {
                    return Ok(ResolvedHandle {
                        parent_fd: None,
                        final_name: None,
                        fd: None,
                        resolved_path: None,
                        outcome: ResolutionOutcome::SymlinkOutsideRepo,
                        target_kind: ResolvedTargetKind::NonRegular,
                    });
                }
                let has_more = pending
                    .iter()
                    .any(|t| matches!(t, PendingToken::Segment { .. }));
                if !has_more && has_trailing_dir_marker(&target) {
                    require_dir = true;
                    require_dir_from_symlink = true;
                }
                active_symlinks.push(link_key.clone());
                pending.push(PendingToken::ExitSymlink(link_key));
                for part in target.split('/').rev() {
                    if !part.is_empty() && part != "." {
                        pending.push(PendingToken::Segment {
                            name: part.to_string(),
                            from_symlink: true,
                        });
                    }
                }
                continue;
            }

            let has_more_segments = pending
                .iter()
                .any(|t| matches!(t, PendingToken::Segment { .. }));

            if !has_more_segments {
                resolved_stack.push(seg.clone());
                let canonical_rel = RepoPath::new_non_empty(resolved_stack.join("/")).map_err(|e| {
                    SourceIoError::InvalidPath(logical_label.to_string(), e.to_string())
                })?;

                if file_type == libc::S_IFDIR {
                    let fd = open_subdir_nofollow(cur_dir_fd, &seg)
                        .map_err(|e| SourceIoError::Io(format!("openat dir errno {e}")))?;
                    let outcome = if saw_symlink {
                        ResolutionOutcome::SymlinkInRepo
                    } else {
                        ResolutionOutcome::Directory
                    };
                    return Ok(ResolvedHandle {
                        parent_fd: None,
                        final_name: Some(seg),
                        fd: Some(fd),
                        resolved_path: Some(canonical_rel),
                        outcome,
                        target_kind: ResolvedTargetKind::Directory,
                    });
                } else if file_type == libc::S_IFREG {
                    if require_dir {
                        // Attribute blame to SymlinkBroken ONLY if the directory marker came from symlink expansion.
                        let outcome = if require_dir_from_symlink {
                            ResolutionOutcome::SymlinkBroken
                        } else {
                            ResolutionOutcome::Missing
                        };
                        return Ok(ResolvedHandle {
                            parent_fd: None,
                            final_name: None,
                            fd: None,
                            resolved_path: None,
                            outcome,
                            target_kind: ResolvedTargetKind::File,
                        });
                    }
                    let outcome = if saw_symlink {
                        ResolutionOutcome::SymlinkInRepo
                    } else {
                        ResolutionOutcome::RegularFile
                    };
                    if open_regular_file {
                        let fd = open_regular_nofollow_at(cur_dir_fd, &seg, logical_label)?;
                        return Ok(ResolvedHandle {
                            parent_fd: None,
                            final_name: Some(seg),
                            fd: Some(fd),
                            resolved_path: Some(canonical_rel),
                            outcome,
                            target_kind: ResolvedTargetKind::File,
                        });
                    }
                    // Preserve search-only (O_PATH / O_SEARCH) parent descriptor without reopening with O_RDONLY.
                    let parent_fd = match dir_stack.pop() {
                        Some(fd) => fd,
                        None => dup_cloexec_fd(root_fd.as_raw_fd())?,
                    };
                    return Ok(ResolvedHandle {
                        parent_fd: Some(parent_fd),
                        final_name: Some(seg),
                        fd: None,
                        resolved_path: Some(canonical_rel),
                        outcome,
                        target_kind: ResolvedTargetKind::File,
                    });
                } else if open_regular_file {
                    return Err(SourceIoError::NonRegularFile(logical_label.to_string()));
                } else {
                    let outcome = if saw_symlink {
                        ResolutionOutcome::SymlinkInRepo
                    } else {
                        ResolutionOutcome::RegularFile
                    };
                    return Ok(ResolvedHandle {
                        parent_fd: None,
                        final_name: None,
                        fd: None,
                        resolved_path: Some(canonical_rel),
                        outcome,
                        target_kind: ResolvedTargetKind::NonRegular,
                    });
                }
            }

            if file_type != libc::S_IFDIR {
                let outcome = if from_symlink {
                    ResolutionOutcome::SymlinkBroken
                } else {
                    ResolutionOutcome::Missing
                };
                return Ok(ResolvedHandle {
                    parent_fd: None,
                    final_name: None,
                    fd: None,
                    resolved_path: None,
                    outcome,
                    target_kind: ResolvedTargetKind::NonRegular,
                });
            }
            let next_fd = open_subdir_nofollow(cur_dir_fd, &seg).map_err(|e| {
                if e == libc::ELOOP {
                    SourceIoError::SymlinkRejected(logical_label.to_string())
                } else {
                    SourceIoError::Io(format!("openat subdir errno {e}"))
                }
            })?;
            resolved_stack.push(seg);
            dir_stack.push(next_fd);
        }

        let final_rel = RepoPath::new(resolved_stack.join("/"))
            .map_err(|e| SourceIoError::InvalidPath(logical_label.to_string(), e.to_string()))?;
        let final_fd_raw = dir_stack.last().map_or(root_fd.as_raw_fd(), AsRawFd::as_raw_fd);
        let fd = open_independent_dir_handle(final_fd_raw)?;
        Ok(ResolvedHandle {
            parent_fd: None,
            final_name: None,
            fd: Some(fd),
            resolved_path: Some(final_rel),
            outcome: if saw_symlink {
                ResolutionOutcome::SymlinkInRepo
            } else {
                ResolutionOutcome::Directory
            },
            target_kind: ResolvedTargetKind::Directory,
        })
    }

    fn open_regular_nofollow_at(
        parent_fd: RawFd,
        seg: &str,
        logical_label: &str,
    ) -> Result<OwnedFd, SourceIoError> {
        let cseg = cstr_component(seg)?;
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        let fd = unsafe { libc::openat(parent_fd, cseg.as_ptr(), flags) };
        if fd < 0 {
            let err = last_errno();
            if err == libc::ELOOP {
                return Err(SourceIoError::SymlinkRejected(logical_label.to_string()));
            }
            return Err(SourceIoError::Io(format!(
                "openat file failed on {logical_label}: errno {err}"
            )));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let fst = fstat_fd(owned.as_raw_fd()).map_err(|e| SourceIoError::Io(format!("fstat errno {e}")))?;
        if (fst.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(SourceIoError::NonRegularFile(logical_label.to_string()));
        }
        Ok(owned)
    }

    pub(super) fn open_and_read_regular_at(
        parent_fd: &OwnedFd,
        seg: &str,
        logical_label: &str,
    ) -> Result<Vec<u8>, SourceIoError> {
        let fd = open_regular_nofollow_at(parent_fd.as_raw_fd(), seg, logical_label)?;
        read_fd_bounded(fd, logical_label)
    }

    fn read_fd_bounded(fd: OwnedFd, label: &str) -> Result<Vec<u8>, SourceIoError> {
        let st = fstat_fd(fd.as_raw_fd()).map_err(|e| SourceIoError::Io(format!("fstat errno {e}")))?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(SourceIoError::NonRegularFile(label.to_string()));
        }
        let reported_size = u64::try_from(st.st_size.max(0)).unwrap_or(u64::MAX);
        if reported_size > MAX_SOURCE_FILE_BYTES {
            return Err(SourceIoError::FileTooLarge(label.to_string()));
        }
        let cap = usize::try_from(reported_size)
            .unwrap_or(INITIAL_READ_CAP_BYTES)
            .min(INITIAL_READ_CAP_BYTES);
        let mut file = std::fs::File::from(fd);
        let mut buf = Vec::with_capacity(cap);
        file.by_ref()
            .take(MAX_SOURCE_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| SourceIoError::Io(e.to_string()))?;
        if buf.len() as u64 > MAX_SOURCE_FILE_BYTES {
            return Err(SourceIoError::FileTooLarge(label.to_string()));
        }
        Ok(buf)
    }

    pub(super) fn resolve_declared_handle(
        root_fd: &OwnedFd,
        base_dir: &RepoPath,
        literal: &str,
        follow_symlinks: bool,
    ) -> Result<ResolvedHandle, SourceIoError> {
        let require_dir = has_trailing_dir_marker(literal);
        let mut segs: Vec<String> = base_dir.segments().map(str::to_string).collect();
        for part in literal.split('/') {
            if !part.is_empty() && part != "." {
                segs.push(part.to_string());
            }
        }
        resolve_tokens(
            root_fd,
            base_dir.as_str(),
            segs,
            require_dir,
            follow_symlinks,
            false,
        )
    }

    pub(super) fn read_regular_file_with_entry(
        root_fd: &OwnedFd,
        rel: &RepoPath,
        follow_symlinks: bool,
    ) -> Result<(Vec<u8>, [u8; 32], PathResolutionEntry), SourceIoError> {
        let segs: Vec<String> = rel.segments().map(str::to_string).collect();
        let h = resolve_tokens(root_fd, rel.as_str(), segs, false, follow_symlinks, true)?;
        match h.outcome {
            ResolutionOutcome::Missing | ResolutionOutcome::SymlinkBroken => {
                return Err(SourceIoError::Missing(rel.as_str().to_string()));
            }
            ResolutionOutcome::SymlinkOutsideRepo => {
                return Err(SourceIoError::PathOutsideRepo(rel.as_str().to_string()));
            }
            ResolutionOutcome::SymlinkCycle => {
                return Err(SourceIoError::SymlinkCycle(rel.as_str().to_string()));
            }
            ResolutionOutcome::Directory => {
                return Err(SourceIoError::NonRegularFile(rel.as_str().to_string()));
            }
            ResolutionOutcome::RegularFile | ResolutionOutcome::SymlinkInRepo => {}
        }
        let fd = h
            .fd
            .ok_or_else(|| SourceIoError::Missing(rel.as_str().to_string()))?;
        if h.target_kind != ResolvedTargetKind::File {
            return Err(SourceIoError::NonRegularFile(rel.as_str().to_string()));
        }
        let bytes = read_fd_bounded(fd, rel.as_str())?;
        let sha = sha256_bytes(&bytes);
        Ok((
            bytes,
            sha,
            PathResolutionEntry {
                logical_path: rel.clone(),
                resolved_path: h.resolved_path,
                outcome: h.outcome,
            },
        ))
    }

    pub(super) fn open_dir_for_walk(
        root_fd: &OwnedFd,
        rel_dir: &RepoPath,
        follow_symlinks: bool,
    ) -> Result<(OwnedFd, (u64, u64)), SourceIoError> {
        let segs: Vec<String> = rel_dir.segments().map(str::to_string).collect();
        let h = resolve_tokens(root_fd, rel_dir.as_str(), segs, true, follow_symlinks, false)?;
        let fd = h
            .fd
            .ok_or_else(|| SourceIoError::Missing(rel_dir.as_str().to_string()))?;
        if h.target_kind != ResolvedTargetKind::Directory {
            return Err(SourceIoError::NonRegularFile(rel_dir.as_str().to_string()));
        }
        let st = fstat_fd(fd.as_raw_fd()).map_err(|e| SourceIoError::Io(format!("fstat errno {e}")))?;
        #[allow(clippy::unnecessary_cast)]
        let dev_ino = (st.st_dev as u64, st.st_ino as u64);
        Ok((fd, dev_ino))
    }

    fn eligible_parser_kind(rel: &RepoPath, room_json_only: bool) -> Option<ParserKind> {
        if room_json_only {
            rel.file_name()
                .filter(|n| n.ends_with(".json"))
                .map(|_| ParserKind::Json)
        } else {
            classify_initial_parser_kind(rel)
        }
    }

    /// Inspects a directory child using metadata ONLY for symlink targets — exclusions and parser
    /// eligibility are strictly evaluated BEFORE opening or reading any regular file bytes.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn inspect_dir_child(
        root_fd: &OwnedFd,
        dir_fd: &OwnedFd,
        child_logical: &RepoPath,
        child_resolved: &RepoPath,
        child_alias_paths: &[RepoPath],
        dir_via_symlink: bool,
        name: &str,
        excludes: &ExcludeMatcher,
        allow_default_build_dir: bool,
        room_json_only: bool,
        follow_symlinks: bool,
    ) -> Result<ChildStep, SourceIoError> {
        let st = match lstat_at(dir_fd.as_raw_fd(), name) {
            Ok(s) => s,
            Err(libc::ENOENT) => return Ok(ChildStep::Skip),
            Err(e) => {
                return Err(SourceIoError::Io(format!(
                    "fstatat failed on {}: errno {e}",
                    child_logical.as_str()
                )));
            }
        };
        match st.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                if excludes.is_dir_excluded_any(
                    child_logical,
                    Some(child_resolved),
                    allow_default_build_dir,
                ) || child_alias_paths.iter().any(|ap| {
                    excludes.is_dir_excluded_any(ap, Some(child_resolved), allow_default_build_dir)
                }) {
                    return Ok(ChildStep::Skip);
                }
                Ok(ChildStep::RegularDir {
                    logical: child_logical.clone(),
                    resolved: child_resolved.clone(),
                })
            }
            libc::S_IFREG => {
                if excludes.is_file_excluded_any(
                    child_logical,
                    Some(child_resolved),
                    allow_default_build_dir,
                ) || child_alias_paths.iter().any(|ap| {
                    excludes.is_file_excluded_any(ap, Some(child_resolved), allow_default_build_dir)
                }) {
                    return Ok(ChildStep::Skip);
                }
                let Some(parser_kind) = eligible_parser_kind(child_logical, room_json_only) else {
                    return Ok(ChildStep::Skip);
                };
                let bytes = match open_and_read_regular_at(dir_fd, name, child_logical.as_str()) {
                    Ok(b) => b,
                    Err(SourceIoError::NonRegularFile(_))
                    | Err(SourceIoError::SymlinkRejected(_)) => return Ok(ChildStep::Skip),
                    Err(e) => return Err(e),
                };
                let sha = sha256_bytes(&bytes);
                let outcome = if dir_via_symlink {
                    ResolutionOutcome::SymlinkInRepo
                } else {
                    ResolutionOutcome::RegularFile
                };
                Ok(ChildStep::File {
                    parser_kind,
                    bytes,
                    sha,
                    entry: PathResolutionEntry {
                        logical_path: child_logical.clone(),
                        resolved_path: Some(child_resolved.clone()),
                        outcome,
                    },
                })
            }
            libc::S_IFLNK => {
                if !follow_symlinks {
                    return Ok(ChildStep::Skip);
                }
                let segs: Vec<String> = child_resolved.segments().map(str::to_string).collect();
                // Metadata-only resolution (`open_regular_file = false`): NEVER opens excluded/irrelevant targets!
                let h = resolve_tokens(root_fd, child_logical.as_str(), segs, false, true, false)?;
                match h.outcome {
                    ResolutionOutcome::SymlinkOutsideRepo
                    | ResolutionOutcome::SymlinkBroken
                    | ResolutionOutcome::SymlinkCycle
                    | ResolutionOutcome::Missing => {
                        // Respect explicit exclusions before recording broken/escaping symlink issues.
                        if excludes.is_file_excluded_any(
                            child_logical,
                            h.resolved_path.as_ref(),
                            allow_default_build_dir,
                        ) || child_alias_paths.iter().any(|ap| {
                            excludes.is_file_excluded_any(
                                ap,
                                h.resolved_path.as_ref(),
                                allow_default_build_dir,
                            )
                        }) {
                            return Ok(ChildStep::Skip);
                        }
                        Ok(ChildStep::RecordedLinkIssue(PathResolutionEntry {
                            logical_path: child_logical.clone(),
                            resolved_path: h.resolved_path,
                            outcome: h.outcome,
                        }))
                    }
                    ResolutionOutcome::Directory
                    | ResolutionOutcome::RegularFile
                    | ResolutionOutcome::SymlinkInRepo => {
                        let Some(target) = h.resolved_path else {
                            return Ok(ChildStep::Skip);
                        };
                        match h.target_kind {
                            ResolvedTargetKind::Directory => {
                                if excludes.is_dir_excluded_any(
                                    child_logical,
                                    Some(&target),
                                    allow_default_build_dir,
                                ) || child_alias_paths.iter().any(|ap| {
                                    excludes.is_dir_excluded_any(
                                        ap,
                                        Some(&target),
                                        allow_default_build_dir,
                                    )
                                }) {
                                    return Ok(ChildStep::Skip);
                                }
                                Ok(ChildStep::SymlinkDir {
                                    entry: PathResolutionEntry {
                                        logical_path: child_logical.clone(),
                                        resolved_path: Some(target.clone()),
                                        outcome: ResolutionOutcome::SymlinkInRepo,
                                    },
                                    resolved: target,
                                })
                            }
                            ResolvedTargetKind::File => {
                                if excludes.is_file_excluded_any(
                                    child_logical,
                                    Some(&target),
                                    allow_default_build_dir,
                                ) || child_alias_paths.iter().any(|ap| {
                                    excludes.is_file_excluded_any(
                                        ap,
                                        Some(&target),
                                        allow_default_build_dir,
                                    )
                                }) {
                                    return Ok(ChildStep::Skip);
                                }
                                let Some(parser_kind) =
                                    eligible_parser_kind(child_logical, room_json_only)
                                else {
                                    return Ok(ChildStep::Skip);
                                };
                                let (Some(parent_fd), Some(final_name)) =
                                    (h.parent_fd, h.final_name)
                                else {
                                    return Ok(ChildStep::Skip);
                                };
                                let bytes = open_and_read_regular_at(
                                    &parent_fd,
                                    &final_name,
                                    child_logical.as_str(),
                                )?;
                                let sha = sha256_bytes(&bytes);
                                Ok(ChildStep::File {
                                    parser_kind,
                                    bytes,
                                    sha,
                                    entry: PathResolutionEntry {
                                        logical_path: child_logical.clone(),
                                        resolved_path: Some(target),
                                        outcome: ResolutionOutcome::SymlinkInRepo,
                                    },
                                })
                            }
                            ResolvedTargetKind::NonRegular => Ok(ChildStep::Skip),
                        }
                    }
                }
            }
            _ => Ok(ChildStep::Skip),
        }
    }

    pub(super) fn list_dir_entries(dir_fd: &OwnedFd) -> Result<Vec<String>, SourceIoError> {
        let indep = open_independent_dir_handle(dir_fd.as_raw_fd())?;
        let raw = indep.into_raw_fd();
        let dir_ptr = unsafe { libc::fdopendir(raw) };
        if dir_ptr.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(raw) };
            return Err(SourceIoError::Io(err.to_string()));
        }

        struct DirGuard(*mut libc::DIR);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                unsafe { libc::closedir(self.0) };
            }
        }
        let guard = DirGuard(dir_ptr);
        let mut names = Vec::new();
        loop {
            set_errno(0)?;
            let entry = unsafe { libc::readdir(guard.0) };
            if entry.is_null() {
                let err = last_errno();
                if err != 0 {
                    return Err(SourceIoError::Io(format!("readdir failed: errno {err}")));
                }
                break;
            }
            let name_ptr = unsafe { std::ptr::addr_of!((*entry).d_name).cast::<libc::c_char>() };
            let cname = unsafe { CStr::from_ptr(name_ptr) };
            let name = cname.to_str().map_err(|_| {
                SourceIoError::InvalidPath(
                    cname.to_string_lossy().into_owned(),
                    "non-UTF-8 directory entry name".to_string(),
                )
            })?;
            names.push(name.to_string());
        }
        names.sort();
        Ok(names)
    }

    /// Resolves a repo-relative regular file using metadata ONLY (never opens or reads bytes).
    pub(super) fn stat_regular_file(
        root_fd: &OwnedFd,
        rel: &RepoPath,
        follow_symlinks: bool,
    ) -> Result<u64, SourceIoError> {
        let segs: Vec<String> = rel.segments().map(str::to_string).collect();
        let h = resolve_tokens(root_fd, rel.as_str(), segs, false, follow_symlinks, false)?;
        match h.outcome {
            ResolutionOutcome::Missing | ResolutionOutcome::SymlinkBroken => {
                return Err(SourceIoError::Missing(rel.as_str().to_string()));
            }
            ResolutionOutcome::SymlinkOutsideRepo => {
                return Err(SourceIoError::PathOutsideRepo(rel.as_str().to_string()));
            }
            ResolutionOutcome::SymlinkCycle => {
                return Err(SourceIoError::SymlinkCycle(rel.as_str().to_string()));
            }
            ResolutionOutcome::Directory => {
                return Err(SourceIoError::NonRegularFile(rel.as_str().to_string()));
            }
            ResolutionOutcome::RegularFile | ResolutionOutcome::SymlinkInRepo => {}
        }
        if h.target_kind != ResolvedTargetKind::File {
            return Err(SourceIoError::NonRegularFile(rel.as_str().to_string()));
        }
        let (Some(parent_fd), Some(final_name)) = (h.parent_fd, h.final_name) else {
            return Err(SourceIoError::Missing(rel.as_str().to_string()));
        };
        let st = lstat_at(parent_fd.as_raw_fd(), &final_name).map_err(|e| {
            if e == libc::ENOENT {
                SourceIoError::Missing(rel.as_str().to_string())
            } else {
                SourceIoError::Io(format!("fstatat failed on {}: errno {e}", rel.as_str()))
            }
        })?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(SourceIoError::NonRegularFile(rel.as_str().to_string()));
        }
        let len = u64::try_from(st.st_size.max(0)).unwrap_or(u64::MAX);
        if len > MAX_SOURCE_FILE_BYTES {
            return Err(SourceIoError::FileTooLarge(rel.as_str().to_string()));
        }
        Ok(len)
    }

    /// Reads an optional single-segment file at repo root strictly bounded & symlink-safe.
    /// Returns `Ok(None)` ONLY when the entry itself does not exist (`ENOENT`); broken symlinks,
    /// escaping symlinks, non-regular files, and oversized files all return `Err`.
    pub(super) fn read_optional_root_file_safe(
        root_fd: &OwnedFd,
        rel_name: &str,
        max_bytes: u64,
    ) -> super::OptionalFileBytes {
        let st = match lstat_at(root_fd.as_raw_fd(), rel_name) {
            Ok(s) => s,
            Err(libc::ENOENT) => return Ok(None),
            Err(e) => {
                return Err(SourceIoError::Io(format!(
                    "fstatat failed on {rel_name}: errno {e}"
                )));
            }
        };
        match st.st_mode & libc::S_IFMT {
            libc::S_IFREG => {
                let len = u64::try_from(st.st_size.max(0)).unwrap_or(u64::MAX);
                if len > max_bytes {
                    return Err(SourceIoError::FileTooLarge(rel_name.to_string()));
                }
                let fd = open_regular_nofollow_at(root_fd.as_raw_fd(), rel_name, rel_name)?;
                let bytes = read_fd_bounded_limit(fd, rel_name, max_bytes)?;
                let sha = sha256_bytes(&bytes);
                Ok(Some((bytes, sha)))
            }
            libc::S_IFLNK => {
                let rel = RepoPath::new_non_empty(rel_name)
                    .map_err(|e| SourceIoError::InvalidPath(rel_name.to_string(), e.to_string()))?;
                let segs = vec![rel_name.to_string()];
                let h = resolve_tokens(root_fd, rel.as_str(), segs, false, true, true)?;
                match h.outcome {
                    ResolutionOutcome::Missing | ResolutionOutcome::SymlinkBroken => {
                        Err(SourceIoError::Missing(rel_name.to_string()))
                    }
                    ResolutionOutcome::SymlinkOutsideRepo => {
                        Err(SourceIoError::PathOutsideRepo(rel_name.to_string()))
                    }
                    ResolutionOutcome::SymlinkCycle => {
                        Err(SourceIoError::SymlinkCycle(rel_name.to_string()))
                    }
                    ResolutionOutcome::Directory => {
                        Err(SourceIoError::NonRegularFile(rel_name.to_string()))
                    }
                    ResolutionOutcome::RegularFile | ResolutionOutcome::SymlinkInRepo => {
                        let fd = h
                            .fd
                            .ok_or_else(|| SourceIoError::Missing(rel_name.to_string()))?;
                        if h.target_kind != ResolvedTargetKind::File {
                            return Err(SourceIoError::NonRegularFile(rel_name.to_string()));
                        }
                        let bytes = read_fd_bounded_limit(fd, rel_name, max_bytes)?;
                        let sha = sha256_bytes(&bytes);
                        Ok(Some((bytes, sha)))
                    }
                }
            }
            _ => Err(SourceIoError::NonRegularFile(rel_name.to_string())),
        }
    }

    fn read_fd_bounded_limit(
        fd: OwnedFd,
        label: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, SourceIoError> {
        let st = fstat_fd(fd.as_raw_fd()).map_err(|e| SourceIoError::Io(format!("fstat errno {e}")))?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(SourceIoError::NonRegularFile(label.to_string()));
        }
        let reported_size = u64::try_from(st.st_size.max(0)).unwrap_or(u64::MAX);
        if reported_size > max_bytes {
            return Err(SourceIoError::FileTooLarge(label.to_string()));
        }
        let cap = usize::try_from(reported_size)
            .unwrap_or(INITIAL_READ_CAP_BYTES)
            .min(INITIAL_READ_CAP_BYTES);
        let mut file = std::fs::File::from(fd);
        let mut buf = Vec::with_capacity(cap);
        file.by_ref()
            .take(max_bytes + 1)
            .read_to_end(&mut buf)
            .map_err(|e| SourceIoError::Io(e.to_string()))?;
        if buf.len() as u64 > max_bytes {
            return Err(SourceIoError::FileTooLarge(label.to_string()));
        }
        Ok(buf)
    }

    /// Metadata-only child inspection for `doctor` candidate counting (zero file reads or hashes).
    #[allow(clippy::type_complexity)]
    pub(super) fn inspect_dir_child_metadata(
        root_fd: &OwnedFd,
        dir_fd: &OwnedFd,
        child_logical: &RepoPath,
        child_resolved: &RepoPath,
        name: &str,
        excludes: &ExcludeMatcher,
        follow_symlinks: bool,
    ) -> Result<Option<(Option<ParserKind>, Option<(RepoPath, bool)>)>, SourceIoError> {
        let st = match lstat_at(dir_fd.as_raw_fd(), name) {
            Ok(s) => s,
            Err(libc::ENOENT) => return Ok(None),
            Err(e) => {
                return Err(SourceIoError::Io(format!(
                    "fstatat failed on {}: errno {e}",
                    child_logical.as_str()
                )));
            }
        };
        match st.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                if excludes.is_dir_excluded_any(child_logical, Some(child_resolved), false) {
                    return Ok(None);
                }
                Ok(Some((None, Some((child_resolved.clone(), false)))))
            }
            libc::S_IFREG => {
                if excludes.is_file_excluded_any(child_logical, Some(child_resolved), false) {
                    return Ok(None);
                }
                Ok(classify_initial_parser_kind(child_logical).map(|pk| (Some(pk), None)))
            }
            libc::S_IFLNK if follow_symlinks => {
                let segs: Vec<String> = child_resolved.segments().map(str::to_string).collect();
                let h = resolve_tokens(root_fd, child_logical.as_str(), segs, false, true, false)?;
                let Some(target) = h.resolved_path else {
                    return Ok(None);
                };
                match h.target_kind {
                    ResolvedTargetKind::Directory => {
                        if excludes.is_dir_excluded_any(child_logical, Some(&target), false) {
                            return Ok(None);
                        }
                        Ok(Some((None, Some((target, true)))))
                    }
                    ResolvedTargetKind::File => {
                        if excludes.is_file_excluded_any(child_logical, Some(&target), false) {
                            return Ok(None);
                        }
                        Ok(classify_initial_parser_kind(child_logical).map(|pk| (Some(pk), None)))
                    }
                    ResolvedTargetKind::NonRegular => Ok(None),
                }
            }
            _ => Ok(None),
        }
    }
}

pub type OptionalFileBytes = Result<Option<(Vec<u8>, [u8; 32])>, SourceIoError>;

/// Reads an optional single-segment file directly inside `repo_root` safely with a byte cap.
///
/// Returns `Ok(None)` ONLY when the entry genuinely does not exist. Broken/escaping/cyclic
/// symlinks, non-regular files (FIFO/socket/device/dir), and files exceeding `max_bytes` fail.
pub fn read_optional_repo_file_safe(
    repo_root: &Path,
    rel_name: &str,
    max_bytes: u64,
) -> OptionalFileBytes {
    if rel_name.is_empty() || rel_name.contains('/') || rel_name.contains('\\') || rel_name == ".." || rel_name == "." {
        return Err(SourceIoError::InvalidPath(
            rel_name.to_string(),
            "expected a single-segment root file name".to_string(),
        ));
    }
    #[cfg(not(unix))]
    {
        let _ = (repo_root, rel_name, max_bytes);
        Err(SourceIoError::UnsupportedPlatform)
    }
    #[cfg(unix)]
    {
        let (root_fd, _canonical) = unix_impl::open_verified_root_dir(repo_root)?;
        unix_impl::read_optional_root_file_safe(&root_fd, rel_name, max_bytes)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::ffi::CString;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use analysis::source::{
        DeclaredPathKind, DeclaredPathRef, DeclaredResolutionOutcome, RepoPath, ResolutionOutcome,
        ResolvedTargetKind,
    };

    use super::{IndexDiscoveryOptions, ProjectionInputs, SafeFsReader, SourceIoError};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "agm-source-test-{label}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn global_physical_precedence_beats_earlier_alias_even_when_alias_excluded() {
        let root = TempDir::new("b13-precedence");
        std::fs::create_dir_all(root.0.join("a")).unwrap();
        std::fs::create_dir_all(root.0.join("z")).unwrap();
        std::fs::write(root.0.join("z/Real.kt"), "class Real").unwrap();
        symlink("../z", root.0.join("a/linked")).unwrap();

        let mut opts = IndexDiscoveryOptions::default();
        opts.excludes.push("a/linked/Real.kt".to_string());
        let reader = SafeFsReader::open_index(&root.0, opts).unwrap();
        let initial = reader.discover_initial().unwrap();
        assert!(
            initial.files.iter().any(|f| f.path.as_str() == "z/Real.kt"),
            "physical path z/Real.kt must be discovered even when earlier alias is excluded"
        );
    }

    #[test]
    fn symlink_metadata_checked_before_open_for_unreadable_excluded_and_fifo() {
        let root = TempDir::new("b14-no-premature-open");
        std::fs::create_dir_all(root.0.join("build/generated")).unwrap();
        let secret = root.0.join("build/generated/Secret.kt");
        std::fs::write(&secret, "class Secret").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
        symlink("build/generated/Secret.kt", root.0.join("alias.kt")).unwrap();

        let fifo_path = root.0.join("trap.fifo");
        let cfifo = CString::new(fifo_path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cfifo.as_ptr(), 0o600) }, 0);
        symlink("trap.fifo", root.0.join("unrelated.txt")).unwrap();

        let reader = SafeFsReader::open_index(&root.0, IndexDiscoveryOptions::default()).unwrap();
        let initial = reader.discover_initial().unwrap();
        assert!(initial.files.is_empty());

        // Restore mode so TempDir cleanup always succeeds.
        let _ = std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600));
    }

    #[test]
    fn declared_resolution_preserves_target_kind_and_detects_dir_to_file_swap() {
        let root = TempDir::new("b15-target-kind");
        std::fs::create_dir_all(root.0.join("build/target")).unwrap();
        std::fs::write(root.0.join("settings.gradle.kts"), "includeBuild(\"selected\")").unwrap();
        symlink("build/target", root.0.join("selected")).unwrap();

        let reader = SafeFsReader::open_index(&root.0, IndexDiscoveryOptions::default()).unwrap();
        let initial = reader.discover_initial().unwrap();
        let refs = vec![DeclaredPathRef::from_raw_literal(
            RepoPath::new_non_empty("settings.gradle.kts").unwrap(),
            "selected",
            DeclaredPathKind::BuildInclusion,
        )];
        let fin = reader.finalize_inventory(&initial, &refs).unwrap();
        assert!(fin.inventory.declared_resolutions.iter().any(|d| {
            d.target_kind == Some(ResolvedTargetKind::Directory)
                && d.outcome
                    == DeclaredResolutionOutcome::Resolved(ResolutionOutcome::SymlinkInRepo)
        }));

        // Swap `build/target` from empty directory to regular extensionless file!
        std::fs::remove_dir(root.0.join("build/target")).unwrap();
        std::fs::write(root.0.join("build/target"), "not a dir").unwrap();
        assert!(matches!(
            reader.verify_unchanged(&fin.inventory, &refs),
            Err(SourceIoError::ConcurrentMutation(_))
        ));

        let fin2 = reader.finalize_inventory(&initial, &refs).unwrap();
        assert!(fin2.inventory.declared_resolutions.iter().any(|d| {
            d.outcome == DeclaredResolutionOutcome::WrongTargetKind(ResolvedTargetKind::File)
        }));
    }

    #[test]
    fn valid_alias_plus_file_trailing_slash_reports_missing_and_excluded_room_ancestor_skipped() {
        let root = TempDir::new("p1-trailing-and-room-excl");
        std::fs::create_dir_all(root.0.join("actual")).unwrap();
        std::fs::write(root.0.join("actual/file.kt"), "class F").unwrap();
        symlink("actual", root.0.join("alias")).unwrap();

        std::fs::create_dir_all(root.0.join("excluded/app/schemas")).unwrap();
        std::fs::write(root.0.join("excluded/app/schemas/1.json"), "{}").unwrap();

        let mut opts = IndexDiscoveryOptions::default();
        opts.excludes.push("excluded/".to_string());
        let reader = SafeFsReader::open_index(&root.0, opts).unwrap();
        let initial = reader.discover_initial().unwrap();

        let refs = vec![
            DeclaredPathRef::from_raw_literal(
                RepoPath::new_non_empty("settings.gradle.kts").unwrap(),
                "alias/file.kt/",
                DeclaredPathKind::BuildInclusion,
            ),
            DeclaredPathRef::from_raw_literal(
                RepoPath::new_non_empty("excluded/app/build.gradle.kts").unwrap(),
                "schemas",
                DeclaredPathKind::RoomSchemaDir,
            ),
        ];
        let fin = reader.finalize_inventory(&initial, &refs).unwrap();
        assert!(fin.inventory.declared_resolutions.iter().any(|d| {
            d.outcome == DeclaredResolutionOutcome::Resolved(ResolutionOutcome::Missing)
        }));
        assert!(
            fin.inventory.room_schema_roots.is_empty(),
            "RoomSchemaDir under explicit excluded ancestor must NOT be registered"
        );
    }

    #[test]
    fn symlink_base_parent_ref_finite_repeat_nested_dot_and_room_dedup() {
        let root = TempDir::new("symlink-base-and-room-dedup");
        std::fs::create_dir_all(root.0.join("nested/components")).unwrap();
        std::fs::create_dir_all(root.0.join("nested/plugin")).unwrap();
        std::fs::create_dir_all(root.0.join("plugin")).unwrap();
        std::fs::create_dir_all(root.0.join("app/build/schemas/com.example.Db")).unwrap();
        std::fs::write(
            root.0.join("nested/components/settings.gradle.kts"),
            "includeBuild(\"../plugin\")",
        )
        .unwrap();
        std::fs::write(
            root.0.join("app/build/schemas/com.example.Db/1.json"),
            r#"{"formatVersion":1}"#,
        )
        .unwrap();
        symlink("nested/components", root.0.join("alias")).unwrap();
        symlink(".", root.0.join("nested/components/cur")).unwrap();

        let reader = SafeFsReader::open_index(&root.0, IndexDiscoveryOptions::default()).unwrap();
        let initial = reader.discover_initial().unwrap();

        let refs = vec![
            DeclaredPathRef::from_raw_literal(
                RepoPath::new_non_empty("alias/settings.gradle.kts").unwrap(),
                "../plugin",
                DeclaredPathKind::BuildInclusion,
            ),
            DeclaredPathRef::from_raw_literal(
                RepoPath::new_non_empty("app/build.gradle.kts").unwrap(),
                "build/schemas",
                DeclaredPathKind::RoomSchemaDir,
            ),
            DeclaredPathRef::from_raw_literal(
                RepoPath::new_non_empty("app/build.gradle.kts").unwrap(),
                "build/schemas/",
                DeclaredPathKind::RoomSchemaDir,
            ),
            DeclaredPathRef::from_raw_literal(
                RepoPath::new_non_empty("nested/components/settings.gradle.kts").unwrap(),
                "cur",
                DeclaredPathKind::BuildInclusion,
            ),
            DeclaredPathRef::from_raw_literal(
                RepoPath::new_non_empty("alias/settings.gradle.kts").unwrap(),
                "does_not_exist.kt",
                DeclaredPathKind::CatalogFile,
            ),
        ];
        let fin = reader.finalize_inventory(&initial, &refs).unwrap();
        assert!(fin.inventory.declared_resolutions.iter().any(|d| {
            d.resolved_path.as_ref().map(RepoPath::as_str) == Some("nested/plugin")
                && d.target_kind == Some(ResolvedTargetKind::Directory)
        }));
        assert!(fin.inventory.declared_resolutions.iter().any(|d| {
            d.base.as_str() == "nested/components/settings.gradle.kts"
                && d.resolved_path.as_ref().map(RepoPath::as_str) == Some("nested/components")
                && d.outcome == DeclaredResolutionOutcome::Resolved(ResolutionOutcome::SymlinkInRepo)
                && d.target_kind == Some(ResolvedTargetKind::Directory)
        }));
        assert!(fin.inventory.declared_resolutions.iter().any(|d| {
            d.base.as_str() == "alias/settings.gradle.kts"
                && d.kind == DeclaredPathKind::CatalogFile
                && d.outcome == DeclaredResolutionOutcome::Resolved(ResolutionOutcome::Missing)
        }));
        assert_eq!(fin.inventory.room_schema_roots.len(), 1);
        assert!(
            fin.newly_discovered
                .iter()
                .any(|f| f.path.as_str() == "app/build/schemas/com.example.Db/1.json")
        );
        reader.verify_unchanged(&fin.inventory, &refs).unwrap();

        assert!(
            reader
                .read_checked(
                    &RepoPath::new_non_empty("nested/components/cur/cur/settings.gradle.kts")
                        .unwrap()
                )
                .is_ok()
        );
    }

    #[test]
    fn b17_room_finalization_never_overwrites_initial_hash_or_resolution() {
        let root = TempDir::new("b17-no-overwrite");
        let schema_dir = root.0.join("app/schemas/com.example.Db");
        std::fs::create_dir_all(&schema_dir).unwrap();
        std::fs::write(schema_dir.join("1.json"), r#"{"formatVersion":1,"v":"A"}"#).unwrap();

        let reader = SafeFsReader::open_index(&root.0, IndexDiscoveryOptions::default()).unwrap();
        let initial = reader.discover_initial().unwrap();
        assert!(
            initial
                .files
                .iter()
                .any(|f| f.path.as_str() == "app/schemas/com.example.Db/1.json")
        );

        // Mutate existing schema export A -> B between discover_initial and finalize_inventory.
        std::fs::write(schema_dir.join("1.json"), r#"{"formatVersion":1,"v":"B"}"#).unwrap();
        let refs = vec![DeclaredPathRef::from_raw_literal(
            RepoPath::new_non_empty("app/build.gradle.kts").unwrap(),
            "schemas",
            DeclaredPathKind::RoomSchemaDir,
        )];
        assert!(matches!(
            reader.finalize_inventory(&initial, &refs),
            Err(SourceIoError::ConcurrentMutation(_))
        ));
    }

    #[test]
    fn b18_explicit_logical_exclusion_blocks_declared_room_alias_and_custom_catalog_resolves() {
        let root = TempDir::new("b18-logical-excl");
        std::fs::create_dir_all(root.0.join("app/build/generated/schemas/com.example.Db")).unwrap();
        std::fs::write(
            root.0
                .join("app/build/generated/schemas/com.example.Db/1.json"),
            r#"{"formatVersion":1}"#,
        )
        .unwrap();
        symlink(
            "build/generated/schemas",
            root.0.join("app/private-schemas"),
        )
        .unwrap();

        // Extensionless symlink target for declared CatalogFile MUST still be classified as Toml.
        std::fs::create_dir_all(root.0.join("catalogs")).unwrap();
        std::fs::create_dir_all(root.0.join("gradle")).unwrap();
        std::fs::write(root.0.join("catalogs/current"), "[versions]\nk = \"1\"\n").unwrap();
        symlink("../catalogs/current", root.0.join("gradle/custom.toml")).unwrap();

        let mut opts = IndexDiscoveryOptions::default();
        opts.excludes.push("app/private-schemas/".to_string());
        let reader = SafeFsReader::open_index(&root.0, opts).unwrap();
        let initial = reader.discover_initial().unwrap();

        let refs = vec![
            DeclaredPathRef::from_raw_literal(
                RepoPath::new_non_empty("app/build.gradle.kts").unwrap(),
                "private-schemas",
                DeclaredPathKind::RoomSchemaDir,
            ),
            DeclaredPathRef::from_raw_literal(
                RepoPath::new_non_empty("settings.gradle.kts").unwrap(),
                "gradle/custom.toml",
                DeclaredPathKind::CatalogFile,
            ),
        ];
        let fin = reader.finalize_inventory(&initial, &refs).unwrap();
        assert!(
            fin.inventory.room_schema_roots.is_empty(),
            "explicit logical exclude app/private-schemas/ must block RoomSchemaDir"
        );
        assert!(
            !fin.inventory
                .files
                .iter()
                .any(|f| f.path.as_str().contains("generated/schemas"))
        );
        assert!(fin.inventory.files.iter().any(|f| {
            f.path.as_str() == "catalogs/current"
                && f.parser_kind == analysis::contracts::ParserKind::Toml
        }));
    }

    #[test]
    fn b18_descendant_logical_exclusion_under_accepted_room_alias() {
        let root = TempDir::new("b18-descendant");
        std::fs::create_dir_all(root.0.join("app/build/generated/schemas/com.example.PublicDb"))
            .unwrap();
        std::fs::create_dir_all(root.0.join("app/build/generated/schemas/com.example.PrivateDb"))
            .unwrap();
        std::fs::write(
            root.0
                .join("app/build/generated/schemas/com.example.PublicDb/1.json"),
            r#"{"formatVersion":1}"#,
        )
        .unwrap();
        std::fs::write(
            root.0
                .join("app/build/generated/schemas/com.example.PrivateDb/1.json"),
            r#"{"formatVersion":1}"#,
        )
        .unwrap();
        symlink("build/generated/schemas", root.0.join("app/schemas")).unwrap();

        let mut opts = IndexDiscoveryOptions::default();
        opts.excludes
            .push("app/schemas/com.example.PrivateDb/".to_string());
        let reader = SafeFsReader::open_index(&root.0, opts).unwrap();
        let initial = reader.discover_initial().unwrap();
        let refs = vec![DeclaredPathRef::from_raw_literal(
            RepoPath::new_non_empty("app/build.gradle.kts").unwrap(),
            "schemas",
            DeclaredPathKind::RoomSchemaDir,
        )];
        let fin = reader.finalize_inventory(&initial, &refs).unwrap();
        assert!(fin.inventory.files.iter().any(|f| {
            f.path.as_str() == "app/build/generated/schemas/com.example.PublicDb/1.json"
        }));
        assert!(
            !fin.inventory
                .files
                .iter()
                .any(|f| f.path.as_str().contains("PrivateDb")),
            "explicit logical descendant exclude app/schemas/com.example.PrivateDb/ must exclude PrivateDb"
        );
    }

    #[test]
    fn unchanged_room_dir_with_symlink_and_oversized_unrelated_json_regressions() {
        let root = TempDir::new("restored-regressions");
        std::fs::create_dir_all(root.0.join("app/build/schemas/actual")).unwrap();
        std::fs::write(
            root.0.join("app/build/schemas/actual/1.json"),
            r#"{"formatVersion":1}"#,
        )
        .unwrap();
        symlink("actual", root.0.join("app/build/schemas/com.example.Db")).unwrap();

        // Oversized unrelated Kotlin inside Room dir & oversized package-lock.json must never be read.
        let big_kt =
            std::fs::File::create(root.0.join("app/build/schemas/actual/Generated.kt")).unwrap();
        big_kt.set_len(65 * 1024 * 1024).unwrap();
        let lock_json = std::fs::File::create(root.0.join("package-lock.json")).unwrap();
        lock_json.set_len(65 * 1024 * 1024).unwrap();

        std::fs::create_dir_all(root.0.join("app/build/generated")).unwrap();
        std::fs::write(root.0.join("app/build/generated/Gen.kt"), "class Gen").unwrap();
        symlink("build/generated", root.0.join("app/sources")).unwrap();

        let fifo_path = root.0.join("app/trap.kt");
        let cfifo = CString::new(fifo_path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cfifo.as_ptr(), 0o600) }, 0);

        let reader = SafeFsReader::open_index(&root.0, IndexDiscoveryOptions::default()).unwrap();
        let initial = reader.discover_initial().unwrap();
        assert!(!initial.files.iter().any(|f| f.path.as_str().contains("Gen.kt")));
        assert!(matches!(
            reader.read_checked(&RepoPath::new_non_empty("app/trap.kt").unwrap()),
            Err(SourceIoError::NonRegularFile(_))
        ));

        let refs = vec![DeclaredPathRef::from_raw_literal(
            RepoPath::new_non_empty("app/build.gradle.kts").unwrap(),
            "build/schemas",
            DeclaredPathKind::RoomSchemaDir,
        )];
        let fin = reader.finalize_inventory(&initial, &refs).unwrap();
        reader.verify_unchanged(&fin.inventory, &refs).unwrap();

        std::fs::write(
            root.0.join("app/build/schemas/actual/2.json"),
            r#"{"formatVersion":1}"#,
        )
        .unwrap();
        assert!(matches!(
            reader.verify_unchanged(&fin.inventory, &refs),
            Err(SourceIoError::ConcurrentMutation(_))
        ));
    }

    #[test]
    fn consecutive_discoveries_preserve_broken_symlinks_and_detect_retargeted_empty_dirs() {
        let root = TempDir::new("coherent-inventory");
        std::fs::create_dir_all(root.0.join("src")).unwrap();
        std::fs::create_dir_all(root.0.join("first")).unwrap();
        std::fs::create_dir_all(root.0.join("second")).unwrap();
        std::fs::write(root.0.join("settings.gradle.kts"), "includeBuild(\"selected\")").unwrap();
        symlink("missing.kt", root.0.join("src/Broken.kt")).unwrap();
        symlink("first", root.0.join("selected")).unwrap();

        let reader = SafeFsReader::open_index(&root.0, IndexDiscoveryOptions::default()).unwrap();
        let d1 = reader.discover_initial().unwrap();
        let d2 = reader.discover_initial().unwrap();
        assert_eq!(d1, d2);

        let refs = vec![DeclaredPathRef::from_raw_literal(
            RepoPath::new_non_empty("settings.gradle.kts").unwrap(),
            "selected",
            DeclaredPathKind::BuildInclusion,
        )];
        let fin = reader.finalize_inventory(&d1, &refs).unwrap();
        assert!(fin.inventory.resolutions.iter().any(|r| {
            r.logical_path.as_str() == "src/Broken.kt"
                && r.outcome == ResolutionOutcome::SymlinkBroken
        }));

        std::fs::remove_file(root.0.join("selected")).unwrap();
        symlink("second", root.0.join("selected")).unwrap();
        assert!(matches!(
            reader.verify_unchanged(&fin.inventory, &refs),
            Err(SourceIoError::ConcurrentMutation(_))
        ));
    }

    #[test]
    fn projections_empty_scope_authorizes_before_fs_access() {
        let root = TempDir::new("proj-empty-scope");
        std::fs::create_dir_all(root.0.join("app")).unwrap();
        std::fs::write(root.0.join("app/secret.kt"), "class Secret").unwrap();
        symlink("secret.kt", root.0.join("app/link.kt")).unwrap();

        let reader = SafeFsReader::open_projections(ProjectionInputs {
            examined_root: root.0.clone(),
            link_free_root: None,
            project_dir: RepoPath::root(),
            files_list: vec![
                RepoPath::new_non_empty("app/secret.kt").unwrap(),
                RepoPath::new_non_empty("app/link.kt").unwrap(),
            ],
            build_outputs: Vec::new(),
            scope: Some(Vec::new()),
        })
        .unwrap();

        let initial = reader.discover_initial().unwrap();
        assert!(initial.files.is_empty());

        let refs = vec![
            DeclaredPathRef::from_raw_literal(
                RepoPath::new_non_empty("settings.gradle.kts").unwrap(),
                "app/secret.kt",
                DeclaredPathKind::CatalogFile,
            ),
            DeclaredPathRef::from_raw_literal(
                RepoPath::new_non_empty("settings.gradle.kts").unwrap(),
                "app/link.kt",
                DeclaredPathKind::CatalogFile,
            ),
        ];
        let fin = reader.finalize_inventory(&initial, &refs).unwrap();
        assert!(fin.newly_discovered.is_empty());
        assert!(
            fin.inventory
                .declared_resolutions
                .iter()
                .all(|d| d.outcome == DeclaredResolutionOutcome::OutOfScope)
        );
    }

    #[test]
    fn skips_non_compiled_source_resource_kotlin_and_java_files() {
        use super::classify_initial_parser_kind;
        use analysis::contracts::ParserKind;

        let skipped = [
            "foo/src/test/resources/fixtures/Sample.kt",
            "tools/arch/src/customTest/resources/Fake.java",
        ];
        for path in skipped {
            let rel = RepoPath::new_non_empty(path).unwrap();
            assert_eq!(classify_initial_parser_kind(&rel), None, "expected skip for {path}");
        }

        let indexed = [
            ("foo/src/main/kotlin/com/example/resources/Real.kt", ParserKind::Kotlin),
            ("foo/src/main/resources/AndroidManifest.xml", ParserKind::Xml),
            ("foo/src/test/resources/settings.gradle.kts", ParserKind::GradleKts),
            ("foo/src/test/resources/libs.versions.toml", ParserKind::Toml),
            ("foo/src/test/resources/schemas/1.json", ParserKind::Json),
        ];
        for (path, expected) in indexed {
            let rel = RepoPath::new_non_empty(path).unwrap();
            assert_eq!(
                classify_initial_parser_kind(&rel),
                Some(expected),
                "expected {expected:?} for {path}"
            );
        }
    }
}
