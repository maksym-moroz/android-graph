//! Shared Phase A/B contracts, version constants, canonical JSON, and input digests.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::id::{EdgeId, NodeId};
use crate::model::di::{DiFileFacts, DiProjections};
use crate::model::gradle::{GradleFileFacts, GradleProjections};
use crate::model::manifest::{ManifestFileFacts, ManifestProjections};
use crate::model::room::{RoomFileFacts, RoomProjections};
use crate::provenance::{
    Diagnostic, Evidence, GlobalDiagnosticKind, Knowledge, ReasonCode,
};
use crate::source::{
    DeclaredPathKind, DeclaredPathRef, DeclaredPathResolution, DiscoveredFile, PathResolutionEntry,
    RepoInventory, RepoPath, SourceFile,
};
use crate::syntax::{ParsedSyntax, grammar_for};

/// Phase A extraction + discovery policy version.
pub const EXTRACTOR_VERSION: u32 = 14;
/// Phase B resolution + IDs + semantic_hash version.
pub const RESOLVER_VERSION: u32 = 14;
/// Query, traversal, sorting, and cursor semantics version (independent of `RESOLVER_VERSION`).
pub const QUERY_SEMANTICS_VERSION: u32 = 7;
/// `githubnext/projections` comparison-semantic contract version (`--contract <N>`).
pub const PROJECTIONS_CONTRACT_VERSION: u32 = 1;

const MAX_REASON_DETAIL_BYTES: usize = 128;

/// Errors raised by pure analysis contracts and invariants.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AnalysisError {
    #[error("syntax input mismatch for parser kind {kind}: {detail}")]
    SyntaxMismatch { kind: &'static str, detail: &'static str },
    #[error("source-backed record requires non-empty evidence")]
    EmptyEvidence,
    #[error("conflicting evidence rows share SQLite primary key (path, line, col, snippet_role)")]
    ConflictingEvidence,
    #[error("knowledge '{knowledge}' requires reason_code={requires_reason}")]
    KnowledgeReasonMismatch {
        knowledge: &'static str,
        requires_reason: bool,
    },
    #[error("reason_detail exceeds {MAX_REASON_DETAIL_BYTES} bytes or contains disallowed characters")]
    InvalidReasonDetail,
    #[error("edge ID does not match kind and endpoint IDs")]
    EdgeIdMismatch,
    #[error("domain invariant violated: {0}")]
    DomainInvariant(String),
    #[error("canonical semantic payload must be a JSON object")]
    SemanticPayloadNotObject,
    #[error("JSON error: {0}")]
    Json(String),
    #[error("duplicate JSON object key encountered")]
    DuplicateJsonKey,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParserKind {
    Kotlin,
    Java,
    Toml,
    Xml,
    Json,
    GradleKts,
    GradleGroovy,
    Properties,
}

impl ParserKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kotlin => "kotlin",
            Self::Java => "java",
            Self::Toml => "toml",
            Self::Xml => "xml",
            Self::Json => "json",
            Self::GradleKts => "gradle_kts",
            Self::GradleGroovy => "gradle_groovy",
            Self::Properties => "properties",
        }
    }

    pub fn from_db_str(raw: &str) -> Option<Self> {
        match raw {
            "kotlin" => Some(Self::Kotlin),
            "java" => Some(Self::Java),
            "toml" => Some(Self::Toml),
            "xml" => Some(Self::Xml),
            "json" => Some(Self::Json),
            "gradle_kts" => Some(Self::GradleKts),
            "gradle_groovy" => Some(Self::GradleGroovy),
            "properties" => Some(Self::Properties),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseStatus {
    Ok,
    Partial,
    Error,
}

impl ParseStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Partial => "partial",
            Self::Error => "error",
        }
    }

    pub fn from_db_str(raw: &str) -> Option<Self> {
        match raw {
            "ok" => Some(Self::Ok),
            "partial" => Some(Self::Partial),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainKind {
    Gradle,
    Room,
    Manifest,
    Di,
}

impl DomainKind {
    pub const ALL: &'static [DomainKind] = &[Self::Gradle, Self::Room, Self::Manifest, Self::Di];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gradle => "gradle",
            Self::Room => "room",
            Self::Manifest => "manifest",
            Self::Di => "di",
        }
    }

    pub fn from_db_str(raw: &str) -> Option<Self> {
        match raw {
            "gradle" => Some(Self::Gradle),
            "room" => Some(Self::Room),
            "manifest" => Some(Self::Manifest),
            "di" => Some(Self::Di),
            _ => None,
        }
    }
}

/// Borrowed Phase A cache lookup key (intentionally NOT `Serialize`/`Deserialize`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct FileCacheKey<'a> {
    pub path: &'a RepoPath,
    pub content_sha256: [u8; 32],
    pub parser_kind: ParserKind,
    pub extractor_version: u32,
}

/// Strict serialized Phase A file facts container (`deny_unknown_fields` rejects corrupt caches).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedFileFacts {
    pub gradle: Option<GradleFileFacts>,
    pub room: Option<RoomFileFacts>,
    pub manifest: Option<ManifestFileFacts>,
    pub di: Option<DiFileFacts>,
}

/// Single storage-independent owned Phase A extraction output (no SQLite `file_id`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IntrinsicFile {
    pub path: RepoPath,
    pub content_sha256: [u8; 32],
    pub byte_len: u64,
    pub parser_kind: ParserKind,
    pub extractor_version: u32,
    pub parse_status: ParseStatus,
    pub facts_hash: [u8; 32],
    pub facts: ParsedFileFacts,
    pub file_diagnostics: Vec<Diagnostic>,
}

impl IntrinsicFile {
    pub fn cache_key(&self) -> FileCacheKey<'_> {
        FileCacheKey {
            path: &self.path,
            content_sha256: self.content_sha256,
            parser_kind: self.parser_kind,
            extractor_version: self.extractor_version,
        }
    }
}

/// Return envelope for Phase A extractors so non-tree-sitter parsers (XML, TOML, JSON)
/// report recoverable status and file diagnostics without aborting extraction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ExtractionOutput<T> {
    pub facts: T,
    pub parse_status: ParseStatus,
    pub diagnostics: Vec<Diagnostic>,
}

impl<T> ExtractionOutput<T> {
    pub fn ok(facts: T) -> Self {
        Self {
            facts,
            parse_status: ParseStatus::Ok,
            diagnostics: Vec::new(),
        }
    }
}

/// Syntax parse outcome paired with [`ParserKind`].
pub(crate) enum SyntaxInput<'a> {
    NotApplicable,
    Parsed(&'a ParsedSyntax),
    ParseFailed,
}

/// Validated Phase A extraction input enforcing `grammar_for(kind) <-> SyntaxInput`.
pub(crate) struct ExtractionInput<'a> {
    source: SourceFile<'a>,
    kind: ParserKind,
    syntax: SyntaxInput<'a>,
}

impl<'a> ExtractionInput<'a> {
    /// Sole constructor enforcing that `tree-sitter` kinds receive matching `Parsed`/`ParseFailed`
    /// and non-`tree-sitter` kinds receive `NotApplicable`.
    pub fn new(
        source: SourceFile<'a>,
        kind: ParserKind,
        syntax: SyntaxInput<'a>,
    ) -> Result<Self, AnalysisError> {
        match (grammar_for(kind), &syntax) {
            (None, SyntaxInput::NotApplicable) => {}
            (None, _) => {
                return Err(AnalysisError::SyntaxMismatch {
                    kind: kind.as_str(),
                    detail: "non-tree-sitter parser kind requires SyntaxInput::NotApplicable",
                });
            }
            (Some(_), SyntaxInput::NotApplicable) => {
                return Err(AnalysisError::SyntaxMismatch {
                    kind: kind.as_str(),
                    detail: "tree-sitter parser kind requires Parsed or ParseFailed",
                });
            }
            (Some(expected), SyntaxInput::Parsed(parsed)) => {
                if parsed.grammar() != expected {
                    return Err(AnalysisError::SyntaxMismatch {
                        kind: kind.as_str(),
                        detail: "parsed tree-sitter grammar does not match parser kind",
                    });
                }
            }
            (Some(_), SyntaxInput::ParseFailed) => {}
        }
        Ok(Self {
            source,
            kind,
            syntax,
        })
    }

    pub fn source(&self) -> SourceFile<'a> {
        self.source
    }

    pub fn kind(&self) -> ParserKind {
        self.kind
    }

    pub fn syntax(&self) -> &SyntaxInput<'a> {
        &self.syntax
    }
}

/// Declarative file-discovery exclusion configuration (Tier-B assumption).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryConfig {
    #[serde(default)]
    pub exclude_paths: BTreeSet<String>,
}

impl DiscoveryConfig {
    pub fn is_empty(&self) -> bool {
        self.exclude_paths.is_empty()
    }
}

/// Declarative configuration for custom Gradle settings-plugin module discovery DSLs.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GradleSettingsConfig {
    #[serde(default)]
    pub include_calls: BTreeSet<String>,
    #[serde(default)]
    pub include_tree_calls: BTreeSet<String>,
    #[serde(default)]
    pub include_globs: BTreeSet<String>,
    #[serde(default)]
    pub ignore_dirs: BTreeSet<String>,
}

impl GradleSettingsConfig {
    pub fn is_empty(&self) -> bool {
        self.include_calls.is_empty()
            && self.include_tree_calls.is_empty()
            && self.include_globs.is_empty()
            && self.ignore_dirs.is_empty()
    }

    pub fn merge(&mut self, other: &Self) {
        self.include_calls.extend(other.include_calls.iter().cloned());
        self.include_tree_calls
            .extend(other.include_tree_calls.iter().cloned());
        self.include_globs
            .extend(other.include_globs.iter().cloned());
        self.ignore_dirs.extend(other.ignore_dirs.iter().cloned());
    }
}

/// Blast-radius role mapped to a repository-defined Gradle configuration name.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomConfigRole {
    CompileAbi,
    Runtime,
    UnitTest,
    AndroidTest,
    TestFixtures,
    ScreenshotTest,
    Processor,
    Lint,
    NonRuntime,
}

impl CustomConfigRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CompileAbi => "compile_abi",
            Self::Runtime => "runtime",
            Self::UnitTest => "unit_test",
            Self::AndroidTest => "android_test",
            Self::TestFixtures => "test_fixtures",
            Self::ScreenshotTest => "screenshot_test",
            Self::Processor => "processor",
            Self::Lint => "lint",
            Self::NonRuntime => "non_runtime",
        }
    }
}

/// Declarative Gradle dependency semantic adapters (Tier-B assumptions).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GradleDependenciesConfig {
    #[serde(default)]
    pub custom_configurations: BTreeMap<String, CustomConfigRole>,
    #[serde(default)]
    pub external_helpers: BTreeSet<String>,
}

impl GradleDependenciesConfig {
    pub fn is_empty(&self) -> bool {
        self.custom_configurations.is_empty() && self.external_helpers.is_empty()
    }
}

/// Repository-level `[gradle]` configuration section.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GradleRepoConfig {
    #[serde(default)]
    pub settings: GradleSettingsConfig,
    #[serde(default)]
    pub dependencies: GradleDependenciesConfig,
}

/// Declarative Koin generic helper mappings (Tier-A self-verifying adapters).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiKoinConfig {
    #[serde(default)]
    pub single_type_arg_helpers: BTreeSet<String>,
    #[serde(default)]
    pub factory_type_arg_helpers: BTreeSet<String>,
    #[serde(default)]
    pub scoped_type_arg_helpers: BTreeSet<String>,
}

impl DiKoinConfig {
    pub fn is_empty(&self) -> bool {
        self.single_type_arg_helpers.is_empty()
            && self.factory_type_arg_helpers.is_empty()
            && self.scoped_type_arg_helpers.is_empty()
    }
}

/// Repository-level `[di]` configuration section.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiRepoConfig {
    #[serde(default)]
    pub koin: DiKoinConfig,
}

/// Declarative Room schema directory configuration (Tier-A self-verifying adapter).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomConfig {
    #[serde(default)]
    pub schema_dirs: BTreeSet<String>,
}

impl RoomConfig {
    pub fn is_empty(&self) -> bool {
        self.schema_dirs.is_empty()
    }
}

/// Declarative `AndroidManifest.xml` placeholder assertions (Tier-B assumptions).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestConfig {
    #[serde(default)]
    pub placeholders: BTreeMap<String, String>,
}

impl ManifestConfig {
    pub fn is_empty(&self) -> bool {
        self.placeholders.is_empty()
    }
}

/// Explicit Tier-B assumption surfaced in CLI status, MCP `graph_status`, `doctor`, and
/// `projections` `metadata.config_assumptions`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ConfigAssumption {
    pub domain: String,
    pub kind: String,
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Unified repository-level `.android-graph.toml` configuration (ADR-0006).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    #[serde(default)]
    pub discovery: DiscoveryConfig,
    #[serde(default)]
    pub gradle: GradleRepoConfig,
    #[serde(default)]
    pub di: DiRepoConfig,
    #[serde(default)]
    pub room: RoomConfig,
    #[serde(default)]
    pub manifest: ManifestConfig,
}

impl RepoConfig {
    /// Returns the deterministic sorted list of active Tier-B trust assertions.
    pub fn tier_b_assumptions(&self) -> Vec<ConfigAssumption> {
        collect_tier_b_assumptions(
            &self.discovery,
            &self.gradle.dependencies,
            &self.manifest,
        )
    }
}

fn collect_tier_b_assumptions(
    discovery: &DiscoveryConfig,
    gradle_deps: &GradleDependenciesConfig,
    manifest: &ManifestConfig,
) -> Vec<ConfigAssumption> {
    let mut out = Vec::new();
    for pat in &discovery.exclude_paths {
        out.push(ConfigAssumption {
            domain: "discovery".to_string(),
            kind: "exclude_path".to_string(),
            key: pat.clone(),
            value: None,
        });
    }
    for (cfg, role) in &gradle_deps.custom_configurations {
        out.push(ConfigAssumption {
            domain: "gradle".to_string(),
            kind: "custom_configuration".to_string(),
            key: cfg.clone(),
            value: Some(role.as_str().to_string()),
        });
    }
    for helper in &gradle_deps.external_helpers {
        out.push(ConfigAssumption {
            domain: "gradle".to_string(),
            kind: "external_helper".to_string(),
            key: helper.clone(),
            value: None,
        });
    }
    for (key, val) in &manifest.placeholders {
        out.push(ConfigAssumption {
            domain: "manifest".to_string(),
            kind: "placeholder".to_string(),
            key: key.clone(),
            value: Some(val.clone()),
        });
    }
    out.sort();
    out
}

/// Options controlling Phase B domain resolution and invalidation hashing.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResolutionOptions {
    pub include_convention_plugins: bool,
    pub include_unresolved_placeholders: bool,
    pub extra_flags: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "DiscoveryConfig::is_empty")]
    pub discovery: DiscoveryConfig,
    #[serde(default, skip_serializing_if = "GradleSettingsConfig::is_empty")]
    pub gradle_settings: GradleSettingsConfig,
    #[serde(default, skip_serializing_if = "GradleDependenciesConfig::is_empty")]
    pub gradle_dependencies: GradleDependenciesConfig,
    #[serde(default, skip_serializing_if = "DiKoinConfig::is_empty")]
    pub di_koin: DiKoinConfig,
    #[serde(default, skip_serializing_if = "RoomConfig::is_empty")]
    pub room: RoomConfig,
    #[serde(default, skip_serializing_if = "ManifestConfig::is_empty")]
    pub manifest: ManifestConfig,
}

impl ResolutionOptions {
    pub fn v1_default() -> Self {
        Self {
            include_convention_plugins: true,
            include_unresolved_placeholders: true,
            extra_flags: BTreeMap::new(),
            discovery: DiscoveryConfig::default(),
            gradle_settings: GradleSettingsConfig::default(),
            gradle_dependencies: GradleDependenciesConfig::default(),
            di_koin: DiKoinConfig::default(),
            room: RoomConfig::default(),
            manifest: ManifestConfig::default(),
        }
    }

    pub fn apply_repo_config(&mut self, cfg: &RepoConfig) {
        self.discovery
            .exclude_paths
            .extend(cfg.discovery.exclude_paths.iter().cloned());
        self.gradle_settings.merge(&cfg.gradle.settings);
        self.gradle_dependencies
            .custom_configurations
            .extend(cfg.gradle.dependencies.custom_configurations.clone());
        self.gradle_dependencies
            .external_helpers
            .extend(cfg.gradle.dependencies.external_helpers.iter().cloned());
        self.di_koin
            .single_type_arg_helpers
            .extend(cfg.di.koin.single_type_arg_helpers.iter().cloned());
        self.di_koin
            .factory_type_arg_helpers
            .extend(cfg.di.koin.factory_type_arg_helpers.iter().cloned());
        self.di_koin
            .scoped_type_arg_helpers
            .extend(cfg.di.koin.scoped_type_arg_helpers.iter().cloned());
        self.room
            .schema_dirs
            .extend(cfg.room.schema_dirs.iter().cloned());
        self.manifest
            .placeholders
            .extend(cfg.manifest.placeholders.clone());
    }

    pub fn tier_b_assumptions(&self) -> Vec<ConfigAssumption> {
        collect_tier_b_assumptions(&self.discovery, &self.gradle_dependencies, &self.manifest)
    }

    pub fn canonical_hash(&self) -> Result<[u8; 32], AnalysisError> {
        let bytes = canonical_json_bytes(self)?;
        let mut h = Sha256::new();
        feed_str(&mut h, "agm:resolution-options:v1");
        feed_blob(&mut h, &bytes);
        Ok(h.finalize().into())
    }
}

/// Authoritative canonical graph node record with sealed invariants (also validated on `Deserialize`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "NodeRecordRaw", into = "NodeRecordRaw")]
pub struct NodeRecord {
    id: NodeId,
    domain: DomainKind,
    kind: String,
    label: String,
    knowledge: Knowledge,
    reason_code: Option<ReasonCode>,
    reason_detail: Option<String>,
    global_kind: Option<GlobalDiagnosticKind>,
    semantic_json: String,
    semantic_hash: [u8; 32],
    evidence: Vec<Evidence>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeRecordRaw {
    id: NodeId,
    domain: DomainKind,
    kind: String,
    label: String,
    knowledge: Knowledge,
    reason_code: Option<ReasonCode>,
    reason_detail: Option<String>,
    global_kind: Option<GlobalDiagnosticKind>,
    semantic_json: String,
    semantic_hash: [u8; 32],
    evidence: Vec<Evidence>,
}

impl From<NodeRecord> for NodeRecordRaw {
    fn from(n: NodeRecord) -> Self {
        Self {
            id: n.id,
            domain: n.domain,
            kind: n.kind,
            label: n.label,
            knowledge: n.knowledge,
            reason_code: n.reason_code,
            reason_detail: n.reason_detail,
            global_kind: n.global_kind,
            semantic_json: n.semantic_json,
            semantic_hash: n.semantic_hash,
            evidence: n.evidence,
        }
    }
}

impl TryFrom<NodeRecordRaw> for NodeRecord {
    type Error = AnalysisError;

    fn try_from(mut raw: NodeRecordRaw) -> Result<Self, Self::Error> {
        validate_knowledge_reason(raw.knowledge, raw.reason_code)?;
        validate_reason_detail(raw.reason_detail.as_deref())?;
        if raw.evidence.is_empty() {
            if raw.knowledge != Knowledge::Unresolved || raw.global_kind.is_none() {
                return Err(AnalysisError::EmptyEvidence);
            }
        } else {
            if raw.global_kind.is_some() {
                return Err(AnalysisError::DomainInvariant(
                    "source-backed node cannot set global_kind".to_string(),
                ));
            }
            raw.evidence = normalize_and_check_evidence(raw.evidence)?;
        }
        let val = parse_json_no_dup_keys(&raw.semantic_json)?;
        if !val.is_object() {
            return Err(AnalysisError::SemanticPayloadNotObject);
        }
        let canonical = canonical_json_object_string(&val)?;
        let expected_hash = compute_semantic_hash(
            "node",
            &raw.kind,
            raw.id.as_str(),
            None,
            &raw.label,
            &canonical,
            raw.knowledge,
            raw.reason_code,
        );
        if raw.semantic_json != canonical || raw.semantic_hash != expected_hash {
            return Err(AnalysisError::DomainInvariant(
                "node semantic_json or semantic_hash mismatch".to_string(),
            ));
        }
        Ok(Self {
            id: raw.id,
            domain: raw.domain,
            kind: raw.kind,
            label: raw.label,
            knowledge: raw.knowledge,
            reason_code: raw.reason_code,
            reason_detail: raw.reason_detail,
            global_kind: raw.global_kind,
            semantic_json: raw.semantic_json,
            semantic_hash: raw.semantic_hash,
            evidence: raw.evidence,
        })
    }
}

impl NodeRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new_source_backed<T: Serialize>(
        id: NodeId,
        domain: DomainKind,
        kind: impl Into<String>,
        label: impl Into<String>,
        knowledge: Knowledge,
        reason_code: Option<ReasonCode>,
        reason_detail: Option<String>,
        semantic: &T,
        evidence: Vec<Evidence>,
    ) -> Result<Self, AnalysisError> {
        let evidence = normalize_and_check_evidence(evidence)?;
        validate_knowledge_reason(knowledge, reason_code)?;
        validate_reason_detail(reason_detail.as_deref())?;
        let kind = kind.into();
        let label = label.into();
        let semantic_json = canonical_json_object_string(semantic)?;
        let semantic_hash = compute_semantic_hash(
            "node",
            &kind,
            id.as_str(),
            None,
            &label,
            &semantic_json,
            knowledge,
            reason_code,
        );
        Ok(Self {
            id,
            domain,
            kind,
            label,
            knowledge,
            reason_code,
            reason_detail,
            global_kind: None,
            semantic_json,
            semantic_hash,
            evidence,
        })
    }

    pub fn id(&self) -> &NodeId {
        &self.id
    }
    pub fn domain(&self) -> DomainKind {
        self.domain
    }
    pub fn kind(&self) -> &str {
        &self.kind
    }
    pub fn label(&self) -> &str {
        &self.label
    }
    pub fn knowledge(&self) -> Knowledge {
        self.knowledge
    }
    pub fn reason_code(&self) -> Option<ReasonCode> {
        self.reason_code
    }
    pub fn reason_detail(&self) -> Option<&str> {
        self.reason_detail.as_deref()
    }
    pub fn global_kind(&self) -> Option<GlobalDiagnosticKind> {
        self.global_kind
    }
    pub fn semantic_json(&self) -> &str {
        &self.semantic_json
    }
    pub fn semantic_hash(&self) -> [u8; 32] {
        self.semantic_hash
    }
    pub fn evidence(&self) -> &[Evidence] {
        &self.evidence
    }
}

/// Authoritative canonical graph edge record with sealed invariants (also validated on `Deserialize`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "EdgeRecordRaw", into = "EdgeRecordRaw")]
pub struct EdgeRecord {
    id: EdgeId,
    domain: DomainKind,
    kind: String,
    from_id: NodeId,
    to_id: NodeId,
    knowledge: Knowledge,
    reason_code: Option<ReasonCode>,
    reason_detail: Option<String>,
    semantic_json: String,
    semantic_hash: [u8; 32],
    evidence: Vec<Evidence>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeRecordRaw {
    id: EdgeId,
    domain: DomainKind,
    kind: String,
    from_id: NodeId,
    to_id: NodeId,
    knowledge: Knowledge,
    reason_code: Option<ReasonCode>,
    reason_detail: Option<String>,
    semantic_json: String,
    semantic_hash: [u8; 32],
    evidence: Vec<Evidence>,
}

impl From<EdgeRecord> for EdgeRecordRaw {
    fn from(e: EdgeRecord) -> Self {
        Self {
            id: e.id,
            domain: e.domain,
            kind: e.kind,
            from_id: e.from_id,
            to_id: e.to_id,
            knowledge: e.knowledge,
            reason_code: e.reason_code,
            reason_detail: e.reason_detail,
            semantic_json: e.semantic_json,
            semantic_hash: e.semantic_hash,
            evidence: e.evidence,
        }
    }
}

impl TryFrom<EdgeRecordRaw> for EdgeRecord {
    type Error = AnalysisError;

    fn try_from(raw: EdgeRecordRaw) -> Result<Self, Self::Error> {
        let evidence = normalize_and_check_evidence(raw.evidence)?;
        validate_knowledge_reason(raw.knowledge, raw.reason_code)?;
        validate_reason_detail(raw.reason_detail.as_deref())?;
        validate_edge_id(&raw.id, &raw.kind, &raw.from_id, &raw.to_id)?;
        let val = parse_json_no_dup_keys(&raw.semantic_json)?;
        if !val.is_object() {
            return Err(AnalysisError::SemanticPayloadNotObject);
        }
        let canonical = canonical_json_object_string(&val)?;
        let expected_hash = compute_semantic_hash(
            "edge",
            &raw.kind,
            raw.id.as_str(),
            Some((raw.from_id.as_str(), raw.to_id.as_str())),
            "",
            &canonical,
            raw.knowledge,
            raw.reason_code,
        );
        if raw.semantic_json != canonical || raw.semantic_hash != expected_hash {
            return Err(AnalysisError::DomainInvariant(
                "edge semantic_json or semantic_hash mismatch".to_string(),
            ));
        }
        Ok(Self {
            id: raw.id,
            domain: raw.domain,
            kind: raw.kind,
            from_id: raw.from_id,
            to_id: raw.to_id,
            knowledge: raw.knowledge,
            reason_code: raw.reason_code,
            reason_detail: raw.reason_detail,
            semantic_json: raw.semantic_json,
            semantic_hash: raw.semantic_hash,
            evidence,
        })
    }
}

impl EdgeRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new_source_backed<T: Serialize>(
        id: EdgeId,
        domain: DomainKind,
        kind: impl Into<String>,
        from_id: NodeId,
        to_id: NodeId,
        knowledge: Knowledge,
        reason_code: Option<ReasonCode>,
        reason_detail: Option<String>,
        semantic: &T,
        evidence: Vec<Evidence>,
    ) -> Result<Self, AnalysisError> {
        let evidence = normalize_and_check_evidence(evidence)?;
        validate_knowledge_reason(knowledge, reason_code)?;
        validate_reason_detail(reason_detail.as_deref())?;
        let kind = kind.into();
        validate_edge_id(&id, &kind, &from_id, &to_id)?;
        let semantic_json = canonical_json_object_string(semantic)?;
        let semantic_hash = compute_semantic_hash(
            "edge",
            &kind,
            id.as_str(),
            Some((from_id.as_str(), to_id.as_str())),
            "",
            &semantic_json,
            knowledge,
            reason_code,
        );
        Ok(Self {
            id,
            domain,
            kind,
            from_id,
            to_id,
            knowledge,
            reason_code,
            reason_detail,
            semantic_json,
            semantic_hash,
            evidence,
        })
    }

    pub fn id(&self) -> &EdgeId {
        &self.id
    }
    pub fn domain(&self) -> DomainKind {
        self.domain
    }
    pub fn kind(&self) -> &str {
        &self.kind
    }
    pub fn from_id(&self) -> &NodeId {
        &self.from_id
    }
    pub fn to_id(&self) -> &NodeId {
        &self.to_id
    }
    pub fn knowledge(&self) -> Knowledge {
        self.knowledge
    }
    pub fn reason_code(&self) -> Option<ReasonCode> {
        self.reason_code
    }
    pub fn reason_detail(&self) -> Option<&str> {
        self.reason_detail.as_deref()
    }
    pub fn semantic_json(&self) -> &str {
        &self.semantic_json
    }
    pub fn semantic_hash(&self) -> [u8; 32] {
        self.semantic_hash
    }
    pub fn evidence(&self) -> &[Evidence] {
        &self.evidence
    }
}

fn validate_edge_id(
    id: &EdgeId,
    kind: &str,
    from_id: &NodeId,
    to_id: &NodeId,
) -> Result<(), AnalysisError> {
    let prefix = EdgeId::expected_prefix(kind, from_id, to_id);
    // Empty discriminator `""` after the trailing `/` is valid per canonical `enc("") = ""`.
    if !id.as_str().starts_with(&prefix) {
        return Err(AnalysisError::EdgeIdMismatch);
    }
    Ok(())
}

fn normalize_and_check_evidence(mut evidence: Vec<Evidence>) -> Result<Vec<Evidence>, AnalysisError> {
    if evidence.is_empty() {
        return Err(AnalysisError::EmptyEvidence);
    }
    evidence.sort();
    evidence.dedup();
    // Enforce uniqueness under SQLite's PRIMARY KEY (owner_id, file_id, line, col, snippet_role).
    let mut seen_pks = BTreeSet::new();
    for ev in &evidence {
        if !seen_pks.insert(ev.sqlite_pk_key()) {
            return Err(AnalysisError::ConflictingEvidence);
        }
    }
    Ok(evidence)
}

fn validate_knowledge_reason(
    knowledge: Knowledge,
    reason_code: Option<ReasonCode>,
) -> Result<(), AnalysisError> {
    let requires = knowledge.requires_reason_code();
    if requires != reason_code.is_some() {
        return Err(AnalysisError::KnowledgeReasonMismatch {
            knowledge: knowledge.as_str(),
            requires_reason: requires,
        });
    }
    Ok(())
}

fn validate_reason_detail(detail: Option<&str>) -> Result<(), AnalysisError> {
    if let Some(d) = detail
        && (d.is_empty()
            || d.len() > MAX_REASON_DETAIL_BYTES
            || !d
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-' | b',')))
    {
        return Err(AnalysisError::InvalidReasonDetail);
    }
    Ok(())
}

/// Typed rebuildable domain projections lowered into SQLite detail tables solely by `store::lower`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "domain", rename_all = "snake_case")]
pub enum DomainProjections {
    Gradle(GradleProjections),
    Room(RoomProjections),
    Manifest(ManifestProjections),
    Di(DiProjections),
}

impl DomainProjections {
    pub const fn domain(&self) -> DomainKind {
        match self {
            Self::Gradle(_) => DomainKind::Gradle,
            Self::Room(_) => DomainKind::Room,
            Self::Manifest(_) => DomainKind::Manifest,
            Self::Di(_) => DomainKind::Di,
        }
    }
}

/// Complete Phase B output for one domain.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DomainOutput {
    pub domain: DomainKind,
    pub input_digest: [u8; 32],
    pub nodes: Vec<NodeRecord>,
    pub edges: Vec<EdgeRecord>,
    pub diagnostics: Vec<Diagnostic>,
    pub projections: DomainProjections,
}

impl DomainOutput {
    /// Validates cross-record uniqueness, diagnostic ownership, snapshot/manifest invariants,
    /// and projection-domain alignment. Must be invoked by `store::lower` before any SQLite insert.
    pub fn validate(&self) -> Result<(), AnalysisError> {
        if self.projections.domain() != self.domain {
            return Err(AnalysisError::DomainInvariant(
                "DomainOutput.projections domain does not match DomainOutput.domain".to_string(),
            ));
        }
        let expected_diag_scope = match self.domain {
            DomainKind::Gradle => crate::provenance::DiagnosticScope::Gradle,
            DomainKind::Room => crate::provenance::DiagnosticScope::Room,
            DomainKind::Manifest => crate::provenance::DiagnosticScope::Manifest,
            DomainKind::Di => crate::provenance::DiagnosticScope::Di,
        };
        let mut node_by_id = BTreeMap::new();
        for n in &self.nodes {
            if n.domain() != self.domain {
                return Err(AnalysisError::DomainInvariant(
                    "NodeRecord domain does not match DomainOutput.domain".to_string(),
                ));
            }
            if node_by_id.insert(n.id().as_str(), n).is_some() {
                return Err(AnalysisError::DomainInvariant(
                    "duplicate NodeId in DomainOutput".to_string(),
                ));
            }
        }
        let mut edge_by_id = BTreeMap::new();
        for e in &self.edges {
            if e.domain() != self.domain {
                return Err(AnalysisError::DomainInvariant(
                    "EdgeRecord domain does not match DomainOutput.domain".to_string(),
                ));
            }
            if edge_by_id.insert(e.id().as_str(), e).is_some() {
                return Err(AnalysisError::DomainInvariant(
                    "duplicate EdgeId in DomainOutput".to_string(),
                ));
            }
        }
        let mut diag_ids = BTreeSet::new();
        for d in &self.diagnostics {
            if d.domain != expected_diag_scope {
                return Err(AnalysisError::DomainInvariant(
                    "Diagnostic domain does not match DomainOutput.domain".to_string(),
                ));
            }
            if !diag_ids.insert(d.id.as_str()) {
                return Err(AnalysisError::DomainInvariant(
                    "duplicate DiagnosticId in DomainOutput".to_string(),
                ));
            }
        }
        match &self.projections {
            DomainProjections::Room(rp) => {
                for (_, snap) in &rp.snapshots {
                    snap.validate()?;
                }
            }
            DomainProjections::Manifest(mp) => {
                for comp in &mp.components {
                    if comp.component.component_kind
                        != crate::model::manifest::ManifestComponentKind::ActivityAlias
                        && comp.component.target_activity.is_some()
                    {
                        return Err(AnalysisError::DomainInvariant(
                            "target_activity is valid only for activity_alias components".to_string(),
                        ));
                    }
                }
            }
            DomainProjections::Di(dp) => {
                for m in &dp.modules {
                    if !m.kind.matches_family(m.binding_family) {
                        return Err(AnalysisError::DomainInvariant(format!(
                            "di_modules ({}, {}) family/kind mismatch for {}",
                            m.binding_family.as_str(),
                            m.kind.as_str(),
                            m.node_id.as_str()
                        )));
                    }
                }
                for b in &dp.bindings {
                    let is_koin_family =
                        b.variant.binding_family() == crate::model::di::BindingFamily::Koin;
                    if is_koin_family != b.binding_kind.is_koin() {
                        return Err(AnalysisError::DomainInvariant(format!(
                            "di_bindings ({}, {}) family/binding_kind mismatch for {}",
                            b.variant.binding_family().as_str(),
                            b.binding_kind.as_str(),
                            b.node_id.as_str()
                        )));
                    }
                }
                for exp in &dp.exposes {
                    let Some(edge) = edge_by_id.get(exp.edge_id.as_str()) else {
                        return Err(AnalysisError::DomainInvariant(format!(
                            "di_exposes references missing edge {}",
                            exp.edge_id.as_str()
                        )));
                    };
                    if edge.kind() != "exposes"
                        || edge.from_id() != &exp.service_id.as_node_id()
                        || edge.to_id() != &exp.reg_id.as_node_id()
                    {
                        return Err(AnalysisError::DomainInvariant(format!(
                            "di_exposes edge {} does not match (service_id, reg_id)",
                            exp.edge_id.as_str()
                        )));
                    }
                    let Some(reg_node) = node_by_id.get(exp.reg_id.as_str()) else {
                        return Err(AnalysisError::DomainInvariant(format!(
                            "di_exposes references missing registration node {}",
                            exp.reg_id.as_str()
                        )));
                    };
                    if reg_node.kind() != "di_registration" {
                        return Err(AnalysisError::DomainInvariant(format!(
                            "di_exposes reg_id {} has kind '{}' instead of 'di_registration'",
                            exp.reg_id.as_str(),
                            reg_node.kind()
                        )));
                    }
                }
                for req in &dp.requests {
                    let Some(req_node) = node_by_id.get(req.node_id.as_str()) else {
                        return Err(AnalysisError::DomainInvariant(format!(
                            "di_requests references missing node {}",
                            req.node_id.as_str()
                        )));
                    };
                    if req_node.kind() != "di_request" {
                        return Err(AnalysisError::DomainInvariant(format!(
                            "di_requests node {} has kind '{}' instead of 'di_request'",
                            req.node_id.as_str(),
                            req_node.kind()
                        )));
                    }
                }
            }
            DomainProjections::Gradle(_) => {}
        }
        Ok(())
    }
}

// Length-delimited 64-bit framing helpers (never truncate via `as u32`).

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

#[allow(clippy::too_many_arguments)]
fn compute_semantic_hash(
    item_class: &str,
    kind: &str,
    id: &str,
    endpoints: Option<(&str, &str)>,
    label: &str,
    semantic_json: &str,
    knowledge: Knowledge,
    reason_code: Option<ReasonCode>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    feed_str(&mut h, "agm:semantic:v1");
    feed_str(&mut h, item_class);
    feed_str(&mut h, kind);
    feed_str(&mut h, id);
    if let Some((from, to)) = endpoints {
        feed_str(&mut h, from);
        feed_str(&mut h, to);
    } else {
        h.update([0x00]);
    }
    feed_str(&mut h, label);
    feed_str(&mut h, semantic_json);
    feed_str(&mut h, knowledge.as_str());
    feed_opt_str(&mut h, reason_code.map(ReasonCode::as_str));
    h.finalize().into()
}

/// Computes the deterministic `semantic_hash` for a [`Diagnostic`].
pub fn compute_diagnostic_semantic_hash(diag: &Diagnostic) -> Result<[u8; 32], AnalysisError> {
    let params_json = canonical_json_object_string(&diag.params)?;
    let mut h = Sha256::new();
    feed_str(&mut h, "agm:diagnostic:v1");
    feed_str(&mut h, diag.id.as_str());
    feed_str(&mut h, diag.domain.as_str());
    feed_str(&mut h, diag.severity.as_str());
    feed_str(&mut h, diag.reason_code.as_str());
    feed_str(&mut h, &diag.message_key);
    feed_str(&mut h, &params_json);
    feed_opt_str(&mut h, diag.related_node_id.as_ref().map(|n| n.as_str()));
    Ok(h.finalize().into())
}

/// Computes the Phase A `facts_hash` strictly as SHA-256 over canonical sorted-key JSON of
/// `(parser_kind, parse_status, facts, file_diagnostics)` (per `MASTER_SPEC.md` §5.3).
pub fn compute_facts_hash(
    parser_kind: ParserKind,
    parse_status: ParseStatus,
    facts: &ParsedFileFacts,
    file_diagnostics: &[Diagnostic],
) -> Result<[u8; 32], AnalysisError> {
    #[derive(Serialize)]
    struct FactsDigestPayload<'a> {
        parser_kind: ParserKind,
        parse_status: ParseStatus,
        facts: &'a ParsedFileFacts,
        file_diagnostics: &'a [Diagnostic],
    }

    let bytes = canonical_json_bytes(&FactsDigestPayload {
        parser_kind,
        parse_status,
        facts,
        file_diagnostics,
    })?;
    Ok(Sha256::digest(&bytes).into())
}

/// Checks whether extracted `cached` facts exactly match the discovered inventory entry.
pub fn file_matches_discovered(file: &IntrinsicFile, df: &DiscoveredFile) -> bool {
    let key = FileCacheKey {
        path: &df.path,
        content_sha256: df.content_sha256,
        parser_kind: df.parser_kind,
        extractor_version: EXTRACTOR_VERSION,
    };
    file.cache_key() == key && file.byte_len == df.byte_len
}

/// Ensures every file in `inventory` has matching extracted facts (exact path, SHA-256,
/// byte length, parser kind, and extractor version) with no extra or stale entries.
pub fn verify_files_match_inventory(
    files: &BTreeMap<RepoPath, IntrinsicFile>,
    inventory: &RepoInventory,
) -> Result<(), String> {
    if files.len() != inventory.files.len()
        || inventory.files.iter().any(|df| {
            !files
                .get(&df.path)
                .is_some_and(|file| file_matches_discovered(file, df))
        })
    {
        return Err("finalized inventory diverged from extracted inputs".to_string());
    }
    Ok(())
}

/// Collects deduplicated, deterministically sorted sanitized [`DeclaredPathRef`]s from extracted files.
pub fn collect_declared_refs<'a>(
    files: impl IntoIterator<Item = &'a IntrinsicFile>,
) -> Vec<DeclaredPathRef> {
    let mut refs = BTreeSet::new();
    for file in files {
        if let Some(ref g) = file.facts.gradle {
            for r in &g.declared_refs {
                refs.insert(r.clone());
            }
        }
        if let Some(ref m) = file.facts.manifest {
            for obs in &m.gradle_src_files {
                if !obs.is_dynamic_or_conditional
                    && let Some(ref lit) = obs.target_literal
                {
                    refs.insert(DeclaredPathRef {
                        base: file.path.clone(),
                        literal: lit.clone(),
                        kind: DeclaredPathKind::ManifestSrcFile,
                    });
                }
            }
        }
    }
    refs.into_iter().collect()
}

/// Single owner of `DomainInputDigest` (deduplicates sets and sorts deterministically by full tuple).
#[allow(clippy::too_many_arguments)]
pub fn compute_domain_input_digest(
    domain: DomainKind,
    resolver_version: u32,
    resolution_options_hash: [u8; 32],
    upstream_digests: &[[u8; 32]],
    files: &[&IntrinsicFile],
    resolutions: &[PathResolutionEntry],
    declared_resolutions: &[DeclaredPathResolution],
    room_schema_roots: &[RepoPath],
    missing_paths: &[RepoPath],
) -> [u8; 32] {
    let mut h = Sha256::new();
    feed_str(&mut h, "agm:domain-input:v1");
    feed_str(&mut h, domain.as_str());
    feed_u64(&mut h, resolver_version as u64);
    feed_blob(&mut h, &resolution_options_hash);

    let mut sorted_upstreams = upstream_digests.to_vec();
    sorted_upstreams.sort_unstable();
    sorted_upstreams.dedup();
    feed_u64(&mut h, sorted_upstreams.len() as u64);
    for d in &sorted_upstreams {
        feed_blob(&mut h, d);
    }

    let mut sorted_files: Vec<&IntrinsicFile> = files.to_vec();
    sorted_files.sort_by(|a, b| {
        (
            a.path.as_str().as_bytes(),
            a.parser_kind,
            a.extractor_version,
            a.parse_status,
            a.facts_hash,
        )
            .cmp(&(
                b.path.as_str().as_bytes(),
                b.parser_kind,
                b.extractor_version,
                b.parse_status,
                b.facts_hash,
            ))
    });
    sorted_files.dedup_by(|a, b| {
        a.path == b.path
            && a.parser_kind == b.parser_kind
            && a.extractor_version == b.extractor_version
            && a.parse_status == b.parse_status
            && a.facts_hash == b.facts_hash
    });
    feed_u64(&mut h, sorted_files.len() as u64);
    for f in sorted_files {
        feed_str(&mut h, f.path.as_str());
        feed_str(&mut h, f.parser_kind.as_str());
        feed_u64(&mut h, f.extractor_version as u64);
        feed_str(&mut h, f.parse_status.as_str());
        feed_blob(&mut h, &f.facts_hash);
    }

    let mut sorted_res: Vec<&PathResolutionEntry> = resolutions.iter().collect();
    sorted_res.sort();
    sorted_res.dedup();
    feed_u64(&mut h, sorted_res.len() as u64);
    for r in sorted_res {
        feed_str(&mut h, r.logical_path.as_str());
        feed_opt_str(&mut h, r.resolved_path.as_ref().map(|p| p.as_str()));
        feed_str(&mut h, r.outcome.as_str());
    }

    let mut sorted_decl: Vec<&DeclaredPathResolution> = declared_resolutions.iter().collect();
    sorted_decl.sort();
    sorted_decl.dedup();
    feed_u64(&mut h, sorted_decl.len() as u64);
    for d in sorted_decl {
        feed_str(&mut h, d.base.as_str());
        feed_str(&mut h, d.kind.as_str());
        feed_blob(&mut h, &d.literal_sha256);
        feed_opt_str(&mut h, d.resolved_path.as_ref().map(|p| p.as_str()));
        feed_opt_str(&mut h, d.target_kind.map(|k| k.as_str()));
        match d.outcome {
            crate::source::DeclaredResolutionOutcome::Resolved(o) => {
                feed_str(&mut h, "resolved");
                feed_str(&mut h, o.as_str());
            }
            crate::source::DeclaredResolutionOutcome::WrongTargetKind(actual) => {
                feed_str(&mut h, "wrong_target_kind");
                feed_str(&mut h, actual.as_str());
            }
            crate::source::DeclaredResolutionOutcome::InvalidOrEscaping => {
                feed_str(&mut h, "invalid_or_escaping");
            }
            crate::source::DeclaredResolutionOutcome::OutOfScope => {
                feed_str(&mut h, "out_of_scope");
            }
        }
    }

    let mut sorted_roots: Vec<&RepoPath> = room_schema_roots.iter().collect();
    sorted_roots.sort_by(|a, b| a.as_str().as_bytes().cmp(b.as_str().as_bytes()));
    sorted_roots.dedup();
    feed_u64(&mut h, sorted_roots.len() as u64);
    for p in sorted_roots {
        feed_str(&mut h, p.as_str());
    }

    let mut sorted_missing: Vec<&RepoPath> = missing_paths.iter().collect();
    sorted_missing.sort_by(|a, b| a.as_str().as_bytes().cmp(b.as_str().as_bytes()));
    sorted_missing.dedup();
    feed_u64(&mut h, sorted_missing.len() as u64);
    for p in sorted_missing {
        feed_str(&mut h, p.as_str());
    }

    h.finalize().into()
}

/// Serializes `value` as compact UTF-8 JSON with all object keys recursively sorted.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, AnalysisError> {
    let raw = serde_json::to_value(value).map_err(|e| AnalysisError::Json(e.to_string()))?;
    let sorted = sort_json_value(raw);
    serde_json::to_vec(&sorted).map_err(|e| AnalysisError::Json(e.to_string()))
}

/// Serializes `value` as a compact sorted-key JSON object string, rejecting non-objects.
pub fn canonical_json_object_string<T: Serialize>(value: &T) -> Result<String, AnalysisError> {
    let raw = serde_json::to_value(value).map_err(|e| AnalysisError::Json(e.to_string()))?;
    if !raw.is_object() {
        return Err(AnalysisError::SemanticPayloadNotObject);
    }
    let sorted = sort_json_value(raw);
    serde_json::to_string(&sorted).map_err(|e| AnalysisError::Json(e.to_string()))
}

fn sort_json_value(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(String, serde_json::Value)> = map
                .into_iter()
                .map(|(k, v)| (k, sort_json_value(v)))
                .collect();
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            let mut ordered = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                ordered.insert(k, v);
            }
            serde_json::Value::Object(ordered)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(sort_json_value).collect())
        }
        other => other,
    }
}

/// Parses JSON while rejecting duplicate object keys at every nesting depth.
///
/// Errors never echo untrusted key names or raw JSON excerpts.
pub fn parse_json_no_dup_keys(input: &str) -> Result<serde_json::Value, AnalysisError> {
    struct StrictJsonValue(serde_json::Value);

    impl<'de> Deserialize<'de> for StrictJsonValue {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            struct StrictVisitor;

            impl<'de> Visitor<'de> for StrictVisitor {
                type Value = StrictJsonValue;

                fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                    formatter.write_str("a valid JSON value without duplicate object keys")
                }

                fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                    Ok(StrictJsonValue(serde_json::Value::Bool(v)))
                }

                fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                    Ok(StrictJsonValue(serde_json::Value::Number(v.into())))
                }

                fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                    Ok(StrictJsonValue(serde_json::Value::Number(v.into())))
                }

                fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
                where
                    E: de::Error,
                {
                    let num = serde_json::Number::from_f64(v)
                        .ok_or_else(|| de::Error::custom("non-finite JSON number"))?;
                    Ok(StrictJsonValue(serde_json::Value::Number(num)))
                }

                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(StrictJsonValue(serde_json::Value::String(v.to_string())))
                }

                fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                    Ok(StrictJsonValue(serde_json::Value::String(v)))
                }

                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(StrictJsonValue(serde_json::Value::Null))
                }

                fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                where
                    A: SeqAccess<'de>,
                {
                    let mut out = Vec::new();
                    while let Some(StrictJsonValue(item)) = seq.next_element()? {
                        out.push(item);
                    }
                    Ok(StrictJsonValue(serde_json::Value::Array(out)))
                }

                fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                where
                    A: MapAccess<'de>,
                {
                    let mut out = serde_json::Map::new();
                    while let Some((key, StrictJsonValue(val))) =
                        map.next_entry::<String, StrictJsonValue>()?
                    {
                        if out.contains_key(&key) {
                            return Err(de::Error::custom("AGM_DUPLICATE_KEY"));
                        }
                        out.insert(key, val);
                    }
                    Ok(StrictJsonValue(serde_json::Value::Object(out)))
                }
            }

            deserializer.deserialize_any(StrictVisitor)
        }
    }

    let mut de = serde_json::Deserializer::from_str(input);
    let StrictJsonValue(val) = StrictJsonValue::deserialize(&mut de).map_err(|e| {
        if e.to_string().contains("AGM_DUPLICATE_KEY") {
            AnalysisError::DuplicateJsonKey
        } else {
            AnalysisError::Json("invalid JSON syntax or value".to_string())
        }
    })?;
    de.end()
        .map_err(|_| AnalysisError::Json("trailing JSON tokens".to_string()))?;
    Ok(val)
}
