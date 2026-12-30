//! Clap CLI parser, argument validation, and command types for `android-graph`.

use std::path::PathBuf;

use analysis::contracts::{GradleSettingsConfig, PROJECTIONS_CONTRACT_VERSION};
use analysis::id::{IdError, ManifestComponentId, RoomHistoryId};
use analysis::model::di::BindingFamily;
use analysis::model::manifest::ManifestComponentKind;
use analysis::source::{RepoPath, RepoPathError};
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::types::{
    DiffOptions, DoctorOptions, ExtractorKind, ExtractorView, IndexOptions, McpServeOptions,
    ProjectionsEmitOptions,
};

/// Top-level CLI entrypoint.
#[derive(Clone, Debug, Parser)]
#[command(
    name = "android-graph",
    version,
    about = "Static Android Gradle, Room, Manifest, and DI graph analyzer",
    disable_help_subcommand = false
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

/// Deterministic output format for commands returning structured data (no TTY sniffing).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
}

/// Deterministic output format for cross-snapshot `diff`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum DiffOutputFormat {
    #[default]
    Text,
    Json,
    Markdown,
}

#[derive(Clone, Debug, Subcommand)]
pub enum Commands {
    /// Build or incrementally refresh the SQLite dependency/domain graph index.
    Index(IndexArgs),
    /// Run a read-only query against an indexed snapshot.
    Query(Box<QueryArgs>),
    /// Compare two published SQLite snapshots read-only (coverage-aware DB-to-DB diff).
    Diff(DiffArgs),
    /// Emit `githubnext/projections` v0 extraction artifacts.
    ProjectionsEmit(ProjectionsEmitArgs),
    /// Run the read-only stdio JSON-RPC 2.0 MCP server.
    Mcp(McpArgs),
    /// Run read-only diagnostics on repository discovery, index integrity, and freshness.
    Doctor(DoctorArgs),
}

/// Repeatable CLI overrides for custom Gradle settings-plugin module discovery DSLs.
#[derive(Clone, Debug, Default, Args)]
pub struct GradleSettingsArgs {
    /// Custom settings DSL call name whose string-literal args declare module paths (repeatable).
    #[arg(long = "settings-include-call")]
    pub settings_include_calls: Vec<String>,
    /// Custom settings DSL call name whose string-literal args name directory roots to scan (repeatable).
    #[arg(long = "settings-tree-call")]
    pub settings_tree_calls: Vec<String>,
    /// Extra directory name to skip during custom tree discovery and unindexed checks (repeatable).
    #[arg(long = "settings-ignore-dir")]
    pub settings_ignore_dirs: Vec<String>,
}

impl GradleSettingsArgs {
    pub fn to_config(&self) -> GradleSettingsConfig {
        GradleSettingsConfig {
            include_calls: self.settings_include_calls.iter().cloned().collect(),
            include_tree_calls: self.settings_tree_calls.iter().cloned().collect(),
            include_globs: Default::default(),
            ignore_dirs: self.settings_ignore_dirs.iter().cloned().collect(),
        }
    }
}

#[derive(Clone, Debug, Args)]
pub struct IndexArgs {
    /// Path to the Android repository/project root.
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Optional explicit SQLite database path (defaults to per-user cache keyed by canonical root).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Force full rebuild instead of incremental refresh.
    #[arg(long)]
    pub full: bool,
    /// Output format (deterministic text default; never sniffs TTY).
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,
    #[command(flatten)]
    pub gradle_settings: GradleSettingsArgs,
}

impl IndexArgs {
    pub fn to_options(&self) -> IndexOptions {
        IndexOptions {
            repo_root: self.repo.clone(),
            db_path: self.db.clone(),
            full: self.full,
            gradle_settings: self.gradle_settings.to_config(),
        }
    }
}

#[derive(Clone, Debug, Args)]
pub struct QueryArgs {
    /// Path to the Android repository/project root.
    #[arg(long, global = true, default_value = ".")]
    pub repo: PathBuf,
    /// Optional explicit SQLite database path (defaults to per-user cache keyed by canonical root).
    #[arg(long, global = true)]
    pub db: Option<PathBuf>,
    /// Allow querying a snapshot indexed from a different canonical root path.
    #[arg(long, global = true)]
    pub allow_relocated: bool,
    /// Output format (deterministic text default; never sniffs TTY).
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,
    #[command(subcommand)]
    pub subcommand: QuerySubcommand,
}

#[derive(Clone, Debug, Subcommand)]
pub enum QuerySubcommand {
    /// Compute static reverse-dependency blast radius for a module or file.
    BlastRadius(BlastRadiusArgs),
    /// Look up declared Hilt/Dagger/JSR-330 or Koin DI bindings for a nominal type.
    Di(DiArgs),
    /// Diff two exported Room schema versions within a snapshot.
    RoomDiff(RoomDiffArgs),
    /// Query source-declared AndroidManifest components or intent filters.
    Manifest(ManifestArgs),
    /// Trace a shortest static dependency path between two targets.
    Trace(TraceArgs),
    /// Inspect snapshot status, domain counts, unresolved reasons, and freshness.
    Status(StatusArgs),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum TargetKindArg {
    #[default]
    Auto,
    Module,
    File,
}

impl TargetKindArg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Module => "module",
            Self::File => "file",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum BlastSectionArg {
    #[default]
    Summary,
    #[value(aliases = ["compile_abi", "compile_abi_impact"])]
    CompileAbi,
    #[value(alias = "runtime_impact")]
    Runtime,
    #[value(alias = "compile_classpath")]
    CompileClasspath,
    #[value(alias = "runtime_classpath")]
    RuntimeClasspath,
    #[value(alias = "unit_test")]
    UnitTest,
    #[value(alias = "android_test")]
    AndroidTest,
    #[value(alias = "test_fixtures")]
    TestFixtures,
    #[value(alias = "screenshot_test")]
    ScreenshotTest,
    Processor,
    Lint,
    #[value(alias = "baseline_profile")]
    BaselineProfile,
    #[value(aliases = ["test_codegen", "test_codegen_impact"])]
    TestCodegen,
    Unresolved,
}

impl BlastSectionArg {
    pub const fn as_store_str(self) -> &'static str {
        match self {
            Self::Summary => "summary",
            Self::CompileAbi => "compile_abi_impact",
            Self::Runtime => "runtime_impact",
            Self::CompileClasspath => "compile_classpath",
            Self::RuntimeClasspath => "runtime_classpath",
            Self::UnitTest => "unit_test",
            Self::AndroidTest => "android_test",
            Self::TestFixtures => "test_fixtures",
            Self::ScreenshotTest => "screenshot_test",
            Self::Processor => "processor",
            Self::Lint => "lint",
            Self::BaselineProfile => "baseline_profile",
            Self::TestCodegen => "test_codegen_impact",
            Self::Unresolved => "unresolved",
        }
    }
}

fn parse_non_blank_arg(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Err("target must not be blank".to_string());
    }
    Ok(raw.to_string())
}

#[derive(Clone, Debug, Args)]
pub struct BlastRadiusArgs {
    /// Target module path (e.g. `:core:ui`), canonical module ID, or repo-relative file path.
    #[arg(value_parser = parse_non_blank_arg)]
    pub target: String,
    /// Target interpretation mode.
    #[arg(long, value_enum, default_value_t = TargetKindArg::Auto)]
    pub target_kind: TargetKindArg,
    /// Maximum reverse-dependency traversal depth (unbounded when omitted).
    #[arg(long)]
    pub max_depth: Option<u32>,
    /// Impact section to list (defaults to summary counts only).
    #[arg(long, value_enum, default_value_t = BlastSectionArg::Summary)]
    pub section: BlastSectionArg,
    /// Include test component edges during propagation.
    #[arg(long)]
    pub include_tests: bool,
    /// Suppress detailed unresolved rows (summary counts are always emitted).
    #[arg(long)]
    pub no_unresolved: bool,
    /// Maximum items per page (1..=50).
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u64).range(1..=50))]
    pub limit: u64,
    /// Opaque pagination cursor from a prior page.
    #[arg(long)]
    pub cursor: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum DiMatchModeArg {
    #[default]
    Auto,
    #[value(alias = "simple_name")]
    SimpleName,
    #[value(aliases = ["fqn", "exact_fqn"])]
    ExactFqn,
}

impl DiMatchModeArg {
    pub const fn as_store_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::SimpleName => "simple_name",
            Self::ExactFqn => "exact_fqn",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum DiFamilyArg {
    Dagger,
    Koin,
}

impl From<DiFamilyArg> for BindingFamily {
    fn from(value: DiFamilyArg) -> Self {
        match value {
            DiFamilyArg::Dagger => Self::Dagger,
            DiFamilyArg::Koin => Self::Koin,
        }
    }
}

/// Validates nominal DI type queries at the CLI boundary (exit `2` before repo/DB access).
fn parse_di_type_query(raw: &str) -> Result<String, String> {
    store::query::validate_di_type_query(raw, "auto")
        .map(|_| raw.to_string())
        .map_err(|msg| msg.to_string())
}

/// Validates cross-flag query constraints (such as `--match-mode simple-name` with a qualified
/// type name) before resolving paths or opening SQLite, so callers exit `2`.
pub fn validate_query_args(args: &QueryArgs) -> Result<(), String> {
    if let QuerySubcommand::Di(d) = &args.subcommand {
        store::query::validate_di_type_query(&d.type_query, d.match_mode.as_store_str())
            .map_err(|msg| msg.to_string())?;
    }
    Ok(())
}

fn parse_history_id(raw: &str) -> Result<RoomHistoryId, String> {
    RoomHistoryId::from_raw(raw).map_err(|e: IdError| format!("invalid --history-id: {e}"))
}

fn parse_export_root(raw: &str) -> Result<RepoPath, String> {
    RepoPath::new(raw).map_err(|e: RepoPathError| format!("invalid --export-root: {e}"))
}

fn parse_component_id(raw: &str) -> Result<ManifestComponentId, String> {
    ManifestComponentId::from_raw(raw).map_err(|e: IdError| format!("invalid --component-id: {e}"))
}

#[derive(Clone, Debug, Args)]
pub struct DiArgs {
    /// Nominal type name (simple name or exact FQN; generic type arguments are rejected).
    #[arg(value_parser = parse_di_type_query)]
    pub type_query: String,
    /// Type matching mode (`auto` treats names containing `.` as `exact_fqn`).
    #[arg(long, value_enum, default_value_t = DiMatchModeArg::Auto)]
    pub match_mode: DiMatchModeArg,
    /// Optional qualifier filter key.
    #[arg(long)]
    pub qualifier: Option<String>,
    /// Optional Gradle build ID filter.
    #[arg(long)]
    pub build_id: Option<String>,
    /// Optional Gradle module filter.
    #[arg(long)]
    pub module: Option<String>,
    /// Optional source set filter.
    #[arg(long)]
    pub source_set: Option<String>,
    /// Restrict to Dagger/Hilt/JSR-330 or Koin bindings.
    #[arg(long, value_enum)]
    pub family: Option<DiFamilyArg>,
    /// Include test and `@TestInstallIn` bindings (excluded by default).
    #[arg(long)]
    pub include_tests: bool,
    /// Exclude multibinding contributions.
    #[arg(long)]
    pub no_multibindings: bool,
    /// Suppress unresolved binding rows (counts and limitations are always emitted).
    #[arg(long)]
    pub no_unresolved: bool,
    /// Maximum items per page (1..=50).
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u64).range(1..=50))]
    pub limit: u64,
    /// Opaque pagination cursor from a prior page.
    #[arg(long)]
    pub cursor: Option<String>,
}

/// Room schema diff selector arguments.
///
/// Note: `--limit` and `--cursor` are intentionally NOT exposed here until `room_query`
/// and `store::query::load_room_diff_inputs` support a paginated continuation contract.
#[derive(Clone, Debug, Args)]
pub struct RoomDiffArgs {
    /// Canonical Room history ID selector (`room.history:...`).
    #[arg(long, value_parser = parse_history_id)]
    pub history_id: Option<RoomHistoryId>,
    /// Repo-relative Room schema export root directory.
    #[arg(long, value_parser = parse_export_root)]
    pub export_root: Option<RepoPath>,
    /// Database class FQN filter.
    #[arg(long)]
    pub database_fqn: Option<String>,
    /// Starting schema version (must be paired with `--to-version`).
    #[arg(long, requires = "to_version", value_parser = clap::value_parser!(i32).range(1..))]
    pub from_version: Option<i32>,
    /// Target schema version (must be paired with `--from-version`).
    #[arg(long, requires = "from_version", value_parser = clap::value_parser!(i32).range(1..))]
    pub to_version: Option<i32>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum ManifestViewArg {
    #[default]
    Components,
    #[value(alias = "intent_filters")]
    IntentFilters,
}

impl ManifestViewArg {
    pub const fn as_store_str(self) -> &'static str {
        match self {
            Self::Components => "components",
            Self::IntentFilters => "intent_filters",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum ManifestComponentKindArg {
    Activity,
    #[value(alias = "activity_alias")]
    ActivityAlias,
    Service,
    Receiver,
    Provider,
}

impl From<ManifestComponentKindArg> for ManifestComponentKind {
    fn from(value: ManifestComponentKindArg) -> Self {
        match value {
            ManifestComponentKindArg::Activity => Self::Activity,
            ManifestComponentKindArg::ActivityAlias => Self::ActivityAlias,
            ManifestComponentKindArg::Service => Self::Service,
            ManifestComponentKindArg::Receiver => Self::Receiver,
            ManifestComponentKindArg::Provider => Self::Provider,
        }
    }
}

#[derive(Clone, Debug, Args)]
pub struct ManifestArgs {
    /// Result view (`components` or `intent-filters` / `intent_filters`).
    #[arg(long, value_enum, default_value_t = ManifestViewArg::Components)]
    pub view: ManifestViewArg,
    /// Restrict to a specific manifest component ID (`android.component:...`).
    #[arg(long, value_parser = parse_component_id)]
    pub component_id: Option<ManifestComponentId>,
    /// Filter by Gradle module.
    #[arg(long)]
    pub module: Option<String>,
    /// Filter by registered source set (paired with `--module` when both are provided).
    #[arg(long)]
    pub source_set: Option<String>,
    /// Filter by manifest component kind.
    #[arg(long, value_enum)]
    pub component_kind: Option<ManifestComponentKindArg>,
    /// Restrict to explicitly exported components.
    #[arg(long)]
    pub exported_only: bool,
    /// Filter by intent-filter action.
    #[arg(long)]
    pub action: Option<String>,
    /// Filter by intent-filter `<data android:scheme>`.
    #[arg(long)]
    pub scheme: Option<String>,
    /// Filter by intent-filter `<data android:host>`.
    #[arg(long)]
    pub host: Option<String>,
    /// Filter by intent-filter `<data android:port>`.
    #[arg(long)]
    pub port: Option<String>,
    /// Filter by intent-filter `<data android:mimeType>`.
    #[arg(long)]
    pub mime_type: Option<String>,
    /// Filter by intent-filter `<data android:pathPrefix>`.
    #[arg(long)]
    pub path_prefix: Option<String>,
    /// Filter by required component permission.
    #[arg(long)]
    pub permission: Option<String>,
    /// Suppress unresolved exposure rows (counts and limitations are always emitted).
    #[arg(long)]
    pub no_unresolved: bool,
    /// Maximum items per page (1..=50).
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u64).range(1..=50))]
    pub limit: u64,
    /// Opaque pagination cursor from a prior page.
    #[arg(long)]
    pub cursor: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum TraceToKindArg {
    #[default]
    Auto,
    Module,
    External,
}

impl TraceToKindArg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Module => "module",
            Self::External => "external",
        }
    }
}

#[derive(Clone, Debug, Args)]
pub struct TraceArgs {
    /// Source module path or canonical module ID.
    #[arg(value_parser = parse_non_blank_arg)]
    pub from: String,
    /// Destination module path, canonical ID, or external coordinate.
    #[arg(value_parser = parse_non_blank_arg)]
    pub to: String,
    /// Destination target interpretation mode.
    #[arg(long, value_enum, default_value_t = TraceToKindArg::Auto)]
    pub to_kind: TraceToKindArg,
    /// Maximum path hop count (0..=30).
    #[arg(long, default_value_t = 12, value_parser = clap::value_parser!(u64).range(0..=30))]
    pub max_hops: u64,
    /// Include test component edges during path search.
    #[arg(long)]
    pub include_tests: bool,
    /// Exclude unresolved edges during Pass 2 search.
    #[arg(long)]
    pub no_unresolved: bool,
}

#[derive(Clone, Debug, Args)]
pub struct StatusArgs {
    /// Perform full re-discovery and SHA-256 content verification outside the read transaction.
    #[arg(long)]
    pub verify: bool,
    /// Omit the top unresolved reasons breakdown.
    #[arg(long)]
    pub no_top_unresolved: bool,
    /// Maximum number of unresolved reason buckets to return (0..=50).
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(0..=50))]
    pub unresolved_limit: u64,
}

#[derive(Clone, Debug, Args)]
pub struct DiffArgs {
    /// Path to the base published SQLite snapshot.
    #[arg(long)]
    pub base_db: PathBuf,
    /// Path to the head published SQLite snapshot.
    #[arg(long)]
    pub head_db: PathBuf,
    /// Permit comparing snapshots with different `root_project_name` values.
    #[arg(long)]
    pub allow_different_project: bool,
    /// Output format (deterministic text default; never sniffs TTY).
    #[arg(long, value_enum, default_value_t = DiffOutputFormat::Text)]
    pub format: DiffOutputFormat,
}

impl DiffArgs {
    pub fn to_options(&self) -> DiffOptions {
        DiffOptions {
            base_db: self.base_db.clone(),
            head_db: self.head_db.clone(),
            allow_different_project: self.allow_different_project,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum ExtractorKindArg {
    Modules,
    RoomSchema,
    Di,
    Manifest,
}

impl From<ExtractorKindArg> for ExtractorKind {
    fn from(value: ExtractorKindArg) -> Self {
        match value {
            ExtractorKindArg::Modules => Self::Modules,
            ExtractorKindArg::RoomSchema => Self::RoomSchema,
            ExtractorKindArg::Di => Self::Di,
            ExtractorKindArg::Manifest => Self::Manifest,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum ExtractorViewArg {
    Di,
    Graph,
}

impl From<ExtractorViewArg> for ExtractorView {
    fn from(value: ExtractorViewArg) -> Self {
        match value {
            ExtractorViewArg::Di => Self::Di,
            ExtractorViewArg::Graph => Self::Graph,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum CompletenessArg {
    Strict,
    Exploration,
}

impl CompletenessArg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Exploration => "exploration",
        }
    }
}

#[derive(Clone, Debug, Args)]
pub struct ProjectionsEmitArgs {
    /// Extractor domain to emit.
    #[arg(long, value_enum)]
    pub extractor: ExtractorKindArg,
    /// View selector (allowed only with `--extractor di`).
    #[arg(long, value_enum)]
    pub view: Option<ExtractorViewArg>,
    /// Contract version (mandatory with `--projections-stdin`; defaults to 1 with `--repo`).
    #[arg(long)]
    pub contract: Option<u32>,
    /// Completeness policy override.
    #[arg(long, value_enum)]
    pub completeness: Option<CompletenessArg>,
    /// Read a `projections` extractor request JSON document from stdin.
    #[arg(long, conflicts_with_all = ["repo", "out"])]
    pub projections_stdin: bool,
    /// Standalone repository root path (mutually exclusive with `--projections-stdin`).
    #[arg(long, conflicts_with = "projections_stdin")]
    pub repo: Option<PathBuf>,
    /// Output file path for standalone `--repo` mode.
    #[arg(long, requires = "repo", conflicts_with = "projections_stdin")]
    pub out: Option<PathBuf>,
    #[command(flatten)]
    pub gradle_settings: GradleSettingsArgs,
}

impl ProjectionsEmitArgs {
    /// Validates cross-flag rules and converts into [`ProjectionsEmitOptions`].
    ///
    /// Returns a concise usage error message (mapped to exit code `2`) on violation.
    pub fn validate_into_options(&self) -> Result<ProjectionsEmitOptions, String> {
        if !self.projections_stdin && self.repo.is_none() {
            return Err(
                "specify exactly one of --projections-stdin or --repo <PATH>".to_string(),
            );
        }
        if self.view.is_some() && self.extractor != ExtractorKindArg::Di {
            return Err("--view is only allowed with --extractor di".to_string());
        }
        let contract = if self.projections_stdin {
            self.contract.ok_or_else(|| {
                "--contract <N> is required with --projections-stdin".to_string()
            })?
        } else {
            self.contract.unwrap_or(PROJECTIONS_CONTRACT_VERSION)
        };
        Ok(ProjectionsEmitOptions {
            extractor: self.extractor.into(),
            view: self.view.map(Into::into),
            contract,
            completeness: self.completeness.map(|c| c.as_str().to_string()),
            projections_stdin: self.projections_stdin,
            repo_root: self.repo.clone(),
            out_path: self.out.clone(),
            gradle_settings: self.gradle_settings.to_config(),
        })
    }
}

#[derive(Clone, Debug, Args)]
pub struct McpArgs {
    #[command(subcommand)]
    pub command: McpSubcommand,
}

#[derive(Clone, Debug, Subcommand)]
pub enum McpSubcommand {
    /// Serve read-only graph queries over stdio JSON-RPC 2.0.
    Serve(McpServeArgs),
}

#[derive(Clone, Debug, Args)]
pub struct McpServeArgs {
    /// Path to the Android repository/project root.
    #[arg(long)]
    pub repo: PathBuf,
    /// Optional explicit SQLite database path (defaults to per-user cache keyed by canonical root).
    #[arg(long)]
    pub db: Option<PathBuf>,
}

impl McpServeArgs {
    pub fn to_options(&self) -> McpServeOptions {
        McpServeOptions {
            repo_root: self.repo.clone(),
            db_path: self.db.clone(),
        }
    }
}

#[derive(Clone, Debug, Args)]
pub struct DoctorArgs {
    /// Optional path to the Android repository/project root.
    #[arg(long)]
    pub repo: Option<PathBuf>,
    /// Optional explicit SQLite database path.
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Run full content verification against the indexed snapshot.
    #[arg(long)]
    pub verify: bool,
    /// Output format (deterministic text default; never sniffs TTY).
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,
    #[command(flatten)]
    pub gradle_settings: GradleSettingsArgs,
}

impl DoctorArgs {
    pub fn to_options(&self) -> DoctorOptions {
        DoctorOptions {
            repo_root: self.repo.clone(),
            db_path: self.db.clone(),
            verify: self.verify,
            gradle_settings: self.gradle_settings.to_config(),
        }
    }
}

/// Helper to determine JSON output mode for exit-code-1 error formatting before dispatch.
pub fn json_error_format_for(cmd: &Commands) -> bool {
    match cmd {
        Commands::Index(a) => a.format == OutputFormat::Json,
        Commands::Query(a) => a.format == OutputFormat::Json,
        Commands::Diff(a) => a.format == DiffOutputFormat::Json,
        Commands::Doctor(a) => a.format == OutputFormat::Json,
        Commands::ProjectionsEmit(_) | Commands::Mcp(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(args)
    }

    #[test]
    fn index_defaults_and_flags() {
        let cli = parse(&["android-graph", "index"]).unwrap();
        let Commands::Index(a) = cli.command else {
            panic!("expected index");
        };
        assert_eq!(a.repo, PathBuf::from("."));
        assert!(a.db.is_none());
        assert!(!a.full);
        assert_eq!(a.format, OutputFormat::Text);

        let cli2 = parse(&[
            "android-graph",
            "index",
            "--repo",
            "proj",
            "--db",
            "out.db",
            "--full",
            "--format",
            "json",
        ])
        .unwrap();
        let Commands::Index(a2) = cli2.command else {
            panic!("expected index");
        };
        assert_eq!(a2.repo, PathBuf::from("proj"));
        assert_eq!(a2.db, Some(PathBuf::from("out.db")));
        assert!(a2.full);
        assert_eq!(a2.format, OutputFormat::Json);
    }

    #[test]
    fn query_blast_radius_all_flags_and_aliases() {
        let cli = parse(&[
            "android-graph",
            "query",
            "--repo",
            "r",
            "--db",
            "g.db",
            "--allow-relocated",
            "--format",
            "json",
            "blast-radius",
            ":core:ui",
            "--target-kind",
            "module",
            "--max-depth",
            "3",
            "--section",
            "compile-abi",
            "--include-tests",
            "--no-unresolved",
            "--limit",
            "25",
            "--cursor",
            "abc",
        ])
        .unwrap();
        let Commands::Query(q) = cli.command else {
            panic!("expected query");
        };
        assert!(q.allow_relocated);
        assert_eq!(q.format, OutputFormat::Json);
        let QuerySubcommand::BlastRadius(b) = q.subcommand else {
            panic!("expected blast-radius");
        };
        assert_eq!(b.target, ":core:ui");
        assert_eq!(b.target_kind, TargetKindArg::Module);
        assert_eq!(b.max_depth, Some(3));
        assert_eq!(b.section.as_store_str(), "compile_abi_impact");
        assert!(b.include_tests);
        assert!(b.no_unresolved);
        assert_eq!(b.limit, 25);
        assert_eq!(b.cursor.as_deref(), Some("abc"));

        for (raw, expected) in [
            ("compile_abi", "compile_abi_impact"),
            ("compile_abi_impact", "compile_abi_impact"),
            ("runtime_impact", "runtime_impact"),
            ("test_codegen", "test_codegen_impact"),
            ("test_codegen_impact", "test_codegen_impact"),
        ] {
            let c = parse(&["agm", "query", "blast-radius", ":app", "--section", raw]).unwrap();
            let Commands::Query(q2) = c.command else {
                panic!("expected query");
            };
            let QuerySubcommand::BlastRadius(b2) = q2.subcommand else {
                panic!("expected blast-radius");
            };
            assert_eq!(b2.section.as_store_str(), expected);
        }

        assert!(parse(&["agm", "query", "blast-radius", ":app", "--limit", "0"]).is_err());
        assert!(parse(&["agm", "query", "blast-radius", ":app", "--limit", "51"]).is_err());
        assert!(parse(&["agm", "query", "blast-radius", " "]).is_err());
        assert!(parse(&["agm", "query", "trace", ":app", ""]).is_err());
        assert!(parse(&["agm", "query", "trace", "   ", ":core"]).is_err());
    }

    #[test]
    fn query_di_aliases_and_boundary_validation() {
        for (raw, expected) in [
            ("simple-name", "simple_name"),
            ("simple_name", "simple_name"),
            ("exact-fqn", "exact_fqn"),
            ("exact_fqn", "exact_fqn"),
            ("fqn", "exact_fqn"),
        ] {
            let c = parse(&["agm", "query", "di", "Repo", "--match-mode", raw]).unwrap();
            let Commands::Query(q) = c.command else {
                panic!("expected query");
            };
            let QuerySubcommand::Di(d) = q.subcommand else {
                panic!("expected di");
            };
            assert_eq!(d.match_mode.as_store_str(), expected);
        }

        // Unsupported `suffix` mode and generic/empty DI queries rejected at clap boundary (exit 2).
        assert!(parse(&["agm", "query", "di", "Repo", "--match-mode", "suffix"]).is_err());
        assert!(parse(&["agm", "query", "di", "Repository<User>", "--format", "json"]).is_err());
        assert!(parse(&["agm", "query", "di", "   "]).is_err());
    }

    #[test]
    fn query_room_diff_manifest_trace_status_and_boundary_validation() {
        let room = parse(&[
            "android-graph",
            "query",
            "room-diff",
            "--history-id",
            "room.history:h1",
            "--export-root",
            "app/schemas",
            "--database-fqn",
            "com.example.Db",
            "--from-version",
            "1",
            "--to-version",
            "2",
        ])
        .unwrap();
        let Commands::Query(q) = room.command else {
            panic!("expected query");
        };
        let QuerySubcommand::RoomDiff(r) = q.subcommand else {
            panic!("expected room-diff");
        };
        assert_eq!(r.from_version, Some(1));
        assert_eq!(r.to_version, Some(2));
        assert!(r.history_id.is_some());
        assert!(r.export_root.is_some());

        // Canonical empty repo root `""` is distinct from omitted `None`.
        let room_root = parse(&["agm", "query", "room-diff", "--export-root", ""]).unwrap();
        let Commands::Query(qr) = room_root.command else {
            panic!("expected query");
        };
        let QuerySubcommand::RoomDiff(rr) = qr.subcommand else {
            panic!("expected room-diff");
        };
        assert_eq!(rr.export_root, Some(RepoPath::root()));
        let room_none = parse(&["agm", "query", "room-diff"]).unwrap();
        let Commands::Query(qn) = room_none.command else {
            panic!("expected query");
        };
        let QuerySubcommand::RoomDiff(rn) = qn.subcommand else {
            panic!("expected room-diff");
        };
        assert_eq!(rn.export_root, None);

        // Partial version pairs, non-positive versions, dead pagination flags, and invalid typed IDs rejected at clap boundary.
        assert!(parse(&["agm", "query", "room-diff", "--from-version", "1"]).is_err());
        assert!(parse(&["agm", "query", "room-diff", "--to-version", "2"]).is_err());
        assert!(parse(&["agm", "query", "room-diff", "--from-version", "0", "--to-version", "1"]).is_err());
        assert!(parse(&["agm", "query", "room-diff", "--from-version", "1", "--to-version", "0"]).is_err());
        assert!(parse(&["agm", "query", "room-diff", "--from-version", "-1", "--to-version", "2"]).is_err());
        assert!(parse(&["agm", "query", "room-diff", "--limit", "10"]).is_err());
        assert!(parse(&["agm", "query", "room-diff", "--cursor", "abc"]).is_err());
        assert!(
            parse(&[
                "agm",
                "query",
                "room-diff",
                "--history-id",
                "bad",
                "--repo",
                "/definitely/missing",
            ])
            .is_err()
        );
        assert!(parse(&["agm", "query", "room-diff", "--export-root", "../escape"]).is_err());

        // Manifest supports both kebab-case and underscore spellings, and validates component IDs at parse time.
        let man = parse(&[
            "android-graph",
            "query",
            "manifest",
            "--view",
            "intent_filters",
            "--component-id",
            "android.component:c1",
            "--module",
            ":app",
            "--source-set",
            "main",
            "--component-kind",
            "activity_alias",
            "--exported-only",
            "--action",
            "android.intent.action.VIEW",
            "--scheme",
            "https",
            "--host",
            "example.com",
            "--port",
            "443",
            "--mime-type",
            "text/plain",
            "--path-prefix",
            "/items",
            "--permission",
            "com.example.PERM",
            "--no-unresolved",
            "--limit",
            "5",
        ])
        .unwrap();
        let Commands::Query(qm) = man.command else {
            panic!("expected query");
        };
        let QuerySubcommand::Manifest(m) = qm.subcommand else {
            panic!("expected manifest");
        };
        assert_eq!(m.view.as_store_str(), "intent_filters");
        assert_eq!(m.component_kind, Some(ManifestComponentKindArg::ActivityAlias));
        assert!(m.exported_only);
        assert!(m.no_unresolved);
        assert!(m.component_id.is_some());
        assert!(
            parse(&[
                "agm",
                "query",
                "manifest",
                "--component-id",
                "invalid",
                "--repo",
                "/definitely/missing",
            ])
            .is_err()
        );

        let tr = parse(&[
            "android-graph",
            "query",
            "trace",
            ":app",
            ":core:net",
            "--to-kind",
            "module",
            "--max-hops",
            "8",
            "--include-tests",
            "--no-unresolved",
        ])
        .unwrap();
        let Commands::Query(qt) = tr.command else {
            panic!("expected query");
        };
        let QuerySubcommand::Trace(t) = qt.subcommand else {
            panic!("expected trace");
        };
        assert_eq!(t.from, ":app");
        assert_eq!(t.to, ":core:net");
        assert_eq!(t.max_hops, 8);
        assert!(parse(&["agm", "query", "trace", ":a", ":b", "--max-hops", "31"]).is_err());

        let st = parse(&[
            "android-graph",
            "query",
            "status",
            "--verify",
            "--no-top-unresolved",
            "--unresolved-limit",
            "0",
        ])
        .unwrap();
        let Commands::Query(qs) = st.command else {
            panic!("expected query");
        };
        let QuerySubcommand::Status(s) = qs.subcommand else {
            panic!("expected status");
        };
        assert!(s.verify);
        assert!(s.no_top_unresolved);
        assert_eq!(s.unresolved_limit, 0);
    }

    #[test]
    fn diff_mcp_doctor_and_projections_validation() {
        let d = parse(&[
            "android-graph",
            "diff",
            "--base-db",
            "base.db",
            "--head-db",
            "head.db",
            "--allow-different-project",
            "--format",
            "markdown",
        ])
        .unwrap();
        let Commands::Diff(da) = d.command else {
            panic!("expected diff");
        };
        assert!(da.allow_different_project);
        assert_eq!(da.format, DiffOutputFormat::Markdown);

        let m = parse(&["android-graph", "mcp", "serve", "--repo", "proj", "--db", "g.db"]).unwrap();
        let Commands::Mcp(ma) = m.command else {
            panic!("expected mcp");
        };
        let McpSubcommand::Serve(sa) = ma.command;
        assert_eq!(sa.repo, PathBuf::from("proj"));
        assert_eq!(sa.db, Some(PathBuf::from("g.db")));

        let doc = parse(&[
            "android-graph",
            "doctor",
            "--repo",
            "proj",
            "--verify",
            "--format",
            "json",
        ])
        .unwrap();
        let Commands::Doctor(doc_a) = doc.command else {
            panic!("expected doctor");
        };
        assert!(doc_a.verify);
        assert_eq!(doc_a.format, OutputFormat::Json);

        let p_missing_contract = parse(&[
            "android-graph",
            "projections-emit",
            "--extractor",
            "modules",
            "--projections-stdin",
        ])
        .unwrap();
        let Commands::ProjectionsEmit(pa) = p_missing_contract.command else {
            panic!("expected projections-emit");
        };
        assert!(pa.validate_into_options().is_err());

        let p_stdin = parse(&[
            "android-graph",
            "projections-emit",
            "--extractor",
            "di",
            "--view",
            "graph",
            "--contract",
            "1",
            "--completeness",
            "exploration",
            "--projections-stdin",
        ])
        .unwrap();
        let Commands::ProjectionsEmit(pa2) = p_stdin.command else {
            panic!("expected projections-emit");
        };
        let opts = pa2.validate_into_options().unwrap();
        assert_eq!(opts.extractor, ExtractorKind::Di);
        assert_eq!(opts.view, Some(ExtractorView::Graph));
        assert_eq!(opts.contract, 1);
        assert_eq!(opts.completeness.as_deref(), Some("exploration"));
        assert!(opts.projections_stdin);

        let p_repo = parse(&[
            "android-graph",
            "projections-emit",
            "--extractor",
            "room-schema",
            "--repo",
            "proj",
            "--out",
            "out.json",
        ])
        .unwrap();
        let Commands::ProjectionsEmit(pa3) = p_repo.command else {
            panic!("expected projections-emit");
        };
        let opts3 = pa3.validate_into_options().unwrap();
        assert_eq!(opts3.contract, PROJECTIONS_CONTRACT_VERSION);
        assert_eq!(opts3.out_path, Some(PathBuf::from("out.json")));

        let p_bad_view = parse(&[
            "android-graph",
            "projections-emit",
            "--extractor",
            "manifest",
            "--view",
            "graph",
            "--repo",
            "proj",
        ])
        .unwrap();
        let Commands::ProjectionsEmit(pa4) = p_bad_view.command else {
            panic!("expected projections-emit");
        };
        assert!(pa4.validate_into_options().is_err());

        let p_neither = parse(&["android-graph", "projections-emit", "--extractor", "modules"]).unwrap();
        let Commands::ProjectionsEmit(pa5) = p_neither.command else {
            panic!("expected projections-emit");
        };
        assert!(pa5.validate_into_options().is_err());

        assert!(
            parse(&[
                "android-graph",
                "projections-emit",
                "--extractor",
                "modules",
                "--projections-stdin",
                "--repo",
                "proj",
                "--contract",
                "1",
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "android-graph",
                "projections-emit",
                "--extractor",
                "modules",
                "--projections-stdin",
                "--out",
                "out.json",
                "--contract",
                "1",
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "android-graph",
                "projections-emit",
                "--extractor",
                "modules",
                "--out",
                "out.json",
            ])
            .is_err()
        );
    }

    #[test]
    fn cli_di_validation_matches_mcp_rules() {
        for bad in [" Foo", "Foo ", "foo..bar", "123Bad", "foo/bar", "List<String>"] {
            assert!(
                parse(&["android-graph", "query", "di", bad]).is_err(),
                "expected clap parse rejection for {bad:?}"
            );
        }
        let qualified_simple = parse(&[
            "android-graph",
            "query",
            "di",
            "com.example.Foo",
            "--match-mode",
            "simple-name",
        ])
        .unwrap();
        let Commands::Query(qa) = qualified_simple.command else {
            panic!("expected query");
        };
        assert!(
            validate_query_args(&qa).is_err(),
            "simple-name with qualified name must fail validate_query_args"
        );

        let valid_auto = parse(&["android-graph", "query", "di", "com.example.Foo"]).unwrap();
        let Commands::Query(qa_ok) = valid_auto.command else {
            panic!("expected query");
        };
        assert!(validate_query_args(&qa_ok).is_ok());
    }
}
