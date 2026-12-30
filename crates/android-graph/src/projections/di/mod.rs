//! `android-di` (`--view di`, `architecture/v0` + `dependency-injection/v0`) and
//! `android-di-discovery` (`--view graph`, `graph/v0`) extractor frontend.

mod discovery_graph;
mod strict_di;

use analysis::contracts::{IntrinsicFile, ParserKind};

use crate::projections::protocol::{
    ExtractedRepo, ProjectionsContext, WireDiagnostic, WireExtraction, WireFailure,
};
use crate::types::ExtractorView;

pub const SCHEMA_DI: &str = "architecture/v0";
pub const VOCAB_DI: &str = "dependency-injection/v0";
pub const SCHEMA_GRAPH: &str = "graph/v0";

pub fn emit(
    ctx: &ProjectionsContext,
    repo: &ExtractedRepo,
    view: ExtractorView,
) -> Result<WireExtraction, WireFailure> {
    let intrinsic_errors = ctx.collect_intrinsic_issues(repo, true, |f| {
        matches!(f.parser_kind, ParserKind::Kotlin | ParserKind::Java)
    });

    let (_gradle_out, gradle_ctx) = ctx.resolve_gradle(repo);
    let pairs: Vec<(&IntrinsicFile, &analysis::model::di::DiFileFacts)> = repo
        .intrinsics
        .iter()
        .filter_map(|f| f.facts.di.as_ref().map(|d| (f, d)))
        .collect();
    let domain_out = analysis::di::resolve(
        [0u8; 32],
        &pairs,
        &repo.inventory,
        &gradle_ctx,
        &ctx.resolution_opts,
    );

    match view {
        ExtractorView::Di => strict_di::emit_di_vocabulary(ctx, &domain_out, intrinsic_errors),
        ExtractorView::Graph => {
            discovery_graph::emit_discovery_graph(ctx, &domain_out, intrinsic_errors)
        }
    }
}

pub(super) fn fail_at_node(
    ctx: &ProjectionsContext,
    node: Option<&analysis::contracts::NodeRecord>,
    summary: impl Into<String>,
    code: &str,
) -> WireFailure {
    let summary_str = summary.into();
    let mut wd = WireDiagnostic::message(&summary_str);
    wd.code = Some(code.to_string());
    if let Some(n) = node
        && let Some(ev) = n.evidence().first()
    {
        wd.path = Some(ctx.analysis_to_project_rel(&ev.path));
        wd.line = Some(ev.span.line());
        wd.column = Some(ev.span.col());
    }
    WireFailure::with_first(summary_str, wd)
}
