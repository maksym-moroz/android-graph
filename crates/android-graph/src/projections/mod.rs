//! Stateless `githubnext/projections` `protocolVersion: 0` Android Pack frontend.
//!
//! Zero SQLite, zero `$HOME`, zero implicit Gradle execution.
//! Flow: `read request -> scoped SafeFsReader -> pure analysis -> emit JSON -> exit`.

pub mod di;
pub mod gradle;
pub mod manifest;
pub mod protocol;
pub mod room;

#[cfg(test)]
mod tests;

use crate::projections::protocol::{
    ProjectionsContext, WireFailure, decode_stdin_request, publish_extraction, publish_failure,
};
use crate::types::{AppError, ExtractorKind, ExtractorView, ProjectionsEmitOptions};

/// Entrypoint for `android-graph projections-emit`.
///
/// Returns the process exit code (`0` on extraction success including `presence: "absent"`,
/// `1` on structured `protocolVersion: 0` failure report).
pub fn run_projections_emit(opts: &ProjectionsEmitOptions) -> Result<i32, AppError> {
    if opts.projections_stdin {
        // Decode stdin FIRST so any subsequent validation error (including `--view`, `--contract`,
        // `protocolVersion`, `git-objects`, bad `files.json`, or inaccessible repo) still publishes
        // its structured failure report to `result.file` when supplied!
        let (req_res, result_target) = decode_stdin_request();
        let target_ref = result_target.as_ref();

        if opts.view.is_some() && opts.extractor != ExtractorKind::Di {
            let fail = WireFailure::summary_only("--view is only valid with --extractor di");
            return publish_failure(&fail, target_ref, opts.out_path.as_deref());
        }

        let req = match req_res {
            Ok(r) => r,
            Err(fail) => return publish_failure(&fail, target_ref, opts.out_path.as_deref()),
        };

        let ctx = match ProjectionsContext::from_request(req, opts) {
            Ok(c) => c,
            Err(fail) => return publish_failure(&fail, target_ref, opts.out_path.as_deref()),
        };

        return execute_and_publish(&ctx, opts, target_ref);
    }

    if opts.view.is_some() && opts.extractor != ExtractorKind::Di {
        let fail = WireFailure::summary_only("--view is only valid with --extractor di");
        return publish_failure(&fail, None, opts.out_path.as_deref());
    }

    let ctx = match ProjectionsContext::from_standalone_repo(opts) {
        Ok(c) => c,
        Err(fail) => return publish_failure(&fail, None, opts.out_path.as_deref()),
    };

    execute_and_publish(&ctx, opts, None)
}

fn execute_and_publish(
    ctx: &ProjectionsContext,
    opts: &ProjectionsEmitOptions,
    result_target: Option<&crate::projections::protocol::RequestResultTarget>,
) -> Result<i32, AppError> {
    let repo = match ctx.extract_repository() {
        Ok(r) => r,
        Err(fail) => return publish_failure(&fail, result_target, opts.out_path.as_deref()),
    };

    let extraction = match opts.extractor {
        ExtractorKind::Modules => gradle::emit(ctx, &repo),
        ExtractorKind::RoomSchema => room::emit(ctx, &repo),
        ExtractorKind::Manifest => manifest::emit(ctx, &repo),
        ExtractorKind::Di => di::emit(ctx, &repo, opts.view.unwrap_or(ExtractorView::Di)),
    };

    match extraction {
        Ok(ext) => publish_extraction(&ext, result_target, opts.out_path.as_deref()),
        Err(fail) => publish_failure(&fail, result_target, opts.out_path.as_deref()),
    }
}
