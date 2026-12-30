//! Optional repository-level `.android-graph.toml` configuration loader and validator.

use std::fs;
use std::path::Path;

pub use analysis::contracts::RepoConfig;
use analysis::gradle::is_valid_gradle_configuration_name;
use analysis::source::RepoPath;
use globset::GlobBuilder;

use crate::types::AppError;

pub const CONFIG_FILE_NAME: &str = ".android-graph.toml";

/// Loads optional `<repo_root>/.android-graph.toml`, failing loud on invalid TOML or unknown keys.
pub fn load_repo_config(repo_root: &Path) -> Result<RepoConfig, AppError> {
    let path = repo_root.join(CONFIG_FILE_NAME);
    if !path.exists() {
        return Ok(RepoConfig::default());
    }
    let raw = fs::read_to_string(&path).map_err(|e| AppError::Io(e.to_string()))?;
    parse_repo_config(&raw)
}

/// Parses and validates raw `.android-graph.toml` content strictly (`deny_unknown_fields`).
pub fn parse_repo_config(raw: &str) -> Result<RepoConfig, AppError> {
    let cfg: RepoConfig = toml::from_str(raw)
        .map_err(|e| AppError::InvalidArgument(format!("invalid {CONFIG_FILE_NAME}: {e}")))?;
    validate_repo_config(&cfg)?;
    Ok(cfg)
}

fn validate_repo_config(cfg: &RepoConfig) -> Result<(), AppError> {
    for pat in &cfg.discovery.exclude_paths {
        validate_relative_glob(pat, "discovery.exclude_paths")?;
    }
    for pat in &cfg.gradle.settings.include_globs {
        validate_relative_glob(pat, "gradle.settings.include_globs")?;
    }
    for dir in &cfg.room.schema_dirs {
        RepoPath::new_non_empty(dir).map_err(|_| {
            AppError::InvalidArgument(format!(
                "invalid {CONFIG_FILE_NAME}: room.schema_dirs entry '{dir}' must be a valid repo-relative path"
            ))
        })?;
    }
    for helper in &cfg.gradle.dependencies.external_helpers {
        validate_kotlin_ident(helper, "gradle.dependencies.external_helpers")?;
    }
    for cfg_name in cfg.gradle.dependencies.custom_configurations.keys() {
        if !is_valid_gradle_configuration_name(cfg_name) {
            return Err(AppError::InvalidArgument(format!(
                "invalid {CONFIG_FILE_NAME}: gradle.dependencies.custom_configurations key '{cfg_name}' is not a valid configuration name"
            )));
        }
    }
    for (field, set) in [
        ("di.koin.single_type_arg_helpers", &cfg.di.koin.single_type_arg_helpers),
        ("di.koin.factory_type_arg_helpers", &cfg.di.koin.factory_type_arg_helpers),
        ("di.koin.scoped_type_arg_helpers", &cfg.di.koin.scoped_type_arg_helpers),
    ] {
        for helper in set {
            validate_kotlin_ident(helper, field)?;
        }
    }
    for (k, v) in &cfg.manifest.placeholders {
        let key_ok = !k.is_empty()
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if !key_ok {
            return Err(AppError::InvalidArgument(format!(
                "invalid {CONFIG_FILE_NAME}: manifest.placeholders key '{k}' is invalid"
            )));
        }
        if v.contains("${") {
            return Err(AppError::InvalidArgument(format!(
                "invalid {CONFIG_FILE_NAME}: manifest.placeholders value for '{k}' must not contain '${{'"
            )));
        }
    }
    Ok(())
}

fn validate_relative_glob(pat: &str, field: &str) -> Result<(), AppError> {
    if pat.trim().is_empty() || pat.starts_with('/') || pat.split('/').any(|s| s == "..") {
        return Err(AppError::InvalidArgument(format!(
            "invalid {CONFIG_FILE_NAME}: {field} pattern '{pat}' must be a non-empty relative glob without '..'"
        )));
    }
    GlobBuilder::new(pat)
        .literal_separator(true)
        .build()
        .map_err(|e| {
            AppError::InvalidArgument(format!(
                "invalid {CONFIG_FILE_NAME}: {field} pattern '{pat}' is invalid glob: {e}"
            ))
        })?;
    Ok(())
}

fn validate_kotlin_ident(name: &str, field: &str) -> Result<(), AppError> {
    let mut chars = name.chars();
    let ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !ok {
        return Err(AppError::InvalidArgument(format!(
            "invalid {CONFIG_FILE_NAME}: {field} entry '{name}' must be a plain Kotlin identifier"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use analysis::contracts::CustomConfigRole;

    use super::*;

    #[test]
    fn parses_full_repo_config_and_reports_tier_b_assumptions() {
        let cfg = parse_repo_config(
            r#"
[discovery]
exclude_paths = ["**/screenshots/**"]

[gradle.settings]
include_calls = ["includeModules"]
include_tree_calls = ["includeModuleTrees"]
include_globs = ["feature/*/*"]
ignore_dirs = ["screenshots"]

[gradle.dependencies]
custom_configurations = { customTestClasses = "unit_test" }
external_helpers = ["library"]

[di.koin]
single_type_arg_helpers = ["singleApi"]
factory_type_arg_helpers = ["factoryApi"]
scoped_type_arg_helpers = ["scopedApi"]

[room]
schema_dirs = ["core/db/schemas"]

[manifest]
placeholders = { applicationId = "com.example.app" }
"#,
        )
        .expect("valid config");
        assert!(cfg.gradle.settings.include_calls.contains("includeModules"));
        assert!(cfg.gradle.settings.include_globs.contains("feature/*/*"));
        assert_eq!(
            cfg.gradle.dependencies.custom_configurations.get("customTestClasses"),
            Some(&CustomConfigRole::UnitTest)
        );
        assert!(cfg.di.koin.single_type_arg_helpers.contains("singleApi"));
        assert!(cfg.room.schema_dirs.contains("core/db/schemas"));
        assert_eq!(
            cfg.manifest.placeholders.get("applicationId").map(String::as_str),
            Some("com.example.app")
        );

        let assumptions = cfg.tier_b_assumptions();
        assert_eq!(assumptions.len(), 4);
        assert_eq!(assumptions[0].domain, "discovery");
        assert_eq!(assumptions[1].kind, "custom_configuration");
        assert_eq!(assumptions[2].kind, "external_helper");
        assert_eq!(assumptions[3].domain, "manifest");
    }

    #[test]
    fn rejects_unknown_keys_and_invalid_values() {
        for bad in [
            "[gradle.settings]\nunknown_key = true\n",
            "[discovery]\nexclude_paths = [\"/abs/**\"]\n",
            "[discovery]\nexclude_paths = [\"../escape/**\"]\n",
            "[gradle.settings]\ninclude_globs = [\"[invalid\"]\n",
            "[gradle.dependencies]\nexternal_helpers = [\"not-an-ident\"]\n",
            "[gradle.dependencies]\ncustom_configurations = { \"bad:name\" = \"unit_test\" }\n",
            "[di.koin]\nsingle_type_arg_helpers = [\"1bad\"]\n",
            "[room]\nschema_dirs = [\"../schemas\"]\n",
            "[manifest]\nplaceholders = { applicationId = \"${recursive}\" }\n",
        ] {
            assert!(parse_repo_config(bad).is_err(), "expected error for:\n{bad}");
        }
    }
}
