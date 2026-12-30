//! Optional repository-level `.android-graph.toml` configuration loader and validator.

use std::path::Path;

pub use analysis::contracts::RepoConfig;
use analysis::contracts::canonical_json_bytes;
use analysis::gradle::is_valid_gradle_configuration_name;
use analysis::source::RepoPath;
use globset::GlobBuilder;
use sha2::{Digest, Sha256};

use crate::source::{SourceIoError, read_optional_repo_file_safe};
use crate::types::AppError;

pub const CONFIG_FILE_NAME: &str = ".android-graph.toml";
const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024; // 1 MiB

/// Loads optional `<repo_root>/.android-graph.toml` through the symlink-safe bounded reader,
/// failing loud on invalid TOML, unknown keys, escaping/broken symlinks, or non-regular files.
pub fn load_repo_config(repo_root: &Path) -> Result<RepoConfig, AppError> {
    load_repo_config_with_hash(repo_root).map(|(cfg, _)| cfg)
}

/// Loads optional `<repo_root>/.android-graph.toml` and returns its canonical SHA-256 fingerprint.
///
/// The fingerprint covers ONLY the repository configuration (never CLI `--settings-*` overrides),
/// so freshness checks detect `.android-graph.toml` create/edit/delete without false positives.
pub fn load_repo_config_with_hash(repo_root: &Path) -> Result<(RepoConfig, [u8; 32]), AppError> {
    let cfg = match read_optional_repo_file_safe(repo_root, CONFIG_FILE_NAME, MAX_CONFIG_FILE_BYTES)
    {
        Ok(Some((bytes, _))) => {
            let raw = std::str::from_utf8(&bytes).map_err(|_| {
                AppError::InvalidConfig(format!("{CONFIG_FILE_NAME} is not valid UTF-8"))
            })?;
            parse_repo_config(raw)?
        }
        Ok(None) => RepoConfig::default(),
        Err(SourceIoError::FileTooLarge(_)) => {
            return Err(AppError::InvalidConfig(format!(
                "{CONFIG_FILE_NAME} exceeds maximum allowed size (1 MiB)"
            )));
        }
        Err(
            SourceIoError::PathOutsideRepo(_)
            | SourceIoError::SymlinkRejected(_)
            | SourceIoError::SymlinkCycle(_)
            | SourceIoError::NonRegularFile(_)
            | SourceIoError::Missing(_),
        ) => {
            return Err(AppError::InvalidConfig(format!(
                "{CONFIG_FILE_NAME} must be a regular in-repository file"
            )));
        }
        Err(e) => return Err(AppError::SourceIo(e)),
    };
    let hash = repo_config_hash(&cfg)?;
    Ok((cfg, hash))
}

/// Computes the deterministic canonical SHA-256 hash of a [`RepoConfig`].
pub fn repo_config_hash(cfg: &RepoConfig) -> Result<[u8; 32], AppError> {
    let bytes = canonical_json_bytes(cfg)
        .map_err(|e| AppError::InvalidConfig(format!("failed to hash {CONFIG_FILE_NAME}: {e}")))?;
    Ok(Sha256::digest(&bytes).into())
}

/// Parses and validates raw `.android-graph.toml` content strictly (`deny_unknown_fields`).
///
/// Sanitizes parser errors so raw file content lines are never echoed into CLI/doctor/protocol output.
pub fn parse_repo_config(raw: &str) -> Result<RepoConfig, AppError> {
    let cfg: RepoConfig = toml::from_str(raw).map_err(|e| {
        let safe_msg = sanitize_toml_error(e.message());
        AppError::InvalidConfig(format!("invalid {CONFIG_FILE_NAME}: {safe_msg}"))
    })?;
    validate_repo_config(&cfg)?;
    Ok(cfg)
}

fn sanitize_toml_error(raw: &str) -> String {
    let first_line = raw.lines().next().unwrap_or("TOML parse error");
    let cleaned: String = first_line
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(160)
        .collect();
    if cleaned.trim().is_empty() {
        "TOML parse error".to_string()
    } else {
        cleaned.trim().to_string()
    }
}

fn validate_repo_config(cfg: &RepoConfig) -> Result<(), AppError> {
    for pat in &cfg.discovery.exclude_paths {
        validate_relative_glob(pat, "discovery.exclude_paths")?;
    }
    for call in &cfg.gradle.settings.include_calls {
        validate_kotlin_ident(call, "gradle.settings.include_calls")?;
    }
    for call in &cfg.gradle.settings.include_tree_calls {
        validate_kotlin_ident(call, "gradle.settings.include_tree_calls")?;
        if cfg.gradle.settings.include_calls.contains(call) {
            return Err(AppError::InvalidConfig(format!(
                "invalid {CONFIG_FILE_NAME}: gradle.settings entry '{call}' cannot appear in both include_calls and include_tree_calls"
            )));
        }
    }
    for dir in &cfg.gradle.settings.ignore_dirs {
        if dir.is_empty()
            || dir != dir.trim()
            || dir == "."
            || dir == ".."
            || dir.contains('/')
            || dir.contains('\\')
            || dir.chars().any(char::is_control)
        {
            return Err(AppError::InvalidConfig(format!(
                "invalid {CONFIG_FILE_NAME}: gradle.settings.ignore_dirs entry must be a single directory name"
            )));
        }
    }
    for pat in &cfg.gradle.settings.include_globs {
        validate_relative_glob(pat, "gradle.settings.include_globs")?;
    }
    for dir in &cfg.room.schema_dirs {
        RepoPath::new_non_empty(dir).map_err(|_| {
            AppError::InvalidConfig(format!(
                "invalid {CONFIG_FILE_NAME}: room.schema_dirs entry '{dir}' must be a valid repo-relative path"
            ))
        })?;
    }
    for helper in &cfg.gradle.dependencies.external_helpers {
        validate_kotlin_ident(helper, "gradle.dependencies.external_helpers")?;
    }
    for cfg_name in cfg.gradle.dependencies.custom_configurations.keys() {
        if !is_valid_gradle_configuration_name(cfg_name) {
            return Err(AppError::InvalidConfig(format!(
                "invalid {CONFIG_FILE_NAME}: gradle.dependencies.custom_configurations key '{cfg_name}' is not a valid configuration name"
            )));
        }
    }
    let mut seen_koin_helpers = std::collections::BTreeSet::new();
    for (field, set) in [
        (
            "di.koin.single_type_arg_helpers",
            &cfg.di.koin.single_type_arg_helpers,
        ),
        (
            "di.koin.factory_type_arg_helpers",
            &cfg.di.koin.factory_type_arg_helpers,
        ),
        (
            "di.koin.scoped_type_arg_helpers",
            &cfg.di.koin.scoped_type_arg_helpers,
        ),
    ] {
        for helper in set {
            validate_kotlin_ident(helper, field)?;
            if !seen_koin_helpers.insert(helper.as_str()) {
                return Err(AppError::InvalidConfig(format!(
                    "invalid {CONFIG_FILE_NAME}: di.koin helper '{helper}' is declared in multiple helper sets"
                )));
            }
        }
    }
    for (k, v) in &cfg.manifest.placeholders {
        let key_ok = !k.is_empty()
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if !key_ok {
            return Err(AppError::InvalidConfig(format!(
                "invalid {CONFIG_FILE_NAME}: manifest.placeholders key '{k}' is invalid"
            )));
        }
        if v.contains("${") {
            return Err(AppError::InvalidConfig(format!(
                "invalid {CONFIG_FILE_NAME}: manifest.placeholders value for '{k}' must not contain '${{'"
            )));
        }
    }
    Ok(())
}

fn validate_relative_glob(pat: &str, field: &str) -> Result<(), AppError> {
    let bytes = pat.as_bytes();
    let has_win_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if pat.is_empty()
        || pat != pat.trim()
        || pat.starts_with('/')
        || pat.contains('\\')
        || pat.chars().any(char::is_control)
        || has_win_drive
        || pat.split('/').any(|s| s == "..")
    {
        return Err(AppError::InvalidConfig(format!(
            "invalid {CONFIG_FILE_NAME}: {field} pattern must be a non-empty relative POSIX glob without '..' or whitespace padding"
        )));
    }
    GlobBuilder::new(pat)
        .literal_separator(true)
        .build()
        .map_err(|_| {
            AppError::InvalidConfig(format!(
                "invalid {CONFIG_FILE_NAME}: {field} contains an invalid glob pattern"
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
        return Err(AppError::InvalidConfig(format!(
            "invalid {CONFIG_FILE_NAME}: {field} entry must be a plain Kotlin identifier"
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
