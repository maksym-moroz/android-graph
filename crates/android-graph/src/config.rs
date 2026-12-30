//! Optional repository-level `.android-graph.toml` configuration loader.

use std::fs;
use std::path::Path;

use analysis::contracts::GradleSettingsConfig;
use serde::Deserialize;

use crate::types::AppError;

pub const CONFIG_FILE_NAME: &str = ".android-graph.toml";

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    #[serde(default)]
    pub gradle: GradleConfig,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GradleConfig {
    #[serde(default)]
    pub settings: GradleSettingsConfig,
}

/// Loads optional `<repo_root>/.android-graph.toml`, failing loud on invalid TOML or unknown keys.
pub fn load_repo_config(repo_root: &Path) -> Result<RepoConfig, AppError> {
    let path = repo_root.join(CONFIG_FILE_NAME);
    if !path.exists() {
        return Ok(RepoConfig::default());
    }
    let raw = fs::read_to_string(&path).map_err(|e| AppError::Io(e.to_string()))?;
    parse_repo_config(&raw)
}

/// Parses raw `.android-graph.toml` content strictly (`deny_unknown_fields`).
pub fn parse_repo_config(raw: &str) -> Result<RepoConfig, AppError> {
    toml::from_str(raw)
        .map_err(|e| AppError::InvalidArgument(format!("invalid {CONFIG_FILE_NAME}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gradle_settings_config_and_rejects_unknown_keys() {
        let cfg = parse_repo_config(
            r#"
[gradle.settings]
include_calls = ["includeModules"]
include_tree_calls = ["includeModuleTrees"]
ignore_dirs = ["screenshots"]
"#,
        )
        .expect("valid config");
        assert!(cfg.gradle.settings.include_calls.contains("includeModules"));
        assert!(
            cfg.gradle
                .settings
                .include_tree_calls
                .contains("includeModuleTrees")
        );
        assert!(cfg.gradle.settings.ignore_dirs.contains("screenshots"));

        let err = parse_repo_config("[gradle.settings]\nunknown_key = true\n");
        assert!(err.is_err(), "unknown config key must fail loud");
    }
}
