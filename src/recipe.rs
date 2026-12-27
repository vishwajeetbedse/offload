#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::rules::RISK_LABELS;

const BUNDLED_RECIPES_TOML: [&str; 3] = [
    include_str!("../recipes/downloads.toml"),
    include_str!("../recipes/pip-cache.toml"),
    include_str!("../recipes/ollama-models.toml"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvVarName {
    PipCacheDir,
    OllamaModels,
}

impl EnvVarName {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PipCacheDir => "PIP_CACHE_DIR",
            Self::OllamaModels => "OLLAMA_MODELS",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownFolderName {
    Downloads,
}

impl KnownFolderName {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Downloads => "FOLDERID_Downloads",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SwitchOverOp {
    EnvVar { name: EnvVarName },
    KnownFolder { folder: KnownFolderName },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeMetadata {
    pub id: String,
    pub schema_version: String,
    pub app_name: String,
    pub risk_label: String,
    pub supported_method_summary: String,
    pub official_docs_url: String,
    pub requires_elevation: bool,
    pub reversible_until: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectSpec {
    pub default_relative_path: String,
    pub process_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightSpec {
    pub allow_removable: bool,
    pub space_multiplier: f64,
    pub extra_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifySpec {
    pub algorithm: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UndoSpec {
    pub restore_switch_over: bool,
    pub preserve_original: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub metadata: RecipeMetadata,
    pub detect: DetectSpec,
    pub preflight: PreflightSpec,
    pub switch_over: SwitchOverOp,
    pub verify: VerifySpec,
    pub undo: UndoSpec,
}

/// Parses and validates a declarative recipe TOML document against safety invariants.
pub fn parse_and_validate(toml_str: &str) -> Result<Recipe, String> {
    let recipe: Recipe =
        toml::from_str(toml_str).map_err(|e| format!("invalid recipe TOML: {e}"))?;

    validate_metadata(&recipe.metadata)?;
    validate_detect(&recipe.detect)?;
    validate_preflight(&recipe.preflight)?;
    validate_verify(&recipe.verify)?;
    validate_undo(&recipe.undo)?;

    Ok(recipe)
}

/// Returns all built-in recipes embedded in the binary.
pub fn bundled_recipes() -> Vec<Recipe> {
    BUNDLED_RECIPES_TOML
        .iter()
        .map(|raw| parse_and_validate(raw).expect("bundled recipe must be valid"))
        .collect()
}

/// Looks up a built-in recipe by its exact metadata ID.
pub fn find_bundled_recipe(id: &str) -> Option<Recipe> {
    bundled_recipes().into_iter().find(|r| r.metadata.id == id)
}

fn validate_metadata(meta: &RecipeMetadata) -> Result<(), String> {
    if meta.id.is_empty()
        || !meta
            .id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("metadata.id must be non-empty ASCII alphanumeric, '-', or '_'".to_string());
    }
    if meta.schema_version != "0.1" {
        return Err(format!(
            "unsupported metadata.schema_version '{}': expected \"0.1\"",
            meta.schema_version
        ));
    }
    if meta.app_name.trim().is_empty() {
        return Err("metadata.app_name must not be empty".to_string());
    }
    if !RISK_LABELS.contains(&meta.risk_label.as_str()) {
        return Err(format!(
            "metadata.risk_label '{}' is not one of the 5 allowed risk labels",
            meta.risk_label
        ));
    }
    if matches!(meta.risk_label.as_str(), "unknown" | "do not touch") {
        return Err(format!(
            "metadata.risk_label '{}' is forbidden for mutating recipes",
            meta.risk_label
        ));
    }
    if meta.supported_method_summary.trim().is_empty() {
        return Err("metadata.supported_method_summary must not be empty".to_string());
    }
    if !meta.official_docs_url.starts_with("https://")
        || meta.official_docs_url.len() <= "https://".len()
        || meta.official_docs_url.chars().any(char::is_whitespace)
    {
        return Err("metadata.official_docs_url must be a valid https:// URL".to_string());
    }
    if meta.reversible_until != "before_cleanup" {
        return Err(format!(
            "metadata.reversible_until must be \"before_cleanup\", got '{}'",
            meta.reversible_until
        ));
    }
    Ok(())
}

fn validate_detect(detect: &DetectSpec) -> Result<(), String> {
    validate_relative_path(&detect.default_relative_path)?;
    for proc_name in &detect.process_names {
        validate_process_name(proc_name)?;
    }
    Ok(())
}

fn validate_relative_path(path: &str) -> Result<(), String> {
    if path.trim().is_empty() {
        return Err("detect.default_relative_path must not be empty".to_string());
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err("detect.default_relative_path must not have a leading slash".to_string());
    }
    if path.contains(':') {
        return Err(
            "detect.default_relative_path must not contain drive letters or ':'".to_string(),
        );
    }
    if path.contains("..") {
        return Err("detect.default_relative_path must not contain '..'".to_string());
    }
    if path.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("detect.default_relative_path contains invalid control characters".to_string());
    }
    Ok(())
}

fn validate_process_name(name: &str) -> Result<(), String> {
    const FORBIDDEN_METACHARS: &[char] = &['|', '&', ';', '<', '>', '`', '$', '(', ')', '"', '\''];

    if name.trim().is_empty() || name != name.trim() {
        return Err(
            "detect.process_names entries must be non-empty without leading/trailing whitespace"
                .to_string(),
        );
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") || name.contains(':') {
        return Err(format!(
            "detect.process_names entry '{name}' must be a bare executable name without path components"
        ));
    }
    if name
        .chars()
        .any(|c| FORBIDDEN_METACHARS.contains(&c) || c == '\0' || c.is_control())
    {
        return Err(format!(
            "detect.process_names entry '{name}' contains forbidden shell or control characters"
        ));
    }
    if name.len() <= 4 || !name.to_ascii_lowercase().ends_with(".exe") {
        return Err(format!(
            "detect.process_names entry '{name}' must end with .exe"
        ));
    }
    Ok(())
}

fn validate_preflight(preflight: &PreflightSpec) -> Result<(), String> {
    if !preflight.space_multiplier.is_finite() || preflight.space_multiplier < 1.0 {
        return Err(format!(
            "preflight.space_multiplier must be finite and >= 1.0, got {}",
            preflight.space_multiplier
        ));
    }
    Ok(())
}

fn validate_verify(verify: &VerifySpec) -> Result<(), String> {
    if verify.algorithm != "sha256" {
        return Err(format!(
            "verify.algorithm must be \"sha256\", got '{}'",
            verify.algorithm
        ));
    }
    Ok(())
}

fn validate_undo(undo: &UndoSpec) -> Result<(), String> {
    if !undo.restore_switch_over {
        return Err("undo.restore_switch_over must be true".to_string());
    }
    if !undo.preserve_original {
        return Err("undo.preserve_original must be true".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_RECIPE: &str = r#"
[metadata]
id = "pip-cache"
schema_version = "0.1"
app_name = "pip Package Cache"
risk_label = "usually safe to remove"
supported_method_summary = "Set PIP_CACHE_DIR."
official_docs_url = "https://pip.pypa.io/en/stable/topics/caching/"
requires_elevation = false
reversible_until = "before_cleanup"

[detect]
default_relative_path = "AppData\\Local\\pip\\Cache"
process_names = ["pip.exe", "python.exe"]

[preflight]
allow_removable = false
space_multiplier = 1.05
extra_bytes = 52428800

[switch_over]
kind = "env_var"
name = "pip_cache_dir"

[verify]
algorithm = "sha256"

[undo]
restore_switch_over = true
preserve_original = true
"#;

    #[test]
    fn bundled_recipes_parse_and_lookup() {
        let recipes = bundled_recipes();
        assert_eq!(recipes.len(), 3);
        assert!(find_bundled_recipe("windows-known-folder-downloads").is_some());
        assert!(find_bundled_recipe("pip-cache").is_some());
        assert!(find_bundled_recipe("ollama-models").is_some());
        assert!(find_bundled_recipe("nonexistent").is_none());

        assert_eq!(EnvVarName::PipCacheDir.as_str(), "PIP_CACHE_DIR");
        assert_eq!(EnvVarName::OllamaModels.as_str(), "OLLAMA_MODELS");
        assert_eq!(KnownFolderName::Downloads.as_str(), "FOLDERID_Downloads");
    }

    #[test]
    fn rejects_unknown_key() {
        let toml = format!("{BASE_RECIPE}\nextra_top_level = true\n");
        assert!(parse_and_validate(&toml).is_err());

        let toml_meta = BASE_RECIPE.replace(
            "reversible_until = \"before_cleanup\"",
            "reversible_until = \"before_cleanup\"\nextra_key = 1",
        );
        assert!(parse_and_validate(&toml_meta).is_err());
    }

    #[test]
    fn rejects_unknown_key_in_switch_over() {
        let toml = BASE_RECIPE.replace(
            "name = \"pip_cache_dir\"",
            "name = \"pip_cache_dir\"\nextra_switch_key = \"x\"",
        );
        assert!(parse_and_validate(&toml).is_err());
    }

    #[test]
    fn rejects_invalid_and_forbidden_risk_labels() {
        for bad in ["totally safe", "unknown", "do not touch"] {
            let toml = BASE_RECIPE.replace(
                "risk_label = \"usually safe to remove\"",
                &format!("risk_label = \"{bad}\""),
            );
            assert!(parse_and_validate(&toml).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn rejects_http_url() {
        let toml = BASE_RECIPE.replace("https://pip.pypa.io", "http://pip.pypa.io");
        assert!(parse_and_validate(&toml).is_err());
    }

    #[test]
    fn rejects_parent_traversal_and_drive_letter_in_relative_path() {
        let traversal = BASE_RECIPE.replace(
            "default_relative_path = \"AppData\\\\Local\\\\pip\\\\Cache\"",
            "default_relative_path = \"..\\\\Cache\"",
        );
        assert!(parse_and_validate(&traversal).is_err());

        let drive = BASE_RECIPE.replace(
            "default_relative_path = \"AppData\\\\Local\\\\pip\\\\Cache\"",
            "default_relative_path = \"C:\\\\Users\\\\pip\\\\Cache\"",
        );
        assert!(parse_and_validate(&drive).is_err());
    }

    #[test]
    fn rejects_shell_metachars_in_process_names() {
        for bad in [
            "pip.exe & calc.exe",
            "pip.exe|whoami",
            "pip.exe;dir",
            "`pip.exe`",
            "C:\\\\pip.exe",
        ] {
            let toml = BASE_RECIPE.replace(
                "process_names = [\"pip.exe\", \"python.exe\"]",
                &format!("process_names = [\"{bad}\"]"),
            );
            assert!(parse_and_validate(&toml).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn rejects_invalid_verify_algorithm() {
        let toml = BASE_RECIPE.replace("algorithm = \"sha256\"", "algorithm = \"md5\"");
        assert!(parse_and_validate(&toml).is_err());
    }

    #[test]
    fn rejects_preserve_original_false_and_restore_false() {
        let no_preserve =
            BASE_RECIPE.replace("preserve_original = true", "preserve_original = false");
        assert!(parse_and_validate(&no_preserve).is_err());

        let no_restore =
            BASE_RECIPE.replace("restore_switch_over = true", "restore_switch_over = false");
        assert!(parse_and_validate(&no_restore).is_err());
    }

    #[test]
    fn rejects_invalid_space_multiplier() {
        let too_small = BASE_RECIPE.replace("space_multiplier = 1.05", "space_multiplier = 0.5");
        assert!(parse_and_validate(&too_small).is_err());

        let nan_val = BASE_RECIPE.replace("space_multiplier = 1.05", "space_multiplier = nan");
        assert!(parse_and_validate(&nan_val).is_err());
    }

    #[test]
    fn rejects_arbitrary_env_var_name() {
        let toml = BASE_RECIPE.replace("name = \"pip_cache_dir\"", "name = \"PATH\"");
        assert!(parse_and_validate(&toml).is_err());
    }
}
