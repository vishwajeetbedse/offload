#![forbid(unsafe_code)]

use serde::Serialize;

pub const RISK_LABELS: [&str; 5] = [
    "usually safe to remove",
    "safe with a catch",
    "remove by the official method",
    "do not touch",
    "unknown",
];

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Cleanable,
    Movable,
    OfficialMethod,
    Protected,
    Unknown,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Classification {
    pub label: &'static str,
    pub rule_id: Option<&'static str>,
    pub reason: &'static str,
    pub action_kind: ActionKind,
    pub method: Option<&'static str>,
}

struct RuleSpec {
    rule_id: &'static str,
    reason: &'static str,
    method: &'static str,
    suffixes: &'static [&'static str],
}

/// Normalize a Windows path (including extended-length prefixes, slashes, `.` and `..`)
/// for case-insensitive deterministic rule matching.
pub fn normalize_for_match(path: &str) -> String {
    let mut cleaned = path.replace('/', "\\");
    let lower = cleaned.to_ascii_lowercase();
    let is_unc = if lower.starts_with(r"\\?\unc\") {
        cleaned = format!(r"\\{}", &cleaned[8..]);
        true
    } else if lower.starts_with(r"\\?\") || lower.starts_with(r"\\.\") {
        cleaned = cleaned[4..].to_string();
        cleaned.starts_with(r"\\")
    } else {
        cleaned.starts_with(r"\\")
    };

    // Split root vs relative components, resolving `.` and `..` safely.
    let (prefix, rest) = if is_unc {
        let trimmed = cleaned.trim_start_matches('\\');
        let mut parts = trimmed.splitn(3, '\\');
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        let tail = parts.next().unwrap_or("");
        (format!(r"\\{server}\{share}"), tail)
    } else if cleaned.len() >= 2
        && cleaned.as_bytes()[0].is_ascii_alphabetic()
        && cleaned.as_bytes()[1] == b':'
    {
        let drive = &cleaned[..2];
        let tail = cleaned[2..].trim_start_matches('\\');
        (format!(r"{drive}\"), tail)
    } else {
        (String::new(), cleaned.as_str())
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
        } else {
            stack.push(seg);
        }
    }

    let joined = if prefix.is_empty() {
        stack.join("\\")
    } else if stack.is_empty() {
        prefix
    } else if prefix.ends_with('\\') {
        format!("{prefix}{}", stack.join("\\"))
    } else {
        format!("{prefix}\\{}", stack.join("\\"))
    };

    joined.to_lowercase()
}

fn matches_norm_prefix(norm_path: &str, norm_prefix: &str) -> bool {
    if norm_prefix.is_empty() {
        return false;
    }
    if norm_path == norm_prefix {
        return true;
    }
    if norm_prefix.ends_with('\\') {
        norm_path.starts_with(norm_prefix)
    } else {
        norm_path
            .strip_prefix(norm_prefix)
            .is_some_and(|rest| rest.starts_with('\\'))
    }
}

/// Extract the relative tail after `<drive>:\users\<single-segment-user>\`.
fn user_profile_tail(norm_path: &str) -> Option<&str> {
    let bytes = norm_path.as_bytes();
    if bytes.len() < 10 || !bytes[0].is_ascii_alphabetic() || &bytes[1..9] != br":\users\" {
        return None;
    }
    let (user, tail) = norm_path[9..].split_once('\\')?;
    if user.is_empty() || tail.is_empty() {
        return None;
    }
    Some(tail)
}

fn is_drive_root_folder(norm_path: &str, folder: &str) -> bool {
    norm_path.len() == 3 + folder.len()
        && norm_path.as_bytes()[0].is_ascii_alphabetic()
        && &norm_path.as_bytes()[1..3] == br":\"
        && norm_path[3..] == *folder
}

fn is_browser_profile_cache(tail: &str) -> bool {
    for base in [
        r"appdata\local\google\chrome\user data\",
        r"appdata\local\microsoft\edge\user data\",
    ] {
        if let Some(rest) = tail.strip_prefix(base) {
            if let Some((profile, leaf)) = rest.split_once('\\') {
                return !profile.is_empty() && (leaf == "cache" || leaf == "code cache");
            }
            return false;
        }
    }
    if let Some(rest) = tail.strip_prefix(r"appdata\local\mozilla\firefox\profiles\") {
        if let Some((profile, leaf)) = rest.split_once('\\') {
            return !profile.is_empty() && leaf == "cache2";
        }
    }
    false
}

fn is_spotify_offline_cache(tail: &str) -> bool {
    let Some(after_pkg) = tail.strip_prefix(r"appdata\local\packages\") else {
        return false;
    };
    let Some((pkg, sub)) = after_pkg.split_once('\\') else {
        return false;
    };
    pkg.strip_prefix("spotifyab.spotifymusic_")
        .is_some_and(|id| !id.is_empty())
        && (sub == r"localcache\spotify" || sub == r"localcache\spotify\data")
}

fn system_roots() -> (String, String, String, String, String) {
    let win_dir = std::env::var("SYSTEMROOT")
        .or_else(|_| std::env::var("WINDIR"))
        .unwrap_or_else(|_| r"C:\Windows".to_string())
        .replace('/', "\\");
    let pf = std::env::var("PROGRAMFILES").unwrap_or_else(|_| r"C:\Program Files".to_string());
    let pf86 = std::env::var("PROGRAMFILES(X86)")
        .unwrap_or_else(|_| r"C:\Program Files (x86)".to_string());
    let pfw64 = std::env::var("PROGRAMW6432").unwrap_or_else(|_| pf.clone());
    let drive_root = if win_dir
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        && win_dir.as_bytes().get(1..3) == Some(br":\")
    {
        win_dir[..3].to_string()
    } else {
        r"C:\".to_string()
    };
    (win_dir, pf, pf86, pfw64, drive_root)
}

fn match_user_rule(
    tail: &str,
    rules: &[RuleSpec],
    label: &'static str,
    action_kind: ActionKind,
) -> Option<Classification> {
    rules.iter().find_map(|r| {
        r.suffixes.contains(&tail).then_some(Classification {
            label,
            rule_id: Some(r.rule_id),
            reason: r.reason,
            action_kind,
            method: Some(r.method),
        })
    })
}

/// Precomputed deterministic path classifier (avoids per-path env lookups and prefix normalization).
#[derive(Debug, Clone)]
pub struct Classifier {
    critical: Vec<String>,
    windows_roots: Vec<String>,
    program_roots: Vec<String>,
}

impl Classifier {
    pub fn from_env() -> Self {
        let (win_dir, pf, pf86, pfw64, drive_root) = system_roots();
        let norm_all = |paths: Vec<String>| -> Vec<String> {
            paths.into_iter().map(|p| normalize_for_match(&p)).collect()
        };

        let critical = norm_all(vec![
            format!(r"{win_dir}\System32"),
            format!(r"{win_dir}\SysWOW64"),
            format!(r"{win_dir}\WinSxS"),
            format!(r"{win_dir}\Boot"),
            format!(r"{win_dir}\Installer"),
            format!(r"{win_dir}\servicing"),
            format!(r"{drive_root}System Volume Information"),
            format!(r"{drive_root}Recovery"),
            format!(r"{drive_root}Boot"),
            format!(r"{drive_root}pagefile.sys"),
            format!(r"{drive_root}hiberfil.sys"),
            format!(r"{drive_root}swapfile.sys"),
        ]);
        let windows_roots = norm_all(vec![win_dir, format!(r"{drive_root}Windows.old")]);
        let program_roots = norm_all(vec![pf, pf86, pfw64]);

        Self {
            critical,
            windows_roots,
            program_roots,
        }
    }

    /// Deterministically classify a path with one of the 5 exact risk labels.
    /// Defaults to `unknown`.
    pub fn classify(&self, path: &str) -> Classification {
        let norm = normalize_for_match(path);

        // 1. Critical OS directories / files — do not touch.
        if self.critical.iter().any(|p| matches_norm_prefix(&norm, p)) {
            return Classification {
                label: "do not touch",
                rule_id: Some("os-critical-system"),
                reason: "Critical Windows system directory or recovery store.",
                action_kind: ActionKind::Protected,
                method: None,
            };
        }

        // 2. Windows / Program Files roots — never move or delete directly.
        if self
            .windows_roots
            .iter()
            .any(|p| matches_norm_prefix(&norm, p))
        {
            return Classification {
                label: "remove by the official method",
                rule_id: Some("os-windows-root"),
                reason:
                    "Under Windows. Never move or delete directly; use Windows Storage or Disk Cleanup.",
                action_kind: ActionKind::OfficialMethod,
                method: Some("Windows Settings -> System -> Storage / Disk Cleanup"),
            };
        }

        if self
            .program_roots
            .iter()
            .any(|p| matches_norm_prefix(&norm, p))
        {
            return Classification {
                label: "remove by the official method",
                rule_id: Some("os-program-files"),
                reason:
                    "Under Program Files. Never move or delete directly; use the app uninstaller.",
                action_kind: ActionKind::OfficialMethod,
                method: Some("App uninstaller or Windows Settings -> Installed apps"),
            };
        }

        // 3. Managed app / WSL libraries — official method only.
        if norm.ends_with(r"\steamlibrary") || norm.ends_with(r"\steamlibrary\steamapps\common") {
            return Classification {
                label: "remove by the official method",
                rule_id: Some("steam-library"),
                reason: "Steam game library; move or uninstall through Steam.",
                action_kind: ActionKind::OfficialMethod,
                method: Some("Steam -> Settings -> Storage -> Move"),
            };
        }

        let tail = user_profile_tail(&norm);
        if tail == Some(r"appdata\local\docker\wsl") {
            return Classification {
                label: "remove by the official method",
                rule_id: Some("docker-wsl"),
                reason:
                    "Docker Desktop WSL2 disk store; relocate via Docker or wsl --export / --import.",
                action_kind: ActionKind::OfficialMethod,
                method: Some("Docker Desktop settings or wsl --export / --import"),
            };
        }

        // 4. Drive-root Recycle Bin (safe with a catch, cleanable).
        if is_drive_root_folder(&norm, "$recycle.bin") {
            return Classification {
                label: "safe with a catch",
                rule_id: Some("recycle-bin"),
                reason: "Recycle Bin; emptying frees space permanently.",
                action_kind: ActionKind::Cleanable,
                method: Some("Empty Recycle Bin"),
            };
        }

        // 5. User-profile scoped rules (\users\<single-segment-user>\...).
        if let Some(tail) = tail {
            if is_browser_profile_cache(tail) {
                return Classification {
                    label: "usually safe to remove",
                    rule_id: Some("cache-browser"),
                    reason:
                        "Browser profile cache; clearing frees space and is rebuilt automatically.",
                    action_kind: ActionKind::Cleanable,
                    method: Some("Browser settings -> Delete browsing data (cached files)"),
                };
            }

            const CLEANABLE_RULES: &[RuleSpec] = &[
                RuleSpec {
                    rule_id: "cache-pip",
                    reason: "pip download/wheel cache; regenerated automatically on install.",
                    method: "pip cache purge",
                    suffixes: &[r"appdata\local\pip\cache", r".cache\pip"],
                },
                RuleSpec {
                    rule_id: "cache-user-temp",
                    reason: "User temporary folder; active files may be locked by running apps.",
                    method: "Clear temp files (skip locked)",
                    suffixes: &[r"appdata\local\temp"],
                },
                RuleSpec {
                    rule_id: "cache-npm",
                    reason: "npm package cache; rebuilt automatically if cleared.",
                    method: "npm cache clean --force",
                    suffixes: &[r"appdata\local\npm-cache"],
                },
                RuleSpec {
                    rule_id: "cache-uv",
                    reason: "uv package cache; rebuilt automatically if cleared.",
                    method: "uv cache clean",
                    suffixes: &[r"appdata\local\uv\cache"],
                },
                RuleSpec {
                    rule_id: "cache-yarn",
                    reason: "Yarn package cache; rebuilt automatically if cleared.",
                    method: "yarn cache clean",
                    suffixes: &[r"appdata\local\yarn\cache"],
                },
                RuleSpec {
                    rule_id: "cache-pnpm",
                    reason: "pnpm store cache; pruned stores re-download packages as needed.",
                    method: "pnpm store prune",
                    suffixes: &[r"appdata\local\pnpm-cache"],
                },
                RuleSpec {
                    rule_id: "cache-nuget",
                    reason: "NuGet v3 HTTP cache; regenerated automatically on restore.",
                    method: "dotnet nuget locals all --clear",
                    suffixes: &[r"appdata\local\nuget\v3-cache"],
                },
                RuleSpec {
                    rule_id: "cache-crashdumps",
                    reason: "Windows local application crash dumps; safe to delete once no longer debugging.",
                    method: "Delete old crash dumps",
                    suffixes: &[r"appdata\local\crashdumps"],
                },
                RuleSpec {
                    rule_id: "cache-gpu-shader",
                    reason: "Compiled GPU shader cache; regenerated automatically by drivers and games.",
                    method: "Disk Cleanup / GPU driver cache",
                    suffixes: &[
                        r"appdata\local\d3dscache",
                        r"appdata\local\nvidia\dxcache",
                        r"appdata\local\nvidia\glcache",
                    ],
                },
            ];

            if let Some(hit) = match_user_rule(
                tail,
                CLEANABLE_RULES,
                "usually safe to remove",
                ActionKind::Cleanable,
            ) {
                return hit;
            }

            if is_spotify_offline_cache(tail) {
                return Classification {
                    label: "safe with a catch",
                    rule_id: Some("cache-spotify"),
                    reason: "Spotify cache/offline tracks; clearing or moving may re-download offline music.",
                    action_kind: ActionKind::Movable,
                    method: Some("Spotify -> Settings -> Storage -> Offline storage location"),
                };
            }

            const MOVABLE_RULES: &[RuleSpec] = &[
                RuleSpec {
                    rule_id: "user-downloads",
                    reason: "User Downloads folder; often contains files you still want to keep.",
                    method: "Downloads Properties -> Location (Known Folder Move)",
                    suffixes: &[r"downloads"],
                },
                RuleSpec {
                    rule_id: "models-ollama",
                    reason: "Ollama model weights; moving avoids multi-gigabyte re-downloads.",
                    method: "Set OLLAMA_MODELS environment variable",
                    suffixes: &[r".ollama\models"],
                },
                RuleSpec {
                    rule_id: "models-huggingface",
                    reason: "Hugging Face model cache; removing forces large re-downloads.",
                    method: "Set HF_HOME (moves Hugging Face cache) or relocate hub folder",
                    suffixes: &[r".cache\huggingface", r"appdata\local\huggingface\hub"],
                },
                RuleSpec {
                    rule_id: "cache-cargo-registry",
                    reason:
                        "Cargo registry cache; safe to rebuild, but crates must be re-downloaded.",
                    method: "Set CARGO_HOME (moves all of .cargo) or clear registry cache",
                    suffixes: &[r".cargo\registry\cache"],
                },
                RuleSpec {
                    rule_id: "cache-gradle",
                    reason: "Gradle dependency cache; clearing forces re-download on next build.",
                    method: "Set GRADLE_USER_HOME environment variable",
                    suffixes: &[r".gradle\caches"],
                },
            ];

            if let Some(hit) = match_user_rule(
                tail,
                MOVABLE_RULES,
                "safe with a catch",
                ActionKind::Movable,
            ) {
                return hit;
            }
        }

        Classification {
            label: "unknown",
            rule_id: None,
            reason: "No matching rule. Leave untouched.",
            action_kind: ActionKind::Unknown,
            method: None,
        }
    }
}

/// Deterministically classify a path with one of the 5 exact risk labels.
/// Defaults to `unknown`.
pub fn classify_path(path: &str) -> Classification {
    Classifier::from_env().classify(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_wildcard_caches_match_and_user_data_stays_unknown() {
        for p in [
            r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Cache",
            r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Profile 1\Code Cache",
            r"C:\Users\bob\AppData\Local\Microsoft\Edge\User Data\Profile 2\Cache",
            r"C:\Users\bob\AppData\Local\Microsoft\Edge\User Data\Default\Code Cache",
            r"C:\Users\alice\AppData\Local\Mozilla\Firefox\Profiles\xyz123.default-release\cache2",
        ] {
            let c = classify_path(p);
            assert_eq!(c.label, "usually safe to remove", "path={p}");
            assert_eq!(c.rule_id, Some("cache-browser"), "path={p}");
            assert_eq!(c.action_kind, ActionKind::Cleanable, "path={p}");
            assert_eq!(
                c.method,
                Some("Browser settings -> Delete browsing data (cached files)"),
                "path={p}"
            );
        }

        for p in [
            r"C:\Users\alice\AppData\Local\Google\Chrome\User Data",
            r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default",
            r"C:\Users\alice\AppData\Local\Microsoft\Edge\User Data",
            r"C:\Users\alice\AppData\Local\Mozilla\Firefox\Profiles\xyz123.default-release",
            r"D:\Backup\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Cache",
        ] {
            let c = classify_path(p);
            assert_eq!(c.label, "unknown", "path={p}");
            assert_eq!(c.action_kind, ActionKind::Unknown, "path={p}");
            assert_eq!(c.method, None, "path={p}");
        }
    }

    #[test]
    fn spotify_cache_requires_user_profile_and_package_id() {
        for p in [
            r"C:\Users\alice\AppData\Local\Packages\SpotifyAB.SpotifyMusic_zpdnekdrzrea0\LocalCache\Spotify",
            r"C:\Users\alice\AppData\Local\Packages\SpotifyAB.SpotifyMusic_zpdnekdrzrea0\LocalCache\Spotify\Data",
        ] {
            let c = classify_path(p);
            assert_eq!(c.label, "safe with a catch", "path={p}");
            assert_eq!(c.rule_id, Some("cache-spotify"), "path={p}");
            assert_eq!(c.action_kind, ActionKind::Movable, "path={p}");
            assert_eq!(
                c.method,
                Some("Spotify -> Settings -> Storage -> Offline storage location"),
                "path={p}"
            );
        }

        for p in [
            r"D:\Mirror\AppData\Local\Packages\SpotifyAB.SpotifyMusic_zpdnekdrzrea0\LocalCache\Spotify",
            r"D:\Projects\Users\alice\AppData\Local\Packages\SpotifyAB.SpotifyMusic_zpdnekdrzrea0\LocalCache\Spotify",
            r"C:\Users\alice\AppData\Local\Packages\SpotifyAB.SpotifyMusic_\LocalCache\Spotify",
        ] {
            let c = classify_path(p);
            assert_eq!(c.label, "unknown", "path={p}");
            assert_eq!(c.action_kind, ActionKind::Unknown, "path={p}");
        }
    }

    #[test]
    fn steam_and_docker_wsl_use_official_method() {
        for p in [
            r"D:\SteamLibrary",
            r"E:\Games\SteamLibrary\steamapps\common",
        ] {
            let c = classify_path(p);
            assert_eq!(c.label, "remove by the official method", "path={p}");
            assert_eq!(c.rule_id, Some("steam-library"), "path={p}");
            assert_eq!(c.action_kind, ActionKind::OfficialMethod, "path={p}");
            assert_eq!(
                c.method,
                Some("Steam -> Settings -> Storage -> Move"),
                "path={p}"
            );
        }
        assert_eq!(
            classify_path(r"D:\SteamLibrary\steamapps\common\SomeGame").action_kind,
            ActionKind::Unknown
        );
        assert_eq!(
            classify_path(r"C:\Program Files (x86)\Steam\SteamLibrary").rule_id,
            Some("os-program-files")
        );

        let docker = classify_path(r"C:\Users\alice\AppData\Local\Docker\wsl");
        assert_eq!(docker.label, "remove by the official method");
        assert_eq!(docker.rule_id, Some("docker-wsl"));
        assert_eq!(docker.action_kind, ActionKind::OfficialMethod);
        assert_eq!(
            docker.method,
            Some("Docker Desktop settings or wsl --export / --import")
        );
    }

    #[test]
    fn dot_and_dotdot_cannot_bypass_protection_or_scoping() {
        let sys = classify_path(r"C:\Users\alice\..\..\Windows\System32");
        assert_eq!(sys.label, "do not touch");
        assert_eq!(sys.action_kind, ActionKind::Protected);
        assert_eq!(sys.method, None);

        let win_temp = classify_path(r"C:\Users\alice\Downloads\..\..\..\Windows\Temp");
        assert_eq!(win_temp.label, "remove by the official method");
        assert_eq!(win_temp.rule_id, Some("os-windows-root"));
        assert_eq!(win_temp.action_kind, ActionKind::OfficialMethod);

        let temp = classify_path(r"C:\Users\alice\.\AppData\Local\Temp");
        assert_eq!(temp.label, "usually safe to remove");
        assert_eq!(temp.rule_id, Some("cache-user-temp"));
        assert_eq!(temp.action_kind, ActionKind::Cleanable);

        let browser = classify_path(
            r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\..\User Data\Profile 1\Cache",
        );
        assert_eq!(browser.rule_id, Some("cache-browser"));
        assert_eq!(browser.action_kind, ActionKind::Cleanable);
    }

    #[test]
    fn new_cleanable_and_movable_rules_have_exact_action_kind_and_method() {
        let cleanables = [
            (
                r"C:\Users\alice\AppData\Local\Yarn\Cache",
                "cache-yarn",
                "yarn cache clean",
            ),
            (
                r"C:\Users\alice\AppData\Local\pnpm-cache",
                "cache-pnpm",
                "pnpm store prune",
            ),
            (
                r"C:\Users\alice\AppData\Local\NuGet\v3-cache",
                "cache-nuget",
                "dotnet nuget locals all --clear",
            ),
            (
                r"C:\Users\alice\AppData\Local\CrashDumps",
                "cache-crashdumps",
                "Delete old crash dumps",
            ),
            (
                r"C:\Users\alice\AppData\Local\NVIDIA\DXCache",
                "cache-gpu-shader",
                "Disk Cleanup / GPU driver cache",
            ),
        ];
        for (path, id, method) in cleanables {
            let c = classify_path(path);
            assert_eq!(c.label, "usually safe to remove", "path={path}");
            assert_eq!(c.rule_id, Some(id), "path={path}");
            assert_eq!(c.action_kind, ActionKind::Cleanable, "path={path}");
            assert_eq!(c.method, Some(method), "path={path}");
        }

        let bin = classify_path(r"D:\$Recycle.Bin");
        assert_eq!(bin.label, "safe with a catch");
        assert_eq!(bin.rule_id, Some("recycle-bin"));
        assert_eq!(bin.action_kind, ActionKind::Cleanable);
        assert_eq!(bin.method, Some("Empty Recycle Bin"));

        let movables = [
            (
                r"C:\Users\alice\Downloads",
                "user-downloads",
                "Downloads Properties -> Location (Known Folder Move)",
            ),
            (
                r"C:\Users\alice\.ollama\models",
                "models-ollama",
                "Set OLLAMA_MODELS environment variable",
            ),
            (
                r"C:\Users\alice\AppData\Local\huggingface\hub",
                "models-huggingface",
                "Set HF_HOME (moves Hugging Face cache) or relocate hub folder",
            ),
            (
                r"C:\Users\alice\.cargo\registry\cache",
                "cache-cargo-registry",
                "Set CARGO_HOME (moves all of .cargo) or clear registry cache",
            ),
            (
                r"C:\Users\alice\.gradle\caches",
                "cache-gradle",
                "Set GRADLE_USER_HOME environment variable",
            ),
        ];
        for (path, id, method) in movables {
            let c = classify_path(path);
            assert_eq!(c.label, "safe with a catch", "path={path}");
            assert_eq!(c.rule_id, Some(id), "path={path}");
            assert_eq!(c.action_kind, ActionKind::Movable, "path={path}");
            assert_eq!(c.method, Some(method), "path={path}");
        }
    }
}
