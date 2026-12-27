#![forbid(unsafe_code)]

use serde::Serialize;

pub const RISK_LABELS: [&str; 5] = [
    "usually safe to remove",
    "safe with a catch",
    "remove by the official method",
    "do not touch",
    "unknown",
];

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Classification {
    pub label: &'static str,
    pub rule_id: Option<&'static str>,
    pub reason: &'static str,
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

fn matches_prefix(norm_path: &str, prefix: &str) -> bool {
    let norm_prefix = normalize_for_match(prefix);
    if norm_prefix.is_empty() {
        return false;
    }
    if norm_path == norm_prefix {
        return true;
    }
    if norm_prefix.ends_with('\\') {
        norm_path.starts_with(&norm_prefix)
    } else {
        norm_path
            .strip_prefix(&norm_prefix)
            .is_some_and(|rest| rest.starts_with('\\'))
    }
}

fn is_under_user_profile(norm_path: &str, relative_suffix: &str) -> bool {
    let suffix = format!(r"\{relative_suffix}");
    let Some(base) = norm_path.strip_suffix(&suffix) else {
        return false;
    };
    if let Some((_, user)) = base.rsplit_once(r"\users\") {
        !user.is_empty() && !user.contains('\\')
    } else {
        false
    }
}

fn is_drive_root_folder(norm_path: &str, folder: &str) -> bool {
    norm_path.len() == 3 + folder.len()
        && norm_path.as_bytes()[0].is_ascii_alphabetic()
        && &norm_path.as_bytes()[1..3] == br":\"
        && norm_path[3..] == *folder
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

/// Deterministically classify a path with one of the 5 exact risk labels.
/// Defaults to `unknown`.
pub fn classify_path(path: &str) -> Classification {
    let norm = normalize_for_match(path);
    let (win_dir, pf, pf86, pfw64, drive_root) = system_roots();

    // 1. Critical OS directories / files — do not touch.
    let critical = [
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
    ];
    if critical.iter().any(|p| matches_prefix(&norm, p)) {
        return Classification {
            label: "do not touch",
            rule_id: Some("os-critical-system"),
            reason: "Critical Windows system directory or recovery store.",
        };
    }

    // 2. Windows / Program Files roots — never move or delete directly.
    let windows_roots = [win_dir, format!(r"{drive_root}Windows.old")];
    if windows_roots.iter().any(|p| matches_prefix(&norm, p)) {
        return Classification {
            label: "remove by the official method",
            rule_id: Some("os-windows-root"),
            reason: "Under Windows. Never move or delete directly; use Windows Settings, Storage Sense, or Disk Cleanup.",
        };
    }

    let program_roots = [pf, pf86, pfw64];
    if program_roots.iter().any(|p| matches_prefix(&norm, p)) {
        return Classification {
            label: "remove by the official method",
            rule_id: Some("os-program-files"),
            reason: "Under Program Files. Never move or delete directly; use the app's uninstaller or Windows Installed Apps settings.",
        };
    }

    // 3. User-scoped Downloads folder.
    if is_under_user_profile(&norm, "downloads") {
        return Classification {
            label: "safe with a catch",
            rule_id: Some("user-downloads"),
            reason: "User Downloads folder; often contains files you still want to keep.",
        };
    }

    // 4. Usually safe to remove (regenerable caches & user temp under \Users\<user>\).
    let safe_rules: [(&str, &str, &[&str]); 4] = [
        (
            "cache-pip",
            "pip download/wheel cache; regenerated automatically on install.",
            &[r"appdata\local\pip\cache", r".cache\pip"],
        ),
        (
            "cache-user-temp",
            "User temporary folder; active files may be locked by running apps.",
            &[r"appdata\local\temp"],
        ),
        (
            "cache-npm",
            "npm package cache; rebuilt automatically if cleared.",
            &[r"appdata\local\npm-cache"],
        ),
        (
            "cache-uv",
            "uv package cache; rebuilt automatically if cleared.",
            &[r"appdata\local\uv\cache"],
        ),
    ];
    for (rule_id, reason, rels) in safe_rules {
        if rels.iter().any(|r| is_under_user_profile(&norm, r)) {
            return Classification {
                label: "usually safe to remove",
                rule_id: Some(rule_id),
                reason,
            };
        }
    }

    // 5. Safe with a catch (scoped to \Users\<user>\ or drive root \$Recycle.Bin).
    if is_drive_root_folder(&norm, "$recycle.bin") {
        return Classification {
            label: "safe with a catch",
            rule_id: Some("recycle-bin"),
            reason: "Recycle Bin; emptying frees space permanently.",
        };
    }

    let catch_rules: [(&str, &str, &[&str]); 4] = [
        (
            "cache-cargo-registry",
            "Cargo registry cache; safe to rebuild, but crates must be re-downloaded.",
            &[r".cargo\registry\cache"],
        ),
        (
            "models-ollama",
            "Ollama model weights; moving avoids re-download.",
            &[r".ollama\models"],
        ),
        (
            "models-huggingface",
            "Hugging Face model cache; removing forces large re-downloads.",
            &[r"appdata\local\huggingface\hub", r".cache\huggingface"],
        ),
        (
            "cache-browser",
            "Browser cache; clearing frees space but slows subsequent page loads.",
            &[
                r"appdata\local\google\chrome\user data\default\cache",
                r"appdata\local\microsoft\edge\user data\default\cache",
            ],
        ),
    ];
    for (rule_id, reason, rels) in catch_rules {
        if rels.iter().any(|r| is_under_user_profile(&norm, r)) {
            return Classification {
                label: "safe with a catch",
                rule_id: Some(rule_id),
                reason,
            };
        }
    }

    Classification {
        label: "unknown",
        rule_id: None,
        reason: "No matching rule. Leave untouched.",
    }
}
