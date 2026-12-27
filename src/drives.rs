#![forbid(unsafe_code)]

use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DriveInfo {
    pub mount: String,
    pub drive_type: String,
    pub filesystem: Option<String>,
    pub volume_label: Option<String>,
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub error: Option<String>,
}

pub fn format_bytes(bytes: Option<u64>) -> String {
    let Some(n) = bytes else {
        return "-".to_string();
    };
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut val = n as f64;
    for (idx, unit) in UNITS.iter().enumerate() {
        if val < 1024.0 || idx == UNITS.len() - 1 {
            return if idx == 0 {
                format!("{n} B")
            } else {
                format!("{val:.2} {unit}")
            };
        }
        val /= 1024.0;
    }
    format!("{val:.2} PiB")
}

#[cfg(windows)]
pub fn list_drives() -> Vec<DriveInfo> {
    let mounts = match crate::win32::logical_drive_mounts() {
        Ok(m) => m,
        Err(err) => {
            return vec![DriveInfo {
                mount: String::new(),
                drive_type: "unknown".to_string(),
                filesystem: None,
                volume_label: None,
                total_bytes: None,
                used_bytes: None,
                free_bytes: None,
                error: Some(err.to_string()),
            }];
        }
    };

    mounts
        .into_iter()
        .map(|mount| {
            let meta = crate::win32::probe_volume(&mount);
            DriveInfo {
                mount,
                drive_type: meta.drive_type.to_string(),
                filesystem: meta.filesystem,
                volume_label: meta.volume_label,
                total_bytes: meta.total_bytes,
                used_bytes: meta.used_bytes,
                free_bytes: meta.free_bytes,
                error: meta.error,
            }
        })
        .collect()
}

#[cfg(not(windows))]
pub fn list_drives() -> Vec<DriveInfo> {
    Vec::new()
}
