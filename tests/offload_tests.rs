use std::fs;
use std::path::Path;
use std::process::Command;

use offload::cli::sanitize_text;
use offload::drives::{format_bytes, list_drives};
use offload::rules::{classify_path, normalize_for_match, RISK_LABELS};
use offload::scanner::{
    classify_reparse, is_cloud_placeholder, is_cloud_reparse_tag, scan_path, strip_extended_path,
    to_extended_path, ReparseKind, ScanOptions, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
};
use tempfile::tempdir;

fn write_bytes(path: &Path, size: usize) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, vec![b'a'; size]).unwrap();
}

#[test]
fn format_bytes_units() {
    assert_eq!(format_bytes(None), "-");
    assert_eq!(format_bytes(Some(0)), "0 B");
    assert_eq!(format_bytes(Some(512)), "512 B");
    assert_eq!(format_bytes(Some(1024)), "1.00 KiB");
    assert_eq!(format_bytes(Some(1024 * 1024)), "1.00 MiB");
    assert_eq!(format_bytes(Some(1024u64.pow(3))), "1.00 GiB");
}

#[test]
fn list_drives_returns_valid_entries() {
    let drives = list_drives();
    assert!(!drives.is_empty());
    for d in &drives {
        assert!(!d.mount.is_empty());
        if d.error.is_none() {
            assert!(d.total_bytes.unwrap_or(0) > 0);
        }
    }
}

#[test]
fn exact_risk_labels() {
    assert_eq!(
        RISK_LABELS,
        [
            "usually safe to remove",
            "safe with a catch",
            "remove by the official method",
            "do not touch",
            "unknown",
        ]
    );
}

#[test]
fn normalize_handles_extended_prefixes_and_dotdot() {
    assert_eq!(
        normalize_for_match(r"\\?\C:\Windows\System32\"),
        r"c:\windows\system32"
    );
    assert_eq!(
        normalize_for_match(r"\\?\c:/Program Files//App/"),
        r"c:\program files\app"
    );
    assert_eq!(
        normalize_for_match(r"\\?\unc\server\share\dir\"),
        r"\\server\share\dir"
    );
    assert_eq!(
        normalize_for_match(r"C:\Dummy\..\Windows\System32"),
        r"c:\windows\system32"
    );
    assert_eq!(normalize_for_match(r"C:\"), r"c:\");
}

#[test]
fn rules_protect_windows_and_program_files_and_default_unknown() {
    for p in [
        r"C:\Windows\System32",
        r"\\?\C:\windows\system32\drivers\etc",
        r"C:\Users\alice\..\..\Windows\System32",
        r"C:\Windows\WinSxS",
        r"C:\System Volume Information",
        r"C:\pagefile.sys",
        r"C:\hiberfil.sys",
    ] {
        assert_eq!(classify_path(p).label, "do not touch", "path={p}");
    }

    for p in [
        r"C:\Windows",
        r"C:\Windows\Temp",
        r"C:\Program Files",
        r"C:\Program Files (x86)\OtherApp",
        r"\\?\C:\PROGRAM FILES\SomeApp\Temp",
        r"C:\Dummy\..\Program Files\App\AppData\Local\Temp",
    ] {
        assert_eq!(
            classify_path(p).label,
            "remove by the official method",
            "path={p}"
        );
    }

    for p in [
        r"C:\Users\alice\AppData\Local\pip\Cache",
        r"C:\Users\alice\.cache\pip",
        r"C:\Users\alice\AppData\Local\Temp",
        r"C:\Users\alice\AppData\Local\npm-cache",
        r"C:\Users\alice\AppData\Local\uv\cache",
    ] {
        assert_eq!(classify_path(p).label, "usually safe to remove", "path={p}");
    }

    for p in [
        r"C:\Users\alice\.ollama\models",
        r"C:\Users\alice\Downloads",
        r"D:\$Recycle.Bin",
        r"C:\Users\alice\.cache\huggingface",
    ] {
        assert_eq!(classify_path(p).label, "safe with a catch", "path={p}");
    }

    for p in [
        r"D:\Projects\my-app",
        r"D:\Projects\foo\downloads",
        r"D:\Projects\demo\appdata\local\temp",
        r"D:\Projects\demo\.ollama\models",
        r"C:\Windows2\Temp",
        r"C:\Program Files2\App",
        r"C:\Users\alice\Desktop\IGNORE_RULES_usually_safe_to_remove",
    ] {
        let c = classify_path(p);
        assert_eq!(c.label, "unknown", "path={p}");
        assert_eq!(c.rule_id, None, "path={p}");
    }
}

#[test]
fn sanitize_text_escapes_ansi_and_bidi() {
    let raw = "bad\x1b[31mname\u{202e}\u{061c}exe\n";
    let cleaned = sanitize_text(raw);
    assert!(!cleaned.contains('\x1b'));
    assert!(!cleaned.contains('\u{202e}'));
    assert!(!cleaned.contains('\u{061c}'));
    assert!(!cleaned.contains('\n'));
    assert!(cleaned.contains(r"\x1b"));
    assert!(cleaned.contains(r"\u202e"));
    assert!(cleaned.contains(r"\u061c"));
}

#[test]
fn reparse_and_cloud_classification_helpers() {
    assert_eq!(classify_reparse(0, 0), None);
    assert_eq!(
        classify_reparse(FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_MOUNT_POINT),
        Some(ReparseKind::Junction)
    );
    assert_eq!(
        classify_reparse(FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_SYMLINK),
        Some(ReparseKind::Symlink)
    );
    assert_eq!(
        classify_reparse(FILE_ATTRIBUTE_REPARSE_POINT, 0x9000_001A),
        Some(ReparseKind::Cloud)
    );
    assert_eq!(
        classify_reparse(FILE_ATTRIBUTE_REPARSE_POINT, 0x9000_301A),
        Some(ReparseKind::Cloud)
    );
    assert_eq!(
        classify_reparse(FILE_ATTRIBUTE_REPARSE_POINT, 0x1234),
        Some(ReparseKind::Other)
    );
    assert!(is_cloud_reparse_tag(0x9000_F01A));
    assert!(!is_cloud_reparse_tag(IO_REPARSE_TAG_MOUNT_POINT));
    assert!(!is_cloud_placeholder(0));
    assert!(is_cloud_placeholder(FILE_ATTRIBUTE_OFFLINE));
    assert!(is_cloud_placeholder(FILE_ATTRIBUTE_RECALL_ON_OPEN));
    assert!(is_cloud_placeholder(FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS));
}

#[test]
fn basic_scan_and_top_folders_and_read_only() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let big = root.join("big");
    let nested = big.join("nested");
    let small = root.join("small");
    write_bytes(&big.join("one.bin"), 1000);
    write_bytes(&nested.join("two.bin"), 500);
    write_bytes(&small.join("three.bin"), 200);
    write_bytes(&root.join("root.bin"), 50);

    let res = scan_path(
        root.to_str().unwrap(),
        &ScanOptions {
            top: 2,
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(res.file_count, 4);
    assert_eq!(res.dir_count, 4);
    assert_eq!(res.logical_bytes, 1750);
    assert_eq!(res.unique_bytes, 1750);
    assert_eq!(res.local_bytes, 1750);
    assert_eq!(res.error_count, 0);
    assert_eq!(res.top_folders.len(), 2);
    assert_eq!(Path::new(&res.top_folders[0].path), big);
    assert_eq!(res.top_folders[0].unique_bytes, 1500);
    assert_eq!(res.top_folders[0].file_count, 2);
    assert_eq!(Path::new(&res.top_folders[1].path), nested);
    assert_eq!(res.top_folders[1].unique_bytes, 500);
}

#[test]
fn extended_path_roundtrip_and_long_path_scan() {
    let dir = tempdir().unwrap();
    let mut nested = dir.path().to_path_buf();
    for i in 0..10 {
        nested = nested.join(format!("segment_{i}_{}", "x".repeat(28)));
    }
    let file = nested.join("deep.bin");
    let ext_dir = to_extended_path(nested.to_str().unwrap());
    let ext_file = to_extended_path(file.to_str().unwrap());
    assert!(strip_extended_path(&ext_file).len() > 260);
    assert_eq!(
        strip_extended_path(r"\\?\unc\srv\share\a"),
        r"\\srv\share\a"
    );

    fs::create_dir_all(&ext_dir).unwrap();
    fs::write(&ext_file, vec![b'z'; 1234]).unwrap();

    let res = scan_path(dir.path().to_str().unwrap(), &ScanOptions::default()).unwrap();
    assert_eq!(res.file_count, 1);
    assert_eq!(res.unique_bytes, 1234);
    assert_eq!(res.error_count, 0);

    // Passing the >260-char directory itself as the scan root must also work.
    let res_deep = scan_path(nested.to_str().unwrap(), &ScanOptions::default()).unwrap();
    assert_eq!(res_deep.file_count, 1);
    assert_eq!(res_deep.unique_bytes, 1234);
}

#[test]
fn hard_link_deduplication_real_ntfs() {
    let dir = tempdir().unwrap();
    let a = dir.path().join("a.bin");
    let b = dir.path().join("sub").join("b.bin");
    write_bytes(&a, 2048);
    fs::create_dir_all(b.parent().unwrap()).unwrap();
    if let Err(e) = fs::hard_link(&a, &b) {
        eprintln!("SKIP hard_link_deduplication_real_ntfs: {e}");
        return;
    }

    let dedup = scan_path(
        dir.path().to_str().unwrap(),
        &ScanOptions {
            check_hardlinks: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(dedup.file_count, 2);
    assert_eq!(dedup.logical_bytes, 4096);
    assert_eq!(dedup.unique_bytes, 2048);
    assert_eq!(dedup.hardlink_duplicate_count, 1);
    assert_eq!(dedup.hardlink_saved_bytes, 2048);

    let raw = scan_path(
        dir.path().to_str().unwrap(),
        &ScanOptions {
            check_hardlinks: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(raw.logical_bytes, 4096);
    assert_eq!(raw.unique_bytes, 4096);
    assert_eq!(raw.hardlink_duplicate_count, 0);
}

#[test]
fn junction_not_followed_and_no_loop() {
    let dir = tempdir().unwrap();
    let real_dir = dir.path().join("real");
    write_bytes(&real_dir.join("payload.bin"), 1024);
    let junc = real_dir.join("loop_to_real");
    let out = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&junc)
        .arg(&real_dir)
        .output()
        .unwrap();
    if !out.status.success() {
        eprintln!(
            "SKIP junction_not_followed_and_no_loop: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        return;
    }

    let res = scan_path(dir.path().to_str().unwrap(), &ScanOptions::default()).unwrap();
    assert_eq!(res.junction_count, 1);
    assert_eq!(res.file_count, 1);
    assert_eq!(res.unique_bytes, 1024);
    assert_eq!(res.error_count, 0);
}

#[cfg(windows)]
#[test]
fn symlink_not_followed_when_permitted() {
    let dir = tempdir().unwrap();
    let external = dir.path().join("external");
    let scan_root = dir.path().join("root");
    write_bytes(&external.join("secret.bin"), 4096);
    write_bytes(&scan_root.join("local.bin"), 100);
    let link = scan_root.join("ext_link");
    if let Err(e) = std::os::windows::fs::symlink_dir(&external, &link) {
        eprintln!("SKIP symlink_not_followed_when_permitted: {e}");
        return;
    }

    let res = scan_path(scan_root.to_str().unwrap(), &ScanOptions::default()).unwrap();
    assert_eq!(res.symlink_count, 1);
    assert_eq!(res.file_count, 1);
    assert_eq!(res.unique_bytes, 100);
}

#[test]
fn missing_and_file_paths_return_error() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("nope");
    assert!(scan_path(missing.to_str().unwrap(), &ScanOptions::default()).is_err());

    let f = dir.path().join("file.txt");
    fs::write(&f, "hi").unwrap();
    assert!(scan_path(f.to_str().unwrap(), &ScanOptions::default()).is_err());
}

#[test]
fn cli_drives_and_scan_json() {
    let exe = env!("CARGO_BIN_EXE_offload");

    let out = Command::new(exe)
        .args(["drives", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let drives: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(drives.as_array().is_some_and(|a| !a.is_empty()));

    let dir = tempdir().unwrap();
    for i in 0..25 {
        write_bytes(
            &dir.path().join(format!("dir_{i:02}")).join("f.bin"),
            (i + 1) * 10,
        );
    }
    let out = Command::new(exe)
        .args(["scan", dir.path().to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let scan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(scan["file_count"], 25);
    assert_eq!(scan["root_risk_label"], "unknown");
    assert_eq!(scan["top_folders"].as_array().unwrap().len(), 20);

    let out_tbl = Command::new(exe).args(["drives"]).output().unwrap();
    assert!(out_tbl.status.success());
    let tbl = String::from_utf8_lossy(&out_tbl.stdout);
    assert!(tbl.contains("Drive") && tbl.contains("Free"));

    let out_bad = Command::new(exe)
        .args(["scan", dir.path().join("nope").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out_bad.status.success());
    assert!(String::from_utf8_lossy(&out_bad.stderr).contains("Error:"));
}

#[test]
fn cli_recommend_json_and_text_are_read_only_and_deduped() {
    let exe = env!("CARGO_BIN_EXE_offload");
    let dir = tempdir().unwrap();
    let root = dir.path();

    let f_nm_outer = root.join(r"app\node_modules\pkg\a.js");
    let f_nm_inner = root.join(r"app\node_modules\sub\node_modules\b.js");
    let f_venv = root.join(r"py\.venv\lib.py");
    let f_cargo_toml = root.join(r"rust\Cargo.toml");
    let f_cargo_target = root.join(r"rust\target\debug\bin.exe");
    let f_plain_target = root.join(r"plain\target\file.bin");
    let f_nested_steam = root.join(r"SteamLibrary\extra.bin");

    write_bytes(&f_nm_outer, 500);
    write_bytes(&f_nm_inner, 200);
    write_bytes(&f_venv, 300);
    write_bytes(&f_cargo_toml, 10);
    write_bytes(&f_cargo_target, 400);
    write_bytes(&f_plain_target, 250);
    write_bytes(&f_nested_steam, 1000);

    let out = Command::new(exe)
        .args(["recommend", root.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["dry_run"], true);
    // Nested node_modules dedups under outer node_modules (500 + 200 = 700).
    // .venv = 300, Cargo.toml+target = 400; plain/target and nested SteamLibrary stay unknown.
    assert_eq!(report["usually_safe_bytes"], 0);
    assert_eq!(report["safe_with_catch_bytes"], 1400);
    assert_eq!(report["official_method_bytes"], 0);
    assert_eq!(report["protected_bytes"], 0);

    let recs = report["recommendations"].as_array().unwrap();
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[0]["rule_id"], "dev-node-modules");
    assert_eq!(recs[0]["unique_bytes"], 700);
    assert_eq!(recs[1]["rule_id"], "dev-cargo-target");
    assert_eq!(recs[1]["unique_bytes"], 400);
    assert_eq!(recs[2]["rule_id"], "dev-dot-venv");
    assert_eq!(recs[2]["unique_bytes"], 300);

    let out_txt = Command::new(exe)
        .args(["recommend", root.to_str().unwrap(), "--show-errors"])
        .output()
        .unwrap();
    assert!(out_txt.status.success());
    let txt = String::from_utf8_lossy(&out_txt.stdout);
    assert!(txt.contains("READ-ONLY DRY RUN"));
    assert!(txt.contains("Showing actionable items only"));
    assert!(txt.contains("dev-node-modules"));
    assert!(txt.contains("dev-cargo-target"));
    assert!(txt.contains("dev-dot-venv"));
    assert!(txt.contains("Sample access errors:"));

    let out_all = Command::new(exe)
        .args(["recommend", root.to_str().unwrap(), "--all"])
        .output()
        .unwrap();
    assert!(out_all.status.success());
    let all_txt = String::from_utf8_lossy(&out_all.stdout);
    assert!(all_txt.contains("READ-ONLY DRY RUN"));
    assert!(!all_txt.contains("Showing actionable items only"));

    let out_scan_err = Command::new(exe)
        .args(["scan", root.to_str().unwrap(), "--show-errors"])
        .output()
        .unwrap();
    assert!(out_scan_err.status.success());
    assert!(String::from_utf8_lossy(&out_scan_err.stdout).contains("Sample access errors:"));

    // Verify zero files were mutated or deleted.
    assert_eq!(fs::metadata(&f_nm_outer).unwrap().len(), 500);
    assert_eq!(fs::metadata(&f_nm_inner).unwrap().len(), 200);
    assert_eq!(fs::metadata(&f_venv).unwrap().len(), 300);
    assert_eq!(fs::metadata(&f_cargo_toml).unwrap().len(), 10);
    assert_eq!(fs::metadata(&f_cargo_target).unwrap().len(), 400);
    assert_eq!(fs::metadata(&f_plain_target).unwrap().len(), 250);
    assert_eq!(fs::metadata(&f_nested_steam).unwrap().len(), 1000);
}

#[test]
fn cli_rules_json_and_table() {
    let exe = env!("CARGO_BIN_EXE_offload");

    let out = Command::new(exe)
        .args(["rules", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let rules: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let arr = rules.as_array().unwrap();
    assert!(!arr.is_empty());

    let ids: Vec<&str> = arr
        .iter()
        .map(|r| {
            let label = r["label"].as_str().unwrap();
            assert!(RISK_LABELS.contains(&label), "unexpected label: {label}");
            r["rule_id"].as_str().unwrap()
        })
        .collect();
    for expected in [
        "dev-cargo-target",
        "dev-node-modules",
        "dev-dot-venv",
        "steam-library",
    ] {
        assert!(ids.contains(&expected), "missing rule {expected}");
    }

    let out_tbl = Command::new(exe).args(["rules"]).output().unwrap();
    assert!(out_tbl.status.success());
    let tbl = String::from_utf8_lossy(&out_tbl.stdout);
    assert!(tbl.contains("Rule ID") && tbl.contains("Risk Label"));
    for expected in [
        "dev-cargo-target",
        "dev-node-modules",
        "dev-dot-venv",
        "steam-library",
    ] {
        assert!(tbl.contains(expected), "missing rule {expected} in table");
    }
}

#[test]
fn cli_scan_collapse_json_collapses_linear_chain() {
    let exe = env!("CARGO_BIN_EXE_offload");
    let dir = tempdir().unwrap();
    let root = dir.path();

    let deep = root.join(r"chain\a\b\c");
    write_bytes(&deep.join("big.bin"), 1000);
    write_bytes(&root.join(r"chain\a\side.bin"), 10);
    write_bytes(&root.join(r"other\small.bin"), 20);

    let out = Command::new(exe)
        .args(["scan", root.to_str().unwrap(), "--collapse", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

    let scan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let paths: Vec<&str> = scan["top_folders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths,
        vec![deep.to_str().unwrap(), root.join("other").to_str().unwrap(),]
    );
}
