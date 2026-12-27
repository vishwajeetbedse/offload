//! Isolated Win32 FFI helpers. All `unsafe` in Offload lives exclusively in this module.
//!
//! Safety invariants:
//! - Strictly read-only: never writes, moves, deletes, or reads file contents.
//! - `CreateFileW` uses only `FILE_READ_ATTRIBUTES` with `FILE_FLAG_BACKUP_SEMANTICS |
//!   FILE_FLAG_OPEN_REPARSE_POINT`, so it never follows links or reads file streams.
//! - `FindFirstFileExW` uses `FindExInfoBasic` + `FIND_FIRST_EX_LARGE_FETCH` for speed
//!   without requesting 8.3 short names.

use std::ffi::OsStr;
use std::io;
use std::mem::MaybeUninit;
use std::os::windows::ffi::{OsStrExt, OsStringExt};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW,
    FindNextFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetFileInformationByHandle,
    GetLogicalDrives, GetVolumeInformationW, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FIND_FIRST_EX_LARGE_FETCH, OPEN_EXISTING,
    WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SetThreadErrorMode, SEM_FAILCRITICALERRORS, SEM_NOOPENFILEERRORBOX,
};

#[derive(Debug, Clone)]
pub struct RawDirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub attributes: u32,
    pub reparse_tag: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct FileLinkInfo {
    pub volume_serial: u32,
    pub file_id: u64,
    pub n_links: u32,
}

#[derive(Debug, Clone)]
pub struct VolumeMeta {
    pub drive_type: &'static str,
    pub filesystem: Option<String>,
    pub volume_label: Option<String>,
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub error: Option<String>,
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn wide_buf_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    std::ffi::OsString::from_wide(&buf[..end])
        .to_string_lossy()
        .into_owned()
}

fn drive_type_name(code: u32) -> &'static str {
    match code {
        1 => "no_root_dir",
        2 => "removable",
        3 => "fixed",
        4 => "remote",
        5 => "cdrom",
        6 => "ramdisk",
        _ => "unknown",
    }
}

/// RAII guard for Win32 `HANDLE`.
struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
            // SAFETY: `self.0` is an owned valid handle opened by `CreateFileW`.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// RAII guard for `FindFirstFileExW` search handle.
struct FindGuard(HANDLE);

impl Drop for FindGuard {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
            // SAFETY: `self.0` is an owned valid search handle from `FindFirstFileExW`.
            unsafe {
                FindClose(self.0);
            }
        }
    }
}

/// RAII guard that suppresses modal OS dialogs when probing unready drives.
struct ErrorModeGuard {
    prev: u32,
    active: bool,
}

impl ErrorModeGuard {
    fn suppress_dialogs() -> Self {
        let mut prev = 0u32;
        // SAFETY: `prev` is a valid aligned `u32` stack pointer.
        let ok = unsafe {
            SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &mut prev)
        };
        Self {
            prev,
            active: ok != 0,
        }
    }
}

impl Drop for ErrorModeGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: Restores the previous thread error mode saved by `SetThreadErrorMode`.
            unsafe {
                SetThreadErrorMode(self.prev, std::ptr::null_mut());
            }
        }
    }
}

pub fn logical_drive_mounts() -> io::Result<Vec<String>> {
    // SAFETY: `GetLogicalDrives` takes no arguments and returns a bitmask or 0 on failure.
    let mask = unsafe { GetLogicalDrives() };
    if mask == 0 {
        let err = unsafe { GetLastError() };
        return Err(io::Error::from_raw_os_error(err as i32));
    }
    let mut mounts = Vec::new();
    for bit in 0..26u32 {
        if mask & (1 << bit) != 0 {
            let letter = (b'A' + bit as u8) as char;
            mounts.push(format!("{letter}:\\"));
        }
    }
    Ok(mounts)
}

pub fn probe_volume(mount: &str) -> VolumeMeta {
    let _guard = ErrorModeGuard::suppress_dialogs();
    let wide_mount = to_wide_null(mount);

    // SAFETY: `wide_mount` is a NUL-terminated UTF-16 string.
    let drive_type = drive_type_name(unsafe { GetDriveTypeW(wide_mount.as_ptr()) });

    let mut label_buf = [0u16; 261];
    let mut fs_buf = [0u16; 261];
    // SAFETY: Buffers are valid writable UTF-16 slices matching passed lengths.
    let vol_ok = unsafe {
        GetVolumeInformationW(
            wide_mount.as_ptr(),
            label_buf.as_mut_ptr(),
            label_buf.len() as u32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        )
    };

    let mut errors = Vec::new();
    let (volume_label, filesystem) = if vol_ok != 0 {
        let lbl = wide_buf_to_string(&label_buf);
        let fs = wide_buf_to_string(&fs_buf);
        (
            if lbl.is_empty() { None } else { Some(lbl) },
            if fs.is_empty() { None } else { Some(fs) },
        )
    } else {
        let code = unsafe { GetLastError() };
        errors.push(format!("GetVolumeInformationW failed (WinError {code})"));
        (None, None)
    };

    let mut free_avail = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    // SAFETY: Output pointers refer to initialized local `u64` variables.
    let space_ok = unsafe {
        GetDiskFreeSpaceExW(
            wide_mount.as_ptr(),
            &mut free_avail,
            &mut total,
            &mut total_free,
        )
    };

    let (total_bytes, used_bytes, free_bytes) = if space_ok != 0 {
        (
            Some(total),
            Some(total.saturating_sub(total_free)),
            Some(total_free),
        )
    } else {
        let code = unsafe { GetLastError() };
        errors.push(format!("GetDiskFreeSpaceExW failed (WinError {code})"));
        (None, None, None)
    };

    let error = if errors.is_empty() {
        None
    } else {
        Some(errors.join("; "))
    };

    VolumeMeta {
        drive_type,
        filesystem,
        volume_label,
        total_bytes,
        used_bytes,
        free_bytes,
        error,
    }
}

/// Enumerate directory entries using `FindFirstFileExW` (`FindExInfoBasic` +
/// `FIND_FIRST_EX_LARGE_FETCH`). Expects an extended-length directory path (`\\?\...`).
pub fn read_dir_basic(ext_dir: &str) -> io::Result<Vec<RawDirEntry>> {
    let pattern = if ext_dir.ends_with('\\') {
        format!("{ext_dir}*")
    } else {
        format!("{ext_dir}\\*")
    };
    let wide_pattern = to_wide_null(&pattern);
    let mut data = MaybeUninit::<WIN32_FIND_DATAW>::zeroed();

    // SAFETY: `wide_pattern` is NUL-terminated; `data` points to valid zeroed `WIN32_FIND_DATAW`.
    let handle = unsafe {
        FindFirstFileExW(
            wide_pattern.as_ptr(),
            FindExInfoBasic,
            data.as_mut_ptr().cast(),
            FindExSearchNameMatch,
            std::ptr::null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };

    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: Called immediately after `FindFirstFileExW` returned `INVALID_HANDLE_VALUE`.
        let code = unsafe { GetLastError() };
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_NO_MORE_FILES {
            return Ok(Vec::new());
        }
        return Err(io::Error::from_raw_os_error(code as i32));
    }

    let _guard = FindGuard(handle);
    let mut entries = Vec::new();

    loop {
        // SAFETY: `FindFirstFileExW` / `FindNextFileW` succeeded and initialized `data`.
        let d = unsafe { data.assume_init_ref() };
        let name = wide_buf_to_string(&d.cFileName);
        if name != "." && name != ".." {
            let size = (u64::from(d.nFileSizeHigh) << 32) | u64::from(d.nFileSizeLow);
            entries.push(RawDirEntry {
                name,
                is_dir: (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
                size,
                attributes: d.dwFileAttributes,
                reparse_tag: d.dwReserved0,
            });
        }

        // SAFETY: `handle` is valid and `data` points to writable `WIN32_FIND_DATAW`.
        let next_ok = unsafe { FindNextFileW(handle, data.as_mut_ptr()) };
        if next_ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(io::Error::from_raw_os_error(code as i32));
        }
    }

    Ok(entries)
}

/// Inspect file link count and file ID using metadata-only handle access.
/// Never reads file data and never follows reparse points.
pub fn file_link_info(ext_path: &str) -> io::Result<FileLinkInfo> {
    let wide = to_wide_null(ext_path);
    // SAFETY: `wide` is NUL-terminated; access mask is `FILE_READ_ATTRIBUTES` only.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };

    if handle == INVALID_HANDLE_VALUE {
        let code = unsafe { GetLastError() };
        return Err(io::Error::from_raw_os_error(code as i32));
    }

    let _guard = HandleGuard(handle);
    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    // SAFETY: `handle` is valid and `info` points to writable `BY_HANDLE_FILE_INFORMATION`.
    let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(io::Error::from_raw_os_error(code as i32));
    }

    // SAFETY: `GetFileInformationByHandle` succeeded and initialized `info`.
    let info = unsafe { info.assume_init() };
    let file_id = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok(FileLinkInfo {
        volume_serial: info.dwVolumeSerialNumber,
        file_id,
        n_links: info.nNumberOfLinks,
    })
}

/// Metadata probe for scan root existence and directory check without swallowing errors.
/// Intentionally follows an explicit root path passed by the user (only descendants skip links).
pub fn root_is_dir(ext_path: &str) -> io::Result<bool> {
    let wide = to_wide_null(ext_path);
    // SAFETY: `wide` is NUL-terminated; access mask is `FILE_READ_ATTRIBUTES` only.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: Called immediately after `CreateFileW` returned `INVALID_HANDLE_VALUE`.
        let code = unsafe { GetLastError() };
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let _guard = HandleGuard(handle);
    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    // SAFETY: `handle` is valid and `info` points to writable `BY_HANDLE_FILE_INFORMATION`.
    let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
    if ok == 0 {
        // SAFETY: Called immediately after `GetFileInformationByHandle` returned 0.
        let code = unsafe { GetLastError() };
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    // SAFETY: `GetFileInformationByHandle` succeeded and initialized `info`.
    let info = unsafe { info.assume_init() };
    Ok((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
}

#[cfg(feature = "live-os")]
pub mod live_os {
    //! Opt-in live Windows OS primitives gated behind `--features live-os`.
    //! Default builds do not compile any registry-write or Known Folder redirection code.

    use std::ffi::OsString;
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::windows::ffi::OsStringExt;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HANDLE,
        INVALID_HANDLE_VALUE, LPARAM,
    };
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ,
    };
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_Downloads, SHGetKnownFolderPath, SHSetKnownFolderPath, KF_FLAG_DEFAULT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
    };

    use super::{to_wide_null, wide_buf_to_string};

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned registry key handle from `RegOpenKeyExW`.
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    struct SnapshotGuard(HANDLE);

    impl Drop for SnapshotGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: `self.0` is an owned snapshot handle from `CreateToolhelp32Snapshot`.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn validate_env_name(name: &str) -> io::Result<()> {
        if matches!(name, "PIP_CACHE_DIR" | "OLLAMA_MODELS") {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported user environment variable: {name}"),
            ))
        }
    }

    /// Read a user-scoped environment variable directly from `HKCU\Environment`.
    pub fn read_user_env_var(name: &str) -> io::Result<Option<String>> {
        validate_env_name(name)?;
        let subkey = to_wide_null("Environment");
        let val_name = to_wide_null(name);
        let mut hkey: HKEY = std::ptr::null_mut();

        // SAFETY: `subkey` is NUL-terminated; `hkey` points to writable `HKEY`.
        let open_rc =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if open_rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if open_rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(open_rc as i32));
        }
        let _guard = RegKeyGuard(hkey);

        let mut reg_type = 0u32;
        let mut byte_len = 0u32;
        // SAFETY: First call queries required buffer size with null data pointer.
        let query_rc = unsafe {
            RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };
        if query_rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if query_rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(query_rc as i32));
        }
        if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HKCU\\Environment\\{name} has unexpected registry type {reg_type}"),
            ));
        }

        let u16_len = (byte_len as usize).div_ceil(2).max(1);
        let mut buf = vec![0u16; u16_len];
        let mut actual_bytes = (buf.len() * 2) as u32;
        // SAFETY: `buf` is a writable UTF-16 buffer matching `actual_bytes`.
        let read_rc = unsafe {
            RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                buf.as_mut_ptr().cast(),
                &mut actual_bytes,
            )
        };
        if read_rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(read_rc as i32));
        }
        Ok(Some(wide_buf_to_string(&buf)))
    }

    fn broadcast_env_change() {
        let env = to_wide_null("Environment");
        let mut _result: usize = 0;
        // SAFETY: `env` is NUL-terminated UTF-16; timeout prevents hanging on unresponsive windows.
        unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                env.as_ptr() as LPARAM,
                SMTO_ABORTIFHUNG,
                2_000,
                &mut _result,
            );
        }
    }

    /// Set a user-scoped environment variable in `HKCU\Environment` (`REG_SZ`) and broadcast.
    pub fn set_user_env_var(name: &str, value: &str) -> io::Result<()> {
        validate_env_name(name)?;
        let subkey = to_wide_null("Environment");
        let val_name = to_wide_null(name);
        let wide_val = to_wide_null(value);
        let mut hkey: HKEY = std::ptr::null_mut();

        // SAFETY: `subkey` is NUL-terminated; `hkey` points to writable `HKEY`.
        let open_rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if open_rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(open_rc as i32));
        }
        let _guard = RegKeyGuard(hkey);

        let byte_len = (wide_val.len() * 2) as u32;
        // SAFETY: `val_name` and `wide_val` are NUL-terminated UTF-16 buffers matching `byte_len`.
        let set_rc = unsafe {
            RegSetValueExW(
                hkey,
                val_name.as_ptr(),
                0,
                REG_SZ,
                wide_val.as_ptr().cast(),
                byte_len,
            )
        };
        if set_rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(set_rc as i32));
        }
        broadcast_env_change();
        Ok(())
    }

    /// Delete a user-scoped environment variable from `HKCU\Environment` (idempotent) and broadcast.
    pub fn delete_user_env_var(name: &str) -> io::Result<()> {
        validate_env_name(name)?;
        let subkey = to_wide_null("Environment");
        let val_name = to_wide_null(name);
        let mut hkey: HKEY = std::ptr::null_mut();

        // SAFETY: `subkey` is NUL-terminated; `hkey` points to writable `HKEY`.
        let open_rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if open_rc == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if open_rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(open_rc as i32));
        }
        let _guard = RegKeyGuard(hkey);

        // SAFETY: `hkey` is valid and `val_name` is NUL-terminated UTF-16.
        let del_rc = unsafe { RegDeleteValueW(hkey, val_name.as_ptr()) };
        if del_rc != ERROR_SUCCESS && del_rc != ERROR_FILE_NOT_FOUND {
            return Err(io::Error::from_raw_os_error(del_rc as i32));
        }
        broadcast_env_change();
        Ok(())
    }

    /// Read the current Windows Known Folder target path for `FOLDERID_Downloads`.
    pub fn get_known_folder_downloads() -> io::Result<String> {
        let mut raw_ptr: *mut u16 = std::ptr::null_mut();
        // SAFETY: `FOLDERID_Downloads` is a static valid GUID; `raw_ptr` receives a CoTaskMem buffer.
        let hr = unsafe {
            SHGetKnownFolderPath(
                &FOLDERID_Downloads,
                KF_FLAG_DEFAULT as u32,
                std::ptr::null_mut(),
                &mut raw_ptr,
            )
        };
        if hr != 0 {
            return Err(io::Error::from_raw_os_error(hr));
        }
        if raw_ptr.is_null() {
            return Err(io::Error::other(
                "SHGetKnownFolderPath returned a null pointer",
            ));
        }

        let mut len = 0usize;
        // SAFETY: `raw_ptr` is a valid NUL-terminated UTF-16 string allocated by the Shell.
        unsafe {
            while *raw_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(raw_ptr, len);
            let s = OsString::from_wide(slice).to_string_lossy().into_owned();
            CoTaskMemFree(raw_ptr.cast());
            Ok(s)
        }
    }

    /// Redirect `FOLDERID_Downloads` using the official Windows Known Folder API.
    pub fn set_known_folder_downloads(new_path: &str) -> io::Result<()> {
        let wide = to_wide_null(new_path);
        // SAFETY: `FOLDERID_Downloads` is static valid GUID; `wide` is NUL-terminated UTF-16.
        let hr = unsafe {
            SHSetKnownFolderPath(&FOLDERID_Downloads, 0, std::ptr::null_mut(), wide.as_ptr())
        };
        if hr != 0 {
            return Err(io::Error::from_raw_os_error(hr));
        }
        Ok(())
    }

    /// Return any running process executable names matching `targets` (case-insensitive).
    pub fn running_processes_matching(targets: &[String]) -> io::Result<Vec<String>> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        // SAFETY: `TH32CS_SNAPPROCESS` with pid 0 snapshots current running processes.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            // SAFETY: Called immediately after `CreateToolhelp32Snapshot` failed.
            let code = unsafe { GetLastError() };
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let _guard = SnapshotGuard(snapshot);

        let mut entry = MaybeUninit::<PROCESSENTRY32W>::zeroed();
        // SAFETY: `dwSize` must be initialized before calling `Process32FirstW`.
        unsafe {
            (*entry.as_mut_ptr()).dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        }

        // SAFETY: `snapshot` is valid and `entry` has `dwSize` set.
        if unsafe { Process32FirstW(snapshot, entry.as_mut_ptr()) } == 0 {
            return Ok(Vec::new());
        }

        let mut matches = Vec::new();
        loop {
            // SAFETY: `Process32FirstW` / `Process32NextW` succeeded and initialized `entry`.
            let pe = unsafe { entry.assume_init_ref() };
            let exe = wide_buf_to_string(&pe.szExeFile);
            if targets.iter().any(|t| t.eq_ignore_ascii_case(&exe))
                && !matches
                    .iter()
                    .any(|m: &String| m.eq_ignore_ascii_case(&exe))
            {
                matches.push(exe);
            }
            // SAFETY: `snapshot` is valid and `entry.dwSize` remains set.
            if unsafe { Process32NextW(snapshot, entry.as_mut_ptr()) } == 0 {
                break;
            }
        }
        matches.sort_unstable();
        Ok(matches)
    }
}
