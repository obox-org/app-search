//! Cross-platform installed application discovery, lazy native icon extraction,
//! and application launch helpers for Windows, macOS, and Linux.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct DiscoveredApp {
    pub name: String,
    pub lower_name: String,
    pub acronym: String,
    /// Display path shown in light gray below the app name (target executable / .app bundle / shortcut)
    pub display_path: String,
    pub parent_dir: String,
    /// Path or command used to launch the app
    pub launch_target: String,
    /// Path or icon name hint used for lazy native icon extraction
    pub icon_source: String,
    /// Extra search aliases (e.g. executable stem, localized/English name)
    pub aliases_lower: Vec<String>,
}

pub fn build_acronym(name: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = true;
    for ch in name.chars() {
        if ch.is_alphanumeric() {
            if prev_sep || ch.is_uppercase() {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
            }
            prev_sep = false;
        } else {
            prev_sep = true;
        }
    }
    out
}

pub fn is_noise_shortcut_name(lower: &str) -> bool {
    const NOISE: &[&str] = &[
        "uninstall",
        "uninst",
        "卸载",
        "remove ",
        "readme",
        "read me",
        "license",
        "licence",
        "release notes",
        "changelog",
        "help",
        "manual",
        "documentation",
        "website",
        "web site",
        "visit ",
        "check for updates",
        "updater",
        "repair ",
    ];
    NOISE.iter().any(|kw| lower.contains(kw))
}

fn parent_dir_string(path: &str) -> String {
    Path::new(path)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn push_unique_app(
    out: &mut Vec<DiscoveredApp>,
    seen_keys: &mut HashSet<String>,
    seen_targets: &mut HashSet<String>,
    name: String,
    display_path: String,
    launch_target: String,
    icon_source: String,
    extra_aliases: Vec<String>,
) {
    let clean_name = name.trim().to_string();
    let clean_display = display_path.trim().to_string();
    if clean_name.is_empty() || clean_display.is_empty() {
        return;
    }
    let lower_name = clean_name.to_lowercase();
    if is_noise_shortcut_name(&lower_name) {
        return;
    }
    let norm_display = clean_display.replace('\\', "/").to_lowercase();
    let key = format!("{}|{}", lower_name, norm_display);
    if !seen_keys.insert(key) {
        return;
    }
    // Avoid duplicating the exact same executable with both Start Menu & App Paths entries
    if !seen_targets.insert(norm_display) {
        return;
    }
    let mut aliases_lower: Vec<String> = Vec::new();
    if let Some(stem) = Path::new(&clean_display).file_stem().and_then(|s| s.to_str()) {
        let stem_l = stem.to_lowercase();
        if !stem_l.is_empty() && stem_l != lower_name {
            aliases_lower.push(stem_l);
        }
    }
    for alias in extra_aliases {
        let a = alias.trim().to_lowercase();
        if !a.is_empty() && a != lower_name && !aliases_lower.contains(&a) {
            aliases_lower.push(a);
        }
    }
    let acronym = build_acronym(&clean_name);
    let parent_dir = parent_dir_string(&clean_display);
    out.push(DiscoveredApp {
        name: clean_name,
        lower_name,
        acronym,
        display_path: clean_display,
        parent_dir,
        launch_target,
        icon_source,
        aliases_lower,
    });
}

// ============================================================================
// Windows implementation (Start Menu + Desktop + Registry App Paths + Win32 Icons)
// ============================================================================
#[cfg(target_os = "windows")]
mod imp {
    use super::*;
    use crate::png_b64::{encode_rgba_png, png_bytes_to_data_url};
    use std::ffi::{c_void, OsStr};
    use std::fs;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;

    const SHGFI_ICON: u32 = 0x0000_0100;
    const SHGFI_LARGEICON: u32 = 0x0000_0000;
    const BI_RGB: u32 = 0;
    const DIB_RGB_COLORS: u32 = 0;
    const KEY_READ: u32 = 0x0002_0019;
    const ERROR_SUCCESS: i32 = 0;
    const HKEY_CURRENT_USER: *mut c_void = 0x8000_0001usize as *mut c_void;
    const HKEY_LOCAL_MACHINE: *mut c_void = 0x8000_0002usize as *mut c_void;
    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const COINIT_DISABLE_OLE1DDE: u32 = 0x4;

    #[repr(C)]
    struct SHFILEINFOW {
        h_icon: *mut c_void,
        i_icon: i32,
        dw_attributes: u32,
        sz_display_name: [u16; 260],
        sz_type_name: [u16; 80],
    }

    #[repr(C)]
    struct ICONINFO {
        f_icon: i32,
        x_hotspot: u32,
        y_hotspot: u32,
        hbm_mask: *mut c_void,
        hbm_color: *mut c_void,
    }

    #[repr(C)]
    struct BITMAP {
        bm_type: i32,
        bm_width: i32,
        bm_height: i32,
        bm_width_bytes: i32,
        bm_planes: u16,
        bm_bits_pixel: u16,
        bm_bits: *mut c_void,
    }

    #[repr(C)]
    struct BITMAPINFOHEADER {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    struct BITMAPINFO {
        bmi_header: BITMAPINFOHEADER,
        bmi_colors: [u32; 1],
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_coinit: u32) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHGetFileInfoW(
            psz_path: *const u16,
            dw_file_attributes: u32,
            psfi: *mut SHFILEINFOW,
            cb_file_info: u32,
            u_flags: u32,
        ) -> usize;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetIconInfo(h_icon: *mut c_void, piconinfo: *mut ICONINFO) -> i32;
        fn DestroyIcon(h_icon: *mut c_void) -> i32;
        fn GetDC(hwnd: *mut c_void) -> *mut c_void;
        fn ReleaseDC(hwnd: *mut c_void, hdc: *mut c_void) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn GetObjectW(h: *mut c_void, c: i32, pv: *mut c_void) -> i32;
        fn GetDIBits(
            hdc: *mut c_void,
            hbm: *mut c_void,
            start: u32,
            c_lines: u32,
            lpv_bits: *mut c_void,
            lpbmi: *mut BITMAPINFO,
            usage: u32,
        ) -> i32;
        fn DeleteObject(ho: *mut c_void) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: *mut c_void,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut *mut c_void,
        ) -> i32;
        fn RegEnumKeyExW(
            hkey: *mut c_void,
            dw_index: u32,
            lp_name: *mut u16,
            lpcch_name: *mut u32,
            lp_reserved: *mut u32,
            lp_class: *mut u16,
            lpcch_class: *mut u32,
            lpft_last_write_time: *mut c_void,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: *mut c_void,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: *mut c_void) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Lightweight pure-Rust MS-SHLLINK (.lnk) target path resolver (parses LinkInfo LocalBasePath).
    fn resolve_lnk_target(lnk_path: &Path) -> Option<String> {
        let data = fs::read(lnk_path).ok()?;
        if data.len() < 76 || u32::from_le_bytes(data[0..4].try_into().ok()?) != 0x0000_004C {
            return None;
        }
        let flags = u32::from_le_bytes(data[20..24].try_into().ok()?);
        let mut pos = 76usize;
        // HasLinkTargetIDList
        if (flags & 0x01) != 0 {
            if pos + 2 > data.len() {
                return None;
            }
            let id_list_size = u16::from_le_bytes(data[pos..pos + 2].try_into().ok()?) as usize;
            pos = pos.checked_add(2)?.checked_add(id_list_size)?;
        }
        // HasLinkInfo
        if (flags & 0x02) != 0 && pos + 28 <= data.len() {
            let info_start = pos;
            let info_size = u32::from_le_bytes(data[pos..pos + 4].try_into().ok()?) as usize;
            let header_size = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().ok()?) as usize;
            let info_flags = u32::from_le_bytes(data[pos + 8..pos + 12].try_into().ok()?);
            let info_end = info_start.checked_add(info_size)?.min(data.len());
            if (info_flags & 0x01) != 0 {
                // Prefer Unicode LocalBasePathOffsetUnicode when header_size >= 0x24
                if header_size >= 0x24 && info_start + 32 <= info_end {
                    let u_off =
                        u32::from_le_bytes(data[info_start + 28..info_start + 32].try_into().ok()?)
                            as usize;
                    let start = info_start.checked_add(u_off)?;
                    if start < info_end {
                        let mut units = Vec::new();
                        let mut i = start;
                        while i + 1 < info_end {
                            let u = u16::from_le_bytes([data[i], data[i + 1]]);
                            if u == 0 {
                                break;
                            }
                            units.push(u);
                            i += 2;
                        }
                        if !units.is_empty() {
                            let candidate = String::from_utf16_lossy(&units);
                            if Path::new(&candidate).exists() {
                                return Some(candidate);
                            }
                        }
                    }
                }
                // Fallback to ANSI LocalBasePathOffset
                let a_off =
                    u32::from_le_bytes(data[info_start + 16..info_start + 20].try_into().ok()?)
                        as usize;
                let start = info_start.checked_add(a_off)?;
                if start < info_end {
                    let end = data[start..info_end]
                        .iter()
                        .position(|&b| b == 0)
                        .map(|n| start + n)
                        .unwrap_or(info_end);
                    let candidate = String::from_utf8_lossy(&data[start..end]).into_owned();
                    if !candidate.is_empty() && Path::new(&candidate).exists() {
                        return Some(candidate);
                    }
                }
            }
        }
        None
    }

    fn scan_shortcut_dir(
        dir: &Path,
        depth: usize,
        out: &mut Vec<DiscoveredApp>,
        seen_keys: &mut HashSet<String>,
        seen_targets: &mut HashSet<String>,
    ) {
        if depth > 4 || !dir.is_dir() {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            let path = entry.path();
            if ft.is_dir() {
                scan_shortcut_dir(&path, depth + 1, out, seen_keys, seen_targets);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if ext != "lnk" && ext != "exe" && ext != "appref-ms" {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let lnk_str = path.to_string_lossy().into_owned();
            if ext == "lnk" {
                let resolved = resolve_lnk_target(&path);
                let display_path = resolved.clone().unwrap_or_else(|| lnk_str.clone());
                // Skip shortcuts pointing to non-app documents/URLs/uninstallers
                let display_lower = display_path.to_lowercase();
                if display_lower.ends_with(".chm")
                    || display_lower.ends_with(".html")
                    || display_lower.ends_with(".htm")
                    || display_lower.ends_with(".txt")
                    || display_lower.ends_with(".pdf")
                    || display_lower.contains("unins")
                {
                    continue;
                }
                push_unique_app(
                    out,
                    seen_keys,
                    seen_targets,
                    stem.to_string(),
                    display_path,
                    lnk_str.clone(),
                    lnk_str,
                    Vec::new(),
                );
            } else {
                push_unique_app(
                    out,
                    seen_keys,
                    seen_targets,
                    stem.to_string(),
                    lnk_str.clone(),
                    lnk_str.clone(),
                    lnk_str,
                    Vec::new(),
                );
            }
        }
    }

    fn read_reg_default_string(hkey: *mut c_void) -> Option<String> {
        let mut reg_type: u32 = 0;
        let mut byte_len: u32 = 0;
        let empty = [0u16];
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                empty.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };
        if rc != ERROR_SUCCESS || byte_len < 2 || byte_len > 8192 {
            return None;
        }
        let mut buf = vec![0u8; byte_len as usize];
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                empty.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr(),
                &mut byte_len,
            )
        };
        if rc2 != ERROR_SUCCESS {
            return None;
        }
        let u16_slice: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        let raw = String::from_utf16_lossy(&u16_slice).trim().to_string();
        let unquoted = raw.trim_matches('"').trim().to_string();
        if unquoted.is_empty() {
            None
        } else {
            Some(expand_win_env(&unquoted))
        }
    }

    fn expand_win_env(input: &str) -> String {
        let mut result = String::with_capacity(input.len());
        let mut rest = input;
        while let Some(start) = rest.find('%') {
            result.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            if let Some(end) = after.find('%') {
                let var_name = &after[..end];
                if !var_name.is_empty() {
                    if let Ok(val) = std::env::var(var_name) {
                        result.push_str(&val);
                    } else {
                        result.push('%');
                        result.push_str(var_name);
                        result.push('%');
                    }
                }
                rest = &after[end + 1..];
            } else {
                result.push_str(&rest[start..]);
                return result;
            }
        }
        result.push_str(rest);
        result
    }

    fn scan_registry_app_paths(
        hive: *mut c_void,
        out: &mut Vec<DiscoveredApp>,
        seen_keys: &mut HashSet<String>,
        seen_targets: &mut HashSet<String>,
    ) {
        let subkey = to_wide("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths");
        let mut root_key: *mut c_void = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(hive, subkey.as_ptr(), 0, KEY_READ, &mut root_key) };
        if rc != ERROR_SUCCESS || root_key.is_null() {
            return;
        }
        let mut idx = 0u32;
        let mut name_buf = [0u16; 260];
        loop {
            let mut name_len = name_buf.len() as u32;
            let enum_rc = unsafe {
                RegEnumKeyExW(
                    root_key,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if enum_rc != ERROR_SUCCESS {
                break;
            }
            idx += 1;
            let sub_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let sub_wide = to_wide(&sub_name);
            let mut child_key: *mut c_void = std::ptr::null_mut();
            let open_rc =
                unsafe { RegOpenKeyExW(root_key, sub_wide.as_ptr(), 0, KEY_READ, &mut child_key) };
            if open_rc == ERROR_SUCCESS && !child_key.is_null() {
                if let Some(exe_path) = read_reg_default_string(child_key) {
                    if Path::new(&exe_path).is_file() {
                        let display_name = Path::new(&sub_name)
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&sub_name)
                            .to_string();
                        push_unique_app(
                            out,
                            seen_keys,
                            seen_targets,
                            display_name,
                            exe_path.clone(),
                            exe_path.clone(),
                            exe_path,
                            Vec::new(),
                        );
                    }
                }
                unsafe {
                    RegCloseKey(child_key);
                }
            }
        }
        unsafe {
            RegCloseKey(root_key);
        }
    }

    pub fn discover_apps() -> Vec<DiscoveredApp> {
        let mut apps = Vec::with_capacity(256);
        let mut seen_keys = HashSet::new();
        let mut seen_targets = HashSet::new();

        // 1. Start Menu (All Users & Current User)
        if let Ok(pd) = std::env::var("ProgramData") {
            let p = PathBuf::from(pd).join("Microsoft\\Windows\\Start Menu\\Programs");
            scan_shortcut_dir(&p, 0, &mut apps, &mut seen_keys, &mut seen_targets);
        }
        if let Ok(ad) = std::env::var("APPDATA") {
            let p = PathBuf::from(ad).join("Microsoft\\Windows\\Start Menu\\Programs");
            scan_shortcut_dir(&p, 0, &mut apps, &mut seen_keys, &mut seen_targets);
        }

        // 2. Desktop shortcuts
        if let Ok(pub_dir) = std::env::var("PUBLIC") {
            scan_shortcut_dir(
                &PathBuf::from(pub_dir).join("Desktop"),
                0,
                &mut apps,
                &mut seen_keys,
                &mut seen_targets,
            );
        }
        if let Ok(up) = std::env::var("USERPROFILE") {
            scan_shortcut_dir(
                &PathBuf::from(up).join("Desktop"),
                0,
                &mut apps,
                &mut seen_keys,
                &mut seen_targets,
            );
        }

        // 3. Windows Registry App Paths (HKLM & HKCU)
        scan_registry_app_paths(HKEY_LOCAL_MACHINE, &mut apps, &mut seen_keys, &mut seen_targets);
        scan_registry_app_paths(HKEY_CURRENT_USER, &mut apps, &mut seen_keys, &mut seen_targets);

        // 4. Built-in Windows System Utilities
        if let Ok(sys_root) = std::env::var("SystemRoot") {
            let sys32 = PathBuf::from(sys_root).join("System32");
            let builtins: &[(&str, &str, &[&str])] = &[
                ("Notepad", "notepad.exe", &["记事本"]),
                ("Calculator", "calc.exe", &["计算器"]),
                ("Paint", "mspaint.exe", &["画图"]),
                ("Command Prompt", "cmd.exe", &["命令提示符", "terminal"]),
                ("Remote Desktop", "mstsc.exe", &["远程桌面", "rdp"]),
                ("Task Manager", "taskmgr.exe", &["任务管理器"]),
                ("Registry Editor", "regedit.exe", &["注册表编辑器"]),
                ("Snipping Tool", "SnippingTool.exe", &["截图工具"]),
                ("Control Panel", "control.exe", &["控制面板"]),
            ];
            for &(label, exe, aliases) in builtins {
                let p = sys32.join(exe);
                if p.is_file() {
                    let s = p.to_string_lossy().into_owned();
                    push_unique_app(
                        &mut apps,
                        &mut seen_keys,
                        &mut seen_targets,
                        label.to_string(),
                        s.clone(),
                        s.clone(),
                        s,
                        aliases.iter().map(|a| a.to_string()).collect(),
                    );
                }
            }
        }

        apps
    }

    pub fn extract_icon_data_url(icon_source: &str) -> Option<String> {
        if icon_source.is_empty() {
            return None;
        }
        unsafe {
            let _ = CoInitializeEx(
                std::ptr::null_mut(),
                COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
            );
            let wide = to_wide(icon_source);
            let mut shfi: SHFILEINFOW = zeroed();
            let res = SHGetFileInfoW(
                wide.as_ptr(),
                0,
                &mut shfi,
                size_of::<SHFILEINFOW>() as u32,
                SHGFI_ICON | SHGFI_LARGEICON,
            );
            if res == 0 || shfi.h_icon.is_null() {
                return None;
            }
            let h_icon = shfi.h_icon;
            let mut info: ICONINFO = zeroed();
            let got_info = GetIconInfo(h_icon, &mut info) != 0;
            let mut result = None;

            if got_info && !info.hbm_color.is_null() {
                let mut bm: BITMAP = zeroed();
                if GetObjectW(
                    info.hbm_color,
                    size_of::<BITMAP>() as i32,
                    &mut bm as *mut BITMAP as *mut c_void,
                ) != 0
                {
                    let w = bm.bm_width.clamp(1, 256) as u32;
                    let h = bm.bm_height.abs().clamp(1, 256) as u32;
                    let mut bmi: BITMAPINFO = zeroed();
                    bmi.bmi_header.bi_size = size_of::<BITMAPINFOHEADER>() as u32;
                    bmi.bmi_header.bi_width = w as i32;
                    bmi.bmi_header.bi_height = -(h as i32); // top-down
                    bmi.bmi_header.bi_planes = 1;
                    bmi.bmi_header.bi_bit_count = 32;
                    bmi.bmi_header.bi_compression = BI_RGB;

                    let mut bgra = vec![0u8; (w as usize) * (h as usize) * 4];
                    let hdc = GetDC(std::ptr::null_mut());
                    if !hdc.is_null() {
                        let lines = GetDIBits(
                            hdc,
                            info.hbm_color,
                            0,
                            h,
                            bgra.as_mut_ptr() as *mut c_void,
                            &mut bmi,
                            DIB_RGB_COLORS,
                        );
                        if lines > 0 {
                            let has_alpha = bgra.chunks_exact(4).any(|px| px[3] != 0);
                            if !has_alpha && !info.hbm_mask.is_null() {
                                let mut mask_bgra = vec![0u8; (w as usize) * (h as usize) * 4];
                                let mask_lines = GetDIBits(
                                    hdc,
                                    info.hbm_mask,
                                    0,
                                    h,
                                    mask_bgra.as_mut_ptr() as *mut c_void,
                                    &mut bmi,
                                    DIB_RGB_COLORS,
                                );
                                if mask_lines > 0 {
                                    for (px, mpx) in
                                        bgra.chunks_exact_mut(4).zip(mask_bgra.chunks_exact(4))
                                    {
                                        // White mask pixel = transparent, black = opaque
                                        px[3] = if mpx[0] > 127 { 0 } else { 255 };
                                    }
                                } else {
                                    for px in bgra.chunks_exact_mut(4) {
                                        px[3] = 255;
                                    }
                                }
                            }
                            // Convert BGRA -> RGBA
                            for px in bgra.chunks_exact_mut(4) {
                                px.swap(0, 2);
                            }
                            if let Some(png) = encode_rgba_png(w, h, &bgra) {
                                result = Some(png_bytes_to_data_url(&png));
                            }
                        }
                        ReleaseDC(std::ptr::null_mut(), hdc);
                    }
                }
            }

            if !info.hbm_color.is_null() {
                DeleteObject(info.hbm_color);
            }
            if !info.hbm_mask.is_null() {
                DeleteObject(info.hbm_mask);
            }
            DestroyIcon(h_icon);
            result
        }
    }

    pub fn launch_app_native(_target: &str) -> bool {
        // Delegate to obox.env.open_path (Electron shell.openPath handles .lnk & .exe cleanly)
        false
    }
}

// ============================================================================
// macOS implementation (/Applications + /System/Applications + sips icon PNG)
// ============================================================================
#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use crate::png_b64::png_bytes_to_data_url;
    use std::fs;
    use std::process::Command;

    fn extract_plist_string(xml: &str, key: &str) -> Option<String> {
        let needle = format!("<key>{key}</key>");
        let pos = xml.find(&needle)?;
        let rest = &xml[pos + needle.len()..];
        let s_start = rest.find("<string>")?;
        let after = &rest[s_start + 8..];
        let s_end = after.find("</string>")?;
        let val = after[..s_end].trim();
        if val.is_empty() {
            None
        } else {
            Some(val.to_string())
        }
    }

    fn find_app_icns(bundle: &Path) -> Option<PathBuf> {
        let res_dir = bundle.join("Contents/Resources");
        if !res_dir.is_dir() {
            return None;
        }
        if let Ok(plist) = fs::read_to_string(bundle.join("Contents/Info.plist")) {
            if let Some(icon_name) = extract_plist_string(&plist, "CFBundleIconFile") {
                let candidate = if icon_name.ends_with(".icns") {
                    res_dir.join(&icon_name)
                } else {
                    res_dir.join(format!("{icon_name}.icns"))
                };
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        if let Ok(entries) = fs::read_dir(&res_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("icns") {
                    return Some(p);
                }
            }
        }
        None
    }

    fn scan_mac_dir(
        dir: &Path,
        depth: usize,
        out: &mut Vec<DiscoveredApp>,
        seen_keys: &mut HashSet<String>,
        seen_targets: &mut HashSet<String>,
    ) {
        if depth > 2 || !dir.is_dir() {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) == Some("app") {
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_string();
                let mut aliases = Vec::new();
                let mut display_name = stem.clone();
                if let Ok(plist) = fs::read_to_string(path.join("Contents/Info.plist")) {
                    if let Some(dn) = extract_plist_string(&plist, "CFBundleDisplayName")
                        .or_else(|| extract_plist_string(&plist, "CFBundleName"))
                    {
                        if dn != display_name {
                            aliases.push(display_name);
                            display_name = dn;
                        }
                    }
                }
                let full = path.to_string_lossy().into_owned();
                let icon_src = find_app_icns(&path)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                push_unique_app(
                    out,
                    seen_keys,
                    seen_targets,
                    display_name,
                    full.clone(),
                    full,
                    icon_src,
                    aliases,
                );
            } else if depth < 2 {
                scan_mac_dir(&path, depth + 1, out, seen_keys, seen_targets);
            }
        }
    }

    pub fn discover_apps() -> Vec<DiscoveredApp> {
        let mut apps = Vec::with_capacity(128);
        let mut seen_keys = HashSet::new();
        let mut seen_targets = HashSet::new();
        let mut dirs = vec![
            PathBuf::from("/Applications"),
            PathBuf::from("/System/Applications"),
            PathBuf::from("/System/Applications/Utilities"),
        ];
        if let Ok(home) = std::env::var("HOME") {
            dirs.push(PathBuf::from(home).join("Applications"));
        }
        for d in dirs {
            scan_mac_dir(&d, 0, &mut apps, &mut seen_keys, &mut seen_targets);
        }
        apps
    }

    pub fn extract_icon_data_url(icon_source: &str) -> Option<String> {
        if icon_source.is_empty() || !Path::new(icon_source).is_file() {
            return None;
        }
        let tmp_png = std::env::temp_dir().join(format!(
            "obox-appicon-{}-{}.png",
            std::process::id(),
            icon_source.len()
        ));
        let status = Command::new("/usr/bin/sips")
            .args([
                "-s",
                "format",
                "png",
                "-z",
                "32",
                "32",
                icon_source,
                "--out",
            ])
            .arg(&tmp_png)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .ok()?;
        let out = if status.success() {
            fs::read(&tmp_png).ok().map(|b| png_bytes_to_data_url(&b))
        } else {
            None
        };
        let _ = fs::remove_file(&tmp_png);
        out
    }

    pub fn launch_app_native(target: &str) -> bool {
        Command::new("/usr/bin/open")
            .args(["-a", target])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
    }
}

// ============================================================================
// Linux implementation (FreeDesktop .desktop files + hicolor/pixmaps icons)
// ============================================================================
#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::png_b64::{png_bytes_to_data_url, svg_bytes_to_data_url};
    use std::fs;
    use std::process::Command;

    fn strip_exec_field_codes(exec: &str) -> String {
        let mut parts = Vec::new();
        for tok in exec.split_whitespace() {
            if tok.starts_with('%') && tok.len() == 2 {
                continue;
            }
            parts.push(tok);
        }
        parts.join(" ")
    }

    fn resolve_exec_binary(exec_clean: &str) -> Option<String> {
        let first = exec_clean.split_whitespace().next()?;
        let unquoted = first.trim_matches('"').trim_matches('\'');
        if unquoted.starts_with('/') {
            return Some(unquoted.to_string());
        }
        if let Ok(path_env) = std::env::var("PATH") {
            for dir in path_env.split(':') {
                let candidate = Path::new(dir).join(unquoted);
                if candidate.is_file() {
                    return Some(candidate.to_string_lossy().into_owned());
                }
            }
        }
        Some(unquoted.to_string())
    }

    fn parse_desktop_file(path: &Path) -> Option<(String, Vec<String>, String, String, String)> {
        let content = fs::read_to_string(path).ok()?;
        let mut in_entry = false;
        let mut entry_type = String::new();
        let mut name = String::new();
        let mut name_zh = String::new();
        let mut exec = String::new();
        let mut icon = String::new();
        let mut no_display = false;
        let mut hidden = false;

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                in_entry = line == "[Desktop Entry]";
                continue;
            }
            if !in_entry {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k.trim() {
                "Type" => entry_type = v.trim().to_string(),
                "Name" => name = v.trim().to_string(),
                "Name[zh_CN]" => name_zh = v.trim().to_string(),
                "Exec" => exec = v.trim().to_string(),
                "Icon" => icon = v.trim().to_string(),
                "NoDisplay" => no_display = v.trim().eq_ignore_ascii_case("true"),
                "Hidden" => hidden = v.trim().eq_ignore_ascii_case("true"),
                _ => {}
            }
        }

        if entry_type != "Application" || no_display || hidden || name.is_empty() || exec.is_empty()
        {
            return None;
        }
        let exec_clean = strip_exec_field_codes(&exec);
        let display_path = resolve_exec_binary(&exec_clean)
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        let mut aliases = Vec::new();
        let final_name = if !name_zh.is_empty() && name_zh != name {
            aliases.push(name.clone());
            name_zh
        } else {
            name
        };
        Some((final_name, aliases, display_path, exec_clean, icon))
    }

    pub fn discover_apps() -> Vec<DiscoveredApp> {
        let mut apps = Vec::with_capacity(128);
        let mut seen_keys = HashSet::new();
        let mut seen_targets = HashSet::new();

        let mut dirs = vec![
            PathBuf::from("/usr/share/applications"),
            PathBuf::from("/usr/local/share/applications"),
            PathBuf::from("/var/lib/flatpak/exports/share/applications"),
            PathBuf::from("/var/lib/snapd/desktop/applications"),
        ];
        if let Ok(home) = std::env::var("HOME") {
            dirs.push(PathBuf::from(&home).join(".local/share/applications"));
            dirs.push(PathBuf::from(home).join(".local/share/flatpak/exports/share/applications"));
        }

        for dir in dirs {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("desktop") {
                    continue;
                }
                if let Some((name, aliases, display_path, exec_clean, icon)) =
                    parse_desktop_file(&path)
                {
                    push_unique_app(
                        &mut apps,
                        &mut seen_keys,
                        &mut seen_targets,
                        name,
                        display_path,
                        exec_clean,
                        icon,
                        aliases,
                    );
                }
            }
        }
        apps
    }

    fn resolve_linux_icon_file(icon_name: &str) -> Option<PathBuf> {
        let p = Path::new(icon_name);
        if p.is_absolute() && p.is_file() {
            return Some(p.to_path_buf());
        }
        let search_dirs: &[&str] = &[
            "/usr/share/icons/hicolor/48x48/apps",
            "/usr/share/icons/hicolor/32x32/apps",
            "/usr/share/icons/hicolor/64x64/apps",
            "/usr/share/icons/hicolor/128x128/apps",
            "/usr/share/icons/hicolor/scalable/apps",
            "/usr/share/pixmaps",
        ];
        for dir in search_dirs {
            for ext in ["png", "svg"] {
                let candidate = Path::new(dir).join(format!("{icon_name}.{ext}"));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    pub fn extract_icon_data_url(icon_source: &str) -> Option<String> {
        if icon_source.is_empty() {
            return None;
        }
        let path = resolve_linux_icon_file(icon_source)?;
        let meta = fs::metadata(&path).ok()?;
        if meta.len() > 256 * 1024 {
            return None;
        }
        let bytes = fs::read(&path).ok()?;
        match path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("png") => Some(png_bytes_to_data_url(&bytes)),
            Some("svg") => Some(svg_bytes_to_data_url(&bytes)),
            _ => None,
        }
    }

    pub fn launch_app_native(target: &str) -> bool {
        let mut parts = target.split_whitespace();
        let Some(prog) = parts.next() else {
            return false;
        };
        let args: Vec<&str> = parts.collect();
        Command::new(prog.trim_matches('"').trim_matches('\''))
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
mod imp {
    use super::*;
    pub fn discover_apps() -> Vec<DiscoveredApp> {
        Vec::new()
    }
    pub fn extract_icon_data_url(_icon_source: &str) -> Option<String> {
        None
    }
    pub fn launch_app_native(_target: &str) -> bool {
        false
    }
}

pub fn discover_installed_apps() -> Vec<DiscoveredApp> {
    imp::discover_apps()
}

pub fn extract_app_icon_data_url(icon_source: &str) -> Option<String> {
    imp::extract_icon_data_url(icon_source)
}

pub fn launch_app_native(target: &str) -> bool {
    imp::launch_app_native(target)
}
