//! Native Rust installed-application search provider extension for obox.
//!
//! Registers exclusively to the obox search box (`contributes.searchProviders`),
//! returning each matched app's real icon (`iconDataUrl`), display name (`name`),
//! and executable/bundle path (`path`).

mod platform;
mod png_b64;

use obox_ext_sdk::{
    ExtensionContext, OboxApi, OboxHostVTable, SearchProviderRegistration, OBOX_EXT_ABI_VERSION,
};
use platform::{
    discover_installed_apps, extract_app_icon_data_url, launch_app_native, DiscoveredApp,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, OnceLock, RwLock,
};
use std::thread;
use std::time::Instant;

const MAX_ICON_CACHE_ENTRIES: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SearchEntryDto {
    id: String,
    name: String,
    path: String,
    parent_dir: String,
    is_dir: bool,
    ext: String,
    size: f64,
    modified_ms: f64,
    score: f64,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    icon_data_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SearchResponseDto {
    query: String,
    entries: Vec<SearchEntryDto>,
    total_matches: usize,
    indexed_count: usize,
    indexing: bool,
    duration_ms: f64,
}

struct AppSearchEngine {
    apps: RwLock<Vec<DiscoveredApp>>,
    launch_map: RwLock<HashMap<String, String>>,
    icon_cache: Mutex<HashMap<String, Option<String>>>,
    loaded: AtomicBool,
    scanning: AtomicBool,
}

impl AppSearchEngine {
    fn new() -> Self {
        Self {
            apps: RwLock::new(Vec::new()),
            launch_map: RwLock::new(HashMap::new()),
            icon_cache: Mutex::new(HashMap::new()),
            loaded: AtomicBool::new(false),
            scanning: AtomicBool::new(false),
        }
    }

    fn refresh_sync(&self) -> usize {
        if self.scanning.swap(true, Ordering::SeqCst) {
            return self.apps.read().map(|g| g.len()).unwrap_or(0);
        }
        let discovered = discover_installed_apps();
        let count = discovered.len();
        let mut lmap = HashMap::with_capacity(count);
        for app in &discovered {
            lmap.insert(app.display_path.clone(), app.launch_target.clone());
        }
        if let Ok(mut guard) = self.apps.write() {
            *guard = discovered;
        }
        if let Ok(mut guard) = self.launch_map.write() {
            *guard = lmap;
        }
        self.loaded.store(true, Ordering::Release);
        self.scanning.store(false, Ordering::SeqCst);
        count
    }

    fn refresh_async(self: &Arc<Self>) {
        let eng = Arc::clone(self);
        thread::spawn(move || {
            let _ = eng.refresh_sync();
        });
    }

    fn get_or_load_icon(&self, icon_source: &str) -> Option<String> {
        if icon_source.is_empty() {
            return None;
        }
        if let Ok(cache) = self.icon_cache.lock() {
            if let Some(cached) = cache.get(icon_source) {
                return cached.clone();
            }
        }
        let extracted = extract_app_icon_data_url(icon_source);
        if let Ok(mut cache) = self.icon_cache.lock() {
            if cache.len() >= MAX_ICON_CACHE_ENTRIES {
                cache.clear();
            }
            cache.insert(icon_source.to_string(), extracted.clone());
        }
        extracted
    }

    fn resolve_launch_target(&self, display_path: &str) -> String {
        if let Ok(guard) = self.launch_map.read() {
            if let Some(target) = guard.get(display_path) {
                return target.clone();
            }
        }
        display_path.to_string()
    }

    fn search(&self, raw_query: &str, limit: usize) -> SearchResponseDto {
        let started = Instant::now();
        let trimmed = raw_query.trim();
        if trimmed.is_empty() {
            let count = self.apps.read().map(|g| g.len()).unwrap_or(0);
            return SearchResponseDto {
                query: raw_query.to_string(),
                entries: Vec::new(),
                total_matches: 0,
                indexed_count: count,
                indexing: self.scanning.load(Ordering::Relaxed),
                duration_ms: started.elapsed().as_secs_f64() * 1000.0,
            };
        }

        // Ignore file-search-specific filter queries (e.g. `*.pdf`, `ext:rs`, `dir:`, `path:`)
        let lower_q = trimmed.to_lowercase();
        if lower_q.starts_with("*.")
            || lower_q.starts_with("ext:")
            || lower_q.starts_with("dir:")
            || lower_q.starts_with("folder:")
            || lower_q.starts_with("path:")
        {
            let count = self.apps.read().map(|g| g.len()).unwrap_or(0);
            return SearchResponseDto {
                query: raw_query.to_string(),
                entries: Vec::new(),
                total_matches: 0,
                indexed_count: count,
                indexing: self.scanning.load(Ordering::Relaxed),
                duration_ms: started.elapsed().as_secs_f64() * 1000.0,
            };
        }

        if !self.loaded.load(Ordering::Acquire) {
            let _ = self.refresh_sync();
        }

        let tokens: Vec<String> = lower_q
            .split_whitespace()
            .filter(|t| !t.is_empty())
            .map(ToString::to_string)
            .collect();

        let max_results = limit.clamp(1, 30);
        let (scored, indexed_count) = {
            let guard = self.apps.read().unwrap();
            let mut hits: Vec<(f64, usize)> = Vec::new();
            for (idx, app) in guard.iter().enumerate() {
                if let Some(score) = score_app(app, &tokens, &lower_q) {
                    hits.push((score, idx));
                }
            }
            hits.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let total_matches = hits.len();
            let top: Vec<(f64, DiscoveredApp)> = hits
                .into_iter()
                .take(max_results)
                .map(|(sc, idx)| (sc, guard[idx].clone()))
                .collect();
            ((top, total_matches), guard.len())
        };

        let (top_apps, total_matches) = scored;
        let entries: Vec<SearchEntryDto> = top_apps
            .into_iter()
            .map(|(score, app)| {
                let icon_data_url = self.get_or_load_icon(&app.icon_source);
                SearchEntryDto {
                    id: format!("app:{}", app.display_path),
                    name: app.name,
                    path: app.display_path,
                    parent_dir: app.parent_dir,
                    is_dir: false,
                    ext: "app".to_string(),
                    size: 0.0,
                    modified_ms: 0.0,
                    score,
                    kind: "app".to_string(),
                    icon_data_url,
                }
            })
            .collect();

        SearchResponseDto {
            query: raw_query.to_string(),
            entries,
            total_matches,
            indexed_count,
            indexing: self.scanning.load(Ordering::Relaxed),
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        }
    }
}

fn fuzzy_subsequence_score(haystack: &str, needle: &str) -> Option<f64> {
    if haystack.len() < needle.len() {
        return None;
    }
    let mut h_chars = haystack.chars().enumerate();
    let mut consecutive = 0u32;
    let mut score = 0.0;
    let mut last_pos: Option<usize> = None;

    for nc in needle.chars() {
        let mut found = None;
        for (idx, hc) in h_chars.by_ref() {
            if hc == nc {
                found = Some(idx);
                break;
            }
        }
        let pos = found?;
        if let Some(prev) = last_pos {
            if pos == prev + 1 {
                consecutive += 1;
                score += 6.0 + (consecutive as f64).min(6.0);
            } else {
                consecutive = 0;
                score += 2.0 / ((pos - prev) as f64).sqrt();
            }
        } else {
            score += if pos == 0 { 12.0 } else { 3.0 };
        }
        last_pos = Some(pos);
    }
    Some(score.min(50.0))
}

fn score_token_against_text(text: &str, token: &str) -> Option<f64> {
    if text == token {
        return Some(320.0);
    }
    if text.starts_with(token) {
        return Some(275.0 - (text.len().saturating_sub(token.len()) as f64).min(20.0) * 0.4);
    }
    if let Some(pos) = text.find(token) {
        let prev = text[..pos].chars().next_back();
        let boundary = matches!(prev, Some(' ' | '-' | '_' | '.' | '(' | '['));
        return Some((if boundary { 235.0 } else { 205.0 }) - (pos as f64).min(24.0) * 0.5);
    }
    if token.chars().count() >= 2 {
        return fuzzy_subsequence_score(text, token).map(|s| 145.0 + s);
    }
    None
}

fn score_app(app: &DiscoveredApp, tokens: &[String], full_query: &str) -> Option<f64> {
    if tokens.is_empty() {
        return None;
    }
    // Strong acronym boost (e.g. "vsc" -> "Visual Studio Code")
    let mut bonus = 0.0;
    if tokens.len() == 1 && full_query.len() >= 2 && !app.acronym.is_empty() {
        if app.acronym == full_query {
            bonus = 260.0;
        } else if app.acronym.starts_with(full_query) {
            bonus = 220.0;
        }
    }

    let mut total = 0.0;
    for token in tokens {
        let mut best = score_token_against_text(&app.lower_name, token);
        for alias in &app.aliases_lower {
            if let Some(sc) = score_token_against_text(alias, token) {
                let adj = sc - 12.0;
                if best.map_or(true, |b| adj > b) {
                    best = Some(adj);
                }
            }
        }
        if best.is_none() && bonus > 0.0 {
            best = Some(bonus);
            bonus = 0.0;
        }
        total += best?;
    }

    let len_bonus = 20.0 / (app.name.len() as f64 + 6.0);
    Some(total + bonus * 0.1 + len_bonus)
}

static ENGINE: OnceLock<Arc<AppSearchEngine>> = OnceLock::new();

fn engine() -> Arc<AppSearchEngine> {
    Arc::clone(ENGINE.get_or_init(|| Arc::new(AppSearchEngine::new())))
}

fn on_activate(context: &mut ExtensionContext, obox: &OboxApi) -> Result<Value, String> {
    let eng = engine();
    eng.refresh_async();

    {
        let eng_search = Arc::clone(&eng);
        let d = obox
            .commands
            .register_command("appSearch.search", move |args| {
                let query = args.first().and_then(Value::as_str).unwrap_or("");
                let limit = args
                    .get(1)
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or(15);
                let res = eng_search.search(query, limit);
                serde_json::to_value(res).map_err(|e| e.to_string())
            });
        context.subscriptions.push(d);
    }

    {
        let eng_launch = Arc::clone(&eng);
        let env_api = obox.env.clone();
        let d = obox
            .commands
            .register_command("appSearch.launch", move |args| {
                if let Some(p) = args.first().and_then(Value::as_str) {
                    if !p.is_empty() {
                        let target = eng_launch.resolve_launch_target(p);
                        if !launch_app_native(&target) {
                            env_api.open_path(&target);
                        }
                        return Ok(json!({ "ok": true, "path": p, "target": target }));
                    }
                }
                Ok(json!({ "ok": false, "error": "Missing application path" }))
            });
        context.subscriptions.push(d);
    }

    {
        let env_api = obox.env.clone();
        let d = obox
            .commands
            .register_command("appSearch.reveal", move |args| {
                if let Some(p) = args.first().and_then(Value::as_str) {
                    if !p.is_empty() {
                        env_api.show_item_in_folder(p);
                        return Ok(json!({ "ok": true, "path": p }));
                    }
                }
                Ok(json!({ "ok": false, "error": "Missing application path" }))
            });
        context.subscriptions.push(d);
    }

    {
        let eng_refresh = Arc::clone(&eng);
        let d = obox
            .commands
            .register_command("appSearch.refresh", move |_args| {
                let count = eng_refresh.refresh_sync();
                Ok(json!({ "ok": true, "indexedCount": count }))
            });
        context.subscriptions.push(d);
    }

    let provider_disp = obox
        .search
        .register_search_provider(&SearchProviderRegistration {
            id: "app-search.provider".to_string(),
            title: context.l10n.t("provider.title"),
            placeholder: Some(context.l10n.t("provider.placeholder")),
            search_command: "appSearch.search".to_string(),
            open_command: Some("appSearch.launch".to_string()),
            reveal_command: Some("appSearch.reveal".to_string()),
            status_command: None,
            incremental_command: None,
            rebuild_command: None,
            priority: Some(200),
        });
    context.subscriptions.push(provider_disp);

    context
        .logger
        .info("Rust app-search extension activated (search-box only).");

    Ok(json!({
        "providerId": "app-search.provider",
        "ready": true
    }))
}

fn on_deactivate() {
    if let Some(eng) = ENGINE.get() {
        if let Ok(mut cache) = eng.icon_cache.lock() {
            cache.clear();
        }
    }
}

#[no_mangle]
pub extern "C" fn obox_ext_abi_version() -> u32 {
    OBOX_EXT_ABI_VERSION
}

#[no_mangle]
pub unsafe extern "C" fn activate(
    ctx_json: *const std::os::raw::c_char,
    vtable: OboxHostVTable,
) -> *mut std::os::raw::c_char {
    unsafe { obox_ext_sdk::dispatch_activate(ctx_json, vtable, on_activate) }
}

#[no_mangle]
pub unsafe extern "C" fn deactivate() -> *mut std::os::raw::c_char {
    unsafe { obox_ext_sdk::dispatch_deactivate(on_deactivate) }
}

#[no_mangle]
pub unsafe extern "C" fn obox_ext_invoke_command(
    cmd_id: *const std::os::raw::c_char,
    args_json: *const std::os::raw::c_char,
) -> *mut std::os::raw::c_char {
    unsafe { obox_ext_sdk::dispatch_invoke_command(cmd_id, args_json) }
}

#[no_mangle]
pub unsafe extern "C" fn obox_ext_free_string(ptr: *mut std::os::raw::c_char) {
    unsafe { obox_ext_sdk::free_c_string(ptr) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_app(name: &str, path: &str) -> DiscoveredApp {
        DiscoveredApp {
            name: name.to_string(),
            lower_name: name.to_lowercase(),
            acronym: platform::build_acronym(name),
            display_path: path.to_string(),
            parent_dir: "/Applications".to_string(),
            launch_target: path.to_string(),
            icon_source: String::new(),
            aliases_lower: vec!["code".to_string()],
        }
    }

    #[test]
    fn ranks_apps_by_exact_prefix_acronym_and_fuzzy() {
        let eng = AppSearchEngine::new();
        *eng.apps.write().unwrap() = vec![
            mock_app("Visual Studio Code", "/Applications/Visual Studio Code.app"),
            mock_app("Google Chrome", "/Applications/Google Chrome.app"),
            mock_app("微信", "/Applications/WeChat.app"),
        ];
        eng.loaded.store(true, Ordering::Release);

        let r1 = eng.search("chrome", 10);
        assert_eq!(r1.entries.len(), 1);
        assert_eq!(r1.entries[0].name, "Google Chrome");
        assert_eq!(r1.entries[0].kind, "app");
        assert_eq!(r1.entries[0].path, "/Applications/Google Chrome.app");

        let r2 = eng.search("vsc", 10);
        assert_eq!(r2.entries.len(), 1);
        assert_eq!(r2.entries[0].name, "Visual Studio Code");

        let r3 = eng.search("微", 10);
        assert_eq!(r3.entries.len(), 1);
        assert_eq!(r3.entries[0].name, "微信");

        // File filter queries should return no apps
        assert_eq!(eng.search("*.pdf", 10).entries.len(), 0);
        assert_eq!(eng.search("dir:docs", 10).entries.len(), 0);
    }
}
