//! WorkBuddy / CodeBuddy 本机模型限流（429 / 6004）只读观测与恢复倒计时解析。
//!
//! 纯本地只读，不发任何网络请求、不做反代或探测，零积分消耗、零风控。
//!
//! 聚合三处本机真实数据源（Windows 与 macOS 路径一致，均在 `~/.workbuddy` 与 `~/.codebuddy`）：
//! 1. **WorkBuddy 桌面端会话**（`~/.workbuddy/workbuddy.db` + `~/.workbuddy/projects/*/*.jsonl`）：
//!    - `workbuddy.db` 的 `sessions` 表直接绑定 `session_id -> (user_id, model)`，归因最准；
//!    - `session_model_switch_events` 记录同会话内的模型切换；
//!    - 仅扫描最近 48 小时修改过的 `.jsonl` 且含限流关键词的文件，提取 `providerData.error` /
//!      `output_text` 中的 `429` / `6004` 恢复时刻与同请求 `requestModelId` / `model`。
//! 2. **WorkBuddy 免费线限流存储**（`~/.workbuddy/storage/user-<uid>-*/**/model-rate-limit-cap.json`）：
//!    - 覆盖 `ModelRateLimitCap`（如 `Hy4.1 flash` 等免费/付费切换线），读取 `{ resetAt }`，
//!      并可选结合同目录 `wb-product-config.json` 映射展示名。
//! 3. **WorkBuddy / CodeBuddy CLI 日志**（`~/.workbuddy/logs/<YYYY-MM-DD>/*.log`、
//!    `~/.codebuddy/logs/<YYYY-MM-DD>/*.log`）：
//!    - 覆盖 CodeBuddy CLI 与仅写日志的限流事件；
//!    - 匹配 `超出频率限制` / `frequency limit` + `将在 <时间> UTC+8 重置`（或英文 `will reset at` /
//!      `resets at`），按 `sessionId` → `[ModelProvider]` 429 JSON / `[ModelConfig]` 归因模型，
//!      按 `sessions` 表 → `[AuthDoInitProbe] uid=` → 当前客户端登录 uid 归因账号。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{Duration as ChronoDuration, FixedOffset, Local, NaiveDateTime, TimeZone};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 最近扫描窗口：仅读取 48 小时内修改过的文件，避免扫描几百个历史会话。
const SCAN_WINDOW_MS: i64 = 48 * 60 * 60 * 1000;
/// 单文件读取上限（防极端异常大日志拖慢 overview）。
const MAX_SCAN_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// overview 刷新防抖缓存时长（秒）。
const CACHE_TTL_SECS: u64 = 10;
/// 同账号同恢复时刻合并容差（毫秒）：多进程/多来源对同一次官方限流的 1–2s 偏差。
const RESET_MERGE_TOLERANCE_MS: i64 = 2_000;

/// 单条仍在生效中的模型限流记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelRateLimit {
    /// 模型标识（如 `deepseek-v4.1-flash`、`glm-5.3-flash`、`hy4.1-flash`）
    pub model_id: String,
    /// 用于界面展示的模型名
    pub model_name: String,
    /// 官方给出的恢复时间戳（Unix 毫秒）
    pub reset_at_ms: i64,
    /// 数据来源：`desktop_session` / `desktop_cap` / `desktop_log` / `cli_log`
    pub source: String,
    /// 本机观测到该限流的时间戳（Unix 毫秒）
    pub observed_at_ms: i64,
}

#[derive(Debug, Clone)]
struct SessionInfo {
    uid: String,
    model: Option<String>,
}

#[derive(Debug, Clone)]
struct ModelSwitchEvent {
    created_at_ms: i64,
    to_model_id: String,
    to_model_name: String,
}

#[derive(Debug, Default)]
struct DesktopDbIndex {
    sessions: HashMap<String, SessionInfo>,
    switches: HashMap<String, Vec<ModelSwitchEvent>>,
}

struct CachedLimits {
    fetched_at: Instant,
    fallback_uid: Option<String>,
    by_uid: HashMap<String, Vec<ModelRateLimit>>,
}

fn cache_slot() -> &'static Mutex<Option<CachedLimits>> {
    static SLOT: OnceLock<Mutex<Option<CachedLimits>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

/// 读取当前仍未过期的 WorkBuddy / CodeBuddy 模型限流表（按账号 `uid` 分组）。
///
/// 内置 10 秒内存缓存，避免短时间内连续刷新 `overview` 重复扫盘。
pub fn active_limits_cached(fallback_uid: Option<&str>) -> HashMap<String, Vec<ModelRateLimit>> {
    active_limits_inner(fallback_uid, false)
}

/// 跳过 10 秒缓存立刻重扫本机文件并刷新缓存（供前端焦点切回 / 3 秒本地轮询实时刷新用）。
pub fn active_limits_fresh(fallback_uid: Option<&str>) -> HashMap<String, Vec<ModelRateLimit>> {
    active_limits_inner(fallback_uid, true)
}

fn active_limits_inner(
    fallback_uid: Option<&str>,
    bypass_cache: bool,
) -> HashMap<String, Vec<ModelRateLimit>> {
    let now_ms = now_epoch_ms();
    let fallback_owned = fallback_uid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if !bypass_cache {
        if let Ok(guard) = cache_slot().lock() {
            if let Some(cached) = guard.as_ref() {
                if cached.fetched_at.elapsed() < Duration::from_secs(CACHE_TTL_SECS)
                    && cached.fallback_uid == fallback_owned
                {
                    return filter_active_map(&cached.by_uid, now_ms);
                }
            }
        }
    }

    let fresh = match dirs::home_dir() {
        Some(home) => scan_home_limits(&home, fallback_owned.as_deref(), now_ms),
        None => HashMap::new(),
    };

    if let Ok(mut guard) = cache_slot().lock() {
        *guard = Some(CachedLimits {
            fetched_at: Instant::now(),
            fallback_uid: fallback_owned,
            by_uid: fresh.clone(),
        });
    }

    fresh
}

fn filter_active_map(
    src: &HashMap<String, Vec<ModelRateLimit>>,
    now_ms: i64,
) -> HashMap<String, Vec<ModelRateLimit>> {
    let mut out = HashMap::new();
    for (uid, items) in src {
        let active: Vec<ModelRateLimit> = items
            .iter()
            .filter(|item| item.reset_at_ms > now_ms)
            .cloned()
            .collect();
        if !active.is_empty() {
            out.insert(uid.clone(), active);
        }
    }
    out
}

/// 扫描指定用户主目录下的 `.workbuddy` 与 `.codebuddy`，返回按 `uid` 归并后的活跃限流列表。
pub fn scan_home_limits(
    home: &Path,
    fallback_uid: Option<&str>,
    now_ms: i64,
) -> HashMap<String, Vec<ModelRateLimit>> {
    let wb_dir = home.join(".workbuddy");
    let cb_dir = home.join(".codebuddy");

    let db_index = read_workbuddy_db_index(&wb_dir.join("workbuddy.db"), now_ms);
    let cap_display_names = read_storage_model_display_names(&wb_dir.join("storage"));

    let mut raw: Vec<(String, ModelRateLimit)> = Vec::new();

    // 1. WorkBuddy 免费切换线落盘（storage/user-<uid>-*/**/model-rate-limit-cap.json）
    scan_storage_cap_files(&wb_dir.join("storage"), &cap_display_names, now_ms, &mut raw);

    // 2. WorkBuddy 桌面端会话 JSONL（projects/*/*.jsonl）
    scan_projects_jsonl(
        &wb_dir.join("projects"),
        &db_index,
        &cap_display_names,
        fallback_uid,
        now_ms,
        &mut raw,
    );

    // 3. WorkBuddy 桌面端与 CodeBuddy CLI 日志（logs/<YYYY-MM-DD>/*.log）
    scan_daily_logs(
        &wb_dir.join("logs"),
        "desktop_log",
        &db_index,
        &cap_display_names,
        fallback_uid,
        now_ms,
        &mut raw,
    );
    scan_daily_logs(
        &cb_dir.join("logs"),
        "cli_log",
        &db_index,
        &cap_display_names,
        fallback_uid,
        now_ms,
        &mut raw,
    );

    merge_and_group(raw, now_ms)
}

// ---------------------------------------------------------------------------
// 1. 读取 workbuddy.db（只读，不阻塞桌面端）
// ---------------------------------------------------------------------------

fn read_workbuddy_db_index(db_path: &Path, now_ms: i64) -> DesktopDbIndex {
    let mut index = DesktopDbIndex::default();
    if !db_path.is_file() {
        return index;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(conn) = Connection::open_with_flags(db_path, flags) else {
        return index;
    };
    let _ = conn.busy_timeout(Duration::from_millis(200));

    // 只拉最近 7 天的会话索引即可覆盖所有活跃 429，表很大时依然很快
    let cutoff = now_ms - 7 * 24 * 60 * 60 * 1000;
    if let Ok(mut stmt) = conn.prepare(
        "SELECT id, user_id, model FROM sessions WHERE updated_at >= ?1 OR created_at >= ?1",
    ) {
        if let Ok(rows) = stmt.query_map([cutoff], |row| {
            let id: String = row.get(0)?;
            let uid: String = row.get(1)?;
            let model: Option<String> = row.get(2)?;
            Ok((id, uid, model))
        }) {
            for row in rows.flatten() {
                let (id, uid, model) = row;
                let id = id.trim().to_string();
                let uid = uid.trim().to_string();
                if !id.is_empty() && !uid.is_empty() {
                    index.sessions.insert(
                        id,
                        SessionInfo {
                            uid,
                            model: model
                                .map(|m| m.trim().to_string())
                                .filter(|m| !m.is_empty()),
                        },
                    );
                }
            }
        }
    }

    if let Ok(mut stmt) = conn.prepare(
        "SELECT session_id, created_at, to_model_id, to_model_name \
         FROM session_model_switch_events \
         WHERE created_at >= ?1 \
         ORDER BY created_at ASC",
    ) {
        if let Ok(rows) = stmt.query_map([cutoff], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        }) {
            for row in rows.flatten() {
                let (sid, created_at_ms, to_model_id, to_model_name) = row;
                if !sid.is_empty() && !to_model_id.is_empty() {
                    index.switches.entry(sid).or_default().push(ModelSwitchEvent {
                        created_at_ms,
                        to_model_id,
                        to_model_name,
                    });
                }
            }
        }
    }

    index
}

// ---------------------------------------------------------------------------
// 2. 读取 storage/user-<uid>-*/**/model-rate-limit-cap.json 与展示名映射
// ---------------------------------------------------------------------------

fn read_storage_model_display_names(storage_root: &Path) -> HashMap<String, String> {
    let mut names = HashMap::new();
    let Ok(entries) = fs::read_dir(storage_root) else {
        return names;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let Some(folder_name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !folder_name.starts_with("user-") {
            continue;
        }
        for file in find_named_files_shallow(&dir, "wb-product-config.json", 3) {
            let Ok(text) = fs::read_to_string(&file) else {
                continue;
            };
            let Ok(json) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            collect_display_names_from_config(&json, &mut names);
        }
    }
    names
}

fn collect_display_names_from_config(val: &Value, out: &mut HashMap<String, String>) {
    match val {
        Value::Object(map) => {
            if let Some(lines) = map
                .get("ModelRateLimitCap")
                .and_then(|v| v.get("lines"))
                .and_then(Value::as_array)
            {
                for line in lines {
                    let display = line
                        .get("displayName")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(display) = display {
                        for key in ["freeId", "paidId"] {
                            if let Some(id) = line
                                .get(key)
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                out.entry(id.to_ascii_lowercase())
                                    .or_insert_with(|| display.to_string());
                            }
                        }
                    }
                }
            }
            if let Some(models) = map.get("models").and_then(Value::as_array) {
                for m in models {
                    let id = m.get("id").and_then(Value::as_str).map(str::trim);
                    let name = m.get("name").and_then(Value::as_str).map(str::trim);
                    if let (Some(id), Some(name)) = (id, name) {
                        if !id.is_empty() && !name.is_empty() {
                            out.entry(id.to_ascii_lowercase())
                                .or_insert_with(|| name.to_string());
                        }
                    }
                }
            }
            for child in map.values() {
                if child.is_object() || child.is_array() {
                    collect_display_names_from_config(child, out);
                }
            }
        }
        Value::Array(arr) => {
            for child in arr {
                if child.is_object() {
                    collect_display_names_from_config(child, out);
                }
            }
        }
        _ => {}
    }
}

fn scan_storage_cap_files(
    storage_root: &Path,
    display_names: &HashMap<String, String>,
    now_ms: i64,
    out: &mut Vec<(String, ModelRateLimit)>,
) {
    let Ok(entries) = fs::read_dir(storage_root) else {
        return;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let Some(folder_name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(dir_uid) = extract_uid_from_storage_dir(folder_name) else {
            continue;
        };
        for file in find_named_files_shallow(&dir, "model-rate-limit-cap.json", 3) {
            let observed_at_ms = file_mtime_ms(&file).unwrap_or(now_ms);
            let Ok(text) = fs::read_to_string(&file) else {
                continue;
            };
            let Ok(json) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            parse_cap_json(&json, &dir_uid, display_names, observed_at_ms, now_ms, out);
        }
    }
}

fn extract_uid_from_storage_dir(folder: &str) -> Option<String> {
    let rest = folder.strip_prefix("user-")?;
    // 典型目录名：user-<uuid>-personal / user-<uuid>-enterprise-xxx / user-<uuid>
    if rest.len() >= 36 && is_uuid_prefix(&rest[..36]) {
        return Some(rest[..36].to_string());
    }
    let trimmed = rest.strip_suffix("-personal").unwrap_or(rest).trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn parse_cap_json(
    json: &Value,
    default_uid: &str,
    display_names: &HashMap<String, String>,
    observed_at_ms: i64,
    now_ms: i64,
    out: &mut Vec<(String, ModelRateLimit)>,
) {
    let Some(root) = json.as_object() else {
        return;
    };
    for (outer_key, outer_val) in root {
        let Some(obj) = outer_val.as_object() else {
            continue;
        };
        // 形态 A（直接 modelId -> { resetAt }）
        if let Some(reset_at_ms) = extract_reset_at_field(obj) {
            if reset_at_ms > now_ms {
                let model_id = outer_key.trim();
                if !model_id.is_empty() {
                    out.push((
                        default_uid.to_string(),
                        ModelRateLimit {
                            model_id: model_id.to_string(),
                            model_name: resolve_model_name(model_id, None, display_names),
                            reset_at_ms,
                            source: "desktop_cap".to_string(),
                            observed_at_ms,
                        },
                    ));
                }
            }
            continue;
        }
        // 形态 B（accountKey = "<uid>:<enterpriseId>" -> { <freeId>: { resetAt } }）
        let bucket_uid = outer_key
            .split(':')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_uid);
        for (model_id, entry_val) in obj {
            let Some(entry) = entry_val.as_object() else {
                continue;
            };
            let Some(reset_at_ms) = extract_reset_at_field(entry) else {
                continue;
            };
            if reset_at_ms <= now_ms {
                continue;
            }
            let model_id = model_id.trim();
            if model_id.is_empty() {
                continue;
            }
            out.push((
                bucket_uid.to_string(),
                ModelRateLimit {
                    model_id: model_id.to_string(),
                    model_name: resolve_model_name(model_id, None, display_names),
                    reset_at_ms,
                    source: "desktop_cap".to_string(),
                    observed_at_ms,
                },
            ));
        }
    }
}

fn extract_reset_at_field(obj: &serde_json::Map<String, Value>) -> Option<i64> {
    let raw = obj
        .get("resetAt")
        .or_else(|| obj.get("reset_at"))
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))?;
    normalize_epoch_ms(raw)
}

// ---------------------------------------------------------------------------
// 3. 读取 WorkBuddy 桌面端会话 JSONL（~/.workbuddy/projects/*/*.jsonl）
// ---------------------------------------------------------------------------

fn scan_projects_jsonl(
    projects_root: &Path,
    db: &DesktopDbIndex,
    display_names: &HashMap<String, String>,
    fallback_uid: Option<&str>,
    now_ms: i64,
    out: &mut Vec<(String, ModelRateLimit)>,
) {
    let Ok(project_dirs) = fs::read_dir(projects_root) else {
        return;
    };
    let cutoff_ms = now_ms - SCAN_WINDOW_MS;

    for proj_entry in project_dirs.flatten() {
        let proj_path = proj_entry.path();
        if !proj_path.is_dir() {
            continue;
        }
        let Ok(files) = fs::read_dir(&proj_path) else {
            continue;
        };
        for file_entry in files.flatten() {
            let path = file_entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                continue;
            }
            let Ok(meta) = file_entry.metadata() else {
                continue;
            };
            if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_SCAN_FILE_BYTES {
                continue;
            }
            if metadata_mtime_ms(&meta).is_some_and(|m| m < cutoff_ms) {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            if !contains_rate_limit_hint(&content) {
                continue;
            }
            let file_session_id = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .trim();
            parse_session_jsonl(
                &content,
                file_session_id,
                db,
                display_names,
                fallback_uid,
                now_ms,
                out,
            );
        }
    }
}

fn parse_session_jsonl(
    content: &str,
    file_session_id: &str,
    db: &DesktopDbIndex,
    display_names: &HashMap<String, String>,
    fallback_uid: Option<&str>,
    now_ms: i64,
    out: &mut Vec<(String, ModelRateLimit)>,
) {
    let mut req_models: HashMap<String, (String, Option<String>)> = HashMap::new();
    let mut last_model: Option<(String, Option<String>)> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // 只在包含模型字段或限流提示的行上解析 JSON，大幅降低 CPU 开销
        let has_model_hint = trimmed.contains("\"requestModelId\"") || trimmed.contains("\"model\"");
        let has_limit_hint = contains_rate_limit_hint(trimmed);
        if !has_model_hint && !has_limit_hint {
            continue;
        }
        let Ok(row) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };

        let provider_data = row.get("providerData");
        let conv_req_id = provider_data
            .and_then(|p| p.get("conversationRequestId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let direct_model_id = provider_data
            .and_then(|p| p.get("requestModelId").or_else(|| p.get("model")))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let direct_model_name = provider_data
            .and_then(|p| p.get("requestModelName"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(model_id) = direct_model_id {
            let pair = (
                model_id.to_string(),
                direct_model_name.map(str::to_string),
            );
            if let Some(req_id) = conv_req_id {
                req_models.insert(req_id.to_string(), pair.clone());
            }
            last_model = Some(pair);
        }

        if !has_limit_hint {
            continue;
        }

        let err_obj = provider_data.and_then(|p| p.get("error")).and_then(Value::as_object);
        let msg_text = err_obj
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .or_else(|| {
                row.get("content")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|item| item.get("text"))
                    .and_then(Value::as_str)
            });

        let reset_at_ms = err_obj
            .and_then(|e| {
                extract_reset_at_field(e).or_else(|| {
                    e.get("quota")
                        .and_then(Value::as_object)
                        .and_then(extract_reset_at_field)
                })
            })
            .or_else(|| msg_text.and_then(parse_reset_timestamp_from_text));

        let Some(reset_at_ms) = reset_at_ms else {
            continue;
        };
        if reset_at_ms <= now_ms {
            continue;
        }

        let observed_at_ms = row
            .get("timestamp")
            .and_then(Value::as_i64)
            .and_then(normalize_epoch_ms)
            .unwrap_or(now_ms);

        let session_id = row
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| msg_text.and_then(extract_session_id_from_tail))
            .unwrap_or(file_session_id);

        let session_info = db.sessions.get(session_id);
        let Some(uid) = session_info
            .map(|s| s.uid.as_str())
            .or(fallback_uid)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        // 模型归因优先级：当前行 → 同 conversationRequestId → 会话切换表 → 会话前序模型 → DB sessions.model
        let (model_id, explicit_name) = if let Some(id) = direct_model_id {
            (id.to_string(), direct_model_name.map(str::to_string))
        } else if let Some(pair) = conv_req_id.and_then(|id| req_models.get(id)) {
            pair.clone()
        } else if let Some(ev) = latest_switch_before(db, session_id, observed_at_ms) {
            (
                ev.to_model_id.clone(),
                (!ev.to_model_name.is_empty()).then(|| ev.to_model_name.clone()),
            )
        } else if let Some(pair) = last_model.clone() {
            pair
        } else if let Some(model) = session_info.and_then(|s| s.model.clone()) {
            (model, None)
        } else {
            (UNKNOWN_MODEL_ID.to_string(), None)
        };

        let model_name = resolve_model_name(&model_id, explicit_name.as_deref(), display_names);
        out.push((
            uid.to_string(),
            ModelRateLimit {
                model_id,
                model_name,
                reset_at_ms,
                source: "desktop_session".to_string(),
                observed_at_ms,
            },
        ));
    }
}

fn latest_switch_before<'a>(
    db: &'a DesktopDbIndex,
    session_id: &str,
    observed_at_ms: i64,
) -> Option<&'a ModelSwitchEvent> {
    let events = db.switches.get(session_id)?;
    events
        .iter()
        .rev()
        .find(|ev| ev.created_at_ms <= observed_at_ms)
}

// ---------------------------------------------------------------------------
// 4. 读取 WorkBuddy / CodeBuddy 每日日志（logs/<YYYY-MM-DD>/*.log）
// ---------------------------------------------------------------------------

fn scan_daily_logs(
    logs_root: &Path,
    source_tag: &str,
    db: &DesktopDbIndex,
    display_names: &HashMap<String, String>,
    fallback_uid: Option<&str>,
    now_ms: i64,
    out: &mut Vec<(String, ModelRateLimit)>,
) {
    let Ok(day_dirs) = fs::read_dir(logs_root) else {
        return;
    };
    let cutoff_ms = now_ms - SCAN_WINDOW_MS;
    let valid_days = recent_day_dir_names(now_ms);

    let mut candidate_files: Vec<PathBuf> = Vec::new();
    for entry in day_dirs.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !valid_days.iter().any(|d| d == name) {
            continue;
        }
        let Ok(files) = fs::read_dir(&dir) else {
            continue;
        };
        for f in files.flatten() {
            let p = f.path();
            if p.extension().and_then(|e| e.to_str()) != Some("log") {
                continue;
            }
            let Ok(meta) = f.metadata() else {
                continue;
            };
            if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_SCAN_FILE_BYTES {
                continue;
            }
            if metadata_mtime_ms(&meta).is_some_and(|m| m < cutoff_ms) {
                continue;
            }
            candidate_files.push(p);
        }
    }

    if candidate_files.is_empty() {
        return;
    }

    // 第一遍：仅当文件里有 429/限流关键词时收集内容，顺带跨文件建 pid -> uid 映射
    let mut pid_uids: HashMap<String, String> = HashMap::new();
    let mut files_with_limits: Vec<String> = Vec::new();

    for path in &candidate_files {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        if content.contains("AuthDoInitProbe") {
            collect_pid_uids(&content, &mut pid_uids);
        }
        if contains_rate_limit_hint(&content) {
            files_with_limits.push(content);
        }
    }

    for content in &files_with_limits {
        parse_log_content(
            content,
            source_tag,
            &pid_uids,
            db,
            display_names,
            fallback_uid,
            now_ms,
            out,
        );
    }
}

fn recent_day_dir_names(now_ms: i64) -> Vec<String> {
    let dt = Local
        .timestamp_millis_opt(now_ms)
        .single()
        .unwrap_or_else(Local::now);
    // 包含今天、昨天、前天（覆盖跨午夜写日志及本地/UTC+8 边界）
    (0..=2)
        .map(|delta| (dt - ChronoDuration::days(delta)).format("%Y-%m-%d").to_string())
        .collect()
}

fn collect_pid_uids(content: &str, pid_uids: &mut HashMap<String, String>) {
    for line in content.lines() {
        if !line.contains("AuthDoInitProbe") || !line.contains("uid=") {
            continue;
        }
        if let (Some(pid), Some(uid)) = (extract_pid(line), extract_uid_kv(line)) {
            pid_uids.insert(pid.to_string(), uid.to_string());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_log_content(
    content: &str,
    source_tag: &str,
    global_pid_uids: &HashMap<String, String>,
    db: &DesktopDbIndex,
    display_names: &HashMap<String, String>,
    fallback_uid: Option<&str>,
    now_ms: i64,
    out: &mut Vec<(String, ModelRateLimit)>,
) {
    let mut session_models: HashMap<String, String> = HashMap::new();
    let mut pid_session_429_models: HashMap<(String, String), String> = HashMap::new();
    let mut last_pid_429_model: HashMap<String, (i64, String)> = HashMap::new();
    let mut file_latest_uid: Option<String> = None;

    for line in content.lines() {
        if line.contains("AuthDoInitProbe") && line.contains("uid=") {
            if let Some(uid) = extract_uid_kv(line) {
                file_latest_uid = Some(uid.to_string());
            }
        }

        // [ModelConfig] sessionId=<uuid>, resolved model=<model>
        if let Some((sid, model)) = extract_resolved_model(line) {
            session_models.insert(sid.to_string(), model.to_string());
        }

        // [ModelProvider] {"model":"kimi-k3.1-pro",...,"http_status_code":429,...,"conversation_id":"<sid>"}
        if line.contains("agent.model_call.completed")
            && line.contains("\"http_status_code\":429")
        {
            if let Some(json_start) = line.find('{') {
                if let Ok(v) = serde_json::from_str::<Value>(&line[json_start..]) {
                    if let Some(model) = v
                        .get("model")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let pid = extract_pid(line).unwrap_or("").to_string();
                        if let Some(conv_id) = v
                            .get("conversation_id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            session_models.insert(conv_id.to_string(), model.to_string());
                            pid_session_429_models
                                .insert((pid.clone(), conv_id.to_string()), model.to_string());
                        }
                        if !pid.is_empty() {
                            let ts = parse_log_line_ts_ms(line).unwrap_or(now_ms);
                            last_pid_429_model.insert(pid, (ts, model.to_string()));
                        }
                    }
                }
            }
            continue;
        }

        if !contains_rate_limit_hint(line) {
            continue;
        }

        let Some(reset_at_ms) = parse_reset_timestamp_from_text(line) else {
            continue;
        };
        if reset_at_ms <= now_ms {
            continue;
        }

        let observed_at_ms = parse_log_line_ts_ms(line).unwrap_or(now_ms);
        let pid = extract_pid(line);
        let session_id = extract_session_id_from_tail(line);
        let session_info = session_id.and_then(|sid| db.sessions.get(sid));

        let uid = session_info
            .map(|s| s.uid.as_str())
            .or_else(|| pid.and_then(|p| global_pid_uids.get(p).map(String::as_str)))
            .or(file_latest_uid.as_deref())
            .or(fallback_uid)
            .filter(|s| !s.is_empty());

        let Some(uid) = uid else {
            continue;
        };

        let model_id = session_id
            .and_then(|sid| {
                pid.and_then(|p| pid_session_429_models.get(&(p.to_string(), sid.to_string())))
                    .or_else(|| session_models.get(sid))
            })
            .cloned()
            .or_else(|| {
                pid.and_then(|p| last_pid_429_model.get(p))
                    .filter(|(ts, _)| (observed_at_ms - *ts).abs() <= 5_000)
                    .map(|(_, m)| m.clone())
            })
            .or_else(|| session_info.and_then(|s| s.model.clone()))
            .unwrap_or_else(|| UNKNOWN_MODEL_ID.to_string());

        let model_name = resolve_model_name(&model_id, None, display_names);
        out.push((
            uid.to_string(),
            ModelRateLimit {
                model_id,
                model_name,
                reset_at_ms,
                source: source_tag.to_string(),
                observed_at_ms,
            },
        ));
    }
}

// ---------------------------------------------------------------------------
// 5. 归并、去重与排序
// ---------------------------------------------------------------------------

const UNKNOWN_MODEL_ID: &str = "unknown";

fn merge_and_group(
    raw: Vec<(String, ModelRateLimit)>,
    now_ms: i64,
) -> HashMap<String, Vec<ModelRateLimit>> {
    // (uid, model_key) -> best ModelRateLimit
    let mut by_uid: HashMap<String, HashMap<String, ModelRateLimit>> = HashMap::new();

    for (uid, item) in raw {
        if uid.is_empty() || item.reset_at_ms <= now_ms {
            continue;
        }
        let key = item.model_id.to_ascii_lowercase();
        let entry = by_uid.entry(uid).or_default();
        match entry.get_mut(&key) {
            Some(existing) => {
                // 同一账号同一模型：保留更晚的官方恢复时刻；若时刻相近，优先保留更友好的展示名
                if item.reset_at_ms > existing.reset_at_ms
                    || (item.reset_at_ms == existing.reset_at_ms
                        && item.observed_at_ms > existing.observed_at_ms)
                {
                    let keep_name = if item.model_name == item.model_id
                        && existing.model_name != existing.model_id
                    {
                        existing.model_name.clone()
                    } else {
                        item.model_name.clone()
                    };
                    *existing = ModelRateLimit {
                        model_name: keep_name,
                        ..item
                    };
                } else if existing.model_name == existing.model_id
                    && item.model_name != item.model_id
                {
                    existing.model_name = item.model_name;
                }
            }
            None => {
                entry.insert(key, item);
            }
        }
    }

    let mut result: HashMap<String, Vec<ModelRateLimit>> = HashMap::new();
    for (uid, mut models) in by_uid {
        // 如果同账号下已经有已知模型命中同一恢复时刻（±2s），丢弃重复的 unknown 占位条目
        if let Some(unknown) = models.get(UNKNOWN_MODEL_ID) {
            let unknown_reset = unknown.reset_at_ms;
            let duplicated = models.iter().any(|(k, v)| {
                k != UNKNOWN_MODEL_ID
                    && (v.reset_at_ms - unknown_reset).abs() <= RESET_MERGE_TOLERANCE_MS
            });
            if duplicated {
                models.remove(UNKNOWN_MODEL_ID);
            }
        }
        let mut list: Vec<ModelRateLimit> = models.into_values().collect();
        list.sort_by(|a, b| {
            a.reset_at_ms
                .cmp(&b.reset_at_ms)
                .then_with(|| a.model_id.cmp(&b.model_id))
        });
        if !list.is_empty() {
            result.insert(uid, list);
        }
    }
    result
}

// ---------------------------------------------------------------------------
// 解析工具函数（纯函数，便于单测覆盖）
// ---------------------------------------------------------------------------

fn contains_rate_limit_hint(text: &str) -> bool {
    text.contains("超出频率限制")
        || text.contains("frequency limit")
        || text.contains("will reset at")
        || text.contains("resets at")
        || text.contains("rateLimitReset")
}

/// 从中英文限流文案中提取 `YYYY-MM-DD HH:mm:ss UTC+8`（或 ISO-8601）恢复时间戳（Unix 毫秒）。
///
/// 典型输入：
/// - `429 您的使用量已超出频率限制，将在 2026-12-23 20:56:52 UTC+8 重置，您也可以切换其他模型继续使用。`
/// - `usage exceeds frequency limit, will reset at 2026-12-23 20:56:52 UTC+8`
/// - `usage exceeds frequency limit, resets at 2026-12-23 20:56:52 UTC+8`
pub fn parse_reset_timestamp_from_text(text: &str) -> Option<i64> {
    let prefixes = ["将在", "will reset at", "resets at", "resets at:"];
    for prefix in prefixes {
        let mut search_from = 0;
        while let Some(pos) = text[search_from..].find(prefix) {
            let after = text[search_from + pos + prefix.len()..].trim_start();
            if let Some(ms) = parse_datetime_prefix(after) {
                return Some(ms);
            }
            search_from += pos + prefix.len();
        }
    }
    None
}

fn parse_datetime_prefix(s: &str) -> Option<i64> {
    if s.len() < 19 {
        return None;
    }
    let candidate = &s[..19];
    let bytes = candidate.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b' ' && bytes[10] != b'T')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let normalized = if bytes[10] == b'T' {
        format!("{} {}", &candidate[..10], &candidate[11..19])
    } else {
        candidate.to_string()
    };
    let naive = NaiveDateTime::parse_from_str(&normalized, "%Y-%m-%d %H:%M:%S").ok()?;
    let tail = s[19..].trim_start();

    let offset_secs = if let Some(rest) = tail
        .strip_prefix("UTC")
        .or_else(|| tail.strip_prefix("GMT"))
    {
        parse_utc_offset_secs(rest).unwrap_or(8 * 3600)
    } else if tail.starts_with('Z') {
        0
    } else if tail.starts_with('+') || tail.starts_with('-') {
        parse_utc_offset_secs(tail).unwrap_or(8 * 3600)
    } else {
        // 默认按国内站 UTC+8 解析
        8 * 3600
    };

    let tz = FixedOffset::east_opt(offset_secs)?;
    tz.from_local_datetime(&naive)
        .single()
        .map(|dt| dt.timestamp_millis())
}

fn parse_utc_offset_secs(s: &str) -> Option<i32> {
    let sign = match s.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let rest = &s[1..];
    let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len == 0 {
        return None;
    }
    let hours: i32 = rest[..digits_len].parse().ok()?;
    let after_hours = &rest[digits_len..];
    let mins: i32 = if let Some(m_rest) = after_hours.strip_prefix(':') {
        let m_len = m_rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if m_len > 0 {
            m_rest[..m_len].parse().ok()?
        } else {
            0
        }
    } else {
        0
    };
    if hours > 14 || mins >= 60 {
        return None;
    }
    Some(sign * (hours * 3600 + mins * 60))
}

fn parse_log_line_ts_ms(line: &str) -> Option<i64> {
    // 形如 `[2026/12/23 16:16:54.155]`
    let rest = line.strip_prefix('[')?;
    if rest.len() < 19 {
        return None;
    }
    let naive = NaiveDateTime::parse_from_str(&rest[..19], "%Y/%m/%d %H:%M:%S").ok()?;
    Local
        .from_local_datetime(&naive)
        .earliest()
        .map(|dt| dt.timestamp_millis())
}

fn extract_pid(line: &str) -> Option<&str> {
    let idx = line.find("[pid=")?;
    let rest = &line[idx + 5..];
    let end = rest.find(']')?;
    let pid = &rest[..end];
    if !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) {
        Some(pid)
    } else {
        None
    }
}

fn extract_uid_kv(line: &str) -> Option<&str> {
    let idx = line.find("uid=")?;
    let rest = &line[idx + 4..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c == ',' || c == ']' || c == '"')
        .unwrap_or(rest.len());
    let uid = rest[..end].trim();
    if uid.is_empty() || uid == "<none>" || uid == "null" || uid == "undefined" {
        None
    } else {
        Some(uid)
    }
}

fn extract_resolved_model(line: &str) -> Option<(&str, &str)> {
    let sid_idx = line.find("sessionId=")?;
    let after_sid = &line[sid_idx + "sessionId=".len()..];
    let sid_end = after_sid.find(',')?;
    let sid = after_sid[..sid_end].trim();
    if sid.is_empty() {
        return None;
    }
    let model_marker = "resolved model=";
    let model_idx = after_sid.find(model_marker)?;
    let after_model = &after_sid[model_idx + model_marker.len()..];
    let model_end = after_model
        .find(|c: char| c.is_whitespace() || c == ',' || c == ')')
        .unwrap_or(after_model.len());
    let model = after_model[..model_end].trim();
    if model.is_empty() {
        None
    } else {
        Some((sid, model))
    }
}

/// 从 429 文案尾部的 `(<requestId>/<sessionId>)` 中提取 `sessionId`。
fn extract_session_id_from_tail(text: &str) -> Option<&str> {
    let open = text.rfind('(')?;
    let close = text[open..].find(')')? + open;
    let inner = text[open + 1..close].trim();
    let (req_id, sid) = inner.split_once('/')?;
    if req_id.len() >= 8 && sid.len() >= 16 && sid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        Some(sid)
    } else {
        None
    }
}

fn resolve_model_name(
    model_id: &str,
    explicit_name: Option<&str>,
    display_names: &HashMap<String, String>,
) -> String {
    if model_id == UNKNOWN_MODEL_ID {
        return "未知模型".to_string();
    }
    if let Some(name) = explicit_name.map(str::trim).filter(|s| !s.is_empty()) {
        return name.to_string();
    }
    if let Some(mapped) = display_names.get(&model_id.to_ascii_lowercase()) {
        return mapped.clone();
    }
    model_id.to_string()
}

fn is_uuid_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn normalize_epoch_ms(raw: i64) -> Option<i64> {
    if raw <= 0 {
        return None;
    }
    if raw < 10_000_000_000 {
        Some(raw * 1000)
    } else {
        Some(raw)
    }
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn file_mtime_ms(path: &Path) -> Option<i64> {
    let meta = fs::metadata(path).ok()?;
    metadata_mtime_ms(&meta)
}

fn metadata_mtime_ms(meta: &fs::Metadata) -> Option<i64> {
    let modified = meta.modified().ok()?;
    let dur = modified.duration_since(UNIX_EPOCH).ok()?;
    Some(dur.as_millis() as i64)
}

fn find_named_files_shallow(root: &Path, filename: &str, max_depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                if path.file_name().and_then(|n| n.to_str()) == Some(filename) {
                    out.push(path);
                }
            } else if path.is_dir() && depth < max_depth {
                stack.push((path, depth + 1));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn 解析中英文限流重置时刻() {
        let zh = "429 您的使用量已超出频率限制，将在 2026-12-23 20:56:52 UTC+8 重置，您也可以切换其他模型继续使用。 (01a2a1f98499723bb7f047ed04e8c810/01a2a1f2-481c-7473-9ecd-a55ff703f7c8)";
        let en = "429 usage exceeds frequency limit, will reset at 2026-12-23 20:56:52 UTC+8";
        let en2 = "usage exceeds frequency limit, resets at 2026-12-23 20:56:52 UTC+8";

        let expected = FixedOffset::east_opt(8 * 3600)
            .unwrap()
            .with_ymd_and_hms(2026, 12, 23, 20, 56, 52)
            .single()
            .unwrap()
            .timestamp_millis();

        assert_eq!(parse_reset_timestamp_from_text(zh), Some(expected));
        assert_eq!(parse_reset_timestamp_from_text(en), Some(expected));
        assert_eq!(parse_reset_timestamp_from_text(en2), Some(expected));
    }

    #[test]
    fn 扫描桌面端会话与免费线落盘及日志并正确归因与去重() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let wb = home.join(".workbuddy");
        let cb = home.join(".codebuddy");

        let now_ms = FixedOffset::east_opt(8 * 3600)
            .unwrap()
            .with_ymd_and_hms(2026, 12, 30, 14, 0, 0)
            .single()
            .unwrap()
            .timestamp_millis();
        let uid_a = "f46c5e2f-3d9e-401e-b819-ff3a846555a1";
        let uid_b = "27938a47-0e2f-490b-b5e6-d29dbccee9b5";

        // 1. 构造 workbuddy.db 的 sessions 表
        fs::create_dir_all(&wb).unwrap();
        let db_path = wb.join("workbuddy.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE sessions (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    model TEXT,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO sessions (id, user_id, model, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4)",
                rusqlite::params!["33db5740-7a7c-4a83-a739-f2de089a4bb0", uid_a, "glm-5.3-flash", now_ms],
            )
            .unwrap();
        }

        // 2. 构造桌面端会话 JSONL（包含 glm-5.3-flash 429 未过期 + 已过期旧条目）
        let proj = wb.join("projects").join("demo");
        fs::create_dir_all(&proj).unwrap();
        let jsonl = [
            r#"{"timestamp":1798610000000,"type":"reasoning","providerData":{"conversationRequestId":"req-1","model":"glm-5.3-flash","requestModelId":"glm-5.3-flash","requestModelName":"GLM-5.3-Flash"},"sessionId":"33db5740-7a7c-4a83-a739-f2de089a4bb0"}"#,
            r#"{"timestamp":1798610100000,"type":"message","role":"assistant","providerData":{"conversationRequestId":"req-1","error":{"code":6004,"status":429,"message":"429 您的使用量已超出频率限制，将在 2026-12-30 16:30:00 UTC+8 重置，您也可以切换其他模型继续使用。 (01a239a1788c7b2d89b40deb219df628/33db5740-7a7c-4a83-a739-f2de089a4bb0)"}},"sessionId":"33db5740-7a7c-4a83-a739-f2de089a4bb0"}"#,
            r#"{"timestamp":1798600000000,"type":"message","role":"assistant","providerData":{"conversationRequestId":"req-old","model":"deepseek-v4.1-flash","error":{"code":6004,"status":429,"message":"429 您的使用量已超出频率限制，将在 2026-12-30 12:00:00 UTC+8 重置"}},"sessionId":"33db5740-7a7c-4a83-a739-f2de089a4bb0"}"#,
        ]
        .join("\n");
        fs::write(proj.join("33db5740-7a7c-4a83-a739-f2de089a4bb0.jsonl"), jsonl).unwrap();

        // 3. 构造 storage/user-<uid_b>-personal 下的 model-rate-limit-cap.json + wb-product-config.json
        let scoped = wb
            .join("storage")
            .join(format!("user-{uid_b}-personal"))
            .join("scoped")
            .join("0cf2de2d");
        fs::create_dir_all(&scoped).unwrap();
        let reset_b = now_ms + 45 * 60 * 1000;
        fs::write(
            scoped.join("wb-product-config.json"),
            r#"{"productFeaturesConfig":{"ModelRateLimitCap":{"lines":[{"displayName":"Hy4.1 flash","freeId":"hy4.1-flash","paidId":"hy4.1-flash-paid"}]}}}"#,
        )
        .unwrap();
        fs::write(
            scoped.join("model-rate-limit-cap.json"),
            format!(r#"{{"{uid_b}:personal":{{"hy4.1-flash":{{"resetAt":{reset_b}}}}}}}"#),
        )
        .unwrap();

        // 4. 构造 CodeBuddy CLI 日志（deepseek-v4.1-flash 429 给 uid_a）
        let day_name = Local
            .timestamp_millis_opt(now_ms)
            .single()
            .unwrap()
            .format("%Y-%m-%d")
            .to_string();
        let cb_day = cb.join("logs").join(&day_name);
        fs::create_dir_all(&cb_day).unwrap();
        let cli_log = [
            format!("[2026/12/30 13:50:00.100] [Info] [pid=31848] [AuthenticationManager] [AuthDoInitProbe] stage=fastPathBeforeEmit uid={uid_a} hasAccessToken=true"),
            r#"[2026/12/30 13:55:10.100] [Error] [pid=31848] [ModelProvider] {"model":"deepseek-v4.1-flash","http_status_code":429,"event_name":"agent.model_call.completed","conversation_id":"01a2a1f2-481c-7473-9ecd-a55ff703f7c8"}"#.to_string(),
            "[2026/12/30 13:55:10.110] [Info] [pid=31848] [AgentService] stream loop failed: 429 您的使用量已超出频率限制，将在 2026-12-30 15:10:00 UTC+8 重置，您也可以切换其他模型继续使用。 (01a2a1f98499723bb7f047ed04e8c810/01a2a1f2-481c-7473-9ecd-a55ff703f7c8)".to_string(),
        ]
        .join("\n");
        fs::write(cb_day.join("demo.log"), cli_log).unwrap();

        let map = scan_home_limits(home, None, now_ms);

        // uid_a 应命中 deepseek-v4.1-flash（15:10 较早，排第一）与 glm-5.3-flash（16:30 排第二），已过期的 12:00 过滤掉
        let list_a = map.get(uid_a).expect("uid_a 应有限流记录");
        assert_eq!(list_a.len(), 2);
        assert_eq!(list_a[0].model_id, "deepseek-v4.1-flash");
        assert_eq!(list_a[0].source, "cli_log");
        assert_eq!(list_a[1].model_id, "glm-5.3-flash");
        assert_eq!(list_a[1].model_name, "GLM-5.3-Flash");
        assert_eq!(list_a[1].source, "desktop_session");
        assert!(list_a[0].reset_at_ms < list_a[1].reset_at_ms);

        // uid_b 应命中 hy4.1-flash 且展示名映射为 Hy4.1 flash
        let list_b = map.get(uid_b).expect("uid_b 应有限流记录");
        assert_eq!(list_b.len(), 1);
        assert_eq!(list_b[0].model_id, "hy4.1-flash");
        assert_eq!(list_b[0].model_name, "Hy4.1 flash");
        assert_eq!(list_b[0].reset_at_ms, reset_b);
        assert_eq!(list_b[0].source, "desktop_cap");
    }

    #[test]
    fn 未知模型与已知模型同恢复时刻时合并去重() {
        let now_ms = 1_700_000_000_000i64;
        let reset = now_ms + 3_600_000;
        let raw = vec![
            (
                "u1".to_string(),
                ModelRateLimit {
                    model_id: UNKNOWN_MODEL_ID.to_string(),
                    model_name: "未知模型".to_string(),
                    reset_at_ms: reset,
                    source: "desktop_log".to_string(),
                    observed_at_ms: now_ms,
                },
            ),
            (
                "u1".to_string(),
                ModelRateLimit {
                    model_id: "deepseek-v4.1-flash".to_string(),
                    model_name: "DeepSeek-V4.1-Flash".to_string(),
                    reset_at_ms: reset + 1000,
                    source: "cli_log".to_string(),
                    observed_at_ms: now_ms,
                },
            ),
        ];
        let merged = merge_and_group(raw, now_ms);
        let list = merged.get("u1").unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].model_id, "deepseek-v4.1-flash");
    }
}
