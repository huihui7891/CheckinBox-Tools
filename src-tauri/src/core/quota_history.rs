//! 积分历史快照。
//!
//! 借鉴 Tokdash / syrtis 的做法：每次刷新积分时落一条快照，
//! 用来画趋势、看「这个号每天掉多少」。
//!
//! 存储：`%APPDATA%\CheckinBox\quota_history.jsonl`，只保留最近 N 天。

use anyhow::Result;
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::sync::{Mutex, OnceLock};

use super::paths::{atomic_write, ensure_dir, quota_history_file};

fn file_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// 单条积分快照。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaSnapshot {
    /// `2026-10-22 22:30:05`
    pub timestamp: String,
    pub provider: String,
    pub account_id: String,
    pub label: String,
    pub remaining: f64,
    pub granted: f64,
    pub consumed: f64,
}

impl QuotaSnapshot {
    pub fn new(
        provider: impl Into<String>,
        account_id: impl Into<String>,
        label: impl Into<String>,
        remaining: f64,
        granted: f64,
        consumed: f64,
    ) -> Self {
        Self {
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            provider: provider.into(),
            account_id: account_id.into(),
            label: label.into(),
            remaining,
            granted,
            consumed,
        }
    }
}

const MAX_LINES: usize = 4000;
/// 仅在文件超过约 400 KB（~3000-4000 行）时检查裁剪，避免每写一条都全量重读磁盘。
const COMPACT_CHECK_BYTES: u64 = 400 * 1024;

/// 追加一条快照。文件过大时在互斥锁内以原子写裁剪最旧记录，避免并发截断丢数据或写坏文件。
pub fn append(snap: &QuotaSnapshot) -> Result<()> {
    let _guard = file_lock().lock().unwrap_or_else(|e| e.into_inner());
    ensure_dir(&super::paths::data_dir())?;
    let path = quota_history_file();
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    writeln!(file, "{}", serde_json::to_string(snap)?)?;
    drop(file);

    let file_len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if file_len >= COMPACT_CHECK_BYTES {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
            if lines.len() > MAX_LINES {
                let keep = &lines[lines.len() - MAX_LINES..];
                let compacted = format!("{}\n", keep.join("\n"));
                atomic_write(&path, compacted.as_bytes())?;
            }
        }
    }
    Ok(())
}

/// 读某账号最近 `days` 天的快照，按时间升序。
pub fn recent_of(provider: &str, account_id: &str, days: i64) -> Result<Vec<QuotaSnapshot>> {
    let _guard = file_lock().lock().unwrap_or_else(|e| e.into_inner());
    let path = quota_history_file();
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Ok(Vec::new());
    };
    let cutoff = Local::now() - chrono::Duration::days(days.max(1));
    let cutoff_str = cutoff.format("%Y-%m-%d %H:%M:%S").to_string();

    let mut out = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(s) = serde_json::from_str::<QuotaSnapshot>(line) else {
            continue;
        };
        if &s.provider != provider || &s.account_id != account_id {
            continue;
        }
        // 时间戳是本地 YYYY-MM-DD HH:MM:SS，直接按字符串比较即可
        if s.timestamp.as_str() >= cutoff_str.as_str() {
            out.push(s);
        }
    }
    Ok(out)
}
