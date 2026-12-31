//! 讯飞 Loomy（iFlytek Loomy）适配器。
//!
//! 产品标识：`loomy`，官网 `https://loomy.xunfei.cn/`。
//!
//! 协议说明（基于 Loomy 2.x 桌面端实测与社区验证 `magpie-community/plugins#2489`）：
//!   * **本机登录态（只读，不回写）**：
//!     - **网页工作区会话（Loomy 2.0 签到与余额权威凭据）**：
//!       `<userData>/Partitions/loomy-auth/Network/Cookies` SQLite 数据库中的
//!       `loomy.xunfei.cn` Cookie `loomy_web_session`（Electron `os_crypt` `v10` 加密，
//!       兼容 Chromium 130+ 明文前 32 字节 `sha256(host_key)` 前缀；macOS 钥匙串服务
//!       `Loomy Safe Storage`）；
//!     - **官方模型网关会话（用于识别账号与兼容旧池）**：
//!       `<userData>/Cache/official-models/session.enc`（`os_crypt` `v10` 加密 JSON，
//!       结构 `{ version, account: { userId, serviceUrl }, value: { userId, session, baseUrl, expiresAt } }`），
//!       可选读取 `<userData>/Cache/auth/profile.json` 补全昵称/脱敏手机号；
//!     - **旧版 v1（0.9.x）兼容**：`<userData>/auth-session.json`（明文 JSON），
//!       仅作历史账号识别，不再调用已失效的旧网关 `POST /api/v1/points/first-login`。
//!   * **Loomy 2.0 工作区接口**：`https://loomy.xunfei.cn`（鉴权 `Cookie: loomy_web_session=<val>`，禁用自动重定向）
//!     - `GET  /api/workspace/auth/me` — 核验网页会话并补全 `userId` / 脱敏手机号；
//!     - `GET  /api/workspace/auth/points-summary` — 真实余额（`permanent` / `daily`）与
//!       权威每日签到状态（`dailyCheckIn.{status, amount, businessDate, resetsAt}`）；
//!     - `POST /api/workspace/points/daily-check-in` — 每日签到，body `{"businessDate":"YYYY-MM-DD"}`（北京时间），
//!       返回 `success: true` 且 `data.dailyCheckIn.status == "claimed"` 方确认入账；
//!     - `GET  /api/workspace/points/records/legacy?pageNo=1&pageSize=100&recordType=all` —
//!       历史流水明细，用于统计常驻累计消耗与今日每日池消耗。

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use chrono::{FixedOffset, TimeZone, Utc};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use crate::core::os_crypt;
use crate::core::platform::appdata;
use crate::core::provider::{
    Account, CheckinStatus, ClaimMode, ClaimOutcome, ClaimState, CreditGroup, CreditItem, Provider,
    Quota, CREDIT_KIND_BENEFIT, CREDIT_KIND_PLAN_BASE,
};

const DEFAULT_BASE_URL: &str = "https://loomyad.xunfei.cn";
const WORKSPACE_BASE_URL: &str = "https://loomy.xunfei.cn";
const WORKSPACE_AUTH_ME_PATH: &str = "/api/workspace/auth/me";
const WORKSPACE_POINTS_SUMMARY_PATH: &str = "/api/workspace/auth/points-summary";
const WORKSPACE_DAILY_CHECKIN_PATH: &str = "/api/workspace/points/daily-check-in";
const WORKSPACE_LEGACY_RECORDS_PATH: &str = "/api/workspace/points/records/legacy";
const WEB_SESSION_COOKIE_NAME: &str = "loomy_web_session";

const RECORDS_PAGE_SIZE: u32 = 100;
const RECORDS_MAX_PAGES: u32 = 50;
const LOOMY_VERSION_HEADER: &str = "2.0.2";
const CHROMIUM_EPOCH_OFFSET_MS: i64 = 11_644_473_600_000;

const LEGACY_SESSION_FILE: &str = "auth-session.json";
const V2_SESSION_CANDIDATES: [&str; 2] = [
    "Cache/official-models/session.enc",
    "cache/official-models/session.enc",
];
const V2_PROFILE_CANDIDATES: [&str; 2] = ["Cache/auth/profile.json", "cache/auth/profile.json"];
const WEB_COOKIE_CANDIDATES: [&str; 4] = [
    "Partitions/loomy-auth/Network/Cookies",
    "Partitions/loomy-auth/Cookies",
    "Network/Cookies",
    "Cookies",
];

/// Loomy 平台内部路径辅助（遵循 AGENTS.md：平台分支只留在 platform 层或 provider 内部子模块）。
mod platform_paths {
    use super::*;

    /// Windows 旧版 Loomy（0.9.x）把配置放在 `C:\Users\Public\Loomy\<sha256(username)[0..12]>\userData`。
    #[cfg(windows)]
    pub(super) fn legacy_public_roots() -> Vec<PathBuf> {
        let username = std::env::var("USERNAME").unwrap_or_default();
        let trimmed = username.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let digest = Sha256::digest(trimmed.as_bytes());
        let short_hash = format!("{digest:x}");
        let prefix = &short_hash[..12];
        let public = std::env::var_os("PUBLIC")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"));
        let root = public.join("Loomy").join(prefix);
        vec![root.join("userData"), root]
    }

    #[cfg(not(windows))]
    pub(super) fn legacy_public_roots() -> Vec<PathBuf> {
        Vec::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalWebCookie {
    value: String,
    expires_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalSession {
    user_id: String,
    session: String,
    web_session: String,
    web_session_expires_at_ms: i64,
    label: String,
    phone: String,
    base_url: String,
    expires_at_ms: i64,
    origin: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkspaceError {
    http_status: u16,
    code: String,
    message: String,
    expired: bool,
    captcha: bool,
}

impl WorkspaceError {
    fn to_anyhow(&self, action: &str) -> anyhow::Error {
        if self.expired {
            return anyhow!(
                "Loomy 网页会话（loomy_web_session）已失效，请在 Loomy 客户端重新登录后再导入"
            );
        }
        if self.captcha {
            return anyhow!("Loomy 触发安全验证，请打开 Loomy 客户端完成今日签到验证");
        }
        match (self.code.is_empty(), self.message.is_empty()) {
            (false, false) => anyhow!("{action}失败（{}）：{}", self.code, self.message),
            (false, true) => anyhow!("{action}失败（{}，HTTP {}）", self.code, self.http_status),
            (true, false) => anyhow!("{action}失败：{}", self.message),
            (true, true) => anyhow!("{action}失败（HTTP {}）", self.http_status),
        }
    }
}

pub struct LoomyProvider {
    http: reqwest::Client,
}

impl LoomyProvider {
    pub fn new() -> Self {
        let http = crate::core::http::direct_client_builder()
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("Loomy/{LOOMY_VERSION_HEADER}"))
            .build()
            .unwrap_or_else(|_| crate::core::http::direct_client());
        Self { http }
    }

    /// 候选 userData 目录（只做 stat，不做全盘扫描）。
    pub fn candidate_roots() -> Vec<PathBuf> {
        let mut roots = Vec::new();
        if let Some(home) = dirs::home_dir() {
            roots.push(home.join(".loomy"));
        }
        if let Some(roaming) = appdata::roaming() {
            for rel in [
                "Loomy",
                "loomy",
                "iFlytek/Loomy",
                "iFlytek/loomy",
                "讯飞办公助手",
                "iflytek-loomy",
            ] {
                roots.push(roaming.join(rel));
            }
        }
        roots.extend(platform_paths::legacy_public_roots());
        roots
    }

    fn discover_local_session_checked() -> Result<Option<LocalSession>> {
        let mut locked_cookie_seen = false;
        let mut fallback_session: Option<LocalSession> = None;

        for root in Self::candidate_roots() {
            if !root.is_dir() {
                continue;
            }
            let profile = Self::read_v2_profile(&root);
            let web_cookie = match Self::read_web_session_cookie(&root) {
                Ok(c) => c,
                Err(true) => {
                    locked_cookie_seen = true;
                    None
                }
                Err(false) => None,
            };

            let session_opt = Self::read_v2_session(&root, profile.as_ref())
                .or_else(|| Self::read_v1_session(&root));

            if let Some(mut sess) = session_opt {
                if let Some(ck) = web_cookie {
                    sess.web_session = ck.value;
                    sess.web_session_expires_at_ms = ck.expires_at_ms;
                    return Ok(Some(sess));
                }
                if fallback_session.is_none() {
                    fallback_session = Some(sess);
                }
                continue;
            }

            if let Some(ck) = web_cookie {
                let (label, phone, user_id) = profile
                    .as_ref()
                    .map(extract_profile_meta)
                    .unwrap_or_else(|| ("Loomy 账号".to_string(), String::new(), String::new()));
                return Ok(Some(LocalSession {
                    user_id,
                    session: String::new(),
                    web_session: ck.value,
                    web_session_expires_at_ms: ck.expires_at_ms,
                    label,
                    phone,
                    base_url: DEFAULT_BASE_URL.to_string(),
                    expires_at_ms: 0,
                    origin: "本机 Loomy 登录态",
                }));
            }
        }

        if let Some(sess) = fallback_session {
            if locked_cookie_seen && sess.web_session.is_empty() {
                return Err(anyhow!(
                    "Loomy 客户端正在运行并锁定 Cookies 数据库，请先退出 Loomy 客户端后再导入"
                ));
            }
            return Ok(Some(sess));
        }

        if locked_cookie_seen {
            return Err(anyhow!(
                "Loomy 客户端正在运行并锁定 Cookies 数据库，请先退出 Loomy 客户端后再导入"
            ));
        }

        Ok(None)
    }

    fn discover_local_session() -> Option<LocalSession> {
        Self::discover_local_session_checked().ok().flatten()
    }

    fn read_v2_profile(root: &Path) -> Option<Value> {
        V2_PROFILE_CANDIDATES
            .iter()
            .map(|rel| root.join(rel))
            .find_map(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    }

    fn read_v2_session(root: &Path, profile: Option<&Value>) -> Option<LocalSession> {
        let enc_path = V2_SESSION_CANDIDATES
            .iter()
            .map(|rel| root.join(rel))
            .find(|p| p.is_file())?;
        let raw = std::fs::read(&enc_path).ok()?;
        let local_state = root.join("Local State");
        let plain = if raw.starts_with(b"v10") {
            let key = os_crypt::read_key(&local_state).ok()?;
            os_crypt::decrypt(&key, &raw).ok()?
        } else {
            raw
        };
        let text = String::from_utf8(plain).ok()?;
        parse_v2_session_json(&text, profile)
    }

    fn read_v1_session(root: &Path) -> Option<LocalSession> {
        let path = root.join(LEGACY_SESSION_FILE);
        if !path.is_file() {
            return None;
        }
        let text = std::fs::read_to_string(&path).ok()?;
        parse_v1_session_json(&text)
    }

    /// 从 Electron Partition Cookies SQLite 中只读提取 `loomy_web_session`。
    /// 返回 `Err(true)` 表示文件被运行中的客户端独占锁定。
    fn read_web_session_cookie(root: &Path) -> std::result::Result<Option<LocalWebCookie>, bool> {
        let mut saw_lock = false;
        for rel in WEB_COOKIE_CANDIDATES {
            let db_path = root.join(rel);
            if !db_path.is_file() {
                continue;
            }
            match read_web_session_from_sqlite(root, &db_path) {
                Ok(Some(found)) => return Ok(Some(found)),
                Ok(None) => continue,
                Err(true) => saw_lock = true,
                Err(false) => continue,
            }
        }
        if saw_lock {
            Err(true)
        } else {
            Ok(None)
        }
    }

    /// 获取 Loomy 2.0 网页工作区会话 `loomy_web_session`：
    /// 优先使用本机同一账号的新鲜 Cookie（兼容旧账号池平滑升级与客户端轮换），
    /// 若本机无匹配新鲜 Cookie 则回退读取账号池里保存的 `web_session`。
    fn current_web_session(account: &Account, cred: &Value) -> Result<String> {
        let now_ms = Utc::now().timestamp_millis();
        if let Some(local) = Self::discover_local_session() {
            let local_fresh =
                local.web_session_expires_at_ms <= 0 || local.web_session_expires_at_ms > now_ms;
            if local_fresh
                && !local.web_session.is_empty()
                && !local.user_id.is_empty()
                && local.user_id == account.id
            {
                return Ok(local.web_session);
            }
        }
        if let Some(stored) = extract_web_session_from_cred(cred) {
            return Ok(stored);
        }
        Err(anyhow!(
            "缺少 Loomy 2.0 网页会话（loomy_web_session），请在 Loomy 2.x 客户端登录后重新导入"
        ))
    }

    fn workspace_headers(web_session: &str, json_body: bool) -> Result<reqwest::header::HeaderMap> {
        let mut headers = reqwest::header::HeaderMap::new();
        let cookie_val = format!("{WEB_SESSION_COOKIE_NAME}={web_session}")
            .parse::<reqwest::header::HeaderValue>()
            .map_err(|_| anyhow!("Loomy 网页会话含非法字符"))?;
        headers.insert(reqwest::header::COOKIE, cookie_val);
        headers.insert(reqwest::header::ACCEPT, "application/json".parse().unwrap());
        if json_body {
            headers.insert(
                reqwest::header::CONTENT_TYPE,
                "application/json".parse().unwrap(),
            );
        }
        Ok(headers)
    }

    async fn fetch_workspace_me(&self, web_session: &str) -> Result<Value> {
        let url = format!("{WORKSPACE_BASE_URL}{WORKSPACE_AUTH_ME_PATH}");
        let resp = self
            .http
            .get(&url)
            .headers(Self::workspace_headers(web_session, false)?)
            .send()
            .await
            .map_err(|e| anyhow!("请求 Loomy 身份信息失败：{e}"))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        check_workspace_envelope(status, &text).map_err(|e| e.to_anyhow("核验 Loomy 网页会话"))
    }

    async fn fetch_points_summary(&self, web_session: &str) -> Result<Value> {
        let url = format!("{WORKSPACE_BASE_URL}{WORKSPACE_POINTS_SUMMARY_PATH}");
        let resp = self
            .http
            .get(&url)
            .headers(Self::workspace_headers(web_session, false)?)
            .send()
            .await
            .map_err(|e| anyhow!("请求 Loomy 积分概览失败：{e}"))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        check_workspace_envelope(status, &text).map_err(|e| e.to_anyhow("查询 Loomy 积分概览"))
    }

    async fn post_daily_check_in(
        &self,
        web_session: &str,
        business_date: &str,
    ) -> std::result::Result<Value, WorkspaceError> {
        let url = format!("{WORKSPACE_BASE_URL}{WORKSPACE_DAILY_CHECKIN_PATH}");
        let headers = Self::workspace_headers(web_session, true).map_err(|e| WorkspaceError {
            http_status: 0,
            code: String::new(),
            message: e.to_string(),
            expired: false,
            captcha: false,
        })?;
        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .json(&json!({ "businessDate": business_date }))
            .send()
            .await
            .map_err(|e| WorkspaceError {
                http_status: 0,
                code: String::new(),
                message: format!("网络请求失败：{e}"),
                expired: false,
                captcha: false,
            })?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        check_workspace_envelope(status, &text)
    }

    async fn fetch_legacy_records_page(&self, web_session: &str, page: u32) -> Result<Value> {
        let url = format!(
            "{WORKSPACE_BASE_URL}{WORKSPACE_LEGACY_RECORDS_PATH}?pageNo={}&pageSize={}&recordType=all",
            page.max(1),
            RECORDS_PAGE_SIZE
        );
        let resp = self
            .http
            .get(&url)
            .headers(Self::workspace_headers(web_session, false)?)
            .send()
            .await
            .map_err(|e| anyhow!("请求 Loomy 积分流水失败：{e}"))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        check_workspace_envelope(status, &text).map_err(|e| e.to_anyhow("查询 Loomy 积分流水"))
    }

    /// 拉取全量流水用于累计消耗汇总（常驻池无有效期，单页会漏算历史扣分）。
    async fn fetch_all_legacy_records(&self, web_session: &str) -> Result<Value> {
        let mut body = self.fetch_legacy_records_page(web_session, 1).await?;
        let total = body["data"]["total"].as_i64().unwrap_or(0).max(0) as usize;
        let mut rows = body["data"]["list"].as_array().cloned().unwrap_or_default();
        let mut page = 2u32;
        while rows.len() < total && page <= RECORDS_MAX_PAGES {
            let next = self.fetch_legacy_records_page(web_session, page).await?;
            let part = next["data"]["list"].as_array().cloned().unwrap_or_default();
            if part.is_empty() {
                break;
            }
            rows.extend(part);
            page += 1;
        }
        if let Some(data) = body.get_mut("data").and_then(Value::as_object_mut) {
            data.insert("list".to_string(), Value::Array(rows));
        }
        Ok(body)
    }
}

#[async_trait]
impl Provider for LoomyProvider {
    fn id(&self) -> &'static str {
        "loomy"
    }

    fn display_name(&self) -> &'static str {
        "讯飞 Loomy"
    }

    fn accent(&self) -> &'static str {
        "#2f6bff"
    }

    fn docs_url(&self) -> &'static str {
        "https://loomy.xunfei.cn/docs/user-guide/credits"
    }

    fn claim_mode(&self) -> ClaimMode {
        ClaimMode::Auto
    }

    async fn discover(&self) -> Result<Vec<(Account, Value)>> {
        let Some(mut local) = Self::discover_local_session_checked()? else {
            return Ok(Vec::new());
        };
        if local.web_session.is_empty() {
            return Err(anyhow!(
                "已检测到 Loomy 旧版或残缺会话，但未找到网页工作区会话（loomy_web_session）；请升级并登录 Loomy 2.x 客户端后再导入"
            ));
        }

        // 若本机尚未生成 official-models/session.enc，使用网页会话补齐 userId / 脱敏手机号
        if local.user_id.is_empty() || local.label == "Loomy 账号" {
            if let Ok(me) = self.fetch_workspace_me(&local.web_session).await {
                let d = me.get("data").unwrap_or(&me);
                if local.user_id.is_empty() {
                    if let Some(uid) = d["userId"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        local.user_id = uid.to_string();
                    }
                }
                if local.phone.is_empty() {
                    if let Some(phone) = d["maskedPhone"]
                        .as_str()
                        .or_else(|| d["phone"].as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        local.phone = phone.to_string();
                    }
                }
                if local.label == "Loomy 账号" {
                    if !local.phone.is_empty() {
                        local.label = mask_phone(&local.phone);
                    } else if !local.user_id.is_empty() {
                        local.label = format!("Loomy {}", &local.user_id[..local.user_id.len().min(8)]);
                    }
                }
            }
        }

        let account_id = if local.user_id.is_empty() {
            hash_short(&local.web_session)
        } else {
            local.user_id.clone()
        };
        let account = Account {
            id: account_id,
            provider: "loomy".to_string(),
            label: local.label,
            created_at: Utc::now().timestamp(),
            last_used: None,
            origin: local.origin.to_string(),
        };
        let cred = json!({
            "session": local.session,
            "web_session": local.web_session,
            "web_session_expires_at_ms": local.web_session_expires_at_ms,
            "uid": local.user_id,
            "phone": local.phone,
            "base_url": sanitize_base_url(&local.base_url),
            "expires_at_ms": local.expires_at_ms,
        });
        Ok(vec![(account, cred)])
    }

    async fn status(&self, account: &Account, cred: &Value) -> Result<CheckinStatus> {
        let web_session = Self::current_web_session(account, cred)?;
        let summary = self.fetch_points_summary(&web_session).await?;
        let today = beijing_today_str(Utc::now().timestamp_millis());
        Ok(parse_status_from_summary(&summary, &today))
    }

    async fn claim(&self, account: &Account, cred: &Value) -> Result<ClaimOutcome> {
        let web_session = Self::current_web_session(account, cred)?;
        let today = beijing_today_str(Utc::now().timestamp_millis());
        let summary = self.fetch_points_summary(&web_session).await?;

        let pre = inspect_summary_checkin(&summary, &today);
        if pre.status == "claimed" && (pre.business_date.is_empty() || pre.business_date == today) {
            let msg = if pre.daily_balance > 0 {
                format!("今日已领取过每日赠送积分（当前今日剩余 {}）", pre.daily_balance)
            } else {
                "今日已领取过每日赠送积分".to_string()
            };
            return Ok(ClaimOutcome::already(0, msg));
        }
        if pre.status == "inactive" {
            return Ok(ClaimOutcome::failed("Loomy 今日每日签到活动暂未开启"));
        }
        if pre.status != "available" {
            return Ok(ClaimOutcome::failed(format!(
                "Loomy 当前签到状态不可领取（status={}）",
                if pre.status.is_empty() { "unknown" } else { &pre.status }
            )));
        }

        let mut target_date = if is_valid_business_date(&pre.business_date) {
            pre.business_date.clone()
        } else {
            today.clone()
        };

        let claim_resp = match self.post_daily_check_in(&web_session, &target_date).await {
            Ok(v) => v,
            Err(err) if err.code.eq_ignore_ascii_case("DAILY_CHECK_IN_DATE_CHANGED") => {
                // 跨零点业务日切换：刷新 summary 取新业务日并最多重试一次
                let refreshed = self.fetch_points_summary(&web_session).await?;
                let next_pre = inspect_summary_checkin(&refreshed, &beijing_today_str(Utc::now().timestamp_millis()));
                if next_pre.status == "claimed" {
                    return Ok(ClaimOutcome::already(
                        0,
                        format!("今日已领取过每日赠送积分（当前今日剩余 {}）", next_pre.daily_balance),
                    ));
                }
                if next_pre.status == "inactive" {
                    return Ok(ClaimOutcome::failed("Loomy 今日每日签到活动暂未开启"));
                }
                if is_valid_business_date(&next_pre.business_date) {
                    target_date = next_pre.business_date;
                } else {
                    target_date = beijing_today_str(Utc::now().timestamp_millis());
                }
                match self.post_daily_check_in(&web_session, &target_date).await {
                    Ok(v) => v,
                    Err(retry_err) if retry_err.expired => {
                        return Err(retry_err.to_anyhow("领取 Loomy 每日积分"));
                    }
                    Err(retry_err) => {
                        return Ok(ClaimOutcome::failed(
                            retry_err.to_anyhow("领取 Loomy 每日积分").to_string(),
                        ));
                    }
                }
            }
            Err(err) if err.expired => {
                return Err(err.to_anyhow("领取 Loomy 每日积分"));
            }
            Err(err) => {
                return Ok(ClaimOutcome::failed(
                    err.to_anyhow("领取 Loomy 每日积分").to_string(),
                ));
            }
        };

        let mut outcome = parse_daily_checkin_outcome(&claim_resp, &target_date);
        if outcome.state == ClaimState::Claimed {
            // 回读真实钱包余额，确保展示最新到账数
            if let Ok(after_summary) = self.fetch_points_summary(&web_session).await {
                let after_daily = json_f64(&after_summary["data"]["daily"])
                    .map(|n| n.round() as i64)
                    .unwrap_or(0)
                    .max(0);
                if after_daily > 0 {
                    if outcome.points > 0 {
                        outcome.message = format!(
                            "已领取每日赠送积分 +{}（当前今日剩余 {after_daily}）",
                            outcome.points
                        );
                    } else {
                        outcome.points = after_daily;
                        outcome.message =
                            format!("已领取每日赠送积分（当前今日剩余 {after_daily}）");
                    }
                }
            }
        }
        Ok(outcome)
    }

    async fn quota(&self, account: &Account, cred: &Value) -> Result<Quota> {
        let web_session = Self::current_web_session(account, cred)?;
        let summary = self.fetch_points_summary(&web_session).await?;
        let records = self.fetch_all_legacy_records(&web_session).await.ok();
        let now_ms = Utc::now().timestamp_millis();
        Ok(parse_quota_from_summary(&summary, records.as_ref(), now_ms))
    }
}

// ---------------------------------------------------------------------------
// SQLite 只读 Cookies 提取（支持明文与 Electron OSCrypt v10 加密）
// ---------------------------------------------------------------------------

/// 返回 `Ok(Some(_))` 表示读到 `loomy_web_session`；`Ok(None)` 表示库里暂无目标键；
/// `Err(true)` 表示文件被运行中的客户端独占锁定；`Err(false)` 表示其他 IO/SQLite 失败。
fn read_web_session_from_sqlite(
    root: &Path,
    db_path: &Path,
) -> std::result::Result<Option<LocalWebCookie>, bool> {
    let temp_dir = tempfile::tempdir().ok();
    let target = if let Some(dir) = &temp_dir {
        let copy = dir.path().join("Cookies");
        match std::fs::copy(db_path, &copy) {
            Ok(_) => {
                for suffix in ["-wal", "-shm"] {
                    let src = PathBuf::from(format!("{}{suffix}", db_path.display()));
                    if src.is_file() {
                        let _ = std::fs::copy(&src, dir.path().join(format!("Cookies{suffix}")));
                    }
                }
                copy
            }
            Err(err) => {
                let locked = err.kind() == std::io::ErrorKind::PermissionDenied
                    || err.raw_os_error() == Some(32)
                    || err.raw_os_error() == Some(33);
                if locked {
                    return Err(true);
                }
                db_path.to_path_buf()
            }
        }
    } else {
        db_path.to_path_buf()
    };

    let conn = match Connection::open_with_flags(&target, OpenFlags::SQLITE_OPEN_READ_ONLY) {
        Ok(c) => c,
        Err(_) => return Err(false),
    };
    let mut stmt = match conn.prepare(
        "SELECT host_key, value, encrypted_value, expires_utc FROM cookies \
         WHERE name = 'loomy_web_session'",
    ) {
        Ok(s) => s,
        Err(_) => return Err(false),
    };
    let rows = match stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0).unwrap_or_default(),
            row.get::<_, String>(1).unwrap_or_default(),
            row.get::<_, Vec<u8>>(2).unwrap_or_default(),
            row.get::<_, i64>(3).unwrap_or(0),
        ))
    }) {
        Ok(r) => r,
        Err(_) => return Err(false),
    };

    let local_state = root.join("Local State");
    let mut os_key: Option<Option<os_crypt::Key>> = None;
    let mut best: Option<(u8, LocalWebCookie)> = None;

    for row in rows.flatten() {
        let (host, plain, enc, expires_utc) = row;
        let priority = loomy_host_priority(&host);
        if priority == 0 {
            continue;
        }
        let value = if !plain.trim().is_empty() {
            plain.trim().to_string()
        } else if enc.starts_with(b"v10") {
            let key_opt = os_key.get_or_insert_with(|| os_crypt::read_key(&local_state).ok());
            let Some(key) = key_opt.as_ref() else {
                continue;
            };
            let Ok(decrypted) = os_crypt::decrypt(key, &enc) else {
                continue;
            };
            extract_cookie_plaintext(&decrypted, &host)
        } else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        let expires_at_ms = chromium_expires_utc_to_unix_ms(expires_utc);
        let replace = match &best {
            None => true,
            Some((best_p, best_c)) => {
                priority > *best_p
                    || (priority == *best_p && expires_at_ms > best_c.expires_at_ms)
            }
        };
        if replace {
            best = Some((
                priority,
                LocalWebCookie {
                    value,
                    expires_at_ms,
                },
            ));
        }
    }

    Ok(best.map(|(_, c)| c))
}

fn loomy_host_priority(host: &str) -> u8 {
    let h = host.trim().to_ascii_lowercase();
    if h == "loomy.xunfei.cn" {
        3
    } else if h == ".loomy.xunfei.cn" {
        2
    } else if h.ends_with(".xunfei.cn") || h == "xunfei.cn" {
        1
    } else {
        0
    }
}

/// Chromium 130+ 在 Cookie 明文前拼了 32 字节 `sha256(host_key)`，这里兼容剥离。
fn extract_cookie_plaintext(raw: &[u8], host_key: &str) -> String {
    if raw.len() > 32 {
        let host_hash = Sha256::digest(host_key.as_bytes());
        if &raw[..32] == host_hash.as_slice() {
            return String::from_utf8_lossy(&raw[32..]).trim().to_string();
        }
    }
    String::from_utf8_lossy(raw).trim().to_string()
}

/// Chromium `expires_utc`（自 1601-01-01 起的微秒数）转 Unix 毫秒时间戳。
fn chromium_expires_utc_to_unix_ms(expires_utc: i64) -> i64 {
    if expires_utc <= 0 {
        return 0;
    }
    let ms = (expires_utc / 1000) - CHROMIUM_EPOCH_OFFSET_MS;
    ms.max(0)
}

fn extract_web_session_from_cred(cred: &Value) -> Option<String> {
    for key in ["web_session", "webSession", "loomy_web_session"] {
        if let Some(raw) = cred[key].as_str() {
            if let Some(v) = normalize_web_session_value(raw) {
                return Some(v);
            }
        }
    }
    if let Some(cookie) = cred["cookie"].as_str() {
        if let Some(v) = normalize_web_session_value(cookie) {
            return Some(v);
        }
    }
    None
}

/// 支持纯 Cookie 值、`loomy_web_session=...` 或整段 `Cookie:` 头字符串。
fn normalize_web_session_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains('=') {
        for part in trimmed.split(';') {
            let part = part.trim();
            if let Some((k, v)) = part.split_once('=') {
                if k.trim().eq_ignore_ascii_case(WEB_SESSION_COOKIE_NAME) {
                    let val = v.trim();
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
        return None;
    }
    Some(trimmed.to_string())
}

// ---------------------------------------------------------------------------
// 协议解析（纯函数，便于单测）
// ---------------------------------------------------------------------------

fn hash_short(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let hex = format!("{digest:x}");
    hex[..16].to_string()
}

fn mask_phone(phone: &str) -> String {
    let digits: String = phone.trim().chars().collect();
    if digits.contains('*') {
        return digits;
    }
    if digits.len() >= 7 {
        format!("{}****{}", &digits[..3], &digits[digits.len() - 4..])
    } else {
        digits
    }
}

fn sanitize_base_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    // 严格解析 URL，仅允许官方 HTTPS 域名（防 `https://loomyad.xunfei.cn.evil.com` 或 `@evil` 绕过）
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return DEFAULT_BASE_URL.to_string();
    };
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("loomyad.xunfei.cn")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
    {
        return DEFAULT_BASE_URL.to_string();
    }
    let path = parsed
        .path()
        .trim_end_matches('/')
        .strip_suffix("/api/v1")
        .unwrap_or_else(|| parsed.path().trim_end_matches('/'));
    if path.is_empty() {
        DEFAULT_BASE_URL.to_string()
    } else {
        format!("{DEFAULT_BASE_URL}{path}")
    }
}

fn json_f64(v: &Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_i64().map(|n| n as f64))
        .or_else(|| v.as_u64().map(|n| n as f64))
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
        .filter(|n| n.is_finite())
}

fn json_i64(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

fn parse_iso_or_ms(v: &Value) -> i64 {
    if let Some(n) = json_i64(v) {
        return if n <= 0 {
            0
        } else if n < 100_000_000_000 {
            n * 1000
        } else {
            n
        };
    }
    if let Some(s) = v.as_str() {
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s.trim()) {
            return dt.timestamp_millis();
        }
    }
    0
}

fn is_valid_business_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
}

fn extract_profile_meta(profile: &Value) -> (String, String, String) {
    let profile_name = ["nickname", "name", "nickName", "userName", "username"]
        .iter()
        .find_map(|k| {
            profile["profile"][k]
                .as_str()
                .or_else(|| profile[k].as_str())
                .or_else(|| profile["user"][k].as_str())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let phone = profile["identity"]["maskedPhone"]
        .as_str()
        .or_else(|| profile["phone"].as_str())
        .or_else(|| profile["mobile"].as_str())
        .or_else(|| profile["user"]["phone"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let user_id = profile["identity"]["userId"]
        .as_str()
        .or_else(|| profile["userId"].as_str())
        .or_else(|| profile["user"]["userId"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let label = if let Some(name) = profile_name {
        name.to_string()
    } else if !phone.is_empty() {
        mask_phone(&phone)
    } else if !user_id.is_empty() {
        format!("Loomy {}", &user_id[..user_id.len().min(8)])
    } else {
        "Loomy 账号".to_string()
    };
    (label, phone, user_id)
}

fn parse_v1_session_json(raw: &str) -> Option<LocalSession> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let session = v["session"].as_str()?.trim();
    if session.is_empty() {
        return None;
    }
    let user_id = v["userid"]
        .as_str()
        .or_else(|| v["userId"].as_str())
        .or_else(|| v["user_id"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let phone = v["phone"].as_str().unwrap_or("").trim().to_string();
    let label = if !phone.is_empty() {
        mask_phone(&phone)
    } else if !user_id.is_empty() {
        format!("Loomy {}", &user_id[..user_id.len().min(8)])
    } else {
        "Loomy 账号".to_string()
    };
    Some(LocalSession {
        user_id,
        session: session.to_string(),
        web_session: String::new(),
        web_session_expires_at_ms: 0,
        label,
        phone,
        base_url: DEFAULT_BASE_URL.to_string(),
        expires_at_ms: 0,
        origin: "本机 Loomy 登录态",
    })
}

fn parse_v2_session_json(raw: &str, profile: Option<&Value>) -> Option<LocalSession> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let val = v.get("value").unwrap_or(&v);
    let session = val["session"].as_str()?.trim();
    if session.is_empty() {
        return None;
    }
    let user_id = val["userId"]
        .as_str()
        .or_else(|| v["account"]["userId"].as_str())
        .or_else(|| val["userid"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let base_url = val["baseUrl"]
        .as_str()
        .or_else(|| v["account"]["serviceUrl"].as_str())
        .map(sanitize_base_url)
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());
    let expires_at_ms = parse_iso_or_ms(&val["expiresAt"]);

    let (profile_label, phone, profile_uid) = profile
        .map(extract_profile_meta)
        .unwrap_or_else(|| (String::new(), String::new(), String::new()));
    let final_uid = if user_id.is_empty() {
        profile_uid
    } else {
        user_id
    };
    let label = if !profile_label.is_empty() && profile_label != "Loomy 账号" {
        profile_label
    } else if !phone.is_empty() {
        mask_phone(&phone)
    } else if !final_uid.is_empty() {
        format!("Loomy {}", &final_uid[..final_uid.len().min(8)])
    } else {
        "Loomy 账号".to_string()
    };

    Some(LocalSession {
        user_id: final_uid,
        session: session.to_string(),
        web_session: String::new(),
        web_session_expires_at_ms: 0,
        label,
        phone,
        base_url,
        expires_at_ms,
        origin: "本机 Loomy 登录态",
    })
}

fn check_workspace_envelope(
    status: u16,
    body_text: &str,
) -> std::result::Result<Value, WorkspaceError> {
    if status == 401 || status == 403 || (300..400).contains(&status) {
        return Err(WorkspaceError {
            http_status: status,
            code: String::new(),
            message: String::new(),
            expired: true,
            captcha: false,
        });
    }

    let parsed = serde_json::from_str::<Value>(body_text).ok();
    let code = parsed
        .as_ref()
        .and_then(|v| {
            v["code"]
                .as_str()
                .or_else(|| v["error"]["code"].as_str())
                .or_else(|| v["data"]["code"].as_str())
        })
        .unwrap_or("")
        .trim()
        .to_string();
    let message = parsed
        .as_ref()
        .and_then(|v| {
            v["message"]
                .as_str()
                .or_else(|| v["error"]["message"].as_str())
                .or_else(|| v["desc"].as_str())
                .or_else(|| v["error"].as_str())
        })
        .unwrap_or("")
        .trim()
        .to_string();

    let code_upper = code.to_ascii_uppercase();
    let has_verification_id = parsed
        .as_ref()
        .and_then(|v| {
            v["verificationId"]
                .as_str()
                .or_else(|| v["data"]["verificationId"].as_str())
                .or_else(|| v["error"]["verificationId"].as_str())
        })
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let is_captcha = has_verification_id
        || code_upper.contains("CAPTCHA")
        || code_upper.contains("VERIFICATION")
        || code_upper.contains("CHALLENGE")
        || code_upper.contains("RISK");
    let is_expired_code = matches!(
        code_upper.as_str(),
        "UNAUTHORIZED" | "UNAUTHENTICATED" | "SESSION_EXPIRED" | "020002" | "100002"
    );

    if is_expired_code {
        return Err(WorkspaceError {
            http_status: status,
            code,
            message,
            expired: true,
            captcha: false,
        });
    }

    if !(200..300).contains(&status) {
        return Err(WorkspaceError {
            http_status: status,
            code,
            message,
            expired: false,
            captcha: is_captcha,
        });
    }

    let Some(obj) = parsed.filter(|v| v.is_object()) else {
        return Err(WorkspaceError {
            http_status: status,
            code: String::new(),
            message: "服务端未返回有效 JSON 对象".to_string(),
            expired: false,
            captcha: false,
        });
    };

    if obj["success"].as_bool() != Some(true) {
        return Err(WorkspaceError {
            http_status: status,
            code,
            message,
            expired: false,
            captcha: is_captcha,
        });
    }

    Ok(obj)
}

fn beijing_offset() -> FixedOffset {
    FixedOffset::east_opt(8 * 3600).expect("UTC+8 valid")
}

fn beijing_today_str(now_ms: i64) -> String {
    let dt = Utc
        .timestamp_millis_opt(now_ms)
        .single()
        .unwrap_or_else(Utc::now)
        .with_timezone(&beijing_offset());
    dt.format("%Y-%m-%d").to_string()
}

fn row_created_is_today(created: &Value, today_bj: &str) -> bool {
    if let Some(s) = created.as_str() {
        return s.starts_with(today_bj);
    }
    if let Some(n) = json_i64(created) {
        let ms = if n < 100_000_000_000 { n * 1000 } else { n };
        return beijing_today_str(ms) == today_bj;
    }
    false
}

fn beijing_end_of_day_ms(now_ms: i64) -> i64 {
    let tz = beijing_offset();
    let dt = Utc
        .timestamp_millis_opt(now_ms)
        .single()
        .unwrap_or_else(Utc::now)
        .with_timezone(&tz);
    let date = dt.date_naive();
    let end = date.and_hms_opt(23, 59, 59).unwrap();
    tz.from_local_datetime(&end)
        .single()
        .map(|d| d.timestamp_millis())
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SummaryCheckinInfo {
    status: String,
    amount: i64,
    business_date: String,
    resets_at_ms: i64,
    daily_balance: i64,
}

fn inspect_summary_checkin(summary: &Value, _today_bj: &str) -> SummaryCheckinInfo {
    let data = summary.get("data").unwrap_or(summary);
    let daily_balance = json_f64(&data["daily"])
        .unwrap_or(0.0)
        .max(0.0)
        .round() as i64;
    let dc = &data["dailyCheckIn"];
    let status = dc["status"]
        .as_str()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let amount = json_f64(&dc["amount"])
        .unwrap_or(0.0)
        .max(0.0)
        .round() as i64;
    let business_date = dc["businessDate"]
        .as_str()
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let resets_at_ms = parse_iso_or_ms(&dc["resetsAt"]);
    SummaryCheckinInfo {
        status,
        amount,
        business_date,
        resets_at_ms,
        daily_balance,
    }
}

fn parse_status_from_summary(summary: &Value, today_bj: &str) -> CheckinStatus {
    let info = inspect_summary_checkin(summary, today_bj);
    match info.status.as_str() {
        "claimed" => {
            if !info.business_date.is_empty() && info.business_date != today_bj {
                return CheckinStatus {
                    state: ClaimState::Unknown,
                    points: info.amount,
                    streak_days: 0,
                    message: format!(
                        "Loomy 服务端业务日（{}）尚未切到今日（{today_bj}），请稍后刷新",
                        info.business_date
                    ),
                    day_index: None,
                    bonus_points: 0,
                    days: Vec::new(),
                };
            }
            let pts = if info.amount > 0 {
                info.amount
            } else {
                info.daily_balance
            };
            CheckinStatus {
                state: ClaimState::Claimed,
                points: pts,
                streak_days: 0,
                message: format!("今日每日积分已领取（当前今日剩余 {}）", info.daily_balance),
                day_index: None,
                bonus_points: 0,
                days: Vec::new(),
            }
        }
        "available" => {
            let message = if info.amount > 0 {
                format!("今日可领取每日赠送积分 {}", info.amount)
            } else {
                "今日每日赠送积分待领取".to_string()
            };
            CheckinStatus {
                state: ClaimState::Claimable,
                points: info.amount,
                streak_days: 0,
                message,
                day_index: None,
                bonus_points: 0,
                days: Vec::new(),
            }
        }
        "inactive" => CheckinStatus {
            state: ClaimState::NotAvailable,
            points: 0,
            streak_days: 0,
            message: "今日每日签到活动暂未开启".to_string(),
            day_index: None,
            bonus_points: 0,
            days: Vec::new(),
        },
        other => CheckinStatus {
            state: ClaimState::Unknown,
            points: info.amount,
            streak_days: 0,
            message: if other.is_empty() {
                "Loomy 未返回每日签到状态".to_string()
            } else {
                format!("Loomy 每日签到状态异常（{other}）")
            },
            day_index: None,
            bonus_points: 0,
            days: Vec::new(),
        },
    }
}

fn parse_daily_checkin_outcome(payload: &Value, expected_date: &str) -> ClaimOutcome {
    let data = payload.get("data").unwrap_or(payload);
    let dc = &data["dailyCheckIn"];
    let status = dc["status"]
        .as_str()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let business_date = dc["businessDate"].as_str().map(str::trim).unwrap_or("");
    let amount = json_f64(&dc["amount"])
        .unwrap_or(0.0)
        .max(0.0)
        .round() as i64;

    if status != "claimed" {
        return ClaimOutcome::failed(format!(
            "Loomy 签到结果未确认（status={}）",
            if status.is_empty() { "missing" } else { &status }
        ));
    }
    if !expected_date.is_empty() && !business_date.is_empty() && business_date != expected_date {
        return ClaimOutcome::failed(format!(
            "Loomy 签到返回日期（{business_date}）与请求日期（{expected_date}）不一致"
        ));
    }
    if business_date.is_empty() {
        return ClaimOutcome::failed("Loomy 签到响应缺少 businessDate，无法确认今日积分已到账");
    }

    let message = if amount > 0 {
        format!("已领取每日赠送积分 +{amount}")
    } else {
        "已领取今日每日赠送积分".to_string()
    };
    ClaimOutcome::claimed(amount, message)
}

fn parse_quota_from_summary(
    summary: &Value,
    records: Option<&Value>,
    now_ms: i64,
) -> Quota {
    let data = summary.get("data").unwrap_or(summary);
    let permanent = json_f64(&data["permanent"]).unwrap_or(0.0).max(0.0);
    let daily = json_f64(&data["daily"]).unwrap_or(0.0).max(0.0);
    let available = permanent + daily;

    let today_bj = beijing_today_str(now_ms);
    let info = inspect_summary_checkin(summary, &today_bj);
    let daily_expire_ms = if info.resets_at_ms > 0 {
        info.resets_at_ms
    } else {
        beijing_end_of_day_ms(now_ms)
    };

    let mut today_daily_spent = 0.0_f64;
    let mut permanent_spent = 0.0_f64;

    if let Some(rec_payload) = records {
        let rec_data = rec_payload.get("data").unwrap_or(rec_payload);
        if let Some(list) = rec_data["list"].as_array() {
            for row in list {
                let dir = row["direction"].as_str().unwrap_or("");
                if !dir.eq_ignore_ascii_case("debit") {
                    continue;
                }
                let src = row["consumeSource"].as_str().unwrap_or("").to_lowercase();
                let spent = json_f64(&row["pointsActual"]).unwrap_or(0.0).abs();
                if spent <= 0.0 {
                    continue;
                }
                if src.contains("daily") {
                    let cycle = row["dailyCycleDate"].as_str().unwrap_or("");
                    let is_today = if !cycle.is_empty() {
                        cycle == today_bj
                    } else {
                        row_created_is_today(&row["createdAt"], &today_bj)
                    };
                    if is_today {
                        today_daily_spent += spent;
                    }
                } else if src.contains("permanent") {
                    // 常驻池没有有效期，历史上所有常驻扣分都算累计消耗
                    permanent_spent += spent;
                }
            }
        }
    }
    let total_consumed = permanent_spent + today_daily_spent;

    let mut groups = Vec::new();
    let mut items = Vec::new();

    if daily > 0.0 || today_daily_spent > 0.0 {
        let daily_total = (daily + today_daily_spent)
            .max(daily)
            .max(if info.status == "claimed" {
                info.amount as f64
            } else {
                0.0
            });
        groups.push(CreditGroup {
            kind: CREDIT_KIND_BENEFIT.to_string(),
            name: "每日赠送积分".to_string(),
            total: daily_total,
            used: today_daily_spent,
            remaining: daily,
            count: 1,
            time_ms: daily_expire_ms,
            uses_expiry: true,
        });
        items.push(CreditItem {
            credit_type: CREDIT_KIND_BENEFIT.to_string(),
            granted: daily_total,
            consumed: today_daily_spent,
            remaining: daily,
            granted_at_ms: 0,
            expire_at_ms: daily_expire_ms,
            package_name: "每日赠送积分（当日有效）".to_string(),
            refresh_at_ms: 0,
        });
    }

    if permanent > 0.0 || permanent_spent > 0.0 || groups.is_empty() {
        let permanent_total = permanent + permanent_spent;
        groups.push(CreditGroup {
            kind: CREDIT_KIND_PLAN_BASE.to_string(),
            name: "常驻积分".to_string(),
            total: permanent_total,
            used: permanent_spent,
            remaining: permanent,
            count: 1,
            time_ms: 0,
            uses_expiry: false,
        });
        items.push(CreditItem {
            credit_type: CREDIT_KIND_PLAN_BASE.to_string(),
            granted: permanent_total,
            consumed: permanent_spent,
            remaining: permanent,
            granted_at_ms: 0,
            expire_at_ms: 0,
            package_name: "常驻积分".to_string(),
            refresh_at_ms: 0,
        });
    }

    groups.sort_by_key(|g| CreditGroup::kind_order(&g.kind));

    Quota {
        total_granted: available + total_consumed,
        total_consumed,
        total_remaining: available,
        items,
        message: if daily > 0.0 {
            format!("含今日每日积分 {}（当日有效）", daily.round() as i64)
        } else if info.status == "available" && info.amount > 0 {
            format!("今日尚有 {} 每日积分待签到领取", info.amount)
        } else {
            String::new()
        },
        expiring_amount: 0.0,
        refresh_at_ms: 0,
        credit_groups: groups,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1明文会话能解析并脱敏手机号() {
        let raw = r#"{"session":"tok-abc-123","userid":"u_987654","phone":"13812345678","updatedAt":1760000000}"#;
        let s = parse_v1_session_json(raw).expect("应解析成功");
        assert_eq!(s.user_id, "u_987654");
        assert_eq!(s.session, "tok-abc-123");
        assert_eq!(s.label, "138****5678");
        assert_eq!(s.base_url, DEFAULT_BASE_URL);
    }

    #[test]
    fn v2解密会话能解析并合并profile昵称() {
        let raw = r#"{
            "version": 1,
            "account": {"userId": "u_v2_01", "serviceUrl": "https://loomyad.xunfei.cn/api/v1"},
            "value": {"userId": "u_v2_01", "session": "sess_v2", "baseUrl": "https://loomyad.xunfei.cn/api/v1", "expiresAt": "2026-12-30T00:00:00Z"}
        }"#;
        let profile = json!({"nickname": "星火测试号", "phone": "13900001111"});
        let s = parse_v2_session_json(raw, Some(&profile)).expect("应解析成功");
        assert_eq!(s.user_id, "u_v2_01");
        assert_eq!(s.session, "sess_v2");
        assert_eq!(s.label, "星火测试号");
        assert_eq!(s.base_url, "https://loomyad.xunfei.cn");
        assert!(s.expires_at_ms > 0);
    }

    #[test]
    fn cookie明文剥离chromium130域哈希前缀与过期时间换算() {
        let host = "loomy.xunfei.cn";
        let mut raw = Sha256::digest(host.as_bytes()).to_vec();
        raw.extend_from_slice(b"ws_token_value_123");
        assert_eq!(extract_cookie_plaintext(&raw, host), "ws_token_value_123");
        assert_eq!(extract_cookie_plaintext(b"plain_cookie", host), "plain_cookie");

        // 2027-01-06T01:28:00.793Z 对应的 Chromium expires_utc
        let ms = chromium_expires_utc_to_unix_ms(13_443_672_480_793_093);
        let expected = chrono::DateTime::parse_from_rfc3339("2027-01-06T01:28:00.793Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(ms, expected);
        assert_eq!(chromium_expires_utc_to_unix_ms(0), 0);
    }

    #[test]
    fn sqlite只读提取明文loomy_web_session并按域名优先级选择() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("Cookies");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, expires_utc INTEGER)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cookies VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![".xunfei.cn", "loomy_web_session", "broad_val", Vec::<u8>::new(), 13_443_672_480_000_000_i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cookies VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params!["loomy.xunfei.cn", "loomy_web_session", "exact_val", Vec::<u8>::new(), 13_443_672_480_793_093_i64],
        )
        .unwrap();
        drop(conn);

        let found = read_web_session_from_sqlite(dir.path(), &db_path)
            .expect("sqlite read ok")
            .expect("cookie found");
        assert_eq!(found.value, "exact_val");
        assert!(found.expires_at_ms > 0);
    }

    #[test]
    fn cred中提取web_session支持裸值与整段cookie() {
        assert_eq!(
            extract_web_session_from_cred(&json!({"web_session": "abc123"})),
            Some("abc123".to_string())
        );
        assert_eq!(
            extract_web_session_from_cred(&json!({"web_session": "loomy_web_session=abc123"})),
            Some("abc123".to_string())
        );
        assert_eq!(
            extract_web_session_from_cred(
                &json!({"cookie": "foo=1; loomy_web_session=xyz789; bar=2"})
            ),
            Some("xyz789".to_string())
        );
        assert_eq!(extract_web_session_from_cred(&json!({"session": "gw_only"})), None);
    }

    #[test]
    fn summary状态解析覆盖available_claimed_inactive与跨日未切() {
        let avail = json!({
            "success": true,
            "data": {
                "permanent": 6500,
                "daily": 0,
                "dailyCheckIn": {
                    "status": "available",
                    "amount": 2000,
                    "businessDate": "2026-12-30",
                    "resetsAt": "2026-12-30T16:00:00.000Z"
                }
            }
        });
        let s1 = parse_status_from_summary(&avail, "2026-12-30");
        assert_eq!(s1.state, ClaimState::Claimable);
        assert_eq!(s1.points, 2000);

        let claimed = json!({
            "success": true,
            "data": {
                "permanent": 6500,
                "daily": 1800,
                "dailyCheckIn": {
                    "status": "claimed",
                    "amount": 2000,
                    "businessDate": "2026-12-30",
                    "resetsAt": "2026-12-30T16:00:00.000Z"
                }
            }
        });
        let s2 = parse_status_from_summary(&claimed, "2026-12-30");
        assert_eq!(s2.state, ClaimState::Claimed);
        assert_eq!(s2.points, 2000);
        assert!(s2.message.contains("1800"));

        // 业务日未切到今日时，不能误判今日已领
        let stale = parse_status_from_summary(&claimed, "2026-12-31");
        assert_eq!(stale.state, ClaimState::Unknown);
        assert!(stale.message.contains("尚未切到今日"));

        let inactive = json!({
            "success": true,
            "data": {
                "permanent": 6500,
                "daily": 0,
                "dailyCheckIn": {
                    "status": "inactive",
                    "amount": 0,
                    "businessDate": "2026-12-30"
                }
            }
        });
        let s3 = parse_status_from_summary(&inactive, "2026-12-30");
        assert_eq!(s3.state, ClaimState::NotAvailable);
    }

    #[test]
    fn daily_check_in响应解析严格校验claimed与business_date() {
        let ok_resp = json!({
            "success": true,
            "data": {
                "dailyCheckIn": {
                    "status": "claimed",
                    "amount": 2000,
                    "businessDate": "2026-12-30",
                    "resetsAt": "2026-12-30T16:00:00.000Z"
                }
            }
        });
        let o1 = parse_daily_checkin_outcome(&ok_resp, "2026-12-30");
        assert_eq!(o1.state, ClaimState::Claimed);
        assert_eq!(o1.points, 2000);

        let wrong_date = parse_daily_checkin_outcome(&ok_resp, "2026-12-31");
        assert_ne!(wrong_date.state, ClaimState::Claimed);
        assert!(wrong_date.message.contains("不一致"));

        let missing_fields = parse_daily_checkin_outcome(&json!({"success": true, "data": {}}), "2026-12-30");
        assert_ne!(missing_fields.state, ClaimState::Claimed);
    }

    #[test]
    fn workspace信封校验识别401_302_风控验证码与非success() {
        let e401 = check_workspace_envelope(401, r#"{"success":false}"#).unwrap_err();
        assert!(e401.expired);

        let e302 = check_workspace_envelope(302, "").unwrap_err();
        assert!(e302.expired);

        let e_cap = check_workspace_envelope(
            400,
            r#"{"success":false,"code":"REWARD_VERIFICATION_REQUIRED","verificationId":"v_123","message":"需要人机验证"}"#,
        )
        .unwrap_err();
        assert!(e_cap.captcha);
        assert!(e_cap.to_anyhow("签到").to_string().contains("安全验证"));

        let e_date = check_workspace_envelope(
            400,
            r#"{"success":false,"code":"DAILY_CHECK_IN_DATE_CHANGED","message":"日期已切换"}"#,
        )
        .unwrap_err();
        assert_eq!(e_date.code, "DAILY_CHECK_IN_DATE_CHANGED");
        assert!(!e_date.expired);

        let e_html = check_workspace_envelope(200, "<html>login</html>").unwrap_err();
        assert!(!e_html.expired);
        assert!(e_html.message.contains("JSON"));
    }

    #[test]
    fn quota以summary真实余额为准并叠加流水消耗() {
        // 未签到时 daily=0，不虚报 2000 每日池
        let unpaid_summary = json!({
            "success": true,
            "data": {
                "permanent": 6500,
                "daily": 0,
                "dailyCheckIn": {
                    "status": "available",
                    "amount": 2000,
                    "businessDate": "2026-12-30",
                    "resetsAt": "2026-12-30T16:00:00.000Z"
                }
            }
        });
        let now_ms = chrono::DateTime::parse_from_rfc3339("2026-12-30T12:00:00+08:00")
            .unwrap()
            .timestamp_millis();
        let q0 = parse_quota_from_summary(&unpaid_summary, None, now_ms);
        assert_eq!(q0.total_remaining, 6500.0);
        assert_eq!(q0.credit_groups.len(), 1);
        assert_eq!(q0.credit_groups[0].kind, CREDIT_KIND_PLAN_BASE);
        assert!(q0.message.contains("待签到领取"));

        // 签到后 daily=1850 + 今日消耗 150 + 常驻历史消耗 5
        let paid_summary = json!({
            "success": true,
            "data": {
                "permanent": 3495,
                "daily": 1850,
                "dailyCheckIn": {
                    "status": "claimed",
                    "amount": 2000,
                    "businessDate": "2026-12-30",
                    "resetsAt": "2026-12-30T16:00:00.000Z"
                }
            }
        });
        let records = json!({
            "success": true,
            "data": {
                "list": [
                    {"direction": "debit", "consumeSource": "daily", "pointsActual": 150, "dailyCycleDate": "2026-12-30"},
                    {"direction": "debit", "consumeSource": "daily", "pointsActual": 99, "dailyCycleDate": "2026-12-23"},
                    {"direction": "debit", "consumeSource": "permanent", "pointsActual": 5, "dailyCycleDate": ""}
                ]
            }
        });
        let q1 = parse_quota_from_summary(&paid_summary, Some(&records), now_ms);
        assert_eq!(q1.total_remaining, 5345.0);
        assert_eq!(q1.total_consumed, 155.0);
        assert_eq!(q1.credit_groups.len(), 2);
        let daily_g = q1
            .credit_groups
            .iter()
            .find(|g| g.kind == CREDIT_KIND_BENEFIT)
            .unwrap();
        assert_eq!((daily_g.total, daily_g.used, daily_g.remaining), (2000.0, 150.0, 1850.0));
        assert_eq!(
            daily_g.time_ms,
            chrono::DateTime::parse_from_rfc3339("2026-12-30T16:00:00.000Z")
                .unwrap()
                .timestamp_millis()
        );
        let perm_g = q1
            .credit_groups
            .iter()
            .find(|g| g.kind == CREDIT_KIND_PLAN_BASE)
            .unwrap();
        assert_eq!((perm_g.total, perm_g.used, perm_g.remaining), (3500.0, 5.0, 3495.0));
    }

    #[test]
    fn 缺少web_session时拒绝假阳性() {
        let acc = Account {
            id: "other_account_not_on_disk".to_string(),
            provider: "loomy".to_string(),
            label: "旧账号".to_string(),
            created_at: 0,
            last_used: None,
            origin: String::new(),
        };
        let err = LoomyProvider::current_web_session(&acc, &json!({"session": "gw_only"}))
            .unwrap_err();
        assert!(err.to_string().contains("loomy_web_session"));
    }

    #[test]
    fn sanitize_base_url_rejects_prefix_bypass_hosts() {
        assert_eq!(
            sanitize_base_url("https://loomyad.xunfei.cn/api/v1"),
            DEFAULT_BASE_URL
        );
        assert_eq!(
            sanitize_base_url("https://loomyad.xunfei.cn.evil.example/api/v1"),
            DEFAULT_BASE_URL
        );
        assert_eq!(
            sanitize_base_url("https://loomyad.xunfei.cn@evil.example/api/v1"),
            DEFAULT_BASE_URL
        );
        assert_eq!(
            sanitize_base_url("http://loomyad.xunfei.cn/api/v1"),
            DEFAULT_BASE_URL
        );
    }

    #[tokio::test]
    #[ignore = "依赖本机讯飞 Loomy 登录态与真实网络，只读探测"]
    async fn 本机loomy只读探测() {
        let p = LoomyProvider::new();
        let local = LoomyProvider::discover_local_session();
        println!(
            "LOCAL_SESSION found={} has_web_session={} origin={:?}",
            local.is_some(),
            local.as_ref().map(|s| !s.web_session.is_empty()).unwrap_or(false),
            local.as_ref().map(|s| s.origin),
        );
        let found = p.discover().await.expect("discover failed");
        println!("DISCOVER count={}", found.len());
        for (acc, cred) in &found {
            println!(
                "  account id={} label={} origin={} has_web_session={}",
                acc.id,
                acc.label,
                acc.origin,
                cred["web_session"].as_str().map(|s| !s.is_empty()).unwrap_or(false)
            );
            let st = p.status(acc, cred).await;
            println!("  STATUS={:?}", st);
            let q = p.quota(acc, cred).await;
            println!("  QUOTA={:?}", q);
        }
    }

    #[tokio::test]
    #[ignore = "真实领取本机讯飞 Loomy 每日积分，需显式运行"]
    async fn 本机loomy实测领取每日积分() {
        let p = LoomyProvider::new();
        let found = p.discover().await.expect("discover failed");
        let (acc, cred) = found.first().expect("no local loomy account");
        let before_q = p.quota(acc, cred).await.expect("before quota");
        let before_s = p.status(acc, cred).await.expect("before status");
        println!("BEFORE status={:?} quota={:?}", before_s, before_q);
        let outcome = p.claim(acc, cred).await.expect("claim failed");
        println!("CLAIM outcome={:?}", outcome);
        let after_q = p.quota(acc, cred).await.expect("after quota");
        let after_s = p.status(acc, cred).await.expect("after status");
        println!("AFTER status={:?} quota={:?}", after_s, after_q);
    }
}
