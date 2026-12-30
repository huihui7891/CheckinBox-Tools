//! 统一的国内直连 HTTP 客户端工厂与错误根因格式化。
//!
//! CheckinBox 覆盖的全是国内平台与本机 CDP 调试接口：
//!   * 一律显式 `.no_proxy()`，不读取 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` 等代理环境变量，
//!     避免电脑重启后代理尚未就绪、代理开关切换或海外出口被国内网关拦截导致全部接口报
//!     `error sending request for url (...)`。
//!   * 适当收紧空闲连接池超时（30s），降低休眠/切网/公司防火墙回收空闲 TCP 后 POST 请求命中
//!     陈旧半开连接的概率。
//!   * 软件自动更新走 `tauri-plugin-updater`，不经过此模块，因此不受影响。

use std::time::Duration;

/// 空闲连接池保活上限：兼顾同轮并发复用与切网/休眠后的快速淘汰。
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// 构造禁用代理的直连 `reqwest::ClientBuilder`。
pub fn direct_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
}

/// 构造默认直连客户端（供 `Provider::new()` 兜底使用，严禁退回带代理的 `reqwest::Client::default()`）。
pub fn direct_client() -> reqwest::Client {
    direct_client_builder()
        .build()
        .expect("构建直连 reqwest::Client 失败")
}

/// 展开 `anyhow::Error` 完整根因链（`{:#}`）。
///
/// `reqwest::Error` 默认 `Display` 只输出 `error sending request for url (...)`，
/// 会把真正的根因（DNS 失败 / 连接被拒 / 超时 / TLS 错误）藏在 `source()` 里；
/// 用 `{:#}` 串起错误链，便于直接定位网络问题；无嵌套根因的普通业务错误原文不变。
pub fn format_error_chain(err: &anyhow::Error) -> String {
    format!("{err:#}")
}

/// 严格解析上游 HTTP JSON 对象响应：拒绝空体、HTML 错误页或非 JSON 对象，
/// 防止各平台把网关 200 空响应 / 异常页面误判成「签到成功 / 可领取 / 0 额度」。
pub fn parse_json_object(status: u16, body_text: &str, action: &str) -> anyhow::Result<serde_json::Value> {
    let trimmed = body_text.trim();
    if trimmed.is_empty() {
        anyhow::bail!("{action}失败：上游返回空响应（HTTP {status}）");
    }
    let parsed: serde_json::Value = serde_json::from_str(trimmed).map_err(|err| {
        let preview: String = trimmed.chars().take(120).collect();
        anyhow::anyhow!("{action}失败：上游返回非 JSON 响应（HTTP {status}，{err}）：{preview}")
    })?;
    if !parsed.is_object() {
        anyhow::bail!("{action}失败：上游响应不是 JSON 对象（HTTP {status}）");
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn format_error_chain_preserves_single_error() {
        let err = anyhow::anyhow!("积分接口返回 HTTP 401");
        assert_eq!(format_error_chain(&err), "积分接口返回 HTTP 401");
    }

    #[test]
    fn format_error_chain_includes_nested_root_cause() {
        let root = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "connection refused");
        let err = anyhow::Error::new(root).context("error sending request for url (https://example.cn)");
        let formatted = format_error_chain(&err);
        assert!(formatted.contains("error sending request for url"), "{formatted}");
        assert!(formatted.contains("connection refused"), "{formatted}");
    }

    #[test]
    fn direct_client_ignores_broken_proxy_env() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                if let Ok((mut socket, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    let _ = socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                }
            });

            // 显式注入一个不可达代理环境变量，验证直连客户端完全不走代理。
            struct ProxyEnvGuard {
                saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
            }
            impl Drop for ProxyEnvGuard {
                fn drop(&mut self) {
                    for (key, value) in &self.saved {
                        match value {
                            Some(v) => std::env::set_var(key, v),
                            None => std::env::remove_var(key),
                        }
                    }
                }
            }
            let keys = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"];
            let saved = keys.iter().map(|&k| (k, std::env::var_os(k))).collect();
            let _guard = ProxyEnvGuard { saved };
            for key in keys {
                std::env::set_var(key, "http://127.0.0.1:1");
            }

            let client = direct_client_builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let resp = client
                .get(format!("http://{addr}/ping"))
                .send()
                .await
                .expect("直连客户端不应受不可达代理环境变量影响");
            assert!(resp.status().is_success());
            assert_eq!(resp.text().await.unwrap(), "ok");
            let _ = server.await;
        });
    }

    #[test]
    fn all_platform_http_clients_use_direct_builder() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = vec![manifest_dir.join("src").join("core").join("models.rs")];
        let providers_dir = manifest_dir.join("src").join("providers");
        for entry in std::fs::read_dir(&providers_dir).unwrap().flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                files.push(path);
            }
        }
        let mut offenders = Vec::new();
        for file in files {
            let content = std::fs::read_to_string(&file).unwrap();
            for (idx, line) in content.lines().enumerate() {
                if line.contains("reqwest::Client::builder()")
                    || line.contains("reqwest::Client::new()")
                {
                    offenders.push(format!("{}:{}", file.display(), idx + 1));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "以下位置仍在直接构造 reqwest::Client（可能误吃代理），请改用 crate::core::http::direct_client_builder()：\n{}",
            offenders.join("\n")
        );
    }
}
