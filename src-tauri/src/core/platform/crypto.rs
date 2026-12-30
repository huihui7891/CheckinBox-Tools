//! 凭据加密：把账号池里的 token 绑到「本机本用户」。
//!
//! 两端的目标一样 —— 换用户 / 换机器读不到，明文只在内存里：
//!
//! | 平台 | 实现 | 密文形态 |
//! |---|---|---|
//! | Windows | DPAPI（`core/dpapi.rs`），系统主密钥绑定当前用户 | 不透明 blob |
//! | macOS | Keychain 里存一把 32 字节主密钥，凭据用 AES-256-GCM 加密 | `MC1` \|\| nonce \|\| ciphertext+tag |
//!
//! mac 侧为什么不直接用 Keychain 存每条凭据：账号池一次要读写几十条 token，
//! 每条都走 Keychain 会慢，而且 Keychain 条目数难管理。这里只把**主密钥**放进
//! Keychain（由系统保护、只有本应用能取），数据本身留在 `accounts.json` 里。
//! 安全强度与 DPAPI 方案等价：拿到文件而没有本机 Keychain 权限，解不开。
//!
//! 密文自带格式标记，所以把 Windows 的 `accounts.json` 直接拷到 mac 上会明确报
//! 「格式不认识」，而不是解出乱码；跨机迁移走「设置 → 账号迁移」。

use anyhow::Result;

#[cfg(windows)]
mod imp {
    //! Windows：DPAPI 原语在 `core/dpapi.rs`，这里只做转发。

    pub const BACKEND: &str = "Windows DPAPI";

    pub fn protect(plain: &[u8]) -> anyhow::Result<Vec<u8>> {
        crate::core::dpapi::protect(plain)
    }

    pub fn unprotect(blob: &[u8]) -> anyhow::Result<Vec<u8>> {
        crate::core::dpapi::unprotect(blob)
    }
}

/// macOS Keychain `/usr/bin/security` 主密钥读写逻辑。
///
/// 抽成平台无关的命令协议模块（`#[cfg(any(target_os = "macos", test))]`），
/// 使 Windows 上也能通过模拟命令结果与退出码完整回归「44 不存在 / 非 44 中止 / 写入不带 -U」等不变量。
#[cfg(any(target_os = "macos", test))]
pub(super) mod macos_keychain {
    use anyhow::{anyhow, Result};
    use std::time::{Duration, Instant};

    /// Keychain 条目的服务名 / 账号名。
    ///
    /// 用 bundle id 当 service，与 `tauri.conf.json` 的 identifier 一致；
    /// 卸载重装应用不影响，删除条目等于让所有已存凭据作废。
    pub const SERVICE: &str = "com.skyblueee.checkinbox";
    pub const ACCOUNT: &str = "credential-master-key";
    pub const LABEL: &str = "CheckinBox 凭据主密钥";
    pub const KEY_LEN: usize = 32;

    /// `/usr/bin/security find-generic-password` 表示「条目不存在」的退出码
    /// （对应 Security framework 的 `errSecItemNotFound`）。
    /// 其他任何非零退出码（如 51 认证失败、钥匙串锁定等）都不是「不存在」，绝不能触发重建。
    pub const EXIT_ITEM_NOT_FOUND: i32 = 44;

    /// 钥匙串访问失败后的短冷却时间：
    /// 启动迁移与每轮 `overview()` 会连续解密十几个账号，冷却期内直接复用上次失败结果，
    /// 避免每个账号重复拉起 `/usr/bin/security` 子进程；冷却过后自动重新探测，
    /// 用户解锁登录钥匙串后点击「重新读取」或等待下次刷新即可无缝恢复，无需重启。
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub const FAILURE_COOLDOWN: Duration = Duration::from_secs(3);

    /// 解密已有凭据时发现主密钥条目缺失（退出码 44）的统一报错。
    ///
    /// 解密路径绝不自动新建随机主密钥：新随机密钥不可能解开旧密文，还会污染钥匙串。
    pub fn missing_key_error() -> anyhow::Error {
        anyhow!(
            "未在登录钥匙串中找到 CheckinBox 主密钥（{SERVICE} / {ACCOUNT}），\
             无法解密已有账号凭据；账号文件未被改动，请确认登录钥匙串完整后重试，或重新导入账号"
        )
    }

    #[derive(Debug, Clone)]
    enum CachedKeyState {
        Empty,
        Ready([u8; KEY_LEN]),
        /// 非 44 读取/写入失败（如钥匙串锁定 51 / 36）：读写路径在冷却期内都不再重复拉起 security。
        ReadFailed { at: Instant, message: String },
        /// 明确不存在（退出码 44）：只读解密路径在冷却期内直接报错，写入路径仍允许首次创建。
        Missing { at: Instant },
    }

    /// 主密钥进程内状态缓存（同时承载成功缓存与失败短冷却）。
    #[derive(Debug)]
    pub struct KeyCache {
        state: CachedKeyState,
    }

    impl KeyCache {
        pub const fn new() -> Self {
            Self {
                state: CachedKeyState::Empty,
            }
        }

        /// 只读路径（`unprotect`）：只读取已存在的主密钥，**绝不触发生成或写入**。
        pub fn get_existing_at<F>(
            &mut self,
            now: Instant,
            cooldown: Duration,
            mut run: F,
        ) -> Result<[u8; KEY_LEN]>
        where
            F: FnMut(&[&str]) -> Result<CommandOutput>,
        {
            match &self.state {
                CachedKeyState::Ready(key) => return Ok(*key),
                CachedKeyState::ReadFailed { at, message }
                    if now.saturating_duration_since(*at) < cooldown =>
                {
                    return Err(anyhow!("{message}"));
                }
                CachedKeyState::Missing { at }
                    if now.saturating_duration_since(*at) < cooldown =>
                {
                    return Err(missing_key_error());
                }
                _ => {}
            }

            match read_key_with(&mut run) {
                Ok(Some(key)) => {
                    self.state = CachedKeyState::Ready(key);
                    Ok(key)
                }
                Ok(None) => {
                    self.state = CachedKeyState::Missing { at: now };
                    Err(missing_key_error())
                }
                Err(err) => {
                    let message = err.to_string();
                    self.state = CachedKeyState::ReadFailed { at: now, message };
                    Err(err)
                }
            }
        }

        /// 写入路径（`protect`）：读取已有主密钥，仅在明确不存在（退出码 44）时生成并写入（不带 `-U`）。
        pub fn get_or_create_at<F, G>(
            &mut self,
            now: Instant,
            cooldown: Duration,
            mut run: F,
            generate_key: G,
        ) -> Result<[u8; KEY_LEN]>
        where
            F: FnMut(&[&str]) -> Result<CommandOutput>,
            G: FnOnce() -> Result<[u8; KEY_LEN]>,
        {
            match &self.state {
                CachedKeyState::Ready(key) => return Ok(*key),
                CachedKeyState::ReadFailed { at, message }
                    if now.saturating_duration_since(*at) < cooldown =>
                {
                    return Err(anyhow!("{message}"));
                }
                CachedKeyState::Empty
                | CachedKeyState::ReadFailed { .. }
                | CachedKeyState::Missing { .. } => {}
            }

            match load_or_create_key_with(&mut run, generate_key) {
                Ok(key) => {
                    self.state = CachedKeyState::Ready(key);
                    Ok(key)
                }
                Err(err) => {
                    let message = err.to_string();
                    self.state = CachedKeyState::ReadFailed { at: now, message };
                    Err(err)
                }
            }
        }
    }

    /// `/usr/bin/security` 命令执行结果（抽象出来便于单测注入模拟结果）。
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CommandOutput {
        pub exit_code: Option<i32>,
        pub stdout: Vec<u8>,
        pub stderr: Vec<u8>,
    }

    impl CommandOutput {
        pub fn success(&self) -> bool {
            self.exit_code == Some(0)
        }
    }

    pub fn find_key_args() -> [&'static str; 6] {
        ["find-generic-password", "-s", SERVICE, "-a", ACCOUNT, "-w"]
    }

    /// 构造写入主密钥的 `/usr/bin/security` 参数。
    ///
    /// - 带 `-A`（任何应用可访问、不弹授权框）：crate 的 `set_generic_password` 把 ACL
    ///   绑到当前二进制，重新编译后 cdhash 变了必弹授权框；`-A` 的保护级别与 Windows DPAPI
    ///   相当（本机本用户可读，换用户/换机/只拿到 accounts.json 都解不开）。
    /// - **刻意不带 `-U`**：绝不允许覆盖已存在的主密钥条目；若条目已存在必须失败中止，
    ///   避免覆盖原主密钥导致 `accounts.json` 中所有旧密文永久无法解密。
    pub fn add_key_args(hex: &str) -> [&str; 10] {
        [
            "add-generic-password",
            "-A",
            "-s",
            SERVICE,
            "-a",
            ACCOUNT,
            "-l",
            LABEL,
            "-w",
            hex,
        ]
    }

    fn format_exit_detail(output: &CommandOutput) -> String {
        let code = match output.exit_code {
            Some(c) => format!("退出码 {c}"),
            None => "进程被信号终止".to_string(),
        };
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.is_empty() {
            code
        } else {
            format!("{code}：{stderr}")
        }
    }

    /// 从钥匙串取出原始值；**仅当退出码为 44（`errSecItemNotFound`）时返回 `Ok(None)`**。
    ///
    /// 其他任何错误（钥匙串锁定、认证失败、命令启动失败等）都直接返回 `Err`，
    /// 绝不误判为条目不存在。
    pub fn read_raw_with<F>(run: &mut F) -> Result<Option<Vec<u8>>>
    where
        F: FnMut(&[&str]) -> Result<CommandOutput>,
    {
        let args = find_key_args();
        let out = run(&args).map_err(|e| anyhow!("读取 Keychain 主密钥失败：{e}"))?;
        if out.success() {
            let mut value = out.stdout;
            while value.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
                value.pop();
            }
            return Ok(Some(value));
        }
        if out.exit_code == Some(EXIT_ITEM_NOT_FOUND) {
            return Ok(None);
        }
        Err(anyhow!(
            "读取 Keychain 主密钥失败（{}）；请确认登录钥匙串已解锁后重试，不会重新生成主密钥",
            format_exit_detail(&out)
        ))
    }

    /// 解析从钥匙串读出的主密钥：当前格式为 64 位 hex，同时兼容早期直接写 32 字节二进制的形态。
    pub fn parse_key(bytes: Vec<u8>) -> Result<[u8; KEY_LEN]> {
        if bytes.len() == KEY_LEN {
            return Ok(bytes.as_slice().try_into().expect("长度已校验"));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| anyhow!("Keychain 里的主密钥既不是 {KEY_LEN} 字节，也不是 hex 文本"))?;
        let text = text.trim();
        if text.len() != KEY_LEN * 2 {
            return Err(anyhow!(
                "Keychain 里的 CheckinBox 主密钥长度异常（{} 字符）：\
                 请到「钥匙串访问」删除 {SERVICE} / {ACCOUNT} 后重启应用重新生成",
                text.len()
            ));
        }
        let mut key = [0u8; KEY_LEN];
        for (i, slot) in key.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
                .map_err(|_| anyhow!("Keychain 里的主密钥不是合法 hex"))?;
        }
        Ok(key)
    }

    /// 读 Keychain 里的主密钥；仅当条目明确不存在（退出码 44）时返回 `Ok(None)`。
    pub fn read_key_with<F>(run: &mut F) -> Result<Option<[u8; KEY_LEN]>>
    where
        F: FnMut(&[&str]) -> Result<CommandOutput>,
    {
        match read_raw_with(run)? {
            Some(bytes) => Ok(Some(parse_key(bytes)?)),
            None => Ok(None),
        }
    }

    /// 写主密钥（不带 `-U`，不回退到会覆盖已有条目的 API）。
    pub fn write_key_with<F>(run: &mut F, key: &[u8; KEY_LEN]) -> Result<()>
    where
        F: FnMut(&[&str]) -> Result<CommandOutput>,
    {
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        let args = add_key_args(&hex);
        let out = run(&args).map_err(|e| anyhow!("写入 Keychain 主密钥失败：{e}"))?;
        if out.success() {
            return Ok(());
        }
        Err(anyhow!(
            "写入 Keychain 主密钥失败（{}）",
            format_exit_detail(&out)
        ))
    }

    /// 取主密钥：Keychain 里有就复用；仅确认不存在（退出码 44）时生成一把写进去；
    /// 其他读取错误直接中止，绝不生成或写入新主密钥。
    ///
    /// 跨进程首次写入（理论上只有两个实例同时冷启动）以「先落地的」为准 ——
    /// 写入不带 `-U` 不会覆盖已有条目，且写完回读一次兜底。
    pub fn load_or_create_key_with<F, G>(mut run: F, generate_key: G) -> Result<[u8; KEY_LEN]>
    where
        F: FnMut(&[&str]) -> Result<CommandOutput>,
        G: FnOnce() -> Result<[u8; KEY_LEN]>,
    {
        if let Some(key) = read_key_with(&mut run)? {
            return Ok(key);
        }
        let key = generate_key()?;
        write_key_with(&mut run, &key)?;
        Ok(read_key_with(&mut run)?.unwrap_or(key))
    }

    #[cfg(target_os = "macos")]
    pub const SECURITY_TIMEOUT: Duration = Duration::from_secs(15);

    #[cfg(target_os = "macos")]
    pub fn run_security_with_timeout(args: &[&str], timeout: Duration) -> Result<CommandOutput> {
        use std::io::Read;
        use std::process::{Command, Stdio};

        let mut child = Command::new("/usr/bin/security")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| anyhow!("执行 /usr/bin/security 失败：{e}"))?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stdout_pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });
        let stderr_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stderr_pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });

        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err(anyhow!("等待 /usr/bin/security 退出失败：{e}"));
                }
            }
        };

        let stdout = stdout_reader.join().unwrap_or_default();
        let stderr = stderr_reader.join().unwrap_or_default();

        match status {
            Some(status) => Ok(CommandOutput {
                exit_code: status.code(),
                stdout,
                stderr,
            }),
            None => Err(anyhow!(
                "执行 /usr/bin/security 超时（{} 秒），可能正在等待登录钥匙串解锁；\
                 请确认登录钥匙串已解锁后重试，不会重新生成主密钥",
                timeout.as_secs().max(1)
            )),
        }
    }

    #[cfg(target_os = "macos")]
    pub fn run_security(args: &[&str]) -> Result<CommandOutput> {
        run_security_with_timeout(args, SECURITY_TIMEOUT)
    }

    #[cfg(target_os = "macos")]
    pub fn generate_random_key() -> Result<[u8; KEY_LEN]> {
        let mut key = [0u8; KEY_LEN];
        getrandom::getrandom(&mut key).map_err(|e| anyhow!("取随机数失败：{e}"))?;
        Ok(key)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn to_hex(key: &[u8; KEY_LEN]) -> String {
            key.iter().map(|b| format!("{b:02x}")).collect()
        }

        #[test]
        fn 写入命令参数不含覆盖标志_u() {
            let hex = to_hex(&[0xab; KEY_LEN]);
            let args = add_key_args(&hex);
            assert_eq!(args[0], "add-generic-password");
            assert!(
                !args.contains(&"-U"),
                "写入主密钥绝不能带 -U，避免覆盖已有条目：{args:?}"
            );
            assert!(args.contains(&"-A"));
            assert!(args.contains(&SERVICE));
            assert!(args.contains(&ACCOUNT));
            assert!(args.contains(&LABEL));
            assert!(args.contains(&hex.as_str()));
        }

        #[test]
        fn 退出码44视为不存在并正常完成首次创建流程() {
            let expected_key = [0x5au8; KEY_LEN];
            let expected_hex = to_hex(&expected_key);
            let mut calls: Vec<Vec<String>> = Vec::new();
            let mut stored: Option<Vec<u8>> = None;
            let mut generated = false;

            let got = load_or_create_key_with(
                |args| {
                    calls.push(args.iter().map(|s| s.to_string()).collect());
                    match args.first().copied() {
                        Some("find-generic-password") => match &stored {
                            Some(val) => Ok(CommandOutput {
                                exit_code: Some(0),
                                stdout: val.clone(),
                                stderr: Vec::new(),
                            }),
                            None => Ok(CommandOutput {
                                exit_code: Some(EXIT_ITEM_NOT_FOUND),
                                stdout: Vec::new(),
                                stderr: b"security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n".to_vec(),
                            }),
                        },
                        Some("add-generic-password") => {
                            assert!(!args.contains(&"-U"), "写入命令不得带 -U：{args:?}");
                            let w_idx = args
                                .iter()
                                .position(|&a| a == "-w")
                                .expect("写入命令应包含 -w");
                            let mut val = args[w_idx + 1].as_bytes().to_vec();
                            val.push(b'\n');
                            stored = Some(val);
                            Ok(CommandOutput {
                                exit_code: Some(0),
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                            })
                        }
                        other => panic!("未预期的子命令：{other:?}"),
                    }
                },
                || {
                    generated = true;
                    Ok(expected_key)
                },
            )
            .expect("首次创建主密钥应当成功");

            assert!(generated, "条目不存在时应生成新主密钥");
            assert_eq!(got, expected_key);
            assert_eq!(calls.len(), 3, "首次创建应为 读(44) -> 写(0) -> 回读(0)");
            assert_eq!(calls[0][0], "find-generic-password");
            assert_eq!(calls[1][0], "add-generic-password");
            assert!(!calls[1].iter().any(|a| a == "-U"));
            assert!(calls[1].iter().any(|a| a == &expected_hex));
            assert_eq!(calls[2][0], "find-generic-password");
        }

        #[test]
        fn 非44读取错误直接中止且不生成也不写入新主密钥() {
            let cases: &[(Option<i32>, &str)] = &[
                (Some(51), "security: SecKeychainSearchCopyNext: User interaction is not allowed."),
                (Some(36), "security: SecKeychainSearchCopyNext: The keychain is locked."),
                (Some(128), "security: User canceled the operation."),
                (Some(1), "security: generic error"),
                (None, "killed"),
            ];

            for &(code, stderr_msg) in cases {
                let mut calls: Vec<Vec<String>> = Vec::new();
                let mut generated = false;

                let err = load_or_create_key_with(
                    |args| {
                        calls.push(args.iter().map(|s| s.to_string()).collect());
                        assert_eq!(
                            args[0], "find-generic-password",
                            "读取失败后不得调用写入或其他子命令：{args:?}"
                        );
                        Ok(CommandOutput {
                            exit_code: code,
                            stdout: Vec::new(),
                            stderr: stderr_msg.as_bytes().to_vec(),
                        })
                    },
                    || {
                        generated = true;
                        Ok([0x11; KEY_LEN])
                    },
                )
                .expect_err("非 44 错误码必须报错中止");

                assert!(
                    !generated,
                    "错误码 {code:?} 时绝不能生成新主密钥"
                );
                assert_eq!(
                    calls.len(),
                    1,
                    "错误码 {code:?} 时只能有一次读取尝试，不能继续写入"
                );
                let msg = err.to_string();
                assert!(
                    msg.contains(stderr_msg),
                    "报错应保留 stderr 诊断信息：{msg}"
                );
                if let Some(c) = code {
                    assert!(
                        msg.contains(&c.to_string()),
                        "报错应包含退出码 {c}：{msg}"
                    );
                }
            }
        }

        #[test]
        fn 读取命令启动失败直接中止且不生成也不写入() {
            let mut calls = 0usize;
            let mut generated = false;

            let err = load_or_create_key_with(
                |_args| {
                    calls += 1;
                    Err(anyhow!("执行 /usr/bin/security 失败：No such file or directory"))
                },
                || {
                    generated = true;
                    Ok([0x22; KEY_LEN])
                },
            )
            .expect_err("启动命令失败必须报错中止");

            assert!(!generated);
            assert_eq!(calls, 1);
            assert!(err.to_string().contains("/usr/bin/security"));
        }

        #[test]
        fn 已有主密钥直接复用不触发生成和写入() {
            let existing = [0x3cu8; KEY_LEN];
            let mut stdout = to_hex(&existing).into_bytes();
            stdout.push(b'\n');
            let mut calls = 0usize;
            let mut generated = false;

            let got = load_or_create_key_with(
                |args| {
                    calls += 1;
                    assert_eq!(args[0], "find-generic-password");
                    Ok(CommandOutput {
                        exit_code: Some(0),
                        stdout: stdout.clone(),
                        stderr: Vec::new(),
                    })
                },
                || {
                    generated = true;
                    Ok([0xff; KEY_LEN])
                },
            )
            .expect("已有主密钥应直接返回");

            assert!(!generated);
            assert_eq!(calls, 1);
            assert_eq!(got, existing);
        }

        #[test]
        fn 写入遇到已存在条目报错且不泄露密钥明文() {
            let key = [0x7eu8; KEY_LEN];
            let hex = to_hex(&key);
            let mut step = 0usize;

            let err = load_or_create_key_with(
                |args| {
                    step += 1;
                    if step == 1 {
                        assert_eq!(args[0], "find-generic-password");
                        Ok(CommandOutput {
                            exit_code: Some(EXIT_ITEM_NOT_FOUND),
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        })
                    } else {
                        assert_eq!(args[0], "add-generic-password");
                        assert!(!args.contains(&"-U"));
                        Ok(CommandOutput {
                            exit_code: Some(45),
                            stdout: Vec::new(),
                            stderr: b"security: SecKeychainItemCreateFromContent: The specified item already exists in the keychain.\n".to_vec(),
                        })
                    }
                },
                || Ok(key),
            )
            .expect_err("写入返回 45 必须报错");

            let msg = err.to_string();
            assert!(msg.contains("45"), "报错应包含退出码 45：{msg}");
            assert!(
                !msg.contains(&hex),
                "报错信息绝不能泄露主密钥 hex：{msg}"
            );
        }

        #[test]
        fn 解密只读路径遇到44不创建主密钥且在冷却期内不重复查() {
            let mut cache = KeyCache::new();
            let t0 = Instant::now();
            let cooldown = Duration::from_secs(3);
            let mut calls = 0usize;

            for offset_ms in [0u64, 50, 200] {
                let err = cache
                    .get_existing_at(t0 + Duration::from_millis(offset_ms), cooldown, |args| {
                        calls += 1;
                        assert_eq!(args[0], "find-generic-password", "只读路径绝不能写钥匙串");
                        Ok(CommandOutput {
                            exit_code: Some(EXIT_ITEM_NOT_FOUND),
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        })
                    })
                    .expect_err("主密钥缺失时解密应报错");
                assert!(err.to_string().contains("未在登录钥匙串中找到"));
            }
            assert_eq!(calls, 1, "冷却期内连续解密多个账号只应查询钥匙串一次");

            // 写入路径遇到 Missing（44）不受只读缓存阻塞，仍可按正常流程创建主密钥
            let created_key = [0x9au8; KEY_LEN];
            let mut stored: Option<Vec<u8>> = None;
            let got = cache
                .get_or_create_at(
                    t0 + Duration::from_millis(300),
                    cooldown,
                    |args| match args.first().copied() {
                        Some("find-generic-password") => match &stored {
                            Some(val) => Ok(CommandOutput {
                                exit_code: Some(0),
                                stdout: val.clone(),
                                stderr: Vec::new(),
                            }),
                            None => Ok(CommandOutput {
                                exit_code: Some(EXIT_ITEM_NOT_FOUND),
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                            }),
                        },
                        Some("add-generic-password") => {
                            assert!(!args.contains(&"-U"));
                            let w_idx = args.iter().position(|&a| a == "-w").unwrap();
                            stored = Some(args[w_idx + 1].as_bytes().to_vec());
                            Ok(CommandOutput {
                                exit_code: Some(0),
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                            })
                        }
                        other => panic!("未预期的子命令：{other:?}"),
                    },
                    || Ok(created_key),
                )
                .expect("条目确实不存在时写入路径应能正常创建");
            assert_eq!(got, created_key);
        }

        #[test]
        fn 读取失败冷却期内只调用一次且解锁后可自动恢复() {
            use std::cell::Cell;

            let mut cache = KeyCache::new();
            let t0 = Instant::now();
            let cooldown = Duration::from_secs(3);
            let locked = Cell::new(true);
            let calls = Cell::new(0usize);
            let real_key = [0x4du8; KEY_LEN];
            let real_hex = to_hex(&real_key);

            let run = |args: &[&str]| {
                calls.set(calls.get() + 1);
                assert_eq!(args[0], "find-generic-password");
                if locked.get() {
                    Ok(CommandOutput {
                        exit_code: Some(51),
                        stdout: Vec::new(),
                        stderr: b"security: User interaction is not allowed.\n".to_vec(),
                    })
                } else {
                    Ok(CommandOutput {
                        exit_code: Some(0),
                        stdout: format!("{real_hex}\n").into_bytes(),
                        stderr: Vec::new(),
                    })
                }
            };

            // 模拟启动/overview 连续解密 20 个账号：只触发 1 次 security 子进程
            for i in 0..20u64 {
                let err = cache
                    .get_existing_at(t0 + Duration::from_millis(i * 10), cooldown, run)
                    .expect_err("钥匙串锁定时应报错");
                assert!(err.to_string().contains("51"));
            }
            // 同冷却期内写入路径也不会再重复拉起 security 或尝试新建密钥
            let write_err = cache
                .get_or_create_at(
                    t0 + Duration::from_millis(500),
                    cooldown,
                    run,
                    || panic!("冷却期内的读取失败绝不能触发生成密钥"),
                )
                .expect_err("冷却期内写入也应直接复用读取失败");
            assert!(write_err.to_string().contains("51"));
            assert_eq!(calls.get(), 1, "冷却期内 21 次调用只应拉起 1 次 security");

            // 解锁钥匙串并在冷却结束后重试：自动恢复并永久缓存
            locked.set(false);
            let recovered = cache
                .get_existing_at(t0 + cooldown, cooldown, run)
                .expect("冷却结束且解锁后应自动恢复");
            assert_eq!(recovered, real_key);
            assert_eq!(calls.get(), 2);

            // 恢复后再次读取直接命中内存缓存，不再调用 security
            let cached = cache
                .get_existing_at(t0 + cooldown + Duration::from_secs(60), cooldown, run)
                .expect("已缓存主密钥应直接命中");
            assert_eq!(cached, real_key);
            assert_eq!(calls.get(), 2);
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    //! macOS：Keychain 主密钥 + AES-256-GCM。

    use super::macos_keychain::KEY_LEN;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    use anyhow::{anyhow, Result};

    pub const BACKEND: &str = "macOS Keychain（AES-256-GCM）";

    /// 密文格式标记。Windows 的 DPAPI blob 不会有这个前缀，可以据此给出明确报错。
    const MARK: &[u8] = b"MC1";
    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;

    /// 进程内的主密钥缓存与失败短冷却：
    ///
    /// Keychain 往返一次要几十毫秒，而账号池一次可能读几十条凭据；
    /// - 成功时永久缓存在进程内存中，并发首次初始化由互斥锁串行化；
    /// - 失败时在短冷却期（3 秒）内复用报错，避免 20 个账号连续拉起 20 次 `/usr/bin/security`；
    /// - 读写分离：`unprotect` 只走只读路径（绝不触发新建/写入），仅 `protect` 在确认 44 不存在时创建。
    #[cfg(not(test))]
    static KEY_CACHE: std::sync::Mutex<super::macos_keychain::KeyCache> =
        std::sync::Mutex::new(super::macos_keychain::KeyCache::new());

    #[cfg(not(test))]
    fn master_key_for_read() -> Result<[u8; KEY_LEN]> {
        let mut cache = KEY_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        cache.get_existing_at(
            std::time::Instant::now(),
            super::macos_keychain::FAILURE_COOLDOWN,
            super::macos_keychain::run_security,
        )
    }

    #[cfg(not(test))]
    fn master_key_for_write() -> Result<[u8; KEY_LEN]> {
        let mut cache = KEY_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        cache.get_or_create_at(
            std::time::Instant::now(),
            super::macos_keychain::FAILURE_COOLDOWN,
            super::macos_keychain::run_security,
            super::macos_keychain::generate_random_key,
        )
    }

    /// 测试里**不碰 Keychain**：每次重建的测试二进制对系统来说都是「另一个应用」，
    /// 访问已有条目会弹钥匙串授权框，无人值守时直接把 `cargo test` 卡死（实测过）。
    ///
    /// 所以测试用进程内随机密钥：格式与加解密逻辑照样全覆盖，
    /// Keychain 本身由 `真机钥匙串往返一致`（`#[ignore]`，需要已解锁登录钥匙串）单独验证。
    #[cfg(test)]
    fn test_master_key() -> Result<[u8; KEY_LEN]> {
        static TEST_KEY: std::sync::OnceLock<[u8; KEY_LEN]> = std::sync::OnceLock::new();
        static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        if let Some(key) = TEST_KEY.get() {
            return Ok(*key);
        }
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(key) = TEST_KEY.get() {
            return Ok(*key);
        }
        let key = super::macos_keychain::generate_random_key()?;
        let _ = TEST_KEY.set(key);
        Ok(key)
    }

    #[cfg(test)]
    fn master_key_for_read() -> Result<[u8; KEY_LEN]> {
        test_master_key()
    }

    #[cfg(test)]
    fn master_key_for_write() -> Result<[u8; KEY_LEN]> {
        test_master_key()
    }

    fn seal(key: &[u8; KEY_LEN], plain: &[u8]) -> Result<Vec<u8>> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes).map_err(|e| anyhow!("取随机数失败：{e}"))?;

        let cipher = Aes256Gcm::new(key.into());
        let sealed = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), Payload::from(plain))
            .map_err(|_| anyhow!("AES-GCM 加密失败"))?;

        let mut out = Vec::with_capacity(MARK.len() + NONCE_LEN + sealed.len());
        out.extend_from_slice(MARK);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    fn open(key: &[u8; KEY_LEN], blob: &[u8]) -> Result<Vec<u8>> {
        if blob.len() < MARK.len() + NONCE_LEN + TAG_LEN || !blob.starts_with(MARK) {
            return Err(anyhow!(
                "凭据密文不是 macOS 格式（可能由 Windows 版写入）：换机请用「设置 → 账号迁移」重新导入"
            ));
        }
        let nonce = Nonce::from_slice(&blob[MARK.len()..MARK.len() + NONCE_LEN]);
        let cipher_text = &blob[MARK.len() + NONCE_LEN..];
        let cipher = Aes256Gcm::new(key.into());
        cipher
            .decrypt(nonce, Payload::from(cipher_text))
            .map_err(|_| anyhow!("AES-GCM 解密失败（主密钥不匹配或数据已损坏）"))
    }

    pub fn protect(plain: &[u8]) -> Result<Vec<u8>> {
        seal(&master_key_for_write()?, plain)
    }

    pub fn unprotect(blob: &[u8]) -> Result<Vec<u8>> {
        open(&master_key_for_read()?, blob)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// 格式层不依赖 Keychain，可以在任何机器上跑。
        #[test]
        fn 加密后能解回原文() {
            let key = [42u8; KEY_LEN];
            let plain = br#"{"token":"dt-demo"}"#;
            let blob = seal(&key, plain).unwrap();
            assert_eq!(&blob[..MARK.len()], MARK);
            assert_eq!(blob.len(), MARK.len() + NONCE_LEN + plain.len() + TAG_LEN);
            assert_eq!(open(&key, &blob).unwrap(), plain);
        }

        #[test]
        fn 密钥不同解不开() {
            let blob = seal(&[1u8; KEY_LEN], b"secret").unwrap();
            assert!(open(&[2u8; KEY_LEN], &blob).is_err());
        }

        #[test]
        fn 非本格式的数据给出可读报错() {
            let err = open(&[1u8; KEY_LEN], &[0x01, 0x02, 0x03, 0x04])
                .unwrap_err()
                .to_string();
            assert!(err.contains("账号迁移"), "报错要指向迁移入口：{err}");
        }

        /// 真机验证用：直接走 `/usr/bin/security` 读取/验证本机登录钥匙串，CI 上不跑。
        #[test]
        #[ignore = "依赖已解锁的登录钥匙串（CI 无交互）"]
        fn 真机钥匙串往返一致() {
            let mut cache = super::super::macos_keychain::KeyCache::new();
            let key = cache
                .get_or_create_at(
                    std::time::Instant::now(),
                    super::super::macos_keychain::FAILURE_COOLDOWN,
                    super::super::macos_keychain::run_security,
                    super::super::macos_keychain::generate_random_key,
                )
                .unwrap();
            let plain = b"checkinbox-keychain-probe";
            let blob = seal(&key, plain).unwrap();
            let read_back = cache
                .get_existing_at(
                    std::time::Instant::now(),
                    super::super::macos_keychain::FAILURE_COOLDOWN,
                    super::super::macos_keychain::run_security,
                )
                .unwrap();
            assert_eq!(open(&read_back, &blob).unwrap(), plain);
        }

        /// 真机端到端验证：使用完全隔离的临时 `.keychain-db` 实跑 `/usr/bin/security`
        /// （不动系统登录钥匙串），完整验证：
        /// 1. 44 缺失时只读路径不建密钥；
        /// 2. 不带 `-U` 首次创建成功，重复写入被系统以 45 拒绝且原密钥完好；
        /// 3. 锁定钥匙串时 18 个账号只触发 1 次 `security` 且超时中止不卡死、不覆盖；
        /// 4. 重新解锁后冷却结束即可自动恢复并解开全部 18 个账号密文。
        #[test]
        #[ignore = "实跑 macOS /usr/bin/security 隔离临时钥匙串（CI 无交互）"]
        fn 真机隔离钥匙串全链路验证_锁定不覆盖且解锁恢复() {
            use super::super::macos_keychain::{
                generate_random_key, run_security_with_timeout, write_key_with, KeyCache,
            };
            use std::path::PathBuf;
            use std::process::{Command, Stdio};
            use std::sync::atomic::{AtomicUsize, Ordering};
            use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

            struct TempKeychain(PathBuf);
            impl Drop for TempKeychain {
                fn drop(&mut self) {
                    let _ = Command::new("/usr/bin/security")
                        .args(["delete-keychain", &self.0.to_string_lossy()])
                        .stdin(Stdio::null())
                        .output();
                    let _ = std::fs::remove_file(&self.0);
                }
            }

            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let kc_path = std::env::temp_dir().join(format!(
                "checkinbox-isolated-{}-{nanos}.keychain-db",
                std::process::id()
            ));
            let kc = TempKeychain(kc_path);
            let kc_str = kc.0.to_string_lossy().to_string();
            let pass = "checkinbox-test-pass";

            let status = Command::new("/usr/bin/security")
                .args(["create-keychain", "-p", pass, &kc_str])
                .stdin(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "创建隔离临时钥匙串失败");
            let status = Command::new("/usr/bin/security")
                .args(["unlock-keychain", "-p", pass, &kc_str])
                .stdin(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "解锁隔离临时钥匙串失败");

            let call_count = AtomicUsize::new(0);
            let run_on_temp = |args: &[&str], timeout: Duration| {
                call_count.fetch_add(1, Ordering::SeqCst);
                let mut full_args: Vec<&str> = args.to_vec();
                full_args.push(&kc_str);
                run_security_with_timeout(&full_args, timeout)
            };

            let mut cache = KeyCache::new();
            let cooldown = Duration::from_secs(3);
            let t0 = Instant::now();

            // 1. 条目不存在（真实 exit 44）：只读解密报错且绝不建密钥
            let miss_err = cache
                .get_existing_at(t0, cooldown, |a| run_on_temp(a, Duration::from_secs(5)))
                .expect_err("空钥匙串只读解密应报错");
            assert!(miss_err.to_string().contains("未在登录钥匙串中找到"));

            // 2. 写入路径首次创建主密钥（不带 -U），并加密 18 条真实模拟账号凭据
            let key1 = cache
                .get_or_create_at(
                    t0,
                    cooldown,
                    |a| run_on_temp(a, Duration::from_secs(5)),
                    generate_random_key,
                )
                .expect("首次写入主密钥应成功");
            let encrypted_accounts: Vec<(String, Vec<u8>)> = (1..=18)
                .map(|i| {
                    let plain = format!(r#"{{"token":"secret-account-{i}"}}"#);
                    let blob = seal(&key1, plain.as_bytes()).unwrap();
                    (plain, blob)
                })
                .collect();

            // 3. 尝试用新随机密钥再次写入（不带 -U）：真实 macOS 必须返回 45 拒绝覆盖
            let key2 = generate_random_key().unwrap();
            assert_ne!(key1, key2);
            let dup_err = write_key_with(
                &mut |a| run_on_temp(a, Duration::from_secs(5)),
                &key2,
            )
            .expect_err("不带 -U 重复写入必须被 macOS 拒绝");
            assert!(
                dup_err.to_string().contains("45"),
                "预期 macOS 返回退出码 45，实际：{dup_err}"
            );

            // 4. 锁定隔离钥匙串，模拟全新进程启动后连续解密 18 个账号
            let status = Command::new("/usr/bin/security")
                .args(["lock-keychain", &kc_str])
                .stdin(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "锁定隔离临时钥匙串失败");

            let mut fresh_cache = KeyCache::new();
            call_count.store(0, Ordering::SeqCst);
            let t_locked = Instant::now();
            let mut failed_msgs = Vec::new();
            for i in 0..18u64 {
                let err = fresh_cache
                    .get_existing_at(
                        t_locked + Duration::from_millis(i * 5),
                        cooldown,
                        |a| run_on_temp(a, Duration::from_secs(1)),
                    )
                    .expect_err("锁定时必须报错中止");
                failed_msgs.push(err.to_string());
            }
            assert_eq!(
                call_count.load(Ordering::SeqCst),
                1,
                "18 个账号连续解密失败时，冷却期内只应拉起 1 次 /usr/bin/security"
            );
            assert!(
                failed_msgs.iter().all(|m| m.contains("不会重新生成主密钥")),
                "所有失败信息应明确提示不会重新生成主密钥：{:?}",
                failed_msgs.first()
            );

            // 5. 重新解锁隔离钥匙串，冷却过后重试：自动恢复并解开全部 18 条账号凭据
            let status = Command::new("/usr/bin/security")
                .args(["unlock-keychain", "-p", pass, &kc_str])
                .stdin(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "重新解锁隔离临时钥匙串失败");

            let recovered_key = fresh_cache
                .get_existing_at(t_locked + cooldown, cooldown, |a| {
                    run_on_temp(a, Duration::from_secs(5))
                })
                .expect("解锁后应自动恢复原主密钥");
            assert_eq!(recovered_key, key1, "恢复的主密钥必须与原 KEY1 完全一致");
            assert_eq!(
                call_count.load(Ordering::SeqCst),
                2,
                "恢复过程总共只应拉起 2 次 /usr/bin/security（锁定 1 次 + 解锁后 1 次）"
            );
            for (expected_plain, blob) in &encrypted_accounts {
                let decrypted = open(&recovered_key, blob).expect("18 个账号密文必须全部正常解开");
                assert_eq!(decrypted, expected_plain.as_bytes());
            }
        }
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod imp {
    //! 其他平台（Linux 等）尚未适配：明确报错，不静默降级成明文。

    pub const BACKEND: &str = "unsupported";

    pub fn protect(_plain: &[u8]) -> anyhow::Result<Vec<u8>> {
        Err(anyhow::anyhow!(
            "当前平台没有凭据加密后端（仅支持 Windows / macOS）"
        ))
    }

    pub fn unprotect(_blob: &[u8]) -> anyhow::Result<Vec<u8>> {
        Err(anyhow::anyhow!(
            "当前平台没有凭据加密后端（仅支持 Windows / macOS）"
        ))
    }
}

/// 用当前平台的凭据加密后端加密任意字节。
pub fn protect(plain: &[u8]) -> Result<Vec<u8>> {
    imp::protect(plain)
}

/// 用当前平台的凭据加密后端解密。
pub fn unprotect(blob: &[u8]) -> Result<Vec<u8>> {
    imp::unprotect(blob)
}

/// 当前使用的加密后端名（自检 / 设置页展示用）。
pub fn backend() -> &'static str {
    imp::BACKEND
}
