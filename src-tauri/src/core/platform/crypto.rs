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
mod macos_keychain {
    use anyhow::{anyhow, Result};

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

    #[cfg(all(target_os = "macos", not(test)))]
    fn run_security(args: &[&str]) -> Result<CommandOutput> {
        let out = std::process::Command::new("/usr/bin/security")
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| anyhow!("执行 /usr/bin/security 失败：{e}"))?;
        Ok(CommandOutput {
            exit_code: out.status.code(),
            stdout: out.stdout,
            stderr: out.stderr,
        })
    }

    /// 生产入口：读写统一走 `/usr/bin/security`，保持同一个登录钥匙串作用域。
    #[cfg(all(target_os = "macos", not(test)))]
    pub fn load_or_create_key() -> Result<[u8; KEY_LEN]> {
        load_or_create_key_with(run_security, || {
            let mut key = [0u8; KEY_LEN];
            getrandom::getrandom(&mut key).map_err(|e| anyhow!("取随机数失败：{e}"))?;
            Ok(key)
        })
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

    /// 进程内的主密钥缓存。
    ///
    /// Keychain 往返一次要几十毫秒，而账号池一次可能读几十条凭据；更重要的是
    /// **并发首次初始化**：多个线程同时发现条目不存在、各生成一把密钥、互相覆盖，
    /// 先写入的那份密文就会解不开（测试并行跑时真实踩到过）。所以这里锁一次、
    /// 只认第一次取到的那把。
    #[cfg(not(test))]
    static MASTER_KEY: std::sync::OnceLock<[u8; KEY_LEN]> = std::sync::OnceLock::new();
    #[cfg(not(test))]
    static KEY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(not(test))]
    fn master_key() -> Result<[u8; KEY_LEN]> {
        if let Some(key) = MASTER_KEY.get() {
            return Ok(*key);
        }
        let _guard = KEY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(key) = MASTER_KEY.get() {
            return Ok(*key);
        }
        let key = super::macos_keychain::load_or_create_key()?;
        let _ = MASTER_KEY.set(key);
        Ok(key)
    }

    /// 测试里**不碰 Keychain**：每次重建的测试二进制对系统来说都是「另一个应用」，
    /// 访问已有条目会弹钥匙串授权框，无人值守时直接把 `cargo test` 卡死（实测过）。
    ///
    /// 所以测试用进程内随机密钥：格式与加解密逻辑照样全覆盖，
    /// Keychain 本身由 `真机钥匙串往返一致`（`#[ignore]`，需要点击授权）单独验证。
    #[cfg(test)]
    fn master_key() -> Result<[u8; KEY_LEN]> {
        static TEST_KEY: std::sync::OnceLock<[u8; KEY_LEN]> = std::sync::OnceLock::new();
        static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        if let Some(key) = TEST_KEY.get() {
            return Ok(*key);
        }
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(key) = TEST_KEY.get() {
            return Ok(*key);
        }
        let mut key = [0u8; KEY_LEN];
        getrandom::getrandom(&mut key).map_err(|e| anyhow!("取随机数失败：{e}"))?;
        let _ = TEST_KEY.set(key);
        Ok(key)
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
        seal(&master_key()?, plain)
    }

    pub fn unprotect(blob: &[u8]) -> Result<Vec<u8>> {
        open(&master_key()?, blob)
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

        /// 真机验证用：需要已解锁的登录钥匙串，CI 上不跑。
        #[test]
        #[ignore = "依赖已解锁的登录钥匙串（CI 无交互）"]
        fn 真机钥匙串往返一致() {
            let plain = b"checkinbox-keychain-probe";
            let blob = protect(plain).unwrap();
            assert_eq!(unprotect(&blob).unwrap(), plain);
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
