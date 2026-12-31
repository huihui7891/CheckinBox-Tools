import { useEffect, useId, useRef, useState } from "react";
import { api } from "../lib/api";
import checkinboxIcon from "../assets/checkinbox.png";
import magpieIcon from "../assets/magpie.png";
import cockpitIcon from "../assets/cockpit.png";
import type {
  ExportOutcome,
  ImportOutcome,
  ImportPreview,
  MagpieExportCandidate,
  MagpieExportProvider,
} from "../lib/types";

type Mode = "export" | "import";
export type ExportFormat = "native" | "cockpit" | "magpie";

interface Props {
  mode: Mode;
  /** 导出弹窗的初始目标格式（由外层入口直接指定，仍可在弹窗顶部快速切换） */
  initialExportFormat?: ExportFormat;
  onClose: () => void;
  /** 导入成功后通知外层刷新账号列表 */
  onImported?: () => void;
}

const PLATFORM_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "", label: "自动识别（CheckinBox / cockpit 迁移包）" },
  { value: "workbuddy", label: "单平台导出 → WorkBuddy" },
  { value: "minimax", label: "单平台导出 → MiniMax Code" },
  { value: "qoder", label: "单平台导出 → Qoder CN" },
  { value: "zcode", label: "单平台导出 → ZCode" },
  { value: "trae", label: "单平台导出 → Trae CN" },
];

const EXPORT_FORMAT_TABS: Array<{
  value: ExportFormat;
  label: string;
  icon: string;
  lightBg?: boolean;
  badge?: string;
}> = [
  { value: "native", label: "CheckinBox 备份", icon: checkinboxIcon },
  { value: "cockpit", label: "Cockpit Tools", icon: cockpitIcon, lightBg: true },
  { value: "magpie", label: "Magpie", icon: magpieIcon, lightBg: true, badge: "实验" },
];

const MAGPIE_PROVIDER_TABS: Array<{
  value: MagpieExportProvider;
  label: string;
  badge?: string;
}> = [
  { value: "workbuddy", label: "WorkBuddy" },
  { value: "loomy", label: "讯飞 Loomy" },
  { value: "trae", label: "Trae CN", badge: "实验" },
];

function dialogTitle(mode: Mode, format: ExportFormat): string {
  if (mode === "import") return "导入账号";
  if (format === "magpie") return "导出给 Magpie";
  if (format === "cockpit") return "导出给 Cockpit Tools";
  return "导出 CheckinBox 备份包";
}

/**
 * 账号迁移对话框：导出 / 导入。
 *
 * 安全约定（对应 docs/account-transfer.md）：
 * - 原生导出默认**必须**设口令（PBKDF2 + AES-256-GCM）；明文 / 第三方兼容导出须显式确认风险；
 * - Magpie 导出按单平台勾选账号生成对方 `auth.import` 可读的 JSON，不监听端口、不转发流量；
 * - 导入先预览（谁会进来、谁需要重新授权、谁已存在），确认后才写库。
 */
export default function TransferDialog({
  mode,
  initialExportFormat = "native",
  onClose,
  onImported,
}: Props) {
  const ref = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // 导出状态
  const [exportFormat, setExportFormat] = useState<ExportFormat>(initialExportFormat);
  const [passphrase, setPassphrase] = useState("");
  const [plaintext, setPlaintext] = useState(false);
  const [plaintextConfirmed, setPlaintextConfirmed] = useState(false);
  const [cockpitConfirmed, setCockpitConfirmed] = useState(false);
  const [exportResult, setExportResult] = useState<ExportOutcome | null>(null);

  // Magpie 导出状态
  const [magpieProvider, setMagpieProvider] = useState<MagpieExportProvider>("workbuddy");
  const [magpieCandidates, setMagpieCandidates] = useState<MagpieExportCandidate[]>([]);
  const [magpieLoading, setMagpieLoading] = useState(false);
  const [magpieSelectedIds, setMagpieSelectedIds] = useState<string[]>([]);
  const [magpieIncludeRefresh, setMagpieIncludeRefresh] = useState(false);
  const [magpieConfirmed, setMagpieConfirmed] = useState(false);

  // 导入状态
  const [path, setPath] = useState<string | null>(null);
  const [platform, setPlatform] = useState("");
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [overwrite, setOverwrite] = useState(false);
  const [importResult, setImportResult] = useState<ImportOutcome | null>(null);

  useEffect(() => {
    const element = ref.current;
    if (!element) return;
    element.showModal();
    const onCancel = (event: Event) => {
      event.preventDefault();
      onClose();
    };
    element.addEventListener("cancel", onCancel);
    return () => element.removeEventListener("cancel", onCancel);
  }, [onClose]);

  useEffect(() => {
    setExportFormat(initialExportFormat);
  }, [initialExportFormat]);

  // 切到 Magpie 模式或更换目标平台时，拉取该平台的导出候选账号（不含任何明文令牌）
  useEffect(() => {
    if (mode !== "export" || exportFormat !== "magpie") return;
    let cancelled = false;
    setMagpieLoading(true);
    setError(null);
    setMagpieSelectedIds([]);
    setExportResult(null);
    void api
      .listMagpieExportCandidates(magpieProvider)
      .then((list) => {
        if (!cancelled) setMagpieCandidates(list);
      })
      .catch((cause) => {
        if (!cancelled) {
          setMagpieCandidates([]);
          setError(String(cause));
        }
      })
      .finally(() => {
        if (!cancelled) setMagpieLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [mode, exportFormat, magpieProvider]);

  const switchExportFormat = (next: ExportFormat) => {
    if (next === exportFormat) return;
    setExportFormat(next);
    setError(null);
    setExportResult(null);
    if (next !== "native") {
      setPlaintext(false);
      setPlaintextConfirmed(false);
    }
    if (next !== "cockpit") {
      setCockpitConfirmed(false);
    }
    if (next !== "magpie") {
      setMagpieConfirmed(false);
    }
  };

  const toggleMagpieAccount = (id: string) => {
    setMagpieSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const exportableMagpieIds = magpieCandidates
    .filter((item) => item.exportable)
    .map((item) => item.id);

  const runExport = async () => {
    setError(null);
    if (exportFormat === "magpie") {
      let target: string | null = null;
      try {
        target = await api.pickMagpieExportSavePath(magpieProvider);
      } catch (cause) {
        setError(String(cause));
        return;
      }
      if (!target) return;
      setBusy(true);
      try {
        const includeRefresh =
          magpieProvider === "workbuddy" ? magpieIncludeRefresh : magpieProvider === "trae";
        const result = await api.exportAccountsForMagpie(
          magpieProvider,
          magpieSelectedIds,
          includeRefresh,
          target,
        );
        setExportResult(result);
      } catch (cause) {
        setError(String(cause));
      } finally {
        setBusy(false);
      }
      return;
    }

    const cockpit = exportFormat === "cockpit";
    let target: string | null = null;
    const effectivePlaintext = cockpit ? false : plaintext;
    const effectivePassphrase =
      cockpit || effectivePlaintext ? null : passphrase.trim() ? passphrase.trim() : null;
    try {
      target = await api.pickTransferSavePath(effectivePlaintext, cockpit);
    } catch (cause) {
      setError(String(cause));
      return;
    }
    if (!target) return;
    setBusy(true);
    try {
      const result = await api.exportAccounts(
        target,
        effectivePassphrase,
        effectivePlaintext,
        cockpit,
      );
      setExportResult(result);
    } catch (cause) {
      setError(String(cause));
    } finally {
      setBusy(false);
    }
  };

  const chooseFile = async () => {
    setError(null);
    try {
      const picked = await api.pickTransferFile();
      if (!picked) return;
      setPath(picked);
      setPreview(null);
      setImportResult(null);
      await loadPreview(picked, passphrase, platform);
    } catch (cause) {
      setError(String(cause));
    }
  };

  const loadPreview = async (file: string, pass: string, selectedPlatform = platform) => {
    setBusy(true);
    setError(null);
    try {
      const result = await api.previewAccountsImport(
        file,
        pass.trim() || null,
        selectedPlatform || null,
      );
      setPreview(result);
    } catch (cause) {
      setError(String(cause));
      setPreview(null);
    } finally {
      setBusy(false);
    }
  };

  const runImport = async () => {
    if (!path) return;
    setBusy(true);
    setError(null);
    try {
      const result = await api.importAccounts(
        path,
        passphrase.trim() || null,
        overwrite,
        platform || null,
      );
      setImportResult(result);
      onImported?.();
    } catch (cause) {
      setError(String(cause));
    } finally {
      setBusy(false);
    }
  };

  const importable = preview?.entries.filter((entry) => !entry.requiresReauth) ?? [];
  const reauthCount = preview?.entries.filter((entry) => entry.requiresReauth).length ?? 0;

  const exportDisabled =
    busy ||
    (exportFormat === "cockpit"
      ? !cockpitConfirmed
      : exportFormat === "magpie"
        ? magpieLoading || magpieSelectedIds.length === 0 || !magpieConfirmed
        : plaintext
          ? !plaintextConfirmed
          : passphrase.trim().length < 6);

  const isThirdPartyExport = exportFormat === "cockpit" || exportFormat === "magpie";

  const exportButtonLabel = busy
    ? "导出中…"
    : exportFormat === "magpie" && magpieSelectedIds.length > 0
      ? `确认风险并导出 ${magpieSelectedIds.length} 个账号…`
      : isThirdPartyExport
        ? "确认风险并导出…"
        : "导出到文件";

  return (
    <dialog ref={ref} className="transfer-dialog" aria-labelledby={titleId}>
      <header className="transfer-head">
        <div className="transfer-head-title">
          <h3 id={titleId}>{dialogTitle(mode, exportFormat)}</h3>
          {mode === "export" && (
            <div className="transfer-tabs" role="tablist" aria-label="导出方式">
              {EXPORT_FORMAT_TABS.map((tab) => (
                <button
                  key={tab.value}
                  type="button"
                  role="tab"
                  aria-selected={exportFormat === tab.value}
                  className={`transfer-tab ${exportFormat === tab.value ? "active" : ""}`}
                  onClick={() => switchExportFormat(tab.value)}
                >
                  <img
                    className={`transfer-format-icon tab ${tab.lightBg ? "is-light-bg" : ""}`}
                    src={tab.icon}
                    alt=""
                    aria-hidden="true"
                  />
                  <span>{tab.label}</span>
                  {tab.badge && <span className="transfer-tab-badge">{tab.badge}</span>}
                </button>
              ))}
            </div>
          )}
        </div>
        <button className="credits-close" onClick={onClose} aria-label="关闭">
          ✕
        </button>
      </header>

      {mode === "export" ? (
        <>
          <div className="transfer-body">

          {exportFormat === "native" && (
            <>
              <p className="set-hint">
                默认用口令加密（PBKDF2 21 万轮 + AES-256-GCM），换电脑导入时输入同一口令即可。
                Trae CN 令牌按设备绑定，仅保留身份，导入后需重新授权。
              </p>
              <label className="transfer-field">
                <span>导出密码</span>
                <input
                  type="password"
                  value={passphrase}
                  onChange={(event) => setPassphrase(event.target.value)}
                  placeholder="至少 6 位，换电脑导入时要输入同一个"
                  disabled={plaintext}
                />
              </label>
              <label className="transfer-check">
                <input
                  type="checkbox"
                  checked={plaintext}
                  onChange={(event) => {
                    setPlaintext(event.target.checked);
                    if (!event.target.checked) setPlaintextConfirmed(false);
                  }}
                />
                <span className="warn">不加密导出（明文令牌，任何拿到文件的人都能登录你的账号）</span>
              </label>
              {plaintext && (
                <label className="transfer-check">
                  <input
                    type="checkbox"
                    checked={plaintextConfirmed}
                    onChange={(event) => setPlaintextConfirmed(event.target.checked)}
                  />
                  <span className="warn">我确认明文导出的风险，文件用完会立即删除</span>
                </label>
              )}
            </>
          )}

          {exportFormat === "cockpit" && (
            <>
              <p className="set-hint">
                支持 WorkBuddy / MiniMax Code / Qoder CN / ZCode；Trae CN 设备绑定，CodeArts / 豆包 / 妙手对方无对应平台，均不会写入。
              </p>
              <div className="transfer-disclaimer" role="alert">
                <div className="transfer-disclaimer-title">第三方平台导出风险与免责声明</div>
                <ul className="transfer-disclaimer-list">
                  <li>
                    <b>风控与封号自担</b>：导出给第三方工具后，若第三方存在反向代理、模型转发、多号轮换或高频调用等行为，可能触发平台限流、限制功能或<b>封号</b>。
                  </li>
                  <li>
                    <b>免责边界</b>：CheckinBox 仅负责本机数据导出，不参与第三方工具的任何运行与请求，<b>不对任何风控、限流、封号或账号损失承担责任</b>。
                  </li>
                  <li>
                    <b>导入与明文提醒</b>：该格式只认明文 JSON，请在 Cockpit Tools「设置 → 数据管理 → 数据导入」导入（不要在单平台页导入），文件用完请立即删除。
                  </li>
                </ul>
              </div>
              <label className="transfer-check transfer-check-strong">
                <input
                  type="checkbox"
                  checked={cockpitConfirmed}
                  onChange={(event) => setCockpitConfirmed(event.target.checked)}
                />
                <span className="warn">
                  我已明确知晓第三方平台（含反代转发等）可能带来的封号风控与明文风险，CheckinBox 对此不承担任何责任，确认风险导出
                </span>
              </label>
            </>
          )}

          {exportFormat === "magpie" && (
            <>
              <div className="transfer-section">
                <span className="transfer-section-label">选择平台</span>
                <div className="transfer-pill-tabs" role="tablist" aria-label="目标平台">
                  {MAGPIE_PROVIDER_TABS.map((tab) => (
                    <button
                      key={tab.value}
                      type="button"
                      role="tab"
                      aria-selected={magpieProvider === tab.value}
                      className={`transfer-pill-tab ${magpieProvider === tab.value ? "active" : ""}`}
                      onClick={() => {
                        if (tab.value === magpieProvider) return;
                        setMagpieProvider(tab.value);
                        setMagpieConfirmed(false);
                      }}
                    >
                      <span>{tab.label}</span>
                      {tab.badge && <span className="transfer-pill-badge">{tab.badge}</span>}
                    </button>
                  ))}
                </div>
              </div>

              {magpieProvider === "workbuddy" && (
                <div className="transfer-section">
                  <span className="transfer-section-label">凭据方式</span>
                  <div className="transfer-mode-cards" role="radiogroup" aria-label="WorkBuddy 凭据方式">
                    <button
                      type="button"
                      role="radio"
                      aria-checked={!magpieIncludeRefresh}
                      className={`transfer-mode-card ${!magpieIncludeRefresh ? "active" : ""}`}
                      onClick={() => setMagpieIncludeRefresh(false)}
                    >
                      <span className="transfer-mode-title">
                        仅导当前 Token
                        <span className="transfer-mode-tag">推荐</span>
                      </span>
                      <span className="transfer-mode-desc">
                        约 28 天有效 · 不带续期令牌 · 不踢 CheckinBox
                      </span>
                    </button>
                    <button
                      type="button"
                      role="radio"
                      aria-checked={magpieIncludeRefresh}
                      className={`transfer-mode-card ${magpieIncludeRefresh ? "active" : ""}`}
                      onClick={() => setMagpieIncludeRefresh(true)}
                    >
                      <span className="transfer-mode-title">完整移交</span>
                      <span className="transfer-mode-desc">
                        含 refresh_token · Magpie 接管续期 · 原号会失效
                      </span>
                    </button>
                  </div>
                </div>
              )}

              <div className="transfer-section">
                <div className="transfer-list-head">
                  <span className="transfer-section-label">
                    选择账号（已选 <b>{magpieSelectedIds.length}</b> / {exportableMagpieIds.length}）
                  </span>
                  <div className="transfer-list-ops">
                    <button
                      type="button"
                      className="btn small ghost"
                      disabled={magpieLoading || exportableMagpieIds.length === 0}
                      onClick={() => setMagpieSelectedIds(exportableMagpieIds)}
                    >
                      全选可导出
                    </button>
                    <button
                      type="button"
                      className="btn small ghost"
                      disabled={magpieSelectedIds.length === 0}
                      onClick={() => setMagpieSelectedIds([])}
                    >
                      清空
                    </button>
                  </div>
                </div>

                <div className="transfer-list">
                  {magpieLoading ? (
                    <p className="set-hint transfer-list-empty">正在读取账号列表…</p>
                  ) : magpieCandidates.length === 0 ? (
                    <p className="set-hint transfer-list-empty">当前平台还没有账号</p>
                  ) : (
                    magpieCandidates.map((item) => {
                      const checked = magpieSelectedIds.includes(item.id);
                      const noRefreshHint =
                        magpieProvider === "workbuddy" &&
                        magpieIncludeRefresh &&
                        item.exportable &&
                        !item.hasRefreshToken;
                      return (
                        <label
                          key={item.id}
                          className={`transfer-item transfer-account-pick ${!item.exportable ? "muted" : ""}`}
                          title={item.reason ?? undefined}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={!item.exportable}
                            onChange={() => toggleMagpieAccount(item.id)}
                          />
                          <span className="transfer-item-label">
                            {item.label}
                            {!item.exportable && item.reason && (
                              <span className="transfer-item-reason">{item.reason}</span>
                            )}
                          </span>
                          <span
                            className={`transfer-item-status ${!item.exportable || noRefreshHint ? "warn" : ""}`}
                          >
                            {!item.exportable
                              ? "不可导出"
                              : noRefreshHint
                                ? "无续期令牌"
                                : item.origin || "可导出"}
                          </span>
                        </label>
                      );
                    })
                  )}
                </div>
              </div>

              <div className="transfer-disclaimer" role="alert">
                <div className="transfer-disclaimer-title">
                  第三方平台导出风险与免责声明（实验性功能）
                </div>
                <ul className="transfer-disclaimer-list">
                  <li>
                    <b>实验性说明</b>：本导出按 Magpie 官方社区插件 <code>auth.import</code> 协议适配并做了本地格式验证，<b>开发者未用真实账号实测外部代理调用</b>；如遇导入异常或需适配更多平台，欢迎通过 GitHub Issue / PR 反馈。
                  </li>
                  <li>
                    <b>反代转发与封号风险</b>：Magpie 等第三方平台会将账号用于<b>反向代理、模型请求转发、跨协议调用及多账号轮换</b>，与官方客户端行为存在明显差异，可能违反各平台用户协议并引发限流、验证、限制功能或<b>永久封号</b>。
                  </li>
                  <li>
                    <b>免责声明</b>：CheckinBox 本身不监听端口、不转发模型流量，仅做本地账号导出；<b>导入第三方平台后产生的一切风控、限流、封号或积分损失均由使用者自行承担，CheckinBox 概不负责</b>。
                  </li>
                  <li>
                    <b>当前模式与导入路径</b>：
                    {magpieProvider === "workbuddy" && !magpieIncludeRefresh
                      ? "在 Magpie 的 WorkBuddy 卡片点「从文件导入账号…」选择此文件；仅含约 28 天有效的登录令牌（不带续期令牌、不踢 CheckinBox），到期重导即可。"
                      : magpieProvider === "workbuddy"
                        ? "在 Magpie 的 WorkBuddy 卡片点「从文件导入账号…」选择此文件；导入瞬间会轮换 refresh_token，CheckinBox 原账号会失效，建议随后移除或停用。"
                        : magpieProvider === "loomy"
                          ? "在 Magpie 的 Loomy 卡片点「从文件导入账号…」选择此文件；含 14 天明文会话令牌，到期重导即可。"
                          : "在 Magpie 的 Trae CN 卡片点「从文件导入账号…」选择此文件；含设备私钥与续期令牌，Magpie 续期后原账号会失效，且 Magpie 侧 Trae CN 仍属实验性。"}
                    文件为明文凭据，<b>请务必先用单个低价值小号自测</b>，用完立即删除。
                  </li>
                </ul>
              </div>

              <label className="transfer-check transfer-check-strong">
                <input
                  type="checkbox"
                  checked={magpieConfirmed}
                  onChange={(event) => setMagpieConfirmed(event.target.checked)}
                />
                <span className="warn">
                  我已明确知晓第三方平台存在反代转发等行为，可能引发封号或风控且 CheckinBox 概不负责，文件用完即删，确认风险导出
                </span>
              </label>
            </>
          )}

          {error && <p className="transfer-error">{error}</p>}
          {exportResult && (
            <div className="transfer-result">
              <p>
                已导出 <b>{exportResult.accounts}</b> 个账号
                {exportResult.encrypted ? "（口令加密）" : "（明文）"}：
              </p>
              <code>{exportResult.path}</code>
              {exportResult.warnings.map((warning) => (
                <p key={warning} className="transfer-warn">
                  {warning}
                </p>
              ))}
            </div>
          )}
          </div>
          <footer className="transfer-foot">
            <button className="btn" onClick={onClose}>
              关闭
            </button>
            <button
              className={`btn ${isThirdPartyExport ? "warn-primary" : "primary"}`}
              onClick={runExport}
              disabled={exportDisabled}
            >
              {exportButtonLabel}
            </button>
          </footer>
        </>
      ) : (
        <>
          <div className="transfer-body">
          <p className="set-hint">
            支持 CheckinBox 迁移包（口令加密 / 明文）以及 cockpit-tools 的数据备份包、账号迁移包与单平台导出 JSON —— 后者是明文，
            <strong>不需要密码</strong>
            。导入前会自动给账号池留一份快照；设备绑定的账号（Trae）只保留身份，需在新机器重新授权。
          </p>
          <label className="transfer-field">
            <span>文件</span>
            <div className="transfer-file">
              <input readOnly value={path ?? ""} placeholder="还没选择文件" />
              <button className="btn small" onClick={chooseFile} disabled={busy}>
                选择…
              </button>
            </div>
          </label>
          <label className="transfer-field">
            <span>密码</span>
            <input
              type="password"
              value={passphrase}
              onChange={(event) => setPassphrase(event.target.value)}
              placeholder="加密包需要导出时设置的密码"
            />
          </label>
          <label className="transfer-field">
            <span>平台</span>
            <select
              value={platform}
              onChange={(event) => {
                const next = event.target.value;
                setPlatform(next);
                if (path) {
                  void loadPreview(path, passphrase, next);
                }
              }}
            >
              {PLATFORM_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </label>
          <div className="transfer-actions">
            <button
              className="btn small"
              onClick={() => {
                if (path) void loadPreview(path, passphrase, platform);
              }}
              disabled={busy || !path}
            >
              解析预览
            </button>
            {preview && (
              <span className="set-hint">
                格式 <b>{preview.format}</b> · 共 {preview.entries.length} 条
                {reauthCount > 0 ? ` · ${reauthCount} 条需重新授权` : ""}
              </span>
            )}
          </div>
          {preview && preview.entries.length > 0 && (
            <div className="transfer-list">
              {preview.entries.map((entry, index) => (
                <div
                  key={`${entry.provider}:${entry.label}:${index}`}
                  className={`transfer-item ${entry.requiresReauth ? "muted" : ""}`}
                >
                  <span className="transfer-item-label">{entry.label}</span>
                  <span className="transfer-item-provider">{entry.providerName}</span>
                  <span
                    className={`transfer-item-status ${entry.requiresReauth || entry.expired || !entry.hasToken ? "warn" : ""}`}
                    title={
                      entry.requiresReauth
                        ? entry.note ?? "该账号需要在新机器重新授权"
                        : !entry.hasToken
                          ? "文件里没有可用令牌，导入后也无法使用"
                          : entry.expired
                            ? "令牌已过期，导入后会先走刷新"
                            : "令牌齐全"
                    }
                  >
                    {entry.requiresReauth
                      ? "需重新授权"
                      : !entry.hasToken
                        ? "无令牌"
                        : entry.expired
                          ? "已过期"
                          : entry.exists
                            ? overwrite
                              ? "将覆盖"
                              : "已存在（跳过）"
                            : "可导入"}
                  </span>
                </div>
              ))}
            </div>
          )}
          {preview && importable.length > 0 && (
            <label className="transfer-check">
              <input
                type="checkbox"
                checked={overwrite}
                onChange={(event) => setOverwrite(event.target.checked)}
              />
              <span>覆盖账号池里已存在的账号凭据（默认跳过，保留本机较新的令牌）</span>
            </label>
          )}
          {preview?.warnings.map((warning) => (
            <p key={warning} className="transfer-warn">
              {warning}
            </p>
          ))}
          {error && <p className="transfer-error">{error}</p>}
          {importResult && (
            <div className="transfer-result">
              <p>
                导入完成：新增 <b>{importResult.imported}</b> 个，跳过 {importResult.skipped} 个
                {importResult.requiresReauth.length > 0
                  ? `，${importResult.requiresReauth.length} 个需重新授权`
                  : ""}
                。
              </p>
              {importResult.requiresReauth.map((item) => (
                <p key={item} className="transfer-warn">
                  {item}
                </p>
              ))}
              {importResult.failed.map((item) => (
                <p key={item} className="transfer-error">
                  {item}
                </p>
              ))}
              {importResult.snapshot && (
                <p className="set-hint">导入前快照：{importResult.snapshot}</p>
              )}
            </div>
          )}
          </div>
          <footer className="transfer-foot">
            <button className="btn" onClick={onClose}>
              关闭
            </button>
            <button
              className="btn primary"
              onClick={runImport}
              disabled={busy || !preview || preview.entries.length === 0}
            >
              {busy ? "导入中…" : "开始导入"}
            </button>
          </footer>
        </>
      )}
    </dialog>
  );
}
