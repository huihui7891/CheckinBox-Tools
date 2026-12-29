import { useEffect, useMemo, useState, type PointerEvent } from "react";
import { api } from "../lib/api";
import qrWechat from "../assets/qr-wechat.png";
import qrAlipay from "../assets/qr-alipay.png";
import {
  BUNDLED_CREDITS,
  GITHUB_PULLS_URL,
  loadCachedCredits,
  parseCreditsPayload,
  rankPrContributors,
  saveCachedCredits,
  type CreditsPayload,
  type PatronEntry,
  type PrContributor,
} from "../lib/creditsData";

interface Props {
  /** 统一走系统浏览器打开外链 */
  onOpenWebsite?: (url: string) => void;
  /** 嵌入在「设置」Tab 内时设为 true，去掉独立 panel 外边距 */
  embedded?: boolean;
  /** 可覆盖数据源（单测用；不传时自动读取缓存/内置保底并静默同步远端 `site/credits.json`） */
  patrons?: PatronEntry[];
  contributors?: PrContributor[];
}

const PR_COLLAPSE_LIMIT = 5;
const MARQUEE_THRESHOLD = 6;

function EggWatermark() {
  return (
    <svg
      className="credits-plaque-watermark"
      viewBox="0 0 64 64"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      aria-hidden="true"
    >
      <path d="M32 8C20 8 12 23 12 37c0 11 8.5 19 20 19s20-8 20-19C52 23 44 8 32 8Z" />
      <path d="M22 36c3-4 7-6 10-6s7 2 10 6" opacity="0.6" />
    </svg>
  );
}

function handlePlaqueMove(e: PointerEvent<HTMLElement>) {
  const el = e.currentTarget;
  const rect = el.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return;
  const x = (e.clientX - rect.left) / rect.width;
  const y = (e.clientY - rect.top) / rect.height;
  el.style.setProperty("--mx", `${(x * 100).toFixed(1)}%`);
  el.style.setProperty("--my", `${(y * 100).toFixed(1)}%`);
  el.style.setProperty("--ry", `${((x - 0.5) * 5.2).toFixed(2)}deg`);
  el.style.setProperty("--rx", `${((0.5 - y) * 4.4).toFixed(2)}deg`);
}

function handlePlaqueLeave(e: PointerEvent<HTMLElement>) {
  const el = e.currentTarget;
  el.style.setProperty("--rx", "0deg");
  el.style.setProperty("--ry", "0deg");
}

function PatronPlaque({ patron }: { patron: PatronEntry }) {
  const initial = Array.from(patron.name)[0] || "✦";
  return (
    <article
      className="credits-plaque"
      onPointerMove={handlePlaqueMove}
      onPointerLeave={handlePlaqueLeave}
    >
      <span className="credits-plaque-edge" aria-hidden="true" />
      <EggWatermark />
      <div className="credits-plaque-top">
        <div className="credits-plaque-main">
          <span className="credits-plaque-monogram" aria-hidden="true">
            {initial}
          </span>
          <div className="credits-plaque-info">
            <span className="credits-plaque-name">{patron.name}</span>
            <span className="credits-plaque-date num">{patron.date}</span>
          </div>
        </div>
        <span className="credits-serial num">NO.{patron.serial}</span>
      </div>
      {patron.quote ? (
        <p className="credits-plaque-quote" title={patron.quote}>
          「{patron.quote}」
        </p>
      ) : (
        <p className="credits-plaque-quote is-quiet">静静为开源点亮一盏灯。</p>
      )}
    </article>
  );
}

const GHOST_SLOTS = [
  {
    serial: "001",
    title: "NO.001 · 虚位以待",
    quote: "第一块纪念铭牌已铸好，等待第一位为爱发电的同行者点亮。",
    fadeClass: "",
  },
  {
    serial: "002",
    title: "NO.002 · 待铭刻",
    quote: "记录每一份来自开源同行的心意。",
    fadeClass: "is-fade-2",
  },
  {
    serial: "003",
    title: "NO.003 · 待铭刻",
    quote: "付款备注昵称与一句短寄语即可上墙。",
    fadeClass: "is-fade-3",
  },
];

/**
 * 「支持与致谢」面板。
 *
 * 同时用于：
 * - 顶栏咖啡图标切入的独立整页（`embedded = false`）
 * - 设置页第 3 个 Tab「支持与致谢」（`embedded = true`）
 */
export default function CreditsPanel({
  onOpenWebsite,
  embedded = false,
  patrons: patronsProp,
  contributors: contributorsProp,
}: Props) {
  const openExternal = (url: string) => {
    if (onOpenWebsite) onOpenWebsite(url);
    else void api.openExternal(url);
  };

  const [liveCredits, setLiveCredits] = useState<CreditsPayload>(
    () => loadCachedCredits() ?? BUNDLED_CREDITS
  );
  const [prExpanded, setPrExpanded] = useState(false);
  const [marqueePaused, setMarqueePaused] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [lightbox, setLightbox] = useState<"wechat" | "alipay" | null>(null);

  // 未显式传入覆盖数据时，静默从后端多源拉取最新 `site/credits.json`（失败时保留缓存/内置保底）
  const shouldFetchRemote = patronsProp === undefined && contributorsProp === undefined;
  useEffect(() => {
    if (!shouldFetchRemote || typeof api.fetchCredits !== "function") return;
    let active = true;
    void api
      .fetchCredits()
      .then((raw) => {
        if (!active) return;
        const parsed = parseCreditsPayload(raw);
        if (!parsed) return;
        setLiveCredits(parsed);
        saveCachedCredits(parsed);
      })
      .catch(() => {
        /* 离线或远端不可达时静默沿用缓存与内置名单 */
      });
    return () => {
      active = false;
    };
  }, [shouldFetchRemote]);

  useEffect(() => {
    if (!lightbox) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setLightbox(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [lightbox]);

  const rankedPrs = useMemo(
    () => rankPrContributors(contributorsProp ?? liveCredits.contributors),
    [contributorsProp, liveCredits.contributors]
  );
  const visiblePrs = prExpanded ? rankedPrs : rankedPrs.slice(0, PR_COLLAPSE_LIMIT);
  const hiddenPrCount = rankedPrs.length - visiblePrs.length;

  const activePatrons = patronsProp ?? liveCredits.patrons;
  const canMarquee = activePatrons.length > MARQUEE_THRESHOLD;
  const normalizedQuery = searchQuery.trim().toLowerCase().replace(/^#/, "");
  const showMarquee = canMarquee && !normalizedQuery;

  const filteredPatrons = useMemo(() => {
    if (!normalizedQuery) return activePatrons;
    return activePatrons.filter(
      (p) =>
        p.name.toLowerCase().includes(normalizedQuery) ||
        p.serial.includes(normalizedQuery) ||
        (p.quote ?? "").toLowerCase().includes(normalizedQuery)
    );
  }, [activePatrons, normalizedQuery]);

  const { row1, row2 } = useMemo(() => {
    const first: PatronEntry[] = [];
    const second: PatronEntry[] = [];
    activePatrons.forEach((item, idx) => {
      if (idx % 2 === 0) first.push(item);
      else second.push(item);
    });
    return { row1: first, row2: second };
  }, [activePatrons]);

  const content = (
    <div className={`credits-wrap ${embedded ? "is-embedded" : ""}`}>
      <div className="credits-intro">
        <p className="credits-intro-text">
          <strong>CheckinBox 永久免费开源、无付费墙。</strong>
          如果这个工具帮到了你，欢迎点个 Star 或分享给身边的朋友，也可以自愿请作者喝杯咖啡，感谢每一位同行者。
        </p>
      </div>

      {/* 上半区双列：自愿赞赏 + 代码共创 PR */}
      <div className="credits-top-grid">
        <section className="credits-card" aria-label="自愿赞赏">
          <div className="credits-sec-head">
            <div className="credits-sec-left">
              <h2 className="credits-sec-title">自愿请作者喝杯咖啡</h2>
              <span className="credits-sec-sub">点击二维码可放大</span>
            </div>
          </div>

          <div className="credits-qr-pair">
            <button
              type="button"
              className="credits-qr-card is-wechat"
              onClick={() => setLightbox("wechat")}
              aria-label="放大查看微信赞赏码"
            >
              <span className="credits-qr-channel">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                  <path d="M9.5 4C5.36 4 2 6.69 2 10c0 1.89 1.08 3.57 2.78 4.67L4 17.5l3.1-1.55c.77.22 1.57.34 2.4.34.33 0 .66-.02.98-.06A5.6 5.6 0 0 1 10 14c0-3.31 3.13-6 7-6 .35 0 .7.03 1.04.07C17.28 5.66 13.73 4 9.5 4zm7.5 5.5c-3.31 0-6 2.13-6 4.75s2.69 4.75 6 4.75c.69 0 1.35-.1 1.97-.28L21.5 20l-.65-2.32C22.17 16.82 23 15.6 23 14.25c0-2.62-2.69-4.75-6-4.75z" />
                </svg>
                微信赞赏
              </span>
              <div className="credits-qr-frame">
                <img src={qrWechat} alt="微信赞赏码" draggable={false} />
              </div>
              <span className="credits-qr-caption">点击放大扫码</span>
            </button>

            <button
              type="button"
              className="credits-qr-card is-alipay"
              onClick={() => setLightbox("alipay")}
              aria-label="放大查看支付宝收款码"
            >
              <span className="credits-qr-channel">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                  <rect x="3" y="3" width="18" height="18" rx="4.5" />
                  <path
                    d="M8.2 9.2h7.6M12 7.2v2m-4.2 2.4h8.4c-.5 2.2-2.2 4.1-4.8 5.1-1.7.6-3.4.3-3.9-.8-.4-1 .5-2.1 2.2-2.3 1.9-.2 4.3.7 7.1 2.4"
                    stroke="#fff"
                    strokeWidth="1.5"
                    fill="none"
                    strokeLinecap="round"
                  />
                </svg>
                支付宝
              </span>
              <div className="credits-qr-frame">
                <img src={qrAlipay} alt="支付宝收款码" draggable={false} />
              </div>
              <span className="credits-qr-caption">点击放大扫码</span>
            </button>
          </div>

          <p className="credits-support-note">
            <strong>纯属自愿：</strong>
            不解锁隐藏功能、不构成商业服务。付款备注昵称（可附一句短留言），未备注默认只显示昵称。
          </p>
        </section>

        <section className="credits-card credits-ack-card" aria-label="代码共创致谢">
          <div className="credits-sec-head">
            <div className="credits-sec-left">
              <h2 className="credits-sec-title">代码共创</h2>
              <span className="credits-sec-count num">{rankedPrs.length} 位贡献者</span>
            </div>
            <span className="credits-sec-sub">按贡献度排序</span>
          </div>

          <div className="credits-pr-wall">
            {visiblePrs.map((item, idx) => {
              const badge =
                item.prs.length > 1 ? `${item.prs.length} PR` : `PR ${item.prs[0]}`;
              return (
                <a
                  key={item.handle}
                  className="credits-pr-chip"
                  href={item.url}
                  target="_blank"
                  rel="noreferrer"
                  title={item.prs.join(" · ")}
                  onClick={(e) => {
                    e.preventDefault();
                    openExternal(item.url);
                  }}
                >
                  {rankedPrs.length > 2 && (
                    <span className="credits-pr-rank num">#{idx + 1}</span>
                  )}
                  <span className="credits-pr-tag num">{badge}</span>
                  <strong>{item.handle}</strong>
                  <span className="credits-pr-topic">{item.topic}</span>
                </a>
              );
            })}
            {rankedPrs.length > PR_COLLAPSE_LIMIT && (
              <button
                type="button"
                className="credits-more-chip"
                onClick={() => setPrExpanded((v) => !v)}
              >
                {prExpanded ? "收起 ▴" : `+${hiddenPrCount} 更多 ▾`}
              </button>
            )}
          </div>

          <p className="credits-pr-foot">
            欢迎提交{" "}
            <a
              href={GITHUB_PULLS_URL}
              target="_blank"
              rel="noreferrer"
              onClick={(e) => {
                e.preventDefault();
                openExternal(GITHUB_PULLS_URL);
              }}
            >
              Pull Request ↗
            </a>{" "}
            一起打磨 CheckinBox，合入后按贡献度收录在此。
          </p>
        </section>
      </div>

      {/* 下半区视觉主角：为爱发电 · 致谢铭牌（两行对向横向无缝滚动） */}
      <section className="credits-patron-stage" aria-label="为爱发电致谢铭牌墙">
        <div className="credits-sec-head">
          <div className="credits-sec-left">
            <h2 className="credits-sec-title">为爱发电 · 致谢铭牌</h2>
            <span className="credits-sec-count num">{activePatrons.length} 位同行者</span>
            <span className="credits-sec-sub">
              {showMarquee
                ? "按支持先后统一编号 · 悬停任意铭牌暂停滚动"
                : normalizedQuery
                  ? `搜索「${searchQuery}」的结果`
                  : "按支持先后统一编号"}
            </span>
          </div>

          <div className="credits-patron-tools">
            {showMarquee && (
              <button
                type="button"
                className="credits-tool-btn"
                aria-pressed={marqueePaused}
                onClick={() => setMarqueePaused((v) => !v)}
              >
                {marqueePaused ? "继续滚动" : "暂停滚动"}
              </button>
            )}
            {canMarquee && (
              <input
                type="search"
                className="credits-search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="搜昵称或编号（如 #001）"
                aria-label="搜索支持者昵称或编号"
              />
            )}
          </div>
        </div>

        {activePatrons.length === 0 ? (
          <div className="credits-empty">
            <div className="credits-ghost-grid">
              {GHOST_SLOTS.map((slot) => (
                <article
                  key={slot.serial}
                  className={`credits-plaque is-ghost ${slot.fadeClass}`.trim()}
                  onPointerMove={handlePlaqueMove}
                  onPointerLeave={handlePlaqueLeave}
                >
                  <span className="credits-plaque-edge" aria-hidden="true" />
                  <EggWatermark />
                  <div className="credits-plaque-top">
                    <div className="credits-plaque-main">
                      <span className="credits-plaque-monogram" aria-hidden="true">
                        ✦
                      </span>
                      <div className="credits-plaque-info">
                        <span className="credits-plaque-name">{slot.title}</span>
                        <span className="credits-plaque-date num">WAITING</span>
                      </div>
                    </div>
                    <span className="credits-serial num">NO.{slot.serial}</span>
                  </div>
                  <p className="credits-plaque-quote is-quiet">{slot.quote}</p>
                </article>
              ))}
            </div>
            <p className="credits-empty-hint">
              所有功能永久免费开放 · 如自愿请喝咖啡并备注昵称，将为你点亮并永久保留专属编号铭牌
            </p>
          </div>
        ) : showMarquee ? (
          <div className={`credits-marquee ${marqueePaused ? "is-paused" : ""}`}>
            <div className="credits-marquee-row">
              <div
                className="credits-marquee-track"
                style={{
                  ["--dur" as string]: `${Math.max(24, row1.length * 4.4).toFixed(1)}s`,
                }}
              >
                {[...row1, ...row1].map((p, idx) => (
                  <PatronPlaque key={`r1-${p.serial}-${idx}`} patron={p} />
                ))}
              </div>
            </div>
            {row2.length > 0 && (
              <div className="credits-marquee-row is-reverse">
                <div
                  className="credits-marquee-track"
                  style={{
                    ["--dur" as string]: `${Math.max(26, row2.length * 4.8).toFixed(1)}s`,
                  }}
                >
                  {[...row2, ...row2].map((p, idx) => (
                    <PatronPlaque key={`r2-${p.serial}-${idx}`} patron={p} />
                  ))}
                </div>
              </div>
            )}
          </div>
        ) : filteredPatrons.length === 0 ? (
          <p className="credits-no-match">没有匹配「{searchQuery}」的铭牌</p>
        ) : (
          <div className="credits-plaque-grid">
            {filteredPatrons.map((p) => (
              <PatronPlaque key={p.serial} patron={p} />
            ))}
          </div>
        )}
      </section>

      {lightbox && (
        <div
          className="credits-lightbox"
          role="dialog"
          aria-modal="true"
          aria-label="收款码放大预览"
          onClick={() => setLightbox(null)}
        >
          <div className="credits-lightbox-box" onClick={(e) => e.stopPropagation()}>
            <strong className="credits-lightbox-title">
              {lightbox === "wechat" ? "微信赞赏" : "支付宝赞赏"}
            </strong>
            <div className="credits-lightbox-qr">
              <img
                src={lightbox === "wechat" ? qrWechat : qrAlipay}
                alt={lightbox === "wechat" ? "微信赞赏码" : "支付宝收款码"}
                draggable={false}
              />
            </div>
            <p className="credits-lightbox-sub">
              {lightbox === "wechat"
                ? "使用微信扫一扫 · 付款备注昵称即可点亮致谢铭牌"
                : "使用支付宝扫一扫 · 付款备注昵称即可点亮致谢铭牌"}
            </p>
            <button
              type="button"
              className="btn primary small"
              onClick={() => setLightbox(null)}
            >
              关闭
            </button>
          </div>
        </div>
      )}
    </div>
  );

  if (embedded) return content;

  return <section className="panel credits-panel">{content}</section>;
}
