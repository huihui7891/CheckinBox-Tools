/**
 * 「支持与致谢」数据源。
 *
 * - 唯一静态真源：`site/credits.json`（构建时内置为离线保底，运行时经 Rust 后端多源拉取热更新）。
 * - 代码共创：按贡献度排行（已合入 PR 数量优先，其次贡献分）。
 * - 为爱发电：严格按支持先后顺序编号（NO.001 起）。
 */
import bundledRaw from "../../site/credits.json";

export interface PrContributor {
  /** GitHub 用户名（带 @） */
  handle: string;
  /** 已合入 PR 编号列表，如 ["#14"] */
  prs: string[];
  /** 贡献权重（PR 数量相同时按贡献度排序） */
  score: number;
  /** 代表性贡献简述 */
  topic: string;
  /** 点击跳转链接（PR 或主页） */
  url: string;
}

export interface PatronEntry {
  /** 顺序编号，如 "001" */
  serial: string;
  /** 支持者昵称 */
  name: string;
  /** 支持月份，如 "2026.12" */
  date: string;
  /** 可选短留言 */
  quote?: string;
}

export interface CreditsPayload {
  contributors: PrContributor[];
  patrons: PatronEntry[];
}

export const GITHUB_PULLS_URL =
  "https://github.com/skyblueeelabs/CheckinBox-Tools/pulls";

export const CREDITS_CACHE_KEY = "checkinbox-credits-cache-v1";

function safeHttpUrl(value: unknown): string {
  if (typeof value !== "string") return GITHUB_PULLS_URL;
  const trimmed = value.trim();
  return /^https?:\/\//i.test(trimmed) ? trimmed : GITHUB_PULLS_URL;
}

/** 校验并清洗远端 / 缓存的致谢名单 JSON */
export function parseCreditsPayload(raw: unknown): CreditsPayload | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  if (!Array.isArray(obj.contributors) || !Array.isArray(obj.patrons)) return null;

  const contributors: PrContributor[] = [];
  for (const item of obj.contributors) {
    if (!item || typeof item !== "object") continue;
    const row = item as Record<string, unknown>;
    const handle = typeof row.handle === "string" ? row.handle.trim() : "";
    const prs = Array.isArray(row.prs)
      ? row.prs.filter((p): p is string => typeof p === "string" && p.trim().length > 0).map((p) => p.trim())
      : [];
    if (!handle || prs.length === 0) continue;
    const score = typeof row.score === "number" && Number.isFinite(row.score) ? row.score : 0;
    const topic = typeof row.topic === "string" ? row.topic.trim() : "";
    contributors.push({
      handle,
      prs,
      score,
      topic,
      url: safeHttpUrl(row.url),
    });
  }

  const patrons: PatronEntry[] = [];
  for (const item of obj.patrons) {
    if (!item || typeof item !== "object") continue;
    const row = item as Record<string, unknown>;
    const serial = typeof row.serial === "string" ? row.serial.trim() : "";
    const name = typeof row.name === "string" ? row.name.trim() : "";
    if (!serial || !name) continue;
    const date = typeof row.date === "string" ? row.date.trim() : "";
    const quote = typeof row.quote === "string" && row.quote.trim() ? row.quote.trim() : undefined;
    patrons.push({ serial, name, date, quote });
  }

  return { contributors, patrons };
}

/** 随安装包内置的离线保底名单（直接编译自 `site/credits.json`） */
export const BUNDLED_CREDITS: CreditsPayload = parseCreditsPayload(bundledRaw) ?? {
  contributors: [],
  patrons: [],
};

export const PR_CONTRIBUTORS: PrContributor[] = BUNDLED_CREDITS.contributors;
export const PATRONS: PatronEntry[] = BUNDLED_CREDITS.patrons;

/** 按贡献度排序：已合入 PR 数优先，其次贡献分 */
export function rankPrContributors(list: PrContributor[] = PR_CONTRIBUTORS): PrContributor[] {
  return [...list].sort((a, b) => b.prs.length - a.prs.length || b.score - a.score);
}

export function loadCachedCredits(): CreditsPayload | null {
  try {
    const raw = window.localStorage.getItem(CREDITS_CACHE_KEY);
    if (!raw) return null;
    return parseCreditsPayload(JSON.parse(raw));
  } catch {
    return null;
  }
}

export function saveCachedCredits(payload: CreditsPayload): void {
  try {
    window.localStorage.setItem(CREDITS_CACHE_KEY, JSON.stringify(payload));
  } catch {
    /* 隐私模式或配额满时静默忽略 */
  }
}
