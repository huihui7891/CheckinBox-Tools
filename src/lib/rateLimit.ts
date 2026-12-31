import type { ModelRateLimit } from "./types";

/** 筛选当前仍未过期的限流记录，剔除未知占位模型，并按恢复时刻从早到晚排序。 */
export function activeModelRateLimits(
  limits: readonly ModelRateLimit[] | undefined,
  nowMs: number
): ModelRateLimit[] {
  if (!limits?.length) return [];
  return limits
    .filter((item) => {
      const id = item.modelId?.trim().toLowerCase() ?? "";
      return id !== "" && id !== "unknown" && Number.isFinite(item.resetAtMs) && item.resetAtMs > nowMs;
    })
    .slice()
    .sort((a, b) => a.resetAtMs - b.resetAtMs || a.modelId.localeCompare(b.modelId));
}

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

/**
 * 把剩余冷却时长格式化为紧凑的实时倒计时文案。
 *
 * 例：`2时05分18秒` / `14分08秒` / `42秒`；到期返回 `即将恢复`。
 */
export function formatRateLimitCountdown(resetAtMs: number, nowMs: number): string {
  const diffSec = Math.ceil((resetAtMs - nowMs) / 1000);
  if (!Number.isFinite(diffSec) || diffSec <= 0) return "即将恢复";
  const hours = Math.floor(diffSec / 3600);
  const minutes = Math.floor((diffSec % 3600) / 60);
  const seconds = diffSec % 60;
  if (hours >= 24) {
    const days = Math.floor(hours / 24);
    const remHours = hours % 24;
    return `${days}天${remHours}时${pad2(minutes)}分`;
  }
  if (hours > 0) {
    return `${hours}时${pad2(minutes)}分${pad2(seconds)}秒`;
  }
  if (minutes > 0) {
    return `${minutes}分${pad2(seconds)}秒`;
  }
  return `${seconds}秒`;
}

/** 悬浮提示里的预计恢复墙钟时间（跨天时带月日）。 */
export function formatRateLimitResetClock(resetAtMs: number, nowMs: number): string {
  const target = new Date(resetAtMs);
  if (Number.isNaN(target.getTime())) return "";
  const now = new Date(nowMs);
  const sameDay =
    target.getFullYear() === now.getFullYear() &&
    target.getMonth() === now.getMonth() &&
    target.getDate() === now.getDate();
  const time = `${pad2(target.getHours())}:${pad2(target.getMinutes())}:${pad2(target.getSeconds())}`;
  if (sameDay) return time;
  return `${pad2(target.getMonth() + 1)}-${pad2(target.getDate())} ${time}`;
}

/** 卡片上展示的简洁模型名。 */
export function rateLimitModelLabel(item: ModelRateLimit): string {
  const name = item.modelName?.trim();
  if (name) return name;
  return item.modelId?.trim() || "未知模型";
}
