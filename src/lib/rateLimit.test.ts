import { describe, expect, it } from "vitest";
import {
  activeModelRateLimits,
  formatRateLimitCountdown,
  formatRateLimitResetClock,
  rateLimitModelLabel,
} from "./rateLimit";
import type { ModelRateLimit } from "./types";

describe("rateLimit helpers", () => {
  it("filters expired entries and sorts ascending by resetAtMs", () => {
    const now = 1_700_000_000_000;
    const raw: ModelRateLimit[] = [
      {
        modelId: "glm-5.3-flash",
        modelName: "GLM-5.3-Flash",
        resetAtMs: now + 7200_000,
        source: "desktop_session",
        observedAtMs: now,
      },
      {
        modelId: "expired-model",
        modelName: "Expired",
        resetAtMs: now - 1000,
        source: "cli_log",
        observedAtMs: now - 60_000,
      },
      {
        modelId: "unknown",
        modelName: "未知模型",
        resetAtMs: now + 600_000,
        source: "desktop_log",
        observedAtMs: now,
      },
      {
        modelId: "deepseek-v4.1-flash",
        modelName: "deepseek-v4.1-flash",
        resetAtMs: now + 900_000,
        source: "cli_log",
        observedAtMs: now,
      },
    ];
    const active = activeModelRateLimits(raw, now);
    expect(active.map((x) => x.modelId)).toEqual(["deepseek-v4.1-flash", "glm-5.3-flash"]);
  });

  it("formats countdown cleanly across seconds, minutes, hours, and days", () => {
    const now = 1_700_000_000_000;
    expect(formatRateLimitCountdown(now, now)).toBe("即将恢复");
    expect(formatRateLimitCountdown(now + 42_000, now)).toBe("42秒");
    expect(formatRateLimitCountdown(now + 848_000, now)).toBe("14分08秒");
    expect(formatRateLimitCountdown(now + (2 * 3600 + 5 * 60 + 18) * 1000, now)).toBe(
      "2时05分18秒"
    );
    expect(formatRateLimitCountdown(now + (26 * 3600 + 9 * 60) * 1000, now)).toBe("1天2时09分");
  });

  it("formats reset clock with date only when crossing midnight", () => {
    const now = new Date(2026, 11, 30, 14, 0, 0).getTime();
    const sameDay = new Date(2026, 11, 30, 20, 56, 52).getTime();
    const nextDay = new Date(2026, 11, 31, 6, 1, 5).getTime();
    expect(formatRateLimitResetClock(sameDay, now)).toBe("20:56:52");
    expect(formatRateLimitResetClock(nextDay, now)).toBe("12-31 06:01:05");
  });

  it("falls back to modelId when modelName is blank", () => {
    expect(
      rateLimitModelLabel({
        modelId: "deepseek-v4.1-flash",
        modelName: "",
        resetAtMs: 1,
        source: "cli_log",
        observedAtMs: 1,
      })
    ).toBe("deepseek-v4.1-flash");
  });
});
