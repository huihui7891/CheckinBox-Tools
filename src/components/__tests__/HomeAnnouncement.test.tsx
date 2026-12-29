import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { invoke } from "@tauri-apps/api/core";
import HomeAnnouncement from "../HomeAnnouncement";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

describe("HomeAnnouncement（首页公告）", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    localStorage.clear();
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("不应触发浏览器 fetch")));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("优先走 Rust 后端命令拉取公告且不再触发 WebView fetch", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      id: "v0.4.3-2026-12-30",
      text: "来自后端直连的新公告",
      detailsUrl: "https://2i6tw9xlniltg.space.mcode.cn/#download",
    });

    render(<HomeAnnouncement onOpenDetails={() => {}} />);

    const banner = await screen.findByRole("region", { name: "公告" });
    await waitFor(() => {
      expect(banner).toHaveTextContent("来自后端直连的新公告");
    });
    expect(invoke).toHaveBeenCalledWith("fetch_home_announcement");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("后端显式返回 null 时隐藏公告横幅", async () => {
    vi.mocked(invoke).mockResolvedValueOnce(null);

    render(<HomeAnnouncement onOpenDetails={() => {}} />);

    await waitFor(() => {
      expect(screen.queryByRole("region", { name: "公告" })).not.toBeInTheDocument();
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("后端命令失败时平滑回退前端 fetch 兜底", async () => {
    vi.mocked(invoke).mockRejectedValueOnce(new Error("tauri runtime unavailable"));
    vi.mocked(fetch).mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          id: "fallback-1",
          text: "前端兜底拉到的公告",
        }),
      ),
    );

    render(<HomeAnnouncement onOpenDetails={() => {}} />);

    const banner = await screen.findByRole("region", { name: "公告" });
    await waitFor(() => {
      expect(banner).toHaveTextContent("前端兜底拉到的公告");
    });
    expect(fetch).toHaveBeenCalled();
  });
});
