import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import CreditsPanel from "../CreditsPanel";
import { api } from "../../lib/api";
import { CREDITS_CACHE_KEY, parseCreditsPayload, type PatronEntry, type PrContributor } from "../../lib/creditsData";

vi.mock("../../lib/api", () => ({
  api: {
    fetchCredits: vi.fn(),
    openExternal: vi.fn(),
  },
}));

describe("CreditsPanel（支持与致谢）", () => {
  beforeEach(() => {
    window.localStorage.clear();
    vi.clearAllMocks();
    vi.mocked(api.fetchCredits).mockRejectedValue(new Error("offline"));
  });

  it("空态展示三块待铭刻纪念铭牌，二维码点击弹出放大灯箱", () => {
    const onOpenWebsite = vi.fn();
    render(<CreditsPanel patrons={[]} onOpenWebsite={onOpenWebsite} />);

    expect(screen.getByText("NO.001 · 虚位以待")).toBeInTheDocument();
    expect(screen.getByText("NO.002 · 待铭刻")).toBeInTheDocument();
    expect(screen.getByText("NO.003 · 待铭刻")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "放大查看微信赞赏码" }));
    expect(screen.getByRole("dialog", { name: "收款码放大预览" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "关闭" }));
    expect(screen.queryByRole("dialog", { name: "收款码放大预览" })).not.toBeInTheDocument();
  });

  it("代码共创严格按贡献度排序且超过阈值可折叠展开", () => {
    const contributors: PrContributor[] = [
      { handle: "@a", prs: ["#1"], score: 10, topic: "A", url: "https://example.com/1" },
      { handle: "@top", prs: ["#2", "#3", "#4"], score: 50, topic: "Top", url: "https://example.com/top" },
      { handle: "@mid", prs: ["#5", "#6"], score: 30, topic: "Mid", url: "https://example.com/mid" },
      { handle: "@b", prs: ["#7"], score: 9, topic: "B", url: "https://example.com/7" },
      { handle: "@c", prs: ["#8"], score: 8, topic: "C", url: "https://example.com/8" },
      { handle: "@d", prs: ["#9"], score: 7, topic: "D", url: "https://example.com/9" },
    ];
    const onOpenWebsite = vi.fn();
    render(<CreditsPanel contributors={contributors} patrons={[]} onOpenWebsite={onOpenWebsite} />);

    const links = screen
      .getAllByRole("link")
      .filter((el) => el.classList.contains("credits-pr-chip"));
    expect(links).toHaveLength(5);
    expect(links[0]).toHaveTextContent("@top");
    expect(links[0]).toHaveTextContent("3 PR");
    expect(links[1]).toHaveTextContent("@mid");

    fireEvent.click(screen.getByRole("button", { name: /\+1 更多/ }));
    expect(screen.getByText("@d")).toBeInTheDocument();

    fireEvent.click(links[0]);
    expect(onOpenWebsite).toHaveBeenCalledWith("https://example.com/top");
  });

  it("超过 6 位支持者时启用两行横向滚动并支持暂停与按编号快搜", () => {
    const patrons: PatronEntry[] = Array.from({ length: 8 }, (_, idx) => ({
      serial: String(idx + 1).padStart(3, "0"),
      name: `支持者${idx + 1}`,
      date: "2026.12",
      quote: `寄语 ${idx + 1}`,
    }));
    const { container } = render(<CreditsPanel patrons={patrons} />);

    expect(container.querySelector(".credits-marquee")).toBeInTheDocument();
    expect(container.querySelectorAll(".credits-marquee-row")).toHaveLength(2);

    const pauseBtn = screen.getByRole("button", { name: "暂停滚动" });
    fireEvent.click(pauseBtn);
    expect(container.querySelector(".credits-marquee.is-paused")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "继续滚动" })).toBeInTheDocument();

    fireEvent.change(screen.getByRole("searchbox", { name: "搜索支持者昵称或编号" }), {
      target: { value: "#007" },
    });
    expect(container.querySelector(".credits-marquee")).not.toBeInTheDocument();
    expect(screen.getByText("支持者7")).toBeInTheDocument();
    expect(screen.queryByText("支持者1")).not.toBeInTheDocument();
  });

  it("挂载后静默拉取远端 credits.json 并写入本地缓存，非法链接会被安全回退", async () => {
    vi.mocked(api.fetchCredits).mockResolvedValue({
      contributors: [
        {
          handle: "@remote-dev",
          prs: ["#99"],
          score: 120,
          topic: "远端同步测试",
          url: "javascript:alert(1)",
        },
      ],
      patrons: [
        {
          serial: "001",
          name: "首位同行者",
          date: "2026.12",
          quote: "远端热更新生效",
        },
      ],
    });

    render(<CreditsPanel />);

    await waitFor(() => {
      expect(screen.getByText("首位同行者")).toBeInTheDocument();
    });
    expect(screen.getByText("@remote-dev")).toBeInTheDocument();
    expect(window.localStorage.getItem(CREDITS_CACHE_KEY)).toContain("首位同行者");

    const parsed = parseCreditsPayload(JSON.parse(window.localStorage.getItem(CREDITS_CACHE_KEY)!));
    expect(parsed?.contributors[0].url).toMatch(/^https:\/\//);
  });
});
