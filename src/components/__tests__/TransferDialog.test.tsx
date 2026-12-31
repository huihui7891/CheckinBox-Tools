import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import TransferDialog from "../TransferDialog";
import { api } from "../../lib/api";

vi.mock("../../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../lib/api")>();
  return {
    ...actual,
    api: {
      pickTransferSavePath: vi.fn(),
      exportAccounts: vi.fn(),
      listMagpieExportCandidates: vi.fn(),
      pickMagpieExportSavePath: vi.fn(),
      exportAccountsForMagpie: vi.fn(),
      pickTransferFile: vi.fn(),
      previewAccountsImport: vi.fn(),
      importAccounts: vi.fn(),
    },
  };
});

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = vi.fn(function (this: HTMLDialogElement) {
    this.setAttribute("open", "");
  });
  vi.mocked(api.pickTransferSavePath).mockResolvedValue("C:/Downloads/cockpit-accounts.json");
  vi.mocked(api.exportAccounts).mockResolvedValue({
    path: "C:/Downloads/cockpit-accounts.json",
    accounts: 3,
    encrypted: false,
    format: "cockpit",
    warnings: ["码道号（CodeArts（码道））不在 Cockpit Tools 支持范围内，未写入 cockpit 包"],
  });
  vi.mocked(api.listMagpieExportCandidates).mockResolvedValue([
    {
      id: "wb-1",
      provider: "workbuddy",
      label: "WB国内号",
      origin: "浏览器授权登录",
      exportable: true,
      reason: null,
      hasRefreshToken: true,
    },
  ]);
  vi.mocked(api.pickMagpieExportSavePath).mockResolvedValue("C:/Downloads/magpie-workbuddy.json");
  vi.mocked(api.exportAccountsForMagpie).mockResolvedValue({
    path: "C:/Downloads/magpie-workbuddy.json",
    accounts: 1,
    encrypted: false,
    format: "magpie:workbuddy",
    warnings: ["已按「仅当前 Token」模式导出"],
  });
  vi.mocked(api.pickTransferFile).mockResolvedValue("C:/Downloads/raw-workbuddy.json");
  vi.mocked(api.previewAccountsImport).mockResolvedValue({
    format: "raw",
    encrypted: false,
    exportedAt: null,
    entries: [],
    warnings: ["这是一个包含 1 条的裸数组（单平台导出），请在「平台」下拉中指定对应平台后再解析"],
  });
});

afterEach(() => {
  vi.clearAllMocks();
});

describe("TransferDialog（账号迁移对话框）", () => {
  it("切到 Cockpit Tools 导出时展示第三方免责声明，确认风险后即可导出并展示跳过提示", async () => {
    render(<TransferDialog mode="export" initialExportFormat="cockpit" onClose={() => {}} />);

    const exportBtn = screen.getByRole("button", { name: "确认风险并导出…" });
    expect(exportBtn).toBeDisabled();
    expect(screen.queryByPlaceholderText(/至少 6 位/)).not.toBeInTheDocument();
    expect(screen.getByText("第三方平台导出风险与免责声明")).toBeInTheDocument();
    expect(screen.getByText(/设置 → 数据管理 → 数据导入/)).toBeInTheDocument();
    expect(screen.getByText(/不对任何风控、限流、封号或账号损失承担责任/)).toBeInTheDocument();

    fireEvent.click(screen.getByLabelText(/确认风险导出/));
    expect(exportBtn).not.toBeDisabled();

    fireEvent.click(exportBtn);
    await waitFor(() =>
      expect(api.exportAccounts).toHaveBeenCalledWith(
        "C:/Downloads/cockpit-accounts.json",
        null,
        false,
        true,
      ),
    );
    expect(await screen.findByText(/不在 Cockpit Tools 支持范围内/)).toBeInTheDocument();
  });

  it("导入页不渲染原始星号，切换平台下拉后自动重新解析预览", async () => {
    render(<TransferDialog mode="import" onClose={() => {}} />);

    expect(screen.queryByText(/\*\*不需要密码\*\*/)).not.toBeInTheDocument();
    expect(screen.getByText("不需要密码")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "选择…" }));
    await waitFor(() =>
      expect(api.previewAccountsImport).toHaveBeenCalledWith(
        "C:/Downloads/raw-workbuddy.json",
        null,
        null,
      ),
    );

    vi.mocked(api.previewAccountsImport).mockResolvedValueOnce({
      format: "raw",
      encrypted: false,
      exportedAt: null,
      entries: [
        {
          provider: "workbuddy",
          providerName: "WorkBuddy",
          label: "WB用户",
          portable: true,
          requiresReauth: false,
          exists: false,
          note: null,
          hasToken: true,
          expiresAtMs: 0,
          expired: false,
        },
      ],
      warnings: [],
    });

    fireEvent.change(screen.getByLabelText("平台"), { target: { value: "workbuddy" } });
    await waitFor(() =>
      expect(api.previewAccountsImport).toHaveBeenLastCalledWith(
        "C:/Downloads/raw-workbuddy.json",
        null,
        "workbuddy",
      ),
    );
    expect(await screen.findByText("WB用户")).toBeInTheDocument();
  });

  it("直接打开 Magpie 导出时默认 WorkBuddy 仅导当前 Token，支持按账号勾选与切换完整移交", async () => {
    render(<TransferDialog mode="export" initialExportFormat="magpie" onClose={() => {}} />);

    await waitFor(() =>
      expect(api.listMagpieExportCandidates).toHaveBeenCalledWith("workbuddy"),
    );

    expect(screen.getByRole("button", { name: "确认风险并导出…" })).toBeDisabled();
    expect(screen.getByText("第三方平台导出风险与免责声明（实验性功能）")).toBeInTheDocument();
    expect(screen.getByText(/开发者未用真实账号实测外部代理调用/)).toBeInTheDocument();
    expect(screen.getByText(/反向代理、模型请求转发/)).toBeInTheDocument();
    expect(
      screen.getByText(/导入第三方平台后产生的一切风控、限流、封号或积分损失均由使用者自行承担/),
    ).toBeInTheDocument();

    // 勾选账号 + 确认风险后按钮展示选中数并可点击（默认 includeRefresh = false）
    fireEvent.click(await screen.findByLabelText(/WB国内号/));
    const exportBtn = screen.getByRole("button", { name: "确认风险并导出 1 个账号…" });
    expect(exportBtn).toBeDisabled();

    fireEvent.click(screen.getByLabelText(/确认风险导出/));
    expect(exportBtn).not.toBeDisabled();

    fireEvent.click(exportBtn);
    await waitFor(() =>
      expect(api.exportAccountsForMagpie).toHaveBeenCalledWith(
        "workbuddy",
        ["wb-1"],
        false,
        "C:/Downloads/magpie-workbuddy.json",
      ),
    );

    // 切换到「完整移交」模式卡片
    fireEvent.click(screen.getByRole("radio", { name: /完整移交/ }));
    fireEvent.click(exportBtn);
    await waitFor(() =>
      expect(api.exportAccountsForMagpie).toHaveBeenLastCalledWith(
        "workbuddy",
        ["wb-1"],
        true,
        "C:/Downloads/magpie-workbuddy.json",
      ),
    );
  });

  it("Magpie 导出通过小 Tab 切到 Trae CN 时禁用本机导入账号，仅允许网页授权账号", async () => {
    vi.mocked(api.listMagpieExportCandidates).mockImplementation(async (provider) => {
      if (provider === "trae") {
        return [
          {
            id: "trae-oauth",
            provider: "trae",
            label: "Trae网页号",
            origin: "浏览器授权",
            exportable: true,
            reason: null,
            hasRefreshToken: true,
          },
          {
            id: "trae-local",
            provider: "trae",
            label: "Trae本机号",
            origin: "本机 Trae CN",
            exportable: false,
            reason: "本机导入共享客户端实时登录态，导出给 Magpie 会踢掉官方客户端",
            hasRefreshToken: false,
          },
        ];
      }
      return [];
    });

    render(<TransferDialog mode="export" initialExportFormat="magpie" onClose={() => {}} />);
    fireEvent.click(screen.getByRole("tab", { name: /Trae CN/ }));

    const oauthBox = await screen.findByLabelText(/Trae网页号/);
    const localBox = screen.getByLabelText(/Trae本机号/);
    expect(oauthBox).not.toBeDisabled();
    expect(localBox).toBeDisabled();
    expect(screen.getByText(/本机导入共享客户端实时登录态/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "全选可导出" }));
    fireEvent.click(screen.getByLabelText(/确认风险导出/));
    fireEvent.click(screen.getByRole("button", { name: "确认风险并导出 1 个账号…" }));

    await waitFor(() =>
      expect(api.exportAccountsForMagpie).toHaveBeenCalledWith(
        "trae",
        ["trae-oauth"],
        true,
        "C:/Downloads/magpie-workbuddy.json",
      ),
    );
  });
});
