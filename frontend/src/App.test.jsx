import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AppRoutes } from "./App";
import { NAV_GROUPS } from "./components/Layout";

const ADMIN_USER = {
  id: "USR-1",
  wallet: "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
  role: "ADMIN",
  displayName: "Initial Admin",
  workspaceId: "0x" + "11".repeat(32),
  workspaceName: "Test Workspace",
  contractAddress: "0x" + "22".repeat(20),
};

function mockResponse(url) {
  if (url.includes("/dashboard")) {
    return {
      role: "ADMIN",
      totals: { cases: 2, activeInvestigations: 1, closedInvestigations: 1, evidence: 3, verified: 2, compromised: 0, pendingEvidenceApprovals: 1, activeInvestigators: 2, pendingAccessRequests: 0, openAlerts: 1 },
      blockchain: { registered: 2, pendingChain: 1, contractAddress: ADMIN_USER.contractAddress, chainId: 11155111, network: "sepolia" },
      preservation: { healthy: 2, attention: 1, failed: 0, unknown: 0 },
      charts: { evidenceByIntegrity: [{ name: "INTACT", value: 2 }], casesByStatus: [{ name: "OPEN", value: 1 }], alertsBySeverity: [], uploadsOverTime: [{ date: "2026-12-20", count: 1 }] },
      recentCases: [], recentAlerts: [], recentCustody: [], recentInvestigatorActivity: [],
      risk: { level: "LOW", score: 10, factors: [] },
    };
  }
  if (url.includes("/preservation")) return { summary: { total: 0, healthy: 0, attention: 0, failed: 0, unknown: 0, failedRetrievals: 0, lastRunAt: null }, items: [] };
  if (url.includes("/alerts/summary")) return { total: 0, bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }, byStatus: { OPEN: 0, ACKNOWLEDGED: 0, RESOLVED: 0 } };
  if (url.includes("/ai/status")) return { available: false, url: "http://127.0.0.1:8001", fallback: "rules-1.0" };
  if (url.includes("/settings/profile")) return { displayName: "Admin", email: "" };
  if (url.includes("/settings/sessions")) return { items: [] };
  if (url.includes("/settings")) return { workspace: { workspaceId: ADMIN_USER.workspaceId, name: "Test Workspace", contractAddress: ADMIN_USER.contractAddress, networkName: "sepolia", settings: {} }, governance: { activeAdmins: 1, requiredApprovals: 1 }, storage: { pinataConfigured: false, note: "Local store" } };
  if (url.includes("/blockchain/network")) return { connected: true, name: "sepolia", workspaceChainId: 11155111, blockNumber: 123, contractAddress: ADMIN_USER.contractAddress };
  if (url.includes("/public/verify/network")) return { connected: true, name: "sepolia", chainId: 11155111 };
  if (url.includes("/notifications")) return { items: [], unreadCount: 0 };
  return { items: [], total: 0 };
}

beforeEach(() => {
  global.fetch = vi.fn(async (url) => ({
    ok: true,
    status: 200,
    headers: new Headers({ "content-type": "application/json" }),
    json: async () => mockResponse(String(url)),
    text: async () => JSON.stringify(mockResponse(String(url))),
  }));
});

describe("BlockForensics Frontend — All 20 Modules", () => {
  it("sidebar defines exact 5 navigation groups and 20 modules", () => {
    expect(NAV_GROUPS.map((g) => g.title)).toEqual([
      "CORE OPERATIONS",
      "BLOCKCHAIN & CUSTODY",
      "GOVERNANCE & CONTROLS",
      "AI & PRESERVATION",
      "REPORTS & SYSTEM",
    ]);
    const totalItems = NAV_GROUPS.reduce((s, g) => s + g.items.length, 0);
    expect(totalItems).toBe(20);
  });

  const routes = [
    ["/dashboard", /Forensic Operations Dashboard/i],
    ["/cases", /Investigation Cases/i],
    ["/evidence", /Evidence Management/i],
    ["/evidence-upload", /Secure Evidence Upload/i],
    ["/integrity-verification", /Integrity Verification Engine/i],
    ["/blockchain-registry", /Blockchain Registry/i],
    ["/chain-of-custody", /Chain of Custody/i],
    ["/evidence-lineage", /Evidence Lineage/i],
    ["/process-attestation", /Process Attestation/i],
    ["/investigators", /Investigator Management/i],
    ["/temporary-access", /Temporary Access Management/i],
    ["/transfer-approval", /Transfer Approval/i],
    ["/evidence-freeze", /Evidence Freeze & Legal Hold/i],
    ["/ai-analysis", /AI Forensic Analysis/i],
    ["/ai-alerts", /Security & AI Alerts/i],
    ["/preservation-monitor", /Preservation Monitor/i],
    ["/reports", /Forensic Reports/i],
    ["/public-verification", /Public Blockchain Commitment Verification/i],
    ["/wallet-login", /Wallet Authentication/i],
    ["/settings", /Workspace & Account Settings/i],
  ];

  for (const [path, heading] of routes) {
    it(`renders module route ${path}`, async () => {
      render(
        <MemoryRouter initialEntries={[path]}>
          <AppRoutes initialUser={ADMIN_USER} />
        </MemoryRouter>
      );
      await waitFor(() => {
        expect(screen.getByRole("heading", { level: 1, name: heading })).toBeInTheDocument();
      });
    });
  }
});
