import React, { useEffect, useState } from "react";
import { NavLink, useNavigate } from "react-router-dom";
import {
  LayoutDashboard, Briefcase, FolderLock, UploadCloud, ShieldCheck,
  Blocks, Link2, GitBranch, FileCheck2, Users, KeyRound, ArrowRightLeft,
  Snowflake, BrainCircuit, BellRing, Activity, FileText, Globe, Wallet, Settings,
  Bell, LogOut, Menu, X, Shield,
} from "lucide-react";
import { api } from "../api";
import { shortHash, fmtDate } from "./UI";

export const NAV_GROUPS = [
  {
    title: "CORE OPERATIONS",
    items: [
      { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
      { to: "/cases", label: "Cases", icon: Briefcase },
      { to: "/evidence", label: "Evidence Management", icon: FolderLock },
      { to: "/evidence-upload", label: "Evidence Upload", icon: UploadCloud },
      { to: "/integrity-verification", label: "Integrity Verification", icon: ShieldCheck },
    ],
  },
  {
    title: "BLOCKCHAIN & CUSTODY",
    items: [
      { to: "/blockchain-registry", label: "Blockchain Registry", icon: Blocks },
      { to: "/chain-of-custody", label: "Chain of Custody", icon: Link2 },
      { to: "/evidence-lineage", label: "Evidence Lineage", icon: GitBranch },
      { to: "/process-attestation", label: "Process Attestation", icon: FileCheck2 },
    ],
  },
  {
    title: "GOVERNANCE & CONTROLS",
    items: [
      { to: "/investigators", label: "Investigators", icon: Users, adminOnly: true },
      { to: "/temporary-access", label: "Temporary Access", icon: KeyRound },
      { to: "/transfer-approval", label: "Transfer Approval", icon: ArrowRightLeft },
      { to: "/evidence-freeze", label: "Evidence Freeze", icon: Snowflake },
    ],
  },
  {
    title: "AI & PRESERVATION",
    items: [
      { to: "/ai-analysis", label: "AI Analysis", icon: BrainCircuit },
      { to: "/ai-alerts", label: "AI Alerts", icon: BellRing },
      { to: "/preservation-monitor", label: "Preservation Monitor", icon: Activity },
    ],
  },
  {
    title: "REPORTS & SYSTEM",
    items: [
      { to: "/reports", label: "Reports", icon: FileText },
      { to: "/public-verification", label: "Public Verification", icon: Globe, public: true },
      { to: "/wallet-login", label: "Wallet Login", icon: Wallet, public: true },
      { to: "/settings", label: "Settings", icon: Settings },
    ],
  },
];

export function Layout({ user, onLogout, children }) {
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [notifs, setNotifs] = useState({ items: [], unreadCount: 0 });

  useEffect(() => {
    if (!user) return;
    api.get("/notifications").then(setNotifs).catch(() => {});
  }, [user]);

  async function markAllRead() {
    await api.post("/notifications/read-all").catch(() => {});
    setNotifs((n) => ({ items: n.items.map((x) => ({ ...x, read: true })), unreadCount: 0 }));
  }

  async function handleLogout() {
    await api.post("/auth/logout").catch(() => {});
    onLogout();
    navigate("/wallet-login");
  }

  return (
    <div className="min-h-screen flex bg-[#070b14] text-slate-100">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-[#0b1222] border-r border-slate-800/90 flex flex-col transform transition-transform lg:static lg:translate-x-0 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="h-14 px-4 flex items-center justify-between border-b border-slate-800">
          <div className="flex items-center gap-2">
            <Shield className="w-6 h-6 text-cyan-400" />
            <span className="font-bold tracking-wide text-slate-100">BlockForensics</span>
          </div>
          <button className="lg:hidden text-slate-400" onClick={() => setSidebarOpen(false)}>
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {NAV_GROUPS.map((group) => (
            <div key={group.title}>
              <div className="px-2 mb-1.5 text-[10px] font-semibold tracking-widest text-slate-500">
                {group.title}
              </div>
              <div className="space-y-0.5">
                {group.items
                  .filter((it) => !it.adminOnly || user?.role === "ADMIN")
                  .map((it) => {
                    const Icon = it.icon;
                    return (
                      <NavLink
                        key={it.to}
                        to={it.to}
                        onClick={() => setSidebarOpen(false)}
                        className={({ isActive }) =>
                          `flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-sm transition ${
                            isActive
                              ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-medium"
                              : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/60"
                          }`
                        }
                      >
                        <Icon className="w-4 h-4 shrink-0" />
                        <span className="truncate">{it.label}</span>
                      </NavLink>
                    );
                  })}
              </div>
            </div>
          ))}
        </nav>
      </aside>

      {/* Main content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 px-4 lg:px-6 border-b border-slate-800 bg-[#0b1222]/80 backdrop-blur flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3">
            <button className="lg:hidden text-slate-300" onClick={() => setSidebarOpen(true)}>
              <Menu className="w-5 h-5" />
            </button>
            {user ? (
              <div className="flex items-center gap-2 text-xs">
                <span className="px-2 py-1 rounded bg-slate-800 border border-slate-700 text-cyan-300 font-medium">
                  {user.workspaceName}
                </span>
                <span className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-300">
                  {user.role}
                </span>
                <span className="hidden sm:inline font-mono text-slate-400">
                  {shortHash(user.wallet, 6)}
                </span>
              </div>
            ) : (
              <span className="text-xs text-slate-400">Not signed in</span>
            )}
          </div>

          <div className="flex items-center gap-2 relative">
            {user && (
              <>
                <button
                  onClick={() => setNotifOpen((v) => !v)}
                  className="relative p-2 rounded-lg hover:bg-slate-800 text-slate-300"
                  aria-label="Notifications"
                >
                  <Bell className="w-5 h-5" />
                  {notifs.unreadCount > 0 && (
                    <span className="absolute top-1 right-1 w-4 h-4 rounded-full bg-rose-500 text-[10px] font-bold flex items-center justify-center">
                      {notifs.unreadCount}
                    </span>
                  )}
                </button>
                {notifOpen && (
                  <div className="absolute right-0 top-12 w-80 panel p-3 z-50">
                    <div className="flex items-center justify-between mb-2">
                      <span className="text-xs font-semibold text-slate-200">Notifications</span>
                      <button onClick={markAllRead} className="text-xs text-cyan-400 hover:underline">
                        Mark all read
                      </button>
                    </div>
                    <div className="max-h-72 overflow-y-auto space-y-2">
                      {notifs.items.length === 0 ? (
                        <div className="text-xs text-slate-500 py-4 text-center">No notifications</div>
                      ) : (
                        notifs.items.map((n) => (
                          <div key={n.id} className={`p-2 rounded border text-xs ${n.read ? "border-slate-800 bg-slate-900/40" : "border-cyan-500/30 bg-cyan-950/20"}`}>
                            <div className="font-semibold text-slate-200">{n.title}</div>
                            <div className="text-slate-400 mt-0.5">{n.message}</div>
                            <div className="text-[10px] text-slate-500 mt-1">{fmtDate(n.createdAt)}</div>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}
                <button onClick={handleLogout} className="btn-secondary text-xs">
                  <LogOut className="w-4 h-4" />
                  <span className="hidden sm:inline">Sign out</span>
                </button>
              </>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 max-w-7xl w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
