import React, { useEffect, useState } from "react";
import {
  ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, PieChart, Pie, Cell, AreaChart, Area, CartesianGrid,
} from "recharts";
import { api } from "../api";
import { PageHeader, StatCard, StatusBadge, ErrorBanner, Loading, shortHash, fmtDate } from "../components/UI";

const COLORS = ["#06b6d4", "#10b981", "#f59e0b", "#f43f5e", "#6366f1", "#64748b"];

export default function DashboardPage() {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api.get("/dashboard").then(setData).catch((e) => setError(e.message));
  }, []);

  if (error) return <ErrorBanner error={error} />;
  if (!data) return <Loading text="Loading workspace forensic telemetry..." />;

  const { totals, blockchain, preservation, charts, risk, recentCases, recentAlerts, recentCustody, recentInvestigatorActivity } = data;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Forensic Operations Dashboard"
        subtitle={`Workspace-isolated telemetry (${data.role}) • Contract ${shortHash(blockchain.contractAddress, 8)}`}
        actions={<StatusBadge value={risk.level} />}
      />

      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-4">
        <StatCard label="Total Cases" value={totals.cases} sub={`${totals.activeInvestigations} active / ${totals.closedInvestigations} closed`} tone="cyan" />
        <StatCard label="Evidence Files" value={totals.evidence} sub={`${totals.verified} intact / ${totals.compromised} compromised`} tone={totals.compromised ? "rose" : "emerald"} />
        <StatCard label="Blockchain Registered" value={blockchain.registered} sub={`${blockchain.pendingChain} pending chain`} tone="cyan" />
        <StatCard label="Open AI Alerts" value={totals.openAlerts} sub={`Risk score ${risk.score}/100`} tone={totals.openAlerts ? "amber" : "emerald"} />
        <StatCard label="Governance Queue" value={totals.pendingEvidenceApprovals + totals.pendingAccessRequests} sub={`${totals.pendingAccessRequests} access • ${totals.activeInvestigators} investigators`} tone="slate" />
      </div>

      {/* Risk & Preservation strip */}
      <div className="grid md:grid-cols-2 gap-4">
        <div className="panel p-4">
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-sm font-semibold text-slate-200">Workspace Risk Posture</h2>
            <StatusBadge value={risk.level} />
          </div>
          <div className="w-full h-2.5 bg-slate-800 rounded-full overflow-hidden mb-3">
            <div
              className={`h-full ${risk.score >= 60 ? "bg-rose-500" : risk.score >= 30 ? "bg-amber-500" : "bg-emerald-500"}`}
              style={{ width: `${Math.max(4, risk.score)}%` }}
            />
          </div>
          {risk.factors.length ? (
            <ul className="text-xs text-slate-300 space-y-1 list-disc list-inside">
              {risk.factors.map((f, i) => <li key={i}>{f}</li>)}
            </ul>
          ) : (
            <p className="text-xs text-slate-400">No elevated risk factors detected in workspace records.</p>
          )}
        </div>

        <div className="panel p-4">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Evidence Preservation Health</h2>
          <div className="grid grid-cols-4 gap-2 text-center">
            <div className="p-2 rounded bg-emerald-950/40 border border-emerald-500/30">
              <div className="text-lg font-bold text-emerald-300">{preservation.healthy}</div>
              <div className="text-[11px] text-slate-400">Healthy</div>
            </div>
            <div className="p-2 rounded bg-amber-950/40 border border-amber-500/30">
              <div className="text-lg font-bold text-amber-300">{preservation.attention}</div>
              <div className="text-[11px] text-slate-400">Attention</div>
            </div>
            <div className="p-2 rounded bg-rose-950/40 border border-rose-500/30">
              <div className="text-lg font-bold text-rose-300">{preservation.failed}</div>
              <div className="text-[11px] text-slate-400">Failed</div>
            </div>
            <div className="p-2 rounded bg-slate-900 border border-slate-700">
              <div className="text-lg font-bold text-slate-300">{preservation.unknown}</div>
              <div className="text-[11px] text-slate-400">Unchecked</div>
            </div>
          </div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid lg:grid-cols-3 gap-4">
        <div className="panel p-4">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Uploads (Last 14 Days)</h2>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={charts.uploadsOverTime}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="date" tick={{ fill: "#94a3b8", fontSize: 10 }} tickFormatter={(d) => d.slice(5)} />
                <YAxis allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 10 }} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", border: "1px solid #334155" }} />
                <Area type="monotone" dataKey="count" stroke="#06b6d4" fill="#06b6d4" fillOpacity={0.2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="panel p-4">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Evidence Integrity</h2>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={charts.evidenceByIntegrity} dataKey="value" nameKey="name" outerRadius={72} label>
                  {charts.evidenceByIntegrity.map((_, idx) => (
                    <Cell key={idx} fill={COLORS[idx % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", border: "1px solid #334155" }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="panel p-4">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Cases by Status</h2>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts.casesByStatus}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" tick={{ fill: "#94a3b8", fontSize: 10 }} />
                <YAxis allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 10 }} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", border: "1px solid #334155" }} />
                <Bar dataKey="value" fill="#10b981" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Recent lists */}
      <div className="grid lg:grid-cols-2 gap-4">
        <div className="panel p-4">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Recent Cases</h2>
          <div className="space-y-2">
            {recentCases.length === 0 ? (
              <div className="text-xs text-slate-500">No cases yet.</div>
            ) : (
              recentCases.map((c) => (
                <div key={c.id} className="flex items-center justify-between p-2.5 rounded bg-slate-900/60 border border-slate-800 text-xs">
                  <div>
                    <div className="font-medium text-slate-200">{c.title}</div>
                    <div className="text-slate-500 font-mono">{c.id} • {c.category}</div>
                  </div>
                  <StatusBadge value={c.status} />
                </div>
              ))
            )}
          </div>
        </div>

        <div className="panel p-4">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Recent Security Alerts</h2>
          <div className="space-y-2">
            {recentAlerts.length === 0 ? (
              <div className="text-xs text-slate-500">No alerts recorded.</div>
            ) : (
              recentAlerts.map((a) => (
                <div key={a.id} className="flex items-start justify-between gap-2 p-2.5 rounded bg-slate-900/60 border border-slate-800 text-xs">
                  <div>
                    <div className="font-medium text-slate-200">{a.category}</div>
                    <div className="text-slate-400 mt-0.5">{a.description}</div>
                  </div>
                  <StatusBadge value={a.severity} />
                </div>
              ))
            )}
          </div>
        </div>

        <div className="panel p-4">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Recent Chain-of-Custody Events</h2>
          <div className="space-y-2 max-h-64 overflow-y-auto">
            {recentCustody.length === 0 ? (
              <div className="text-xs text-slate-500">No custody events yet.</div>
            ) : (
              recentCustody.map((e) => (
                <div key={e.id} className="flex items-center justify-between p-2 rounded bg-slate-900/60 border border-slate-800 text-xs">
                  <div>
                    <span className="font-semibold text-cyan-300">{e.action}</span>
                    <span className="text-slate-400 ml-2 font-mono">{e.evidenceId}</span>
                  </div>
                  <span className="text-slate-500">{fmtDate(e.timestamp)}</span>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="panel p-4">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Recent Investigator Activity</h2>
          <div className="space-y-2 max-h-64 overflow-y-auto">
            {recentInvestigatorActivity.length === 0 ? (
              <div className="text-xs text-slate-500">No activity recorded.</div>
            ) : (
              recentInvestigatorActivity.map((a) => (
                <div key={a.id} className="flex items-center justify-between p-2 rounded bg-slate-900/60 border border-slate-800 text-xs">
                  <div>
                    <span className="font-medium text-slate-200">{a.action}</span>
                    <span className="text-slate-500 ml-2 font-mono">{shortHash(a.actorWallet, 6)}</span>
                  </div>
                  <StatusBadge value={a.outcome} />
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
