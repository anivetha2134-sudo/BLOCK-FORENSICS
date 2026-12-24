import React, { useEffect, useState } from "react";
import { api } from "../api";
import { PageHeader, StatCard, StatusBadge, ErrorBanner, SuccessBanner, Loading, fmtDate } from "../components/UI";

export default function AIAlertsPage({ user }) {
  const [summary, setSummary] = useState(null);
  const [items, setItems] = useState([]);
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function load() {
    setLoading(true);
    try {
      const p = new URLSearchParams();
      if (severity) p.set("severity", severity);
      if (status) p.set("status", status);
      const [s, l] = await Promise.all([api.get("/alerts/summary"), api.get(`/alerts?${p.toString()}`)]);
      setSummary(s);
      setItems(l.items || []);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, [severity, status]);

  async function scan() {
    setError("");
    try {
      const r = await api.post("/alerts/scan", {});
      setSuccess(`Rule scan complete: ${r.created} new alert(s).`);
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  async function ack(id) {
    try {
      await api.post(`/alerts/${id}/acknowledge`, {});
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  async function resolve(id) {
    const notes = window.prompt("Resolution notes:", "Investigated and remediated");
    if (!notes) return;
    try {
      await api.post(`/alerts/${id}/resolve`, { notes });
      setSuccess("Alert resolved.");
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security & AI Alerts"
        subtitle="Real-time alerts for integrity mismatches, expired access usage, unauthorized transfers, and behavioral anomalies."
        actions={user?.role === "ADMIN" && <button className="btn-primary" onClick={scan}>Run Rule Scan</button>}
      />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      {summary && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <StatCard label="Critical" value={summary.bySeverity.CRITICAL} tone="rose" />
          <StatCard label="High" value={summary.bySeverity.HIGH} tone="amber" />
          <StatCard label="Medium" value={summary.bySeverity.MEDIUM} tone="cyan" />
          <StatCard label="Open Alerts" value={summary.byStatus.OPEN} tone="slate" />
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        <select className="input w-44" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">All Severities</option>
          {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select className="input w-44" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All Statuses</option>
          {["OPEN", "ACKNOWLEDGED", "RESOLVED"].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
      </div>

      {loading ? <Loading /> : (
        <div className="space-y-3">
          {items.map((a) => (
            <div key={a.id} className="panel p-4 flex flex-wrap items-start justify-between gap-3 text-xs">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <StatusBadge value={a.severity} />
                  <span className="font-semibold text-slate-100">{a.category}</span>
                  <StatusBadge value={a.status} />
                  <span className="text-slate-500">{fmtDate(a.createdAt)}</span>
                </div>
                <p className="text-slate-300">{a.description}</p>
                {a.resolutionNotes && <p className="text-emerald-300">Resolution: {a.resolutionNotes}</p>}
              </div>
              {user?.role === "ADMIN" && a.status !== "RESOLVED" && (
                <div className="flex gap-1.5">
                  {a.status === "OPEN" && <button className="btn-secondary text-xs py-1 px-2" onClick={() => ack(a.id)}>Acknowledge</button>}
                  <button className="btn-primary text-xs py-1 px-2" onClick={() => resolve(a.id)}>Resolve</button>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
