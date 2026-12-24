import React, { useEffect, useState } from "react";
import { Plus, Search } from "lucide-react";
import { api } from "../api";
import { PageHeader, StatusBadge, ErrorBanner, SuccessBanner, Loading, EmptyState, fmtDate } from "../components/UI";

const STATUSES = ["OPEN", "IN_PROGRESS", "ON_HOLD", "CLOSED", "ARCHIVED"];

export default function CasesPage({ user }) {
  const [cases, setCases] = useState([]);
  const [investigators, setInvestigators] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [q, setQ] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [selected, setSelected] = useState(null);
  const [showCreate, setShowCreate] = useState(false);
  const [form, setForm] = useState({ title: "", description: "", category: "CYBERCRIME" });
  const [assignId, setAssignId] = useState("");

  async function load() {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (q) params.set("q", q);
      if (statusFilter) params.set("status", statusFilter);
      const data = await api.get(`/cases?${params.toString()}`);
      setCases(data.items || []);
      if (user?.role === "ADMIN") {
        const inv = await api.get("/investigators").catch(() => ({ items: [] }));
        setInvestigators(inv.items || []);
      }
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, [statusFilter]);

  async function createCase(e) {
    e.preventDefault();
    setError("");
    try {
      await api.post("/cases", form);
      setForm({ title: "", description: "", category: "CYBERCRIME" });
      setShowCreate(false);
      setSuccess("Case created.");
      load();
    } catch (err) {
      setError(err.message);
    }
  }

  async function openCase(id) {
    try {
      setSelected(await api.get(`/cases/${id}`));
    } catch (e) {
      setError(e.message);
    }
  }

  async function updateStatus(id, status) {
    try {
      const updated = await api.post(`/cases/${id}/status`, { status });
      setSelected((s) => (s?.id === id ? { ...s, ...updated } : s));
      setSuccess(`Case status changed to ${status}.`);
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  async function assignInvestigator(caseId) {
    if (!assignId) return;
    try {
      const updated = await api.post(`/cases/${caseId}/assign`, { investigatorIds: [assignId] });
      setSelected((s) => ({ ...s, ...updated }));
      setAssignId("");
      setSuccess("Investigator assigned.");
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title="Investigation Cases"
        subtitle="Workspace-isolated forensic case lifecycle management."
        actions={
          user?.role === "ADMIN" && (
            <button className="btn-primary" onClick={() => setShowCreate((v) => !v)}>
              <Plus className="w-4 h-4" />
              <span>New Case</span>
            </button>
          )
        }
      />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      {showCreate && (
        <form onSubmit={createCase} className="panel p-4 space-y-3">
          <h2 className="text-sm font-semibold text-cyan-300">Create Investigation Case</h2>
          <div className="grid md:grid-cols-2 gap-3">
            <input className="input" placeholder="Case title" required value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
            <input className="input" placeholder="Category (e.g. RANSOMWARE, FRAUD)" value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} />
          </div>
          <textarea className="input" rows={3} placeholder="Investigation description" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
          <div className="flex gap-2">
            <button type="submit" className="btn-primary">Create Case</button>
            <button type="button" className="btn-secondary" onClick={() => setShowCreate(false)}>Cancel</button>
          </div>
        </form>
      )}

      <div className="flex flex-wrap gap-2">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input className="input pl-9" placeholder="Search cases by title, ID, or description..." value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === "Enter" && load()} />
        </div>
        <select className="input w-44" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
          <option value="">All Statuses</option>
          {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <button className="btn-secondary" onClick={load}>Search</button>
      </div>

      {loading ? <Loading /> : cases.length === 0 ? <EmptyState text="No investigation cases found." /> : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">Case ID</th>
                <th className="p-3">Title</th>
                <th className="p-3">Category</th>
                <th className="p-3">Evidence</th>
                <th className="p-3">Status</th>
                <th className="p-3">Updated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {cases.map((c) => (
                <tr key={c.id} onClick={() => openCase(c.id)} className="hover:bg-slate-800/40 cursor-pointer">
                  <td className="p-3 font-mono text-xs text-cyan-300">{c.id}</td>
                  <td className="p-3 font-medium text-slate-100">{c.title}</td>
                  <td className="p-3 text-slate-300">{c.category}</td>
                  <td className="p-3 text-slate-300">{c.evidenceCount}</td>
                  <td className="p-3"><StatusBadge value={c.status} /></td>
                  <td className="p-3 text-xs text-slate-400">{fmtDate(c.updatedAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selected && (
        <div className="panel p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-lg font-semibold text-slate-100">{selected.title}</h2>
              <div className="text-xs font-mono text-slate-400">{selected.id} • {selected.category}</div>
            </div>
            <StatusBadge value={selected.status} />
          </div>
          <p className="text-sm text-slate-300">{selected.description || "No description provided."}</p>

          {user?.role === "ADMIN" && (
            <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-800">
              <span className="text-xs text-slate-400">Status:</span>
              {STATUSES.map((st) => (
                <button key={st} onClick={() => updateStatus(selected.id, st)} className="btn-secondary text-xs py-1 px-2">
                  {st}
                </button>
              ))}
            </div>
          )}

          {user?.role === "ADMIN" && (
            <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-800">
              <select className="input w-64" value={assignId} onChange={(e) => setAssignId(e.target.value)}>
                <option value="">Assign active investigator...</option>
                {investigators.filter((i) => i.status === "ACTIVE").map((i) => (
                  <option key={i.id} value={i.id}>{i.displayName} ({i.wallet.slice(0, 8)}…)</option>
                ))}
              </select>
              <button className="btn-primary text-xs" onClick={() => assignInvestigator(selected.id)}>Assign</button>
            </div>
          )}

          <div className="text-xs text-slate-400">
            Assigned investigators: {(selected.assignedUsers || []).map((u) => u.displayName || u.wallet).join(", ") || "None"}
          </div>
        </div>
      )}
    </div>
  );
}
