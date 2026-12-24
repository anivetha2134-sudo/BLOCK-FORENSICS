import React, { useEffect, useState } from "react";
import { api } from "../api";
import { PageHeader, StatusBadge, ErrorBanner, SuccessBanner, Loading, fmtDate } from "../components/UI";

export default function TransferApprovalPage({ user }) {
  const [items, setItems] = useState([]);
  const [evidences, setEvidences] = useState([]);
  const [directory, setDirectory] = useState([]);
  const [form, setForm] = useState({ evidenceId: "", toUserId: "", reason: "", highRisk: false });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function load() {
    setLoading(true);
    try {
      const [tr, ev, dir] = await Promise.all([api.get("/transfers"), api.get("/evidence"), api.get("/investigators/directory")]);
      setItems(tr.items || []);
      setEvidences(ev.items || []);
      setDirectory(dir.items || []);
      if (!form.evidenceId && ev.items?.[0]) setForm((f) => ({ ...f, evidenceId: ev.items[0].id }));
      if (!form.toUserId && dir.items?.[0]) setForm((f) => ({ ...f, toUserId: dir.items[0].id }));
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);

  async function createTransfer(e) {
    e.preventDefault();
    setError("");
    try {
      await api.post("/transfers", form);
      setForm((f) => ({ ...f, reason: "", highRisk: false }));
      setSuccess("Transfer request created.");
      load();
    } catch (err) {
      setError(err.message);
    }
  }

  async function decide(id, act) {
    setError("");
    try {
      const res = await api.post(`/transfers/${id}/${act}`, {});
      setSuccess(res.message || `Transfer ${act} completed.`);
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Transfer Approval" subtitle="Controlled custody handoff with two-admin approval for high-risk transfers." />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      <form onSubmit={createTransfer} className="panel p-5 space-y-3">
        <h2 className="text-sm font-semibold text-cyan-300">Initiate Evidence Transfer</h2>
        <div className="grid md:grid-cols-3 gap-3">
          <select className="input" value={form.evidenceId} onChange={(e) => setForm({ ...form, evidenceId: e.target.value })}>
            {evidences.map((e) => <option key={e.id} value={e.id}>{e.fileName} ({e.status})</option>)}
          </select>
          <select className="input" value={form.toUserId} onChange={(e) => setForm({ ...form, toUserId: e.target.value })}>
            {directory.map((u) => <option key={u.id} value={u.id}>{u.displayName || u.wallet} ({u.role})</option>)}
          </select>
          <input className="input" required placeholder="Transfer reason" value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
        </div>
        <label className="flex items-center gap-2 text-xs text-slate-300">
          <input type="checkbox" checked={form.highRisk} onChange={(e) => setForm({ ...form, highRisk: e.target.checked })} />
          <span>Mark as high-risk transfer (requires two-admin quorum when enabled)</span>
        </label>
        <button type="submit" className="btn-primary">Submit Transfer Request</button>
      </form>

      {loading ? <Loading /> : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="uppercase text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">Transfer</th>
                <th className="p-3">Evidence</th>
                <th className="p-3">Reason</th>
                <th className="p-3">Risk</th>
                <th className="p-3">Status</th>
                {user?.role === "ADMIN" && <th className="p-3">Actions</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {items.map((t) => (
                <tr key={t.id}>
                  <td className="p-3 font-mono">{t.id}<div className="text-slate-500">{fmtDate(t.createdAt)}</div></td>
                  <td className="p-3 font-mono text-cyan-300">{t.evidenceId}</td>
                  <td className="p-3 text-slate-300">{t.reason}</td>
                  <td className="p-3">{t.highRisk ? <StatusBadge value="HIGH" /> : <StatusBadge value="LOW" />}</td>
                  <td className="p-3"><StatusBadge value={t.status} /></td>
                  {user?.role === "ADMIN" && (
                    <td className="p-3 flex gap-1.5">
                      {t.status === "PENDING" && (
                        <>
                          <button className="btn-primary text-xs py-1 px-2" onClick={() => decide(t.id, "approve")}>Approve</button>
                          <button className="btn-danger text-xs py-1 px-2" onClick={() => decide(t.id, "reject")}>Reject</button>
                        </>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
