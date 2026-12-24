import React, { useEffect, useState } from "react";
import { api } from "../api";
import { PageHeader, StatusBadge, ErrorBanner, SuccessBanner, Loading, fmtDate } from "../components/UI";

export default function TemporaryAccessPage({ user }) {
  const [items, setItems] = useState([]);
  const [evidences, setEvidences] = useState([]);
  const [form, setForm] = useState({ evidenceId: "", reason: "", hours: 24 });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function load() {
    setLoading(true);
    try {
      const [ar, ev] = await Promise.all([api.get("/access-requests"), api.get("/evidence")]);
      setItems(ar.items || []);
      setEvidences(ev.items || []);
      if (!form.evidenceId && ev.items?.[0]) setForm((f) => ({ ...f, evidenceId: ev.items[0].id }));
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);

  async function submitRequest(e) {
    e.preventDefault();
    setError("");
    try {
      await api.post("/access-requests", { ...form, hours: Number(form.hours) });
      setForm((f) => ({ ...f, reason: "" }));
      setSuccess("Temporary access request submitted.");
      load();
    } catch (err) {
      setError(err.message);
    }
  }

  async function decide(id, act) {
    setError("");
    try {
      await api.post(`/access-requests/${id}/${act}`, {});
      setSuccess(`Request ${act}ed.`);
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Temporary Access Management" subtitle="Time-bounded evidence decryption & verification grants enforced strictly by the backend." />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      <form onSubmit={submitRequest} className="panel p-5 space-y-3">
        <h2 className="text-sm font-semibold text-cyan-300">Request Temporary Evidence Access</h2>
        <div className="grid md:grid-cols-3 gap-3">
          <select className="input" value={form.evidenceId} onChange={(e) => setForm({ ...form, evidenceId: e.target.value })}>
            {evidences.map((e) => <option key={e.id} value={e.id}>{e.fileName} ({e.id})</option>)}
          </select>
          <input type="number" min="1" max="720" className="input" value={form.hours} onChange={(e) => setForm({ ...form, hours: e.target.value })} placeholder="Duration (hours)" />
          <input className="input" required placeholder="Forensic justification" value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
        </div>
        <button type="submit" className="btn-primary">Submit Access Request</button>
      </form>

      {loading ? <Loading /> : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="uppercase text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">Request</th>
                <th className="p-3">Evidence</th>
                <th className="p-3">Reason</th>
                <th className="p-3">Expires</th>
                <th className="p-3">Status</th>
                {user?.role === "ADMIN" && <th className="p-3">Actions</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {items.map((r) => (
                <tr key={r.id}>
                  <td className="p-3 font-mono">{r.id}<div className="text-slate-500">{r.investigatorWallet?.slice(0, 10)}…</div></td>
                  <td className="p-3 font-mono text-cyan-300">{r.evidenceId}</td>
                  <td className="p-3 text-slate-300">{r.reason}</td>
                  <td className="p-3 text-slate-400">{fmtDate(r.expiryTime)}</td>
                  <td className="p-3"><StatusBadge value={r.status} /></td>
                  {user?.role === "ADMIN" && (
                    <td className="p-3 flex gap-1.5">
                      {r.status === "PENDING" && (
                        <>
                          <button className="btn-primary text-xs py-1 px-2" onClick={() => decide(r.id, "approve")}>Approve</button>
                          <button className="btn-danger text-xs py-1 px-2" onClick={() => decide(r.id, "reject")}>Reject</button>
                        </>
                      )}
                      {r.status === "APPROVED" && (
                        <button className="btn-danger text-xs py-1 px-2" onClick={() => decide(r.id, "revoke")}>Revoke</button>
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
