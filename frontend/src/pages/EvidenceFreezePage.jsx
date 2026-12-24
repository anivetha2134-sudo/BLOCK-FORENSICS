import React, { useEffect, useState } from "react";
import { api } from "../api";
import { sendContractTx, hashString } from "../wallet";
import { PageHeader, StatusBadge, ErrorBanner, SuccessBanner, Loading, fmtDate } from "../components/UI";

export default function EvidenceFreezePage({ user }) {
  const [items, setItems] = useState([]);
  const [evidences, setEvidences] = useState([]);
  const [evidenceId, setEvidenceId] = useState("");
  const [reason, setReason] = useState("");
  const [useChain, setUseChain] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function load() {
    setLoading(true);
    try {
      const [fr, ev] = await Promise.all([api.get("/freezes"), api.get("/evidence")]);
      setItems(fr.items || []);
      setEvidences(ev.items || []);
      if (!evidenceId && ev.items?.[0]) setEvidenceId(ev.items[0].id);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);

  async function freeze(e) {
    e.preventDefault();
    setError("");
    setSuccess("");
    try {
      let txHash;
      if (useChain && user?.contractAddress) {
        const tx = await sendContractTx(user.contractAddress, "freezeEvidence", [hashString(evidenceId), hashString(reason)]);
        txHash = tx.txHash;
      }
      await api.post("/freezes", { evidenceId, reason, ...(txHash ? { txHash } : {}) });
      setReason("");
      setSuccess("Evidence frozen. Modification, deletion, and transfers are blocked.");
      load();
    } catch (err) {
      setError(err.message);
    }
  }

  async function unfreeze(fr) {
    setError("");
    const unfreezeReason = window.prompt("Reason for unfreezing evidence:", "Preservation hold lifted");
    if (!unfreezeReason) return;
    try {
      let txHash;
      if (useChain && user?.contractAddress) {
        const tx = await sendContractTx(user.contractAddress, "unfreezeEvidence", [hashString(fr.evidenceId), hashString(unfreezeReason)]);
        txHash = tx.txHash;
      }
      await api.post(`/freezes/${fr.id}/unfreeze`, { reason: unfreezeReason, ...(txHash ? { txHash } : {}) });
      setSuccess("Evidence unfrozen.");
      load();
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Evidence Freeze & Legal Hold" subtitle="Freeze evidence to prevent unauthorized modification, deletion, or transfer." />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      {user?.role === "ADMIN" && (
        <form onSubmit={freeze} className="panel p-5 space-y-3">
          <h2 className="text-sm font-semibold text-sky-300">Place Evidence on Preservation Freeze</h2>
          <div className="grid md:grid-cols-2 gap-3">
            <select className="input" value={evidenceId} onChange={(e) => setEvidenceId(e.target.value)}>
              {evidences.filter((e) => !e.frozen).map((e) => <option key={e.id} value={e.id}>{e.fileName} ({e.id})</option>)}
            </select>
            <input className="input" required placeholder="Freeze / legal hold reason" value={reason} onChange={(e) => setReason(e.target.value)} />
          </div>
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input type="checkbox" checked={useChain} onChange={(e) => setUseChain(e.target.checked)} />
            <span>Also commit freeze/unfreeze on-chain via MetaMask</span>
          </label>
          <button type="submit" className="btn-primary">Freeze Evidence</button>
        </form>
      )}

      {loading ? <Loading /> : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="uppercase text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">Evidence</th>
                <th className="p-3">Reason</th>
                <th className="p-3">Frozen At</th>
                <th className="p-3">Status</th>
                {user?.role === "ADMIN" && <th className="p-3">Action</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {items.map((fr) => (
                <tr key={fr.id}>
                  <td className="p-3 font-mono text-cyan-300">{fr.evidenceId}</td>
                  <td className="p-3 text-slate-200">{fr.reason}</td>
                  <td className="p-3 text-slate-400">{fmtDate(fr.frozenAt)}</td>
                  <td className="p-3"><StatusBadge value={fr.active ? "FROZEN" : "CLOSED"} /></td>
                  {user?.role === "ADMIN" && (
                    <td className="p-3">
                      {fr.active && <button className="btn-secondary text-xs py-1 px-2" onClick={() => unfreeze(fr)}>Unfreeze</button>}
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
