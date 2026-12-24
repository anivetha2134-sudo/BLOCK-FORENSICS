import React, { useEffect, useState } from "react";
import { api } from "../api";
import { sendContractTx } from "../wallet";
import { PageHeader, StatusBadge, ErrorBanner, SuccessBanner, Loading, shortHash } from "../components/UI";

export default function InvestigatorsPage({ user }) {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [form, setForm] = useState({ wallet: "", displayName: "", email: "", department: "" });
  const [onchainAuth, setOnchainAuth] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function load() {
    setLoading(true);
    try {
      const d = await api.get("/investigators");
      setItems(d.items || []);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);

  async function addInvestigator(e) {
    e.preventDefault();
    setError("");
    setSuccess("");
    try {
      let authorizeTx;
      if (onchainAuth && user?.contractAddress) {
        const tx = await sendContractTx(user.contractAddress, "authorizeInvestigator", [form.wallet.trim()]);
        authorizeTx = tx.txHash;
      }
      await api.post("/investigators", {
        wallet: form.wallet.trim(),
        displayName: form.displayName.trim(),
        ...(form.email ? { email: form.email.trim() } : {}),
        ...(form.department ? { department: form.department.trim() } : {}),
        ...(authorizeTx ? { authorizeTx } : {}),
      });
      setForm({ wallet: "", displayName: "", email: "", department: "" });
      setSuccess("Investigator authorized in workspace.");
      load();
    } catch (err) {
      setError(err.message);
    }
  }

  async function action(id, act) {
    setError("");
    try {
      await api.post(`/investigators/${id}/${act}`);
      setSuccess(`Investigator ${act} completed.`);
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Investigator Management" subtitle="Authorize, suspend, reactivate, and revoke workspace investigators." />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      <form onSubmit={addInvestigator} className="panel p-5 space-y-3">
        <h2 className="text-sm font-semibold text-cyan-300">Authorize New Investigator</h2>
        <div className="grid md:grid-cols-2 gap-3">
          <input className="input font-mono text-xs" placeholder="Wallet address (0x...)" required value={form.wallet} onChange={(e) => setForm({ ...form, wallet: e.target.value })} />
          <input className="input" placeholder="Full Name / Display Name" required value={form.displayName} onChange={(e) => setForm({ ...form, displayName: e.target.value })} />
          <input className="input" placeholder="Email (optional)" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
          <input className="input" placeholder="Department / Unit" value={form.department} onChange={(e) => setForm({ ...form, department: e.target.value })} />
        </div>
        <label className="flex items-center gap-2 text-xs text-slate-300">
          <input type="checkbox" checked={onchainAuth} onChange={(e) => setOnchainAuth(e.target.checked)} />
          <span>Also call smart contract authorizeInvestigator() via MetaMask</span>
        </label>
        <button type="submit" className="btn-primary">Add Investigator</button>
      </form>

      {loading ? <Loading /> : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="uppercase text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">Investigator</th>
                <th className="p-3">Wallet</th>
                <th className="p-3">Cases</th>
                <th className="p-3">Status</th>
                <th className="p-3">Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {items.map((i) => (
                <tr key={i.id}>
                  <td className="p-3 font-medium text-slate-100">{i.displayName}<div className="text-slate-500">{i.profile?.department || "—"}</div></td>
                  <td className="p-3 font-mono text-cyan-300">{shortHash(i.wallet, 10)}</td>
                  <td className="p-3">{i.assignedCaseCount}</td>
                  <td className="p-3"><StatusBadge value={i.status} /></td>
                  <td className="p-3 flex flex-wrap gap-1.5">
                    {i.status === "ACTIVE" && <button className="btn-secondary text-xs py-1 px-2" onClick={() => action(i.id, "suspend")}>Suspend</button>}
                    {i.status === "SUSPENDED" && <button className="btn-primary text-xs py-1 px-2" onClick={() => action(i.id, "reactivate")}>Reactivate</button>}
                    {i.status !== "REVOKED" && <button className="btn-danger text-xs py-1 px-2" onClick={() => action(i.id, "revoke")}>Revoke</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
