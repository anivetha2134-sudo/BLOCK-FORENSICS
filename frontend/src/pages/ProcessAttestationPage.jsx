import React, { useEffect, useState } from "react";
import { api } from "../api";
import { sendContractTx } from "../wallet";
import { PageHeader, StatusBadge, ErrorBanner, SuccessBanner, Loading, shortHash, fmtDate } from "../components/UI";

const PROCESSES = [
  "EVIDENCE_ACQUISITION", "HASH_CALCULATION", "EVIDENCE_ENCRYPTION", "EVIDENCE_PRESERVATION",
  "MALWARE_ANALYSIS", "MEMORY_ANALYSIS", "INTEGRITY_VERIFICATION", "EVIDENCE_TRANSFER",
];

export default function ProcessAttestationPage() {
  const [evidences, setEvidences] = useState([]);
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [form, setForm] = useState({ evidenceId: "", processName: "MEMORY_ANALYSIS", tool: "", toolVersion: "", inputHash: "", outputHash: "", notes: "" });
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function load() {
    setLoading(true);
    try {
      const [e, a] = await Promise.all([api.get("/evidence"), api.get("/attestations")]);
      setEvidences(e.items || []);
      setItems(a.items || []);
      if (!form.evidenceId && e.items?.[0]) {
        setForm((f) => ({ ...f, evidenceId: e.items[0].id, inputHash: e.items[0].sha256 }));
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);

  async function createAttestation(e) {
    e.preventDefault();
    setError("");
    setSuccess("");
    try {
      const payload = { ...form };
      if (!payload.outputHash) delete payload.outputHash;
      await api.post("/attestations", payload);
      setSuccess("Forensic process attestation recorded.");
      setForm((f) => ({ ...f, tool: "", toolVersion: "", outputHash: "", notes: "" }));
      load();
    } catch (err) {
      setError(err.message);
    }
  }

  async function commitOnChain(att) {
    setError("");
    try {
      const p = att.registration;
      const { txHash } = await sendContractTx(p.contractAddress, "attestProcess", [
        p.args.processId, p.args.evidenceId, p.args.inputHash, p.args.outputHash, p.args.processNameHash,
      ]);
      await api.post(`/attestations/${att.id}/commit`, { txHash });
      setSuccess("Process attestation committed on-chain.");
      load();
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Process Attestation" subtitle="Verifiable attestation records for platform-executed and investigator-declared forensic operations." />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      <form onSubmit={createAttestation} className="panel p-5 space-y-3">
        <h2 className="text-sm font-semibold text-cyan-300">Record Forensic Process Attestation</h2>
        <div className="grid md:grid-cols-3 gap-3">
          <select className="input" value={form.evidenceId} onChange={(e) => {
            const ev = evidences.find((x) => x.id === e.target.value);
            setForm({ ...form, evidenceId: e.target.value, inputHash: ev?.sha256 || "" });
          }}>
            {evidences.map((e) => <option key={e.id} value={e.id}>{e.fileName}</option>)}
          </select>
          <select className="input" value={form.processName} onChange={(e) => setForm({ ...form, processName: e.target.value })}>
            {PROCESSES.map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
          <input className="input" placeholder="Tool name (e.g. Volatility3)" required value={form.tool} onChange={(e) => setForm({ ...form, tool: e.target.value })} />
        </div>
        <div className="grid md:grid-cols-2 gap-3">
          <input className="input font-mono text-xs" placeholder="Input SHA-256 (64 hex)" required value={form.inputHash} onChange={(e) => setForm({ ...form, inputHash: e.target.value })} />
          <input className="input font-mono text-xs" placeholder="Output SHA-256 (optional)" value={form.outputHash} onChange={(e) => setForm({ ...form, outputHash: e.target.value })} />
        </div>
        <button type="submit" className="btn-primary">Record Attestation</button>
      </form>

      {loading ? <Loading /> : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="uppercase text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">Process</th>
                <th className="p-3">Evidence</th>
                <th className="p-3">Tool / Source</th>
                <th className="p-3">Input Hash</th>
                <th className="p-3">Status</th>
                <th className="p-3">Chain</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {items.map((a) => (
                <tr key={a.id}>
                  <td className="p-3 font-medium text-slate-100">{a.processName}<div className="text-slate-500">{fmtDate(a.executedAt)}</div></td>
                  <td className="p-3 font-mono text-slate-300">{a.evidenceId}</td>
                  <td className="p-3">{a.tool} <span className="text-slate-500">({a.executedBy})</span></td>
                  <td className="p-3 font-mono text-cyan-300">{shortHash(a.inputHash)}</td>
                  <td className="p-3"><StatusBadge value={a.status} /></td>
                  <td className="p-3">
                    {a.txHash ? <span className="font-mono text-emerald-300">{shortHash(a.txHash)}</span> : (
                      <button className="btn-secondary text-xs py-1 px-2" onClick={() => commitOnChain(a)}>Commit On-Chain</button>
                    )}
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
