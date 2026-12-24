import React, { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { api } from "../api";
import { PageHeader, StatusBadge, ErrorBanner, Loading, fmtDate } from "../components/UI";

export default function IntegrityVerificationPage() {
  const [items, setItems] = useState([]);
  const [selectedId, setSelectedId] = useState("");
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    api.get("/evidence").then((d) => {
      setItems(d.items || []);
      if (d.items?.[0]) setSelectedId(d.items[0].id);
    }).catch((e) => setError(e.message)).finally(() => setLoading(false));
  }, []);

  async function runVerification() {
    if (!selectedId) return;
    setError("");
    setBusy(true);
    try {
      const res = await api.post(`/evidence/${selectedId}/verify`);
      setResult(res.verification);
      const refreshed = await api.get("/evidence");
      setItems(refreshed.items || []);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Integrity Verification Engine"
        subtitle="Retrieves encrypted evidence from IPFS, decrypts via AES-256-GCM, recomputes SHA-256, and verifies against Ethereum commitment."
      />
      <ErrorBanner error={error} onDismiss={() => setError("")} />

      {loading ? <Loading /> : (
        <div className="panel p-5 flex flex-wrap items-end gap-3">
          <div className="flex-1 min-w-[240px]">
            <label className="text-xs text-slate-400">Select Authorized Evidence</label>
            <select className="input mt-1" value={selectedId} onChange={(e) => setSelectedId(e.target.value)}>
              {items.map((e) => (
                <option key={e.id} value={e.id}>{e.fileName} ({e.id}) — {e.integrity}</option>
              ))}
            </select>
          </div>
          <button className="btn-primary" disabled={busy || !selectedId} onClick={runVerification}>
            <ShieldCheck className="w-4 h-4" />
            <span>{busy ? "Verifying Cryptographically..." : "Run Integrity Verification"}</span>
          </button>
        </div>
      )}

      {result && (
        <div className="panel p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-100">Cryptographic Verification Result</h2>
            <StatusBadge value={result.result} />
          </div>
          <p className="text-xs text-slate-300">{result.reason}</p>
          <div className="grid md:grid-cols-2 gap-3 text-xs font-mono">
            <div className="p-3 rounded bg-slate-950 border border-slate-800 space-y-1.5">
              <div><span className="text-slate-500">Original SHA-256:</span><div className="text-cyan-300 break-all">{result.originalHash}</div></div>
              <div><span className="text-slate-500">Recalculated SHA-256:</span><div className="text-emerald-300 break-all">{result.recalculatedHash || "—"}</div></div>
              <div><span className="text-slate-500">Blockchain Commitment:</span><div className="text-slate-200 break-all">{result.chainCommitment || "—"}</div></div>
            </div>
            <div className="p-3 rounded bg-slate-950 border border-slate-800 space-y-1.5">
              <div><span className="text-slate-500">IPFS CID:</span><div className="text-slate-200 break-all">{result.cid}</div></div>
              <div><span className="text-slate-500">Chain Match:</span> <span className={result.chainMatch ? "text-emerald-400" : "text-rose-400"}>{String(!!result.chainMatch)}</span></div>
              <div><span className="text-slate-500">Verified By:</span> <span className="text-slate-200">{result.verifiedByWallet}</span></div>
              <div><span className="text-slate-500">Verified At:</span> <span className="text-slate-200">{fmtDate(result.verifiedAt)}</span></div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
