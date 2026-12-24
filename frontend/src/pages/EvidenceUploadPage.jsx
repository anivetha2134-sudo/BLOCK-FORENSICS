import React, { useEffect, useState } from "react";
import { UploadCloud, CheckCircle2 } from "lucide-react";
import { api } from "../api";
import { sendContractTx } from "../wallet";
import { PageHeader, ErrorBanner, SuccessBanner, StatusBadge, shortHash } from "../components/UI";

export default function EvidenceUploadPage() {
  const [cases, setCases] = useState([]);
  const [pending, setPending] = useState([]);
  const [caseId, setCaseId] = useState("");
  const [category, setCategory] = useState("DISK_IMAGE");
  const [description, setDescription] = useState("");
  const [file, setFile] = useState(null);
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState("");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function load() {
    const [c, e] = await Promise.all([
      api.get("/cases").catch(() => ({ items: [] })),
      api.get("/evidence?status=PENDING_CHAIN").catch(() => ({ items: [] })),
    ]);
    setCases(c.items || []);
    if (!caseId && c.items?.[0]) setCaseId(c.items[0].id);
    setPending(e.items || []);
  }

  useEffect(() => { load(); }, []);

  async function commitOnChain(evId, reg) {
    setStage("Waiting for MetaMask signature to register commitment on Ethereum...");
    const { args, contractAddress } = reg;
    const { txHash } = await sendContractTx(contractAddress, "registerEvidence", [
      args.evidenceId,
      args.caseId,
      args.sha256Hash,
      args.cid,
    ]);
    setStage("Confirming on-chain transaction on backend...");
    const confirmed = await api.post(`/evidence/${evId}/confirm-registration`, { txHash });
    setSuccess(`Evidence ${confirmed.evidence.fileName} encrypted, stored, and confirmed on-chain (tx ${shortHash(txHash, 10)}).`);
    load();
  }

  async function handleUpload(e) {
    e.preventDefault();
    setError("");
    setSuccess("");
    if (!caseId || !file) return setError("Select a case and an evidence file.");
    setBusy(true);
    try {
      setStage("Hashing (SHA-256), encrypting (AES-256-GCM), and uploading to storage...");
      const fd = new FormData();
      fd.append("caseId", caseId);
      fd.append("category", category);
      fd.append("description", description);
      fd.append("file", file);
      const up = await api.upload("/evidence", fd);
      await commitOnChain(up.evidence.id, up.registration);
      setFile(null);
      setDescription("");
    } catch (err) {
      setError(err.message);
      load();
    } finally {
      setBusy(false);
      setStage("");
    }
  }

  async function retryPending(ev) {
    setError("");
    setSuccess("");
    setBusy(true);
    try {
      const reg = await api.get(`/evidence/${ev.id}/registration-params`);
      await commitOnChain(ev.id, reg);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
      setStage("");
    }
  }

  return (
    <div className="max-w-3xl space-y-6">
      <PageHeader
        title="Secure Evidence Upload"
        subtitle="SHA-256 hash → AES-256-GCM encryption → IPFS/Pinata storage → Ethereum commitment registration."
      />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      <form onSubmit={handleUpload} className="panel p-5 space-y-4">
        <div className="grid md:grid-cols-2 gap-4">
          <div>
            <label className="text-xs text-slate-400">Investigation Case</label>
            <select className="input mt-1" value={caseId} onChange={(e) => setCaseId(e.target.value)} required>
              <option value="">Select case...</option>
              {cases.map((c) => <option key={c.id} value={c.id}>{c.title} ({c.status})</option>)}
            </select>
          </div>
          <div>
            <label className="text-xs text-slate-400">Evidence Category</label>
            <input className="input mt-1" value={category} onChange={(e) => setCategory(e.target.value)} />
          </div>
        </div>

        <div>
          <label className="text-xs text-slate-400">Evidence File</label>
          <input type="file" className="input mt-1" onChange={(e) => setFile(e.target.files?.[0] || null)} required />
        </div>

        <div>
          <label className="text-xs text-slate-400">Acquisition Notes / Description</label>
          <textarea className="input mt-1" rows={2} value={description} onChange={(e) => setDescription(e.target.value)} />
        </div>

        {stage && <div className="text-xs text-cyan-300 font-medium">{stage}</div>}

        <button type="submit" disabled={busy} className="btn-primary">
          <UploadCloud className="w-4 h-4" />
          <span>{busy ? "Processing..." : "Encrypt, Upload & Register On-Chain"}</span>
        </button>
      </form>

      {pending.length > 0 && (
        <div className="panel p-5 space-y-3">
          <h2 className="text-sm font-semibold text-amber-300">Pending Blockchain Registration</h2>
          <p className="text-xs text-slate-400">These encrypted files were stored but still need a confirmed Ethereum transaction.</p>
          {pending.map((ev) => (
            <div key={ev.id} className="flex flex-wrap items-center justify-between gap-2 p-3 rounded bg-slate-900/70 border border-slate-800 text-xs">
              <div>
                <div className="font-medium text-slate-100">{ev.fileName}</div>
                <div className="font-mono text-slate-400">{ev.id} • SHA-256 {shortHash(ev.sha256)}</div>
              </div>
              <div className="flex items-center gap-2">
                <StatusBadge value={ev.status} />
                <button className="btn-primary text-xs" disabled={busy} onClick={() => retryPending(ev)}>
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>Complete On-Chain Registration</span>
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
