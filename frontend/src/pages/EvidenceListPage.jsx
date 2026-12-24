import React, { useEffect, useState } from "react";
import { Download, Search, Trash2 } from "lucide-react";
import { api } from "../api";
import { PageHeader, StatusBadge, ErrorBanner, SuccessBanner, Loading, EmptyState, ConfirmDialog, shortHash, fmtDate } from "../components/UI";

export default function EvidenceListPage({ user }) {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [q, setQ] = useState("");
  const [integrity, setIntegrity] = useState("");
  const [detail, setDetail] = useState(null);
  const [deleteTarget, setDeleteTarget] = useState(null);

  async function load() {
    setLoading(true);
    try {
      const p = new URLSearchParams();
      if (q) p.set("q", q);
      if (integrity) p.set("integrity", integrity);
      const data = await api.get(`/evidence?${p.toString()}`);
      setItems(data.items || []);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, [integrity]);

  async function openDetail(id) {
    setError("");
    try {
      setDetail(await api.get(`/evidence/${id}`));
    } catch (e) {
      setError(e.message);
    }
  }

  async function handleDownload(ev) {
    setError("");
    try {
      await api.download(`/evidence/${ev.id}/download`, ev.fileName);
      setSuccess(`Downloaded and verified ${ev.fileName}`);
    } catch (e) {
      setError(e.message);
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    try {
      await api.del(`/evidence/${deleteTarget.id}`);
      setSuccess("Draft evidence removed.");
      setDeleteTarget(null);
      setDetail(null);
      load();
    } catch (e) {
      setError(e.message);
      setDeleteTarget(null);
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader title="Evidence Management" subtitle="Encrypted digital evidence inventory with SHA-256, IPFS CID, and Ethereum commitments." />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      <div className="flex flex-wrap gap-2">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input className="input pl-9" placeholder="Search by filename, ID, SHA-256, or CID..." value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === "Enter" && load()} />
        </div>
        <select className="input w-48" value={integrity} onChange={(e) => setIntegrity(e.target.value)}>
          <option value="">All Integrity States</option>
          <option value="INTACT">INTACT</option>
          <option value="COMPROMISED">COMPROMISED</option>
          <option value="VERIFICATION_FAILED">VERIFICATION_FAILED</option>
          <option value="PENDING">PENDING</option>
        </select>
        <button className="btn-secondary" onClick={load}>Filter</button>
      </div>

      {loading ? <Loading /> : items.length === 0 ? <EmptyState text="No evidence items found." /> : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">File</th>
                <th className="p-3">Case</th>
                <th className="p-3">SHA-256</th>
                <th className="p-3">IPFS CID</th>
                <th className="p-3">Status</th>
                <th className="p-3">Integrity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {items.map((ev) => (
                <tr key={ev.id} onClick={() => openDetail(ev.id)} className="hover:bg-slate-800/40 cursor-pointer">
                  <td className="p-3">
                    <div className="font-medium text-slate-100">{ev.fileName}</div>
                    <div className="text-xs text-slate-500 font-mono">{ev.id} • {(ev.fileSize / 1024).toFixed(1)} KB</div>
                  </td>
                  <td className="p-3 font-mono text-xs text-slate-300">{ev.caseId}</td>
                  <td className="p-3 font-mono text-xs text-cyan-300">{shortHash(ev.sha256, 10)}</td>
                  <td className="p-3 font-mono text-xs text-slate-300">{shortHash(ev.cid, 10)}</td>
                  <td className="p-3"><StatusBadge value={ev.status} /></td>
                  <td className="p-3"><StatusBadge value={ev.integrity} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {detail && (
        <div className="panel p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-lg font-semibold text-slate-100">{detail.evidence.fileName}</h2>
              <div className="text-xs font-mono text-slate-400">{detail.evidence.id} • Uploaded {fmtDate(detail.evidence.createdAt)}</div>
            </div>
            <div className="flex items-center gap-2">
              <button className="btn-primary text-xs" onClick={() => handleDownload(detail.evidence)}>
                <Download className="w-4 h-4" />
                <span>Decrypt & Download</span>
              </button>
              {user?.role === "ADMIN" && detail.evidence.status === "PENDING_CHAIN" && !detail.evidence.frozen && (
                <button className="btn-danger text-xs" onClick={() => setDeleteTarget(detail.evidence)}>
                  <Trash2 className="w-4 h-4" />
                  <span>Delete Draft</span>
                </button>
              )}
            </div>
          </div>

          <div className="grid md:grid-cols-2 gap-3 text-xs">
            <div className="p-3 rounded bg-slate-950 border border-slate-800 space-y-1">
              <div><span className="text-slate-500">Original SHA-256:</span> <span className="font-mono text-cyan-300 break-all">{detail.evidence.sha256}</span></div>
              <div><span className="text-slate-500">Encrypted SHA-256:</span> <span className="font-mono text-slate-300 break-all">{detail.evidence.encryptedSha256}</span></div>
              <div><span className="text-slate-500">IPFS CID ({detail.evidence.storageProvider}):</span> <span className="font-mono text-slate-300 break-all">{detail.evidence.cid}</span></div>
              <div><span className="text-slate-500">Blockchain Tx:</span> <span className="font-mono text-emerald-300 break-all">{detail.evidence.txHash || "Pending registration"}</span></div>
            </div>
            <div className="p-3 rounded bg-slate-950 border border-slate-800 space-y-1">
              <div><span className="text-slate-500">Detected Type:</span> <span className="text-slate-200">{detail.metadata?.detectedType || "—"}</span></div>
              <div><span className="text-slate-500">Byte Entropy:</span> <span className="text-slate-200">{detail.metadata?.entropy ?? "—"} / 8.0</span></div>
              <div><span className="text-slate-500">Extension Mismatch:</span> <span className={detail.metadata?.extensionMismatch ? "text-rose-400 font-semibold" : "text-emerald-400"}>{String(!!detail.metadata?.extensionMismatch)}</span></div>
              <div><span className="text-slate-500">Content Access:</span> <span className="text-slate-200">{detail.contentAccess?.allowed ? "Authorized" : detail.contentAccess?.reason}</span></div>
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={!!deleteTarget}
        title="Delete Unregistered Evidence Draft"
        message={`Delete draft "${deleteTarget?.fileName}"? Custody history is preserved.`}
        confirmLabel="Delete"
        danger
        onConfirm={handleDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
