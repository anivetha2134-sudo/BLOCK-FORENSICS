import React, { useEffect, useState } from "react";
import { Download } from "lucide-react";
import { api } from "../api";
import { PageHeader, StatusBadge, ErrorBanner, SuccessBanner, Loading, shortHash, fmtDate } from "../components/UI";

const TYPES = [
  "CASE", "EVIDENCE", "INTEGRITY", "CUSTODY", "INVESTIGATOR_ACTIVITY",
  "TRANSFERS", "FREEZE_HISTORY", "AI_INVESTIGATION", "SECURITY_ALERTS", "PRESERVATION",
];

export default function ReportsPage() {
  const [reports, setReports] = useState([]);
  const [cases, setCases] = useState([]);
  const [evidences, setEvidences] = useState([]);
  const [type, setType] = useState("CASE");
  const [format, setFormat] = useState("PDF");
  const [subjectId, setSubjectId] = useState("");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function load() {
    setLoading(true);
    try {
      const [r, c, e] = await Promise.all([api.get("/reports"), api.get("/cases"), api.get("/evidence")]);
      setReports(r.items || []);
      setCases(c.items || []);
      setEvidences(e.items || []);
      if (!subjectId && c.items?.[0]) setSubjectId(c.items[0].id);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);

  async function generate(e) {
    e.preventDefault();
    setError("");
    setSuccess("");
    setBusy(true);
    try {
      const body = { type, format, ...(subjectId ? { subjectId } : {}) };
      const rec = await api.post("/reports", body);
      setSuccess(`Generated ${rec.type} report (${rec.format}, SHA-256 ${shortHash(rec.sha256)}).`);
      load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Forensic Reports" subtitle="Workspace-authorized PDF and JSON forensic reports with cryptographic digests." />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      <form onSubmit={generate} className="panel p-5 flex flex-wrap items-end gap-3">
        <div className="w-52">
          <label className="text-xs text-slate-400">Report Type</label>
          <select className="input mt-1" value={type} onChange={(e) => {
            const t = e.target.value;
            setType(t);
            if (t === "CASE") setSubjectId(cases[0]?.id || "");
            else if (["EVIDENCE", "INTEGRITY", "CUSTODY"].includes(t)) setSubjectId(evidences[0]?.id || "");
            else setSubjectId("");
          }}>
            {TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </div>

        <div className="w-32">
          <label className="text-xs text-slate-400">Format</label>
          <select className="input mt-1" value={format} onChange={(e) => setFormat(e.target.value)}>
            <option value="PDF">PDF</option>
            <option value="JSON">JSON</option>
          </select>
        </div>

        {type === "CASE" && (
          <div className="flex-1 min-w-[200px]">
            <label className="text-xs text-slate-400">Case</label>
            <select className="input mt-1" value={subjectId} onChange={(e) => setSubjectId(e.target.value)} required>
              {cases.map((c) => <option key={c.id} value={c.id}>{c.title}</option>)}
            </select>
          </div>
        )}

        {["EVIDENCE", "INTEGRITY", "CUSTODY"].includes(type) && (
          <div className="flex-1 min-w-[200px]">
            <label className="text-xs text-slate-400">Evidence</label>
            <select className="input mt-1" value={subjectId} onChange={(e) => setSubjectId(e.target.value)} required>
              {evidences.map((ev) => <option key={ev.id} value={ev.id}>{ev.fileName}</option>)}
            </select>
          </div>
        )}

        <button type="submit" disabled={busy} className="btn-primary">{busy ? "Generating..." : "Generate Report"}</button>
      </form>

      {loading ? <Loading /> : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="uppercase text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">Report ID</th>
                <th className="p-3">Type</th>
                <th className="p-3">Format</th>
                <th className="p-3">SHA-256</th>
                <th className="p-3">Generated</th>
                <th className="p-3">Download</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {reports.map((r) => (
                <tr key={r.id}>
                  <td className="p-3 font-mono text-cyan-300">{r.id}</td>
                  <td className="p-3 font-medium">{r.type}</td>
                  <td className="p-3"><StatusBadge value={r.format} /></td>
                  <td className="p-3 font-mono text-slate-400">{shortHash(r.sha256, 10)}</td>
                  <td className="p-3 text-slate-500">{fmtDate(r.createdAt)}</td>
                  <td className="p-3">
                    <button className="btn-secondary text-xs py-1 px-2" onClick={() => api.download(`/reports/${r.id}/download`, `${r.id}.${r.format.toLowerCase()}`)}>
                      <Download className="w-3.5 h-3.5" />
                      <span>Download</span>
                    </button>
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
