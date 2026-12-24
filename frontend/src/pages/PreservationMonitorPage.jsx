import React, { useEffect, useState } from "react";
import { api } from "../api";
import { PageHeader, StatCard, StatusBadge, ErrorBanner, SuccessBanner, Loading, fmtDate } from "../components/UI";

export default function PreservationMonitorPage({ user }) {
  const [data, setData] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function load() {
    try {
      setData(await api.get("/preservation"));
    } catch (e) {
      setError(e.message);
    }
  }

  useEffect(() => { load(); }, []);

  async function runCheck() {
    setError("");
    setBusy(true);
    try {
      const r = await api.post("/preservation/run", {});
      setSuccess(`Preservation check executed across ${r.checked} evidence item(s).`);
      load();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Preservation Monitor"
        subtitle="Verifies IPFS object retrieval, encrypted hash consistency, and Ethereum registration. Never displays HEALTHY without an actual check."
        actions={
          user?.role === "ADMIN" && (
            <button className="btn-primary" disabled={busy} onClick={runCheck}>
              {busy ? "Checking..." : "Run Preservation Check"}
            </button>
          )
        }
      />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      {!data ? <Loading /> : (
        <>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            <StatCard label="Monitored" value={data.summary.total} tone="cyan" />
            <StatCard label="Healthy" value={data.summary.healthy} tone="emerald" />
            <StatCard label="Attention" value={data.summary.attention} tone="amber" />
            <StatCard label="Failed" value={data.summary.failed} tone="rose" />
            <StatCard label="Failed Retrievals" value={data.summary.failedRetrievals} sub={`Last run: ${fmtDate(data.summary.lastRunAt)}`} tone="slate" />
          </div>

          <div className="panel overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="p-3">Evidence</th>
                  <th className="p-3">Storage</th>
                  <th className="p-3">Chain</th>
                  <th className="p-3">Health</th>
                  <th className="p-3">Detail</th>
                  <th className="p-3">Last Check</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.items.map((it) => (
                  <tr key={it.evidenceId}>
                    <td className="p-3 font-medium text-slate-100">{it.fileName}<div className="font-mono text-slate-500">{it.evidenceId}</div></td>
                    <td className="p-3">{it.ipfsAvailable === null ? "—" : it.ipfsAvailable ? "OK" : "MISSING"}</td>
                    <td className="p-3">{it.chainRegistered === null ? "—" : it.chainRegistered ? "OK" : "UNREGISTERED"}</td>
                    <td className="p-3"><StatusBadge value={it.health} /></td>
                    <td className="p-3 text-slate-400">{it.detail}</td>
                    <td className="p-3 text-slate-500">{fmtDate(it.checkedAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
