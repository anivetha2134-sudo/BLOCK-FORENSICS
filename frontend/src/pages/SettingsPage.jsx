import React, { useEffect, useState } from "react";
import { api } from "../api";
import { signText } from "../wallet";
import { PageHeader, StatusBadge, ErrorBanner, SuccessBanner, Loading, shortHash, fmtDate } from "../components/UI";

export default function SettingsPage({ user }) {
  const [settings, setSettings] = useState(null);
  const [admins, setAdmins] = useState([]);
  const [approvals, setApprovals] = useState([]);
  const [profile, setProfile] = useState({ displayName: "", email: "" });
  const [sessions, setSessions] = useState([]);
  const [newAdmin, setNewAdmin] = useState({ wallet: "", displayName: "" });
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function load() {
    try {
      const reqs = [api.get("/settings"), api.get("/settings/profile"), api.get("/settings/sessions")];
      if (user?.role === "ADMIN") {
        reqs.push(api.get("/admins"), api.get("/approvals"));
      }
      const [s, p, ses, adm, app] = await Promise.all(reqs);
      setSettings(s);
      setProfile({ displayName: p.displayName || "", email: p.email || "" });
      setSessions(ses.items || []);
      if (adm) setAdmins(adm.items || []);
      if (app) setApprovals(app.items || []);
    } catch (e) {
      setError(e.message);
    }
  }

  useEffect(() => { load(); }, []);

  async function saveProfile(e) {
    e.preventDefault();
    setError("");
    try {
      await api.patch("/settings/profile", profile);
      setSuccess("Profile updated.");
    } catch (err) {
      setError(err.message);
    }
  }

  async function togglePolicy(key, val) {
    setError("");
    setSuccess("");
    try {
      const res = await api.patch("/settings", { [key]: val });
      setSuccess(res.message || `Policy ${key} updated.`);
      load();
    } catch (err) {
      setError(err.message);
    }
  }

  async function addAdmin(e) {
    e.preventDefault();
    setError("");
    setSuccess("");
    try {
      const res = await api.post("/admins", newAdmin);
      setNewAdmin({ wallet: "", displayName: "" });
      setSuccess(res.message || "Admin authorized.");
      load();
    } catch (err) {
      setError(err.message);
    }
  }

  async function voteApproval(app, decision) {
    setError("");
    try {
      const { signature } = await signText(app.signMessage);
      const res = await api.post(`/approvals/${app.id}/${decision}`, { signature });
      setSuccess(res.executed ? `Approval ${app.id} executed.` : `Vote recorded (${decision}).`);
      load();
    } catch (err) {
      setError(err.message);
    }
  }

  if (!settings) return <Loading />;

  return (
    <div className="space-y-6">
      <PageHeader title="Workspace & Account Settings" subtitle="Governance policies, multi-admin approvals, blockchain & IPFS status, and active sessions." />
      <ErrorBanner error={error} onDismiss={() => setError("")} />
      <SuccessBanner message={success} onDismiss={() => setSuccess("")} />

      {/* Infrastructure status */}
      <div className="panel p-5 grid md:grid-cols-3 gap-4 text-xs">
        <div>
          <div className="text-slate-500">Workspace</div>
          <div className="font-semibold text-slate-100 mt-0.5">{settings.workspace.name}</div>
          <div className="font-mono text-slate-400 break-all mt-1">{settings.workspace.workspaceId}</div>
        </div>
        <div>
          <div className="text-slate-500">Smart Contract ({settings.workspace.networkName})</div>
          <div className="font-mono text-cyan-300 break-all mt-0.5">{settings.workspace.contractAddress}</div>
          <div className="text-slate-400 mt-1">Quorum: {settings.governance.requiredApprovals} of {settings.governance.activeAdmins} Admin(s)</div>
        </div>
        <div>
          <div className="text-slate-500">Evidence Storage (IPFS / Pinata)</div>
          <div className="mt-0.5"><StatusBadge value={settings.storage.pinataConfigured ? "ACTIVE" : "PENDING"} /></div>
          <div className="text-slate-400 mt-1">{settings.storage.note}</div>
        </div>
      </div>

      {user?.role === "ADMIN" && (
        <>
          {/* Security policies */}
          <div className="panel p-5 space-y-3">
            <h2 className="text-sm font-semibold text-cyan-300">Security & Governance Policies</h2>
            <div className="grid md:grid-cols-2 gap-3 text-xs">
              {[
                ["twoAdminApproval", "Require Two-Admin Approval for Sensitive Operations"],
                ["requireTempAccess", "Require Temporary Access Grant for Investigator Decryption"],
                ["highRiskTransferApproval", "Require Two-Admin Approval for High-Risk Transfers"],
                ["blockFrozenTransfers", "Block Transfers on Frozen Evidence"],
              ].map(([k, label]) => (
                <label key={k} className="flex items-center justify-between p-3 rounded bg-slate-900/70 border border-slate-800">
                  <span className="text-slate-200">{label}</span>
                  <input
                    type="checkbox"
                    checked={!!settings.workspace.settings[k]}
                    onChange={(e) => togglePolicy(k, e.target.checked)}
                  />
                </label>
              ))}
            </div>
          </div>

          {/* Multi-admin management */}
          <div className="panel p-5 space-y-4">
            <h2 className="text-sm font-semibold text-cyan-300">Workspace Administrators</h2>
            <form onSubmit={addAdmin} className="flex flex-wrap gap-2">
              <input className="input flex-1 font-mono text-xs" required placeholder="Admin wallet (0x...)" value={newAdmin.wallet} onChange={(e) => setNewAdmin({ ...newAdmin, wallet: e.target.value })} />
              <input className="input w-48" required placeholder="Display Name" value={newAdmin.displayName} onChange={(e) => setNewAdmin({ ...newAdmin, displayName: e.target.value })} />
              <button type="submit" className="btn-primary">Authorize Admin</button>
            </form>
            <div className="space-y-2 text-xs">
              {admins.map((a) => (
                <div key={a.id} className="flex items-center justify-between p-2.5 rounded bg-slate-900/60 border border-slate-800">
                  <div>
                    <span className="font-medium text-slate-100">{a.displayName}</span>
                    {a.isInitial && <span className="ml-2 text-cyan-400">(Initial Admin)</span>}
                    <div className="font-mono text-slate-400">{a.wallet}</div>
                  </div>
                  <StatusBadge value={a.status} />
                </div>
              ))}
            </div>
          </div>

          {/* Two-admin approval queue */}
          <div className="panel p-5 space-y-3">
            <h2 className="text-sm font-semibold text-amber-300">Governance Approval Queue</h2>
            {approvals.length === 0 ? (
              <div className="text-xs text-slate-500">No governance approval requests recorded.</div>
            ) : (
              <div className="space-y-2 text-xs">
                {approvals.map((app) => (
                  <div key={app.id} className="p-3 rounded bg-slate-900/60 border border-slate-800 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-slate-100">{app.operation}</span>
                        <StatusBadge value={app.status} />
                        <span className="text-slate-400">{app.approvals.length}/{app.requiredApprovals} approvals</span>
                      </div>
                      <div className="font-mono text-slate-500 mt-0.5">{app.id} • Expires {fmtDate(app.expiresAt)}</div>
                    </div>
                    {app.status === "PENDING" && app.signMessage && (
                      <div className="flex gap-1.5">
                        <button className="btn-primary text-xs py-1 px-2" onClick={() => voteApproval(app, "approve")}>Sign & Approve</button>
                        <button className="btn-danger text-xs py-1 px-2" onClick={() => voteApproval(app, "reject")}>Sign & Reject</button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}

      {/* User profile & sessions */}
      <div className="grid md:grid-cols-2 gap-4">
        <form onSubmit={saveProfile} className="panel p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">Account Profile</h2>
          <input className="input" placeholder="Display name" value={profile.displayName} onChange={(e) => setProfile({ ...profile, displayName: e.target.value })} />
          <input className="input" placeholder="Email" value={profile.email} onChange={(e) => setProfile({ ...profile, email: e.target.value })} />
          <button type="submit" className="btn-primary">Save Profile</button>
        </form>

        <div className="panel p-5 space-y-2 text-xs">
          <h2 className="text-sm font-semibold text-slate-200">Active Sessions</h2>
          {sessions.map((s) => (
            <div key={s.jti} className="flex items-center justify-between p-2 rounded bg-slate-900/60 border border-slate-800">
              <div>
                <div className="font-mono text-slate-200">{shortHash(s.jti, 8)} {s.current && <span className="text-emerald-400">(current)</span>}</div>
                <div className="text-slate-500">Expires {fmtDate(s.expiresAt)}</div>
              </div>
              {!s.current && (
                <button className="btn-danger text-xs py-1 px-2" onClick={() => api.post(`/settings/sessions/${s.jti}/revoke`, {}).then(load)}>
                  Revoke
                </button>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
