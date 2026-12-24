import React from "react";
import { AlertTriangle, CheckCircle2, XCircle, Clock, ShieldAlert } from "lucide-react";

export function PageHeader({ title, subtitle, actions }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-4 mb-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100 tracking-tight">{title}</h1>
        {subtitle && <p className="text-sm text-slate-400 mt-1">{subtitle}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

export function StatCard({ label, value, sub, tone = "cyan" }) {
  const ring = {
    cyan: "border-cyan-500/30 text-cyan-400",
    emerald: "border-emerald-500/30 text-emerald-400",
    amber: "border-amber-500/30 text-amber-400",
    rose: "border-rose-500/30 text-rose-400",
    slate: "border-slate-700 text-slate-300",
  }[tone] || "border-slate-800 text-slate-100";
  return (
    <div className={`panel p-4 border ${ring.split(" ")[0]}`}>
      <div className="text-xs uppercase tracking-wider text-slate-400">{label}</div>
      <div className={`text-2xl font-bold mt-1 ${ring.split(" ")[1]}`}>{value ?? "—"}</div>
      {sub && <div className="text-xs text-slate-500 mt-1">{sub}</div>}
    </div>
  );
}

export function StatusBadge({ value }) {
  const v = String(value || "UNKNOWN").toUpperCase();
  const styles = {
    INTACT: "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30",
    HEALTHY: "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30",
    ACTIVE: "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30",
    REGISTERED: "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30",
    COMMITTED: "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30",
    APPROVED: "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30",
    RESOLVED: "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30",
    CONFIRMED: "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30",
    OPEN: "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30",
    IN_PROGRESS: "bg-blue-500/15 text-blue-300 border border-blue-500/30",
    PENDING: "bg-amber-500/15 text-amber-300 border border-amber-500/30",
    PENDING_CHAIN: "bg-amber-500/15 text-amber-300 border border-amber-500/30",
    AWAITING_SECOND_APPROVAL: "bg-amber-500/15 text-amber-300 border border-amber-500/30",
    ATTENTION: "bg-amber-500/15 text-amber-300 border border-amber-500/30",
    MEDIUM: "bg-amber-500/15 text-amber-300 border border-amber-500/30",
    ACKNOWLEDGED: "bg-indigo-500/15 text-indigo-300 border border-indigo-500/30",
    FROZEN: "bg-sky-500/20 text-sky-200 border border-sky-400/40",
    COMPROMISED: "bg-rose-500/20 text-rose-300 border border-rose-500/40",
    CRITICAL: "bg-rose-500/20 text-rose-300 border border-rose-500/40",
    HIGH: "bg-orange-500/20 text-orange-300 border border-orange-500/40",
    FAILED: "bg-rose-500/20 text-rose-300 border border-rose-500/40",
    VERIFICATION_FAILED: "bg-rose-500/20 text-rose-300 border border-rose-500/40",
    REJECTED: "bg-rose-500/15 text-rose-300 border border-rose-500/30",
    REVOKED: "bg-rose-500/15 text-rose-300 border border-rose-500/30",
    SUSPENDED: "bg-amber-500/15 text-amber-300 border border-amber-500/30",
    EXPIRED: "bg-slate-700/60 text-slate-300 border border-slate-600",
    CLOSED: "bg-slate-700/60 text-slate-300 border border-slate-600",
    ARCHIVED: "bg-slate-800 text-slate-400 border border-slate-700",
    LOW: "bg-slate-700/60 text-slate-300 border border-slate-600",
    ML_MODEL: "bg-purple-500/20 text-purple-300 border border-purple-500/40",
    RULE_BASED: "bg-slate-700/60 text-slate-200 border border-slate-600",
  };
  return <span className={`badge ${styles[v] || "bg-slate-800 text-slate-300"}`}>{v}</span>;
}

export function ErrorBanner({ error, onDismiss }) {
  if (!error) return null;
  return (
    <div className="mb-4 p-3 rounded-lg bg-rose-950/60 border border-rose-500/40 text-rose-200 text-sm flex items-center justify-between gap-3">
      <div className="flex items-center gap-2">
        <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
        <span>{typeof error === "string" ? error : error.message}</span>
      </div>
      {onDismiss && (
        <button onClick={onDismiss} className="text-xs text-rose-300 hover:underline">
          Dismiss
        </button>
      )}
    </div>
  );
}

export function SuccessBanner({ message, onDismiss }) {
  if (!message) return null;
  return (
    <div className="mb-4 p-3 rounded-lg bg-emerald-950/60 border border-emerald-500/40 text-emerald-200 text-sm flex items-center justify-between gap-3">
      <div className="flex items-center gap-2">
        <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
        <span>{message}</span>
      </div>
      {onDismiss && (
        <button onClick={onDismiss} className="text-xs text-emerald-300 hover:underline">
          Dismiss
        </button>
      )}
    </div>
  );
}

export function Loading({ text = "Loading..." }) {
  return (
    <div className="panel p-8 text-center text-slate-400 text-sm flex items-center justify-center gap-2">
      <Clock className="w-4 h-4 animate-spin text-cyan-400" />
      <span>{text}</span>
    </div>
  );
}

export function EmptyState({ text = "No records found." }) {
  return <div className="panel p-8 text-center text-slate-500 text-sm">{text}</div>;
}

export function ConfirmDialog({ open, title, message, confirmLabel = "Confirm", danger = false, onConfirm, onCancel }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
      <div className="panel max-w-md w-full p-5">
        <div className="flex items-center gap-2 text-lg font-semibold text-slate-100">
          {danger ? <XCircle className="w-5 h-5 text-rose-400" /> : <AlertTriangle className="w-5 h-5 text-amber-400" />}
          <span>{title}</span>
        </div>
        <p className="text-sm text-slate-300 mt-2">{message}</p>
        <div className="flex justify-end gap-2 mt-5">
          <button className="btn-secondary" onClick={onCancel}>Cancel</button>
          <button className={danger ? "btn-danger" : "btn-primary"} onClick={onConfirm}>{confirmLabel}</button>
        </div>
      </div>
    </div>
  );
}

export const shortHash = (h, n = 8) => (h ? `${h.slice(0, n)}…${h.slice(-6)}` : "—");
export const fmtDate = (d) => (d ? new Date(d).toLocaleString() : "—");
