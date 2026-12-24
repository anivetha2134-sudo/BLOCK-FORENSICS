const express = require("express");
const { z } = require("zod");
const M = require("../../models");
const { wrap, parse, requireRole, HttpError, clean } = require("../../middleware");
const { audit } = require("../../services/core");
const { scanWorkspaceAlerts } = require("../../services/alertRules");

const router = express.Router();

router.get("/", wrap(async (req, res) => {
  const q = parse(z.object({
    severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW"]).optional(),
    status: z.enum(["OPEN", "ACKNOWLEDGED", "RESOLVED"]).optional(),
    category: z.string().max(80).optional(),
    evidenceId: z.string().optional(),
  }), req.query);
  const f = { workspaceId: req.ws.workspaceId };
  if (req.user.role === "INVESTIGATOR") {
    const mine = await M.Case.find({ workspaceId: req.ws.workspaceId, assignedInvestigators: req.user.id }).select("id");
    f.$or = [{ caseId: { $in: mine.map((c) => c.id) } }, { actorId: req.user.id }];
  }
  for (const k of ["severity", "status", "category", "evidenceId"]) if (q[k]) f[k] = q[k];
  const items = await M.AIAlert.find(f).sort({ createdAt: -1 }).limit(100);
  res.json({ items: items.map(clean) });
}));

router.get("/summary", wrap(async (req, res) => {
  const f = { workspaceId: req.ws.workspaceId };
  if (req.user.role === "INVESTIGATOR") {
    const mine = await M.Case.find({ workspaceId: req.ws.workspaceId, assignedInvestigators: req.user.id }).select("id");
    f.$or = [{ caseId: { $in: mine.map((c) => c.id) } }, { actorId: req.user.id }];
  }
  const alerts = await M.AIAlert.find(f).select("severity status");
  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  const byStatus = { OPEN: 0, ACKNOWLEDGED: 0, RESOLVED: 0 };
  for (const a of alerts) {
    if (bySeverity[a.severity] !== undefined) bySeverity[a.severity]++;
    if (byStatus[a.status] !== undefined) byStatus[a.status]++;
  }
  res.json({ total: alerts.length, bySeverity, byStatus });
}));

router.post("/scan", requireRole("ADMIN"), wrap(async (req, res) => {
  const created = await scanWorkspaceAlerts(req.ws.workspaceId);
  await audit(req, "ALERT_RULES_SCAN", { resource: "alerts", details: { created: created.length } });
  res.json({ scanned: true, created: created.length, alerts: created.map(clean) });
}));

router.post("/:id/acknowledge", requireRole("ADMIN"), wrap(async (req, res) => {
  const a = await M.AIAlert.findOneAndUpdate(
    { workspaceId: req.ws.workspaceId, id: req.params.id, status: "OPEN" },
    { $set: { status: "ACKNOWLEDGED" } },
    { new: true }
  );
  if (!a) throw new HttpError(404, "Open alert not found", "NOT_FOUND");
  await audit(req, "ALERT_ACKNOWLEDGED", { resource: "alert", resourceId: a.id });
  res.json(clean(a));
}));

router.post("/:id/resolve", requireRole("ADMIN"), wrap(async (req, res) => {
  const b = parse(z.object({ notes: z.string().trim().min(2).max(1000) }).strict(), req.body);
  const a = await M.AIAlert.findOneAndUpdate(
    { workspaceId: req.ws.workspaceId, id: req.params.id },
    { $set: { status: "RESOLVED", resolutionNotes: b.notes, resolvedBy: req.user.id, resolvedAt: new Date() } },
    { new: true }
  );
  if (!a) throw new HttpError(404, "Alert not found", "NOT_FOUND");
  await audit(req, "ALERT_RESOLVED", { resource: "alert", resourceId: a.id, details: { notes: b.notes } });
  res.json(clean(a));
}));

module.exports = router;
