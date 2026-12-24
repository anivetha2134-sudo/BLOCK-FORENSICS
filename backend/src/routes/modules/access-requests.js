const express = require("express");
const { z } = require("zod");
const M = require("../../models");
const { wrap, parse, requireRole, HttpError, clean } = require("../../middleware");
const { audit, notify, notifyAdmins, addCustody, raiseAlert } = require("../../services/core");
const { getAuthorizedEvidence, expireGrants } = require("../../services/access");

const router = express.Router();

router.get("/", wrap(async (req, res) => {
  await expireGrants(req.ws.workspaceId);
  const q = parse(z.object({
    status: z.enum(["PENDING", "APPROVED", "REJECTED", "REVOKED", "EXPIRED"]).optional(),
    evidenceId: z.string().optional(),
  }), req.query);
  const f = { workspaceId: req.ws.workspaceId };
  if (req.user.role === "INVESTIGATOR") f.investigatorId = req.user.id;
  if (q.status) f.status = q.status;
  if (q.evidenceId) f.evidenceId = q.evidenceId;
  const items = await M.AccessRequest.find(f).sort({ createdAt: -1 }).limit(100);
  res.json({ items: items.map(clean) });
}));

router.post("/", wrap(async (req, res) => {
  const b = parse(z.object({
    evidenceId: z.string().min(1),
    reason: z.string().trim().min(3).max(1000),
    hours: z.coerce.number().min(0.1).max(720).default(24),
  }).strict(), req.body);

  const ev = await getAuthorizedEvidence(req, b.evidenceId);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  const maxHours = req.ws.settings.maxTempAccessHours || 72;
  if (b.hours > maxHours) {
    throw new HttpError(400, `Requested duration exceeds workspace maximum of ${maxHours} hours`, "DURATION_EXCEEDED");
  }

  const ar = await M.AccessRequest.create({
    workspaceId: req.ws.workspaceId,
    investigatorId: req.user.id,
    investigatorWallet: req.user.wallet,
    evidenceId: ev.id,
    caseId: ev.caseId,
    reason: b.reason,
    requestedHours: b.hours,
    status: "PENDING",
  });
  await addCustody(req.ws.workspaceId, ev, "TEMP_ACCESS_REQUESTED", { actor: req.user, details: { requestId: ar.id, hours: b.hours, reason: b.reason } });
  await audit(req, "ACCESS_REQUESTED", { resource: "access_request", resourceId: ar.id, details: { evidenceId: ev.id, hours: b.hours } });
  await notifyAdmins(req.ws.workspaceId, "Temporary access requested", `${req.user.displayName || req.user.wallet} requested ${b.hours}h access to ${ev.fileName}`, { type: "ACCESS_REQUEST", link: "/temporary-access" });
  res.status(201).json(clean(ar));
}));

router.post("/:id/approve", requireRole("ADMIN"), wrap(async (req, res) => {
  const b = parse(z.object({
    hours: z.coerce.number().min(0.1).max(720).optional(),
    note: z.string().max(500).optional(),
  }).strict(), req.body || {});

  const ar = await M.AccessRequest.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id });
  if (!ar) throw new HttpError(404, "Access request not found", "NOT_FOUND");
  if (ar.status !== "PENDING") throw new HttpError(409, `Access request is already ${ar.status}`, "NOT_PENDING");

  const hours = b.hours ?? ar.requestedHours;
  const maxHours = req.ws.settings.maxTempAccessHours || 72;
  if (hours > maxHours) throw new HttpError(400, `Approved duration exceeds workspace maximum of ${maxHours} hours`, "DURATION_EXCEEDED");

  const now = new Date();
  ar.status = "APPROVED";
  ar.approvedBy = req.user.id;
  ar.decidedAt = now;
  ar.decisionNote = b.note || "";
  ar.startTime = now;
  ar.expiryTime = new Date(now.getTime() + hours * 3600 * 1000);
  await ar.save();

  const ev = await M.Evidence.findOne({ workspaceId: req.ws.workspaceId, id: ar.evidenceId });
  if (ev) {
    await addCustody(req.ws.workspaceId, ev, "TEMP_ACCESS_APPROVED", { actor: req.user, details: { requestId: ar.id, investigatorId: ar.investigatorId, expiryTime: ar.expiryTime } });
  }
  await audit(req, "ACCESS_APPROVED", { resource: "access_request", resourceId: ar.id, details: { evidenceId: ar.evidenceId, hours } });
  await notify(req.ws.workspaceId, ar.investigatorId, "Temporary access approved", `Access granted for ${hours}h (expires ${ar.expiryTime.toISOString()})`, { type: "ACCESS_REQUEST", link: "/temporary-access" });
  res.json(clean(ar));
}));

router.post("/:id/reject", requireRole("ADMIN"), wrap(async (req, res) => {
  const b = parse(z.object({ note: z.string().max(500).optional() }).strict(), req.body || {});
  const ar = await M.AccessRequest.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id });
  if (!ar) throw new HttpError(404, "Access request not found", "NOT_FOUND");
  if (ar.status !== "PENDING") throw new HttpError(409, `Access request is already ${ar.status}`, "NOT_PENDING");

  ar.status = "REJECTED";
  ar.approvedBy = req.user.id;
  ar.decidedAt = new Date();
  ar.decisionNote = b.note || "";
  await ar.save();

  await audit(req, "ACCESS_REJECTED", { resource: "access_request", resourceId: ar.id });
  await notify(req.ws.workspaceId, ar.investigatorId, "Temporary access rejected", b.note || "Your temporary access request was rejected", { type: "ACCESS_REQUEST", link: "/temporary-access" });
  res.json(clean(ar));
}));

router.post("/:id/revoke", requireRole("ADMIN"), wrap(async (req, res) => {
  const ar = await M.AccessRequest.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id });
  if (!ar) throw new HttpError(404, "Access request not found", "NOT_FOUND");
  if (ar.status !== "APPROVED") throw new HttpError(409, "Only approved grants can be revoked", "NOT_APPROVED");

  ar.revoked = true;
  ar.status = "REVOKED";
  ar.revokedAt = new Date();
  ar.revokedBy = req.user.id;
  await ar.save();

  const ev = await M.Evidence.findOne({ workspaceId: req.ws.workspaceId, id: ar.evidenceId });
  if (ev) {
    await addCustody(req.ws.workspaceId, ev, "TEMP_ACCESS_REVOKED", { actor: req.user, details: { requestId: ar.id, investigatorId: ar.investigatorId } });
  }
  await audit(req, "ACCESS_REVOKED", { resource: "access_request", resourceId: ar.id });
  await notify(req.ws.workspaceId, ar.investigatorId, "Temporary access revoked", "An administrator revoked your temporary evidence access", { type: "ACCESS_REQUEST", link: "/temporary-access" });
  res.json(clean(ar));
}));

module.exports = router;
