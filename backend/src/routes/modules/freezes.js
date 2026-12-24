const express = require("express");
const { z } = require("zod");
const M = require("../../models");
const chain = require("../../services/chain");
const { wrap, parse, HttpError, clean } = require("../../middleware");
const { audit, notify, notifyAdmins, addCustody, raiseAlert } = require("../../services/core");

const router = express.Router();

router.get("/", wrap(async (req, res) => {
  const q = parse(z.object({
    evidenceId: z.string().optional(),
    active: z.enum(["true", "false"]).optional(),
  }), req.query);
  const f = { workspaceId: req.ws.workspaceId };
  if (req.user.role === "INVESTIGATOR") {
    const mine = await M.Case.find({ workspaceId: req.ws.workspaceId, assignedInvestigators: req.user.id }).select("id");
    f.caseId = { $in: mine.map((c) => c.id) };
  }
  if (q.evidenceId) f.evidenceId = q.evidenceId;
  if (q.active !== undefined) f.active = q.active === "true";
  const items = await M.FreezeRecord.find(f).sort({ frozenAt: -1 }).limit(100);
  res.json({ items: items.map(clean) });
}));

router.post("/", wrap(async (req, res) => {
  if (req.user.role !== "ADMIN") {
    await audit(req, "FREEZE_DENIED", { resource: "freeze", outcome: "DENIED", details: { evidenceId: req.body?.evidenceId } });
    await raiseAlert(req.ws.workspaceId, { category: "UNAUTHORIZED_ACCESS", severity: "HIGH", description: `Investigator ${req.user.wallet} attempted to freeze evidence`, evidenceId: req.body?.evidenceId, actorId: req.user.id, actorWallet: req.user.wallet });
    throw new HttpError(403, "Only Admins may freeze evidence", "FORBIDDEN");
  }
  const b = parse(z.object({
    evidenceId: z.string().min(1),
    reason: z.string().trim().min(3).max(1000),
    txHash: z.string().regex(/^0x[0-9a-fA-F]{64}$/).optional(),
  }).strict(), req.body);

  const ev = await M.Evidence.findOne({ workspaceId: req.ws.workspaceId, id: b.evidenceId });
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  if (ev.frozen) throw new HttpError(409, "Evidence is already frozen", "ALREADY_FROZEN");

  if (b.txHash) {
    const { receipt, logs } = await chain.receiptLogs(req.ws, b.txHash);
    const ok = receipt?.status === 1 && logs.some((l) => l.name === "EvidenceFrozen" && l.args.evidenceId === ev.evidenceIdHash);
    if (!ok) throw new HttpError(422, "txHash does not contain a matching EvidenceFrozen event", "CHAIN_NOT_CONFIRMED");
  }

  const fr = await M.FreezeRecord.create({
    workspaceId: req.ws.workspaceId,
    evidenceId: ev.id,
    caseId: ev.caseId,
    reason: b.reason,
    frozenBy: req.user.id,
    frozenAt: new Date(),
    freezeTx: b.txHash?.toLowerCase(),
    active: true,
  });

  ev.frozen = true;
  ev.status = "FROZEN";
  await ev.save();

  await addCustody(req.ws.workspaceId, ev, "EVIDENCE_FROZEN", { actor: req.user, details: { freezeId: fr.id, reason: b.reason }, txHash: b.txHash?.toLowerCase() });
  await audit(req, "EVIDENCE_FROZEN", { resource: "evidence", resourceId: ev.id, details: { freezeId: fr.id, reason: b.reason } });
  await notify(req.ws.workspaceId, [ev.custodianId, ev.uploadedBy], "Evidence frozen", `${ev.fileName} has been placed on preservation freeze`, { type: "FREEZE", link: "/evidence-freeze" });
  res.status(201).json(clean(fr));
}));

router.post("/:id/unfreeze", wrap(async (req, res) => {
  if (req.user.role !== "ADMIN") {
    await audit(req, "UNFREEZE_DENIED", { resource: "freeze", resourceId: req.params.id, outcome: "DENIED" });
    await raiseAlert(req.ws.workspaceId, { category: "UNAUTHORIZED_ACCESS", severity: "HIGH", description: `Investigator ${req.user.wallet} attempted unauthorized unfreeze (${req.params.id})`, actorId: req.user.id, actorWallet: req.user.wallet });
    throw new HttpError(403, "Only Admins may unfreeze evidence", "FORBIDDEN");
  }
  const b = parse(z.object({
    reason: z.string().trim().min(3).max(1000),
    txHash: z.string().regex(/^0x[0-9a-fA-F]{64}$/).optional(),
  }).strict(), req.body);

  const fr = await M.FreezeRecord.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id });
  if (!fr) throw new HttpError(404, "Freeze record not found", "NOT_FOUND");
  if (!fr.active) throw new HttpError(409, "Freeze record is already inactive", "NOT_FROZEN");

  const ev = await M.Evidence.findOne({ workspaceId: req.ws.workspaceId, id: fr.evidenceId });
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");

  if (b.txHash) {
    const { receipt, logs } = await chain.receiptLogs(req.ws, b.txHash);
    const ok = receipt?.status === 1 && logs.some((l) => l.name === "EvidenceUnfrozen" && l.args.evidenceId === ev.evidenceIdHash);
    if (!ok) throw new HttpError(422, "txHash does not contain a matching EvidenceUnfrozen event", "CHAIN_NOT_CONFIRMED");
  }

  fr.active = false;
  fr.unfrozenBy = req.user.id;
  fr.unfrozenAt = new Date();
  fr.unfreezeReason = b.reason;
  fr.unfreezeTx = b.txHash?.toLowerCase();
  await fr.save();

  ev.frozen = false;
  ev.status = ev.txHash ? "REGISTERED" : "PENDING_CHAIN";
  await ev.save();

  await addCustody(req.ws.workspaceId, ev, "EVIDENCE_UNFROZEN", { actor: req.user, details: { freezeId: fr.id, reason: b.reason }, txHash: b.txHash?.toLowerCase() });
  await audit(req, "EVIDENCE_UNFROZEN", { resource: "evidence", resourceId: ev.id, details: { freezeId: fr.id, reason: b.reason } });
  await notifyAdmins(req.ws.workspaceId, "Evidence unfrozen", `${ev.fileName} was unfrozen by ${req.user.wallet}`, { type: "FREEZE", link: "/evidence-freeze" });
  res.json(clean(fr));
}));

module.exports = router;
