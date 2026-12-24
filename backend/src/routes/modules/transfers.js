const express = require("express");
const { z } = require("zod");
const M = require("../../models");
const chain = require("../../services/chain");
const gov = require("../../services/governance");
const { wrap, parse, requireRole, HttpError, clean } = require("../../middleware");
const { audit, notify, notifyAdmins, addCustody, raiseAlert } = require("../../services/core");
const { getAuthorizedEvidence } = require("../../services/access");

const router = express.Router();

router.get("/", wrap(async (req, res) => {
  const q = parse(z.object({
    status: z.enum(["PENDING", "AWAITING_SECOND_APPROVAL", "APPROVED", "REJECTED", "CANCELLED"]).optional(),
    evidenceId: z.string().optional(),
  }), req.query);
  const f = { workspaceId: req.ws.workspaceId };
  if (req.user.role === "INVESTIGATOR") f.$or = [{ fromId: req.user.id }, { toId: req.user.id }];
  if (q.status) f.status = q.status;
  if (q.evidenceId) f.evidenceId = q.evidenceId;
  const items = await M.TransferRequest.find(f).sort({ createdAt: -1 }).limit(100);
  res.json({ items: items.map(clean) });
}));

router.post("/", wrap(async (req, res) => {
  const b = parse(z.object({
    evidenceId: z.string().min(1),
    toUserId: z.string().min(1),
    reason: z.string().trim().min(3).max(1000),
    highRisk: z.boolean().default(false),
  }).strict(), req.body);

  const ev = await getAuthorizedEvidence(req, b.evidenceId);
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");

  if (req.user.role === "INVESTIGATOR" && ev.custodianId !== req.user.id) {
    await audit(req, "TRANSFER_REQUEST_DENIED", { resource: "evidence", resourceId: ev.id, outcome: "DENIED", details: { reason: "NOT_CUSTODIAN" } });
    await raiseAlert(req.ws.workspaceId, { category: "UNAUTHORIZED_TRANSFER", severity: "HIGH", description: `${req.user.wallet} requested transfer of ${ev.fileName} without custody`, evidenceId: ev.id, caseId: ev.caseId, actorId: req.user.id, actorWallet: req.user.wallet });
    throw new HttpError(403, "Only the current custodian or an Admin may initiate a transfer", "NOT_CUSTODIAN");
  }

  if (ev.frozen && req.ws.settings.blockFrozenTransfers) {
    await audit(req, "TRANSFER_BLOCKED_FROZEN", { resource: "evidence", resourceId: ev.id, outcome: "DENIED" });
    await raiseAlert(req.ws.workspaceId, { category: "UNAUTHORIZED_TRANSFER", severity: "HIGH", description: `Transfer attempted on frozen evidence ${ev.fileName} by ${req.user.wallet}`, evidenceId: ev.id, caseId: ev.caseId, actorId: req.user.id, actorWallet: req.user.wallet });
    throw new HttpError(409, "Evidence is frozen; transfers are blocked", "EVIDENCE_FROZEN");
  }

  const dest = await M.User.findOne({ workspaceId: req.ws.workspaceId, id: b.toUserId, status: "ACTIVE" });
  if (!dest) throw new HttpError(400, "Destination user is not an active member of this workspace", "BAD_DESTINATION");
  if (dest.id === ev.custodianId) throw new HttpError(400, "Destination is already the current custodian", "SAME_CUSTODIAN");

  if (dest.role === "INVESTIGATOR") {
    const c = await M.Case.findOne({ workspaceId: req.ws.workspaceId, id: ev.caseId });
    if (!c || !c.assignedInvestigators.includes(dest.id)) {
      throw new HttpError(400, "Destination investigator is not assigned to this case", "DEST_NOT_ASSIGNED");
    }
  }

  const tr = await M.TransferRequest.create({
    workspaceId: req.ws.workspaceId,
    evidenceId: ev.id,
    caseId: ev.caseId,
    fromId: ev.custodianId || req.user.id,
    toId: dest.id,
    reason: b.reason,
    highRisk: b.highRisk,
    status: "PENDING",
  });
  await addCustody(req.ws.workspaceId, ev, "TRANSFER_REQUESTED", { actor: req.user, details: { transferId: tr.id, toId: dest.id, highRisk: b.highRisk } });
  await audit(req, "TRANSFER_REQUESTED", { resource: "transfer", resourceId: tr.id, details: { evidenceId: ev.id, toId: dest.id } });
  await notifyAdmins(req.ws.workspaceId, "Evidence transfer requested", `${ev.fileName} transfer to ${dest.displayName || dest.wallet} awaits review`, { type: "TRANSFER", link: "/transfer-approval" });
  res.status(201).json(clean(tr));
}));

router.post("/:id/approve", requireRole("ADMIN"), wrap(async (req, res) => {
  const b = parse(z.object({
    note: z.string().max(500).optional(),
    txHash: z.string().regex(/^0x[0-9a-fA-F]{64}$/).optional(),
  }).strict(), req.body || {});

  const tr = await M.TransferRequest.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id });
  if (!tr) throw new HttpError(404, "Transfer request not found", "NOT_FOUND");
  if (tr.status !== "PENDING") throw new HttpError(409, `Transfer is already ${tr.status}`, "NOT_PENDING");

  const ev = await M.Evidence.findOne({ workspaceId: req.ws.workspaceId, id: tr.evidenceId });
  if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
  if (ev.frozen && req.ws.settings.blockFrozenTransfers) {
    await raiseAlert(req.ws.workspaceId, { category: "UNAUTHORIZED_TRANSFER", severity: "HIGH", description: `Transfer approval attempted on frozen evidence ${ev.fileName}`, evidenceId: ev.id, caseId: ev.caseId, actorId: req.user.id, actorWallet: req.user.wallet });
    throw new HttpError(409, "Cannot approve transfer of frozen evidence", "EVIDENCE_FROZEN");
  }

  if (b.txHash) {
    const { receipt, logs } = await chain.receiptLogs(req.ws, b.txHash);
    const ok = receipt?.status === 1 && logs.some((l) => l.name === "CustodyTransferred" && l.args.evidenceId === ev.evidenceIdHash);
    if (!ok) throw new HttpError(422, "txHash does not contain a matching CustodyTransferred event", "CHAIN_NOT_CONFIRMED");
  }

  const needsTwoAdmin = tr.highRisk && req.ws.settings.highRiskTransferApproval && (await gov.requiredApprovals(req.ws)) >= 2;
  if (needsTwoAdmin) {
    const out = await gov.requireApproval(req, "HIGH_RISK_TRANSFER", { transferId: tr.id, evidenceId: ev.id, toId: tr.toId, txHash: b.txHash });
    tr.status = "AWAITING_SECOND_APPROVAL";
    tr.approvalId = out.approval.id;
    tr.decisionNote = b.note || "";
    await tr.save();
    return res.status(202).json({
      transfer: clean(tr),
      approval: clean(out.approval),
      signMessage: gov.buildApprovalMessage(out.approval),
      message: "High-risk transfer requires second Admin approval",
    });
  }

  const prevCustodian = ev.custodianId;
  ev.custodianId = tr.toId;
  if (ev.status === "TRANSFER_PENDING") ev.status = ev.txHash ? "REGISTERED" : "PENDING_CHAIN";
  await ev.save();

  tr.status = "APPROVED";
  tr.decidedBy = req.user.id;
  tr.decidedAt = new Date();
  tr.decisionNote = b.note || "";
  if (b.txHash) tr.txHash = b.txHash.toLowerCase();
  await tr.save();

  await addCustody(req.ws.workspaceId, ev, "EVIDENCE_TRANSFERRED", {
    actor: req.user,
    details: { transferId: tr.id, fromId: prevCustodian, toId: tr.toId, reason: tr.reason },
    txHash: tr.txHash,
  });
  await audit(req, "TRANSFER_APPROVED", { resource: "transfer", resourceId: tr.id, details: { evidenceId: ev.id, toId: tr.toId } });
  await notify(req.ws.workspaceId, [tr.fromId, tr.toId], "Evidence transfer approved", `Custody of ${ev.fileName} transferred`, { type: "TRANSFER", link: "/transfer-approval" });
  res.json({ transfer: clean(tr) });
}));

router.post("/:id/reject", requireRole("ADMIN"), wrap(async (req, res) => {
  const b = parse(z.object({ note: z.string().max(500).optional() }).strict(), req.body || {});
  const tr = await M.TransferRequest.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id });
  if (!tr) throw new HttpError(404, "Transfer request not found", "NOT_FOUND");
  if (!["PENDING", "AWAITING_SECOND_APPROVAL"].includes(tr.status)) throw new HttpError(409, `Transfer is already ${tr.status}`, "NOT_PENDING");

  tr.status = "REJECTED";
  tr.decidedBy = req.user.id;
  tr.decidedAt = new Date();
  tr.decisionNote = b.note || "";
  await tr.save();
  await audit(req, "TRANSFER_REJECTED", { resource: "transfer", resourceId: tr.id });
  await notify(req.ws.workspaceId, [tr.fromId, tr.toId], "Evidence transfer rejected", b.note || "Transfer request rejected", { type: "TRANSFER", link: "/transfer-approval" });
  res.json({ transfer: clean(tr) });
}));

router.post("/:id/cancel", wrap(async (req, res) => {
  const tr = await M.TransferRequest.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id });
  if (!tr) throw new HttpError(404, "Transfer request not found", "NOT_FOUND");
  if (req.user.role !== "ADMIN" && tr.fromId !== req.user.id) throw new HttpError(403, "Forbidden", "FORBIDDEN");
  if (tr.status !== "PENDING") throw new HttpError(409, `Cannot cancel transfer in status ${tr.status}`, "NOT_PENDING");

  tr.status = "CANCELLED";
  await tr.save();
  await audit(req, "TRANSFER_CANCELLED", { resource: "transfer", resourceId: tr.id });
  res.json({ transfer: clean(tr) });
}));

module.exports = router;
