const express = require("express");
const { z } = require("zod");
const M = require("../../models");
const { wrap, parse, requireRole, HttpError, clean } = require("../../middleware");
const { audit, notifyAdmins } = require("../../services/core");
const gov = require("../../services/governance");

const router = express.Router();

router.get("/", requireRole("ADMIN"), wrap(async (req, res) => {
  await gov.expireApprovals(req.ws.workspaceId);
  const q = parse(z.object({
    status: z.enum(["PENDING", "APPROVED", "REJECTED", "EXPIRED"]).optional(),
  }), req.query);
  const f = { workspaceId: req.ws.workspaceId };
  if (q.status) f.status = q.status;
  const items = await M.AdminApproval.find(f).sort({ createdAt: -1 }).limit(100);
  res.json({
    items: items.map((a) => ({
      ...clean(a),
      signMessage: a.status === "PENDING" ? gov.buildApprovalMessage(a) : null,
    })),
    requiredApprovals: await gov.requiredApprovals(req.ws),
  });
}));

router.get("/:id", requireRole("ADMIN"), wrap(async (req, res) => {
  await gov.expireApprovals(req.ws.workspaceId);
  const a = await M.AdminApproval.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id });
  if (!a) throw new HttpError(404, "Approval request not found", "NOT_FOUND");
  res.json({
    ...clean(a),
    signMessage: gov.buildApprovalMessage(a),
  });
}));

async function ensureActiveAdmin(req) {
  const adm = await M.Admin.findOne({ workspaceId: req.ws.workspaceId, userId: req.user.id, status: "ACTIVE" });
  if (!adm) throw new HttpError(403, "Only active workspace Admins may approve", "NOT_ACTIVE_ADMIN");
  return adm;
}

router.post("/:id/approve", requireRole("ADMIN"), wrap(async (req, res) => {
  const { signature } = parse(z.object({ signature: z.string().min(100).max(200) }).strict(), req.body);
  await ensureActiveAdmin(req);
  await gov.expireApprovals(req.ws.workspaceId);

  const a = await M.AdminApproval.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id });
  if (!a) throw new HttpError(404, "Approval request not found", "NOT_FOUND");
  if (a.status === "EXPIRED" || new Date(a.expiresAt) <= new Date()) {
    if (a.status !== "EXPIRED") { a.status = "EXPIRED"; await a.save(); }
    throw new HttpError(409, "Approval request has expired", "APPROVAL_EXPIRED");
  }
  if (a.status !== "PENDING") {
    throw new HttpError(409, `Approval request is already ${a.status}`, "NOT_PENDING");
  }
  if (a.approvals.some((x) => x.adminId === req.user.id || x.wallet === req.user.wallet)) {
    throw new HttpError(409, "Admin has already voted on this approval request", "DUPLICATE_APPROVAL");
  }

  gov.verifyAdminSignature(a, req.user.wallet, signature);

  a.approvals.push({ adminId: req.user.id, wallet: req.user.wallet, at: new Date(), decision: "APPROVE", signature });
  const approveCount = a.approvals.filter((x) => x.decision === "APPROVE").length;
  let result = null;

  if (approveCount >= a.requiredApprovals) {
    result = await gov.executeOperation(req, a.operation, a.payload);
    a.status = "APPROVED";
    a.executedAt = new Date();
  }
  await a.save();
  await audit(req, "APPROVAL_APPROVED", { resource: "approval", resourceId: a.id, details: { operation: a.operation, status: a.status } });
  res.json({ approval: clean(a), executed: a.status === "APPROVED", result });
}));

router.post("/:id/reject", requireRole("ADMIN"), wrap(async (req, res) => {
  const { signature } = parse(z.object({ signature: z.string().min(100).max(200) }).strict(), req.body);
  await ensureActiveAdmin(req);
  await gov.expireApprovals(req.ws.workspaceId);

  const a = await M.AdminApproval.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id });
  if (!a) throw new HttpError(404, "Approval request not found", "NOT_FOUND");
  if (a.status !== "PENDING") throw new HttpError(409, `Approval request is already ${a.status}`, "NOT_PENDING");
  if (a.approvals.some((x) => x.adminId === req.user.id || x.wallet === req.user.wallet)) {
    throw new HttpError(409, "Admin has already voted on this approval request", "DUPLICATE_APPROVAL");
  }

  gov.verifyAdminSignature(a, req.user.wallet, signature);

  a.approvals.push({ adminId: req.user.id, wallet: req.user.wallet, at: new Date(), decision: "REJECT", signature });
  a.status = "REJECTED";
  await a.save();

  if (a.operation === "HIGH_RISK_TRANSFER" && a.payload?.transferId) {
    await M.TransferRequest.updateOne(
      { workspaceId: req.ws.workspaceId, id: a.payload.transferId },
      { $set: { status: "REJECTED", decidedBy: req.user.id, decidedAt: new Date(), decisionNote: "Rejected via governance" } }
    );
  }
  await audit(req, "APPROVAL_REJECTED", { resource: "approval", resourceId: a.id, details: { operation: a.operation } });
  await notifyAdmins(req.ws.workspaceId, "Approval rejected", `${a.operation} (${a.id}) was rejected by ${req.user.wallet}`, { type: "GOVERNANCE", link: "/settings" });
  res.json({ approval: clean(a) });
}));

module.exports = router;
