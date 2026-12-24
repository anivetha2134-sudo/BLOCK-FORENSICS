const express = require("express");
const { z } = require("zod");
const { ethers } = require("ethers");
const M = require("../models");
const chain = require("../services/chain");
const { wrap, parse, requireRole, HttpError, clean } = require("../middleware");
const { audit, notify } = require("../services/core");

const router = express.Router();
const walletSchema = z.string().regex(/^0x[0-9a-fA-F]{40}$/).transform((s) => s.toLowerCase());

async function view(ws, u, prof) {
  return { ...clean(u), profile: prof && clean(prof) };
}

router.get("/", requireRole("ADMIN"), wrap(async (req, res) => {
  const users = await M.User.find({ workspaceId: req.ws.workspaceId, role: "INVESTIGATOR" }).sort({ createdAt: -1 });
  const profs = await M.Investigator.find({ workspaceId: req.ws.workspaceId, userId: { $in: users.map((u) => u.id) } });
  const cases = await M.Case.find({ workspaceId: req.ws.workspaceId, assignedInvestigators: { $in: users.map((u) => u.id) } }).select("id title assignedInvestigators");
  res.json({ items: users.map((u) => ({ ...clean(u), profile: clean(profs.find((p) => p.userId === u.id) || {}), assignedCaseCount: cases.filter((c) => c.assignedInvestigators.includes(u.id)).length })) });
}));

// Investigators (and admins) can list *active colleagues* minimally for transfer destination selection.
router.get("/directory", wrap(async (req, res) => {
  const users = await M.User.find({ workspaceId: req.ws.workspaceId, status: "ACTIVE", id: { $ne: req.user.id } });
  res.json({ items: users.map((u) => ({ id: u.id, displayName: u.displayName, wallet: u.wallet, role: u.role })) });
}));

router.post("/", requireRole("ADMIN"), wrap(async (req, res) => {
  const b = parse(z.object({ wallet: walletSchema, displayName: z.string().trim().min(1).max(80), email: z.string().email().max(120).optional(), department: z.string().max(80).optional(), authorizeTx: z.string().regex(/^0x[0-9a-fA-F]{64}$/).optional() }), req.body);
  if (b.authorizeTx) { // optional proof that the wallet was authorized on-chain by an admin
    const { receipt, logs } = await chain.receiptLogs(req.ws, b.authorizeTx);
    const ok = receipt?.status === 1 && logs.some((l) => l.name === "InvestigatorAuthorized" && l.args.inv.toLowerCase() === b.wallet);
    if (!ok) throw new HttpError(422, "authorizeTx does not contain a matching InvestigatorAuthorized event", "CHAIN_NOT_CONFIRMED");
  }
  if (await M.User.findOne({ workspaceId: req.ws.workspaceId, wallet: b.wallet })) throw new HttpError(409, "Wallet already registered in this workspace", "DUPLICATE");
  const u = await M.User.create({ workspaceId: req.ws.workspaceId, wallet: b.wallet, role: "INVESTIGATOR", displayName: b.displayName, email: b.email || "" });
  const p = await M.Investigator.create({ workspaceId: req.ws.workspaceId, userId: u.id, wallet: b.wallet, department: b.department || "", authorizedBy: req.user.id, authorizeTx: b.authorizeTx });
  await audit(req, "INVESTIGATOR_ADDED", { resource: "investigator", resourceId: u.id, details: { wallet: b.wallet } });
  res.status(201).json(await view(req.ws, u, p));
}));

router.get("/:id", wrap(async (req, res) => {
  if (req.user.role !== "ADMIN" && req.params.id !== req.user.id) throw new HttpError(403, "Forbidden", "FORBIDDEN");
  const u = await M.User.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id, role: "INVESTIGATOR" });
  if (!u) throw new HttpError(404, "Investigator not found", "NOT_FOUND");
  const [p, cases, activity, grants] = await Promise.all([
    M.Investigator.findOne({ workspaceId: req.ws.workspaceId, userId: u.id }),
    M.Case.find({ workspaceId: req.ws.workspaceId, assignedInvestigators: u.id }),
    M.AuditLog.find({ workspaceId: req.ws.workspaceId, actorId: u.id }).sort({ createdAt: -1 }).limit(50),
    M.AccessRequest.find({ workspaceId: req.ws.workspaceId, investigatorId: u.id }).sort({ createdAt: -1 }).limit(50),
  ]);
  res.json({ ...(await view(req.ws, u, p)), cases: cases.map(clean), activity: activity.map(clean), accessRequests: grants.map(clean) });
}));

const setStatus = (status, action) => wrap(async (req, res) => {
  const u = await M.User.findOne({ workspaceId: req.ws.workspaceId, id: req.params.id, role: "INVESTIGATOR" });
  if (!u) throw new HttpError(404, "Investigator not found", "NOT_FOUND");
  if (u.status === "REVOKED" && status !== "REVOKED") throw new HttpError(409, "Revoked access cannot be reactivated; re-add the investigator", "REVOKED");
  u.status = status; await u.save();
  await M.Investigator.updateOne({ workspaceId: req.ws.workspaceId, userId: u.id }, { $set: { status } });
  if (status !== "ACTIVE") {
    await M.Session.updateMany({ workspaceId: req.ws.workspaceId, userId: u.id }, { $set: { revoked: true } });
    await M.AccessRequest.updateMany({ workspaceId: req.ws.workspaceId, investigatorId: u.id, status: "APPROVED" }, { $set: { revoked: true, status: "REVOKED", revokedAt: new Date(), revokedBy: req.user.id } });
  }
  await notify(req.ws.workspaceId, u.id, "Account status changed", `Your access is now ${status}`);
  await audit(req, action, { resource: "investigator", resourceId: u.id });
  res.json(clean(u));
});
router.post("/:id/suspend", requireRole("ADMIN"), setStatus("SUSPENDED", "INVESTIGATOR_SUSPENDED"));
router.post("/:id/reactivate", requireRole("ADMIN"), setStatus("ACTIVE", "INVESTIGATOR_REACTIVATED"));
router.post("/:id/revoke", requireRole("ADMIN"), setStatus("REVOKED", "INVESTIGATOR_REVOKED"));

router.patch("/:id/permissions", requireRole("ADMIN"), wrap(async (req, res) => {
  const { permissions } = parse(z.object({ permissions: z.array(z.enum(["UPLOAD", "VERIFY", "REQUEST_ACCESS", "REQUEST_TRANSFER", "ATTEST"])) }), req.body);
  const p = await M.Investigator.findOneAndUpdate({ workspaceId: req.ws.workspaceId, userId: req.params.id }, { $set: { permissions } }, { new: true });
  if (!p) throw new HttpError(404, "Investigator not found", "NOT_FOUND");
  await audit(req, "INVESTIGATOR_PERMISSIONS_CHANGED", { resource: "investigator", resourceId: req.params.id, details: { permissions } });
  res.json(clean(p));
}));

module.exports = router;
