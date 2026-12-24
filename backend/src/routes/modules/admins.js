const express = require("express");
const { z } = require("zod");
const M = require("../../models");
const { wrap, parse, requireRole, HttpError, clean } = require("../../middleware");
const gov = require("../../services/governance");

const router = express.Router();
const walletSchema = z.string().regex(/^0x[0-9a-fA-F]{40}$/, "Invalid wallet address").transform((s) => s.toLowerCase());

router.get("/", requireRole("ADMIN"), wrap(async (req, res) => {
  const admins = await M.Admin.find({ workspaceId: req.ws.workspaceId }).sort({ createdAt: 1 });
  const users = await M.User.find({ workspaceId: req.ws.workspaceId, id: { $in: admins.map((a) => a.userId) } });
  const uMap = Object.fromEntries(users.map((u) => [u.id, u]));
  const items = admins.map((a) => {
    const u = uMap[a.userId];
    return {
      ...clean(a),
      displayName: u?.displayName || "",
      email: u?.email || "",
      lastLoginAt: u?.lastLoginAt || null,
    };
  });
  res.json({
    items,
    activeCount: items.filter((i) => i.status === "ACTIVE").length,
    requiredApprovals: await gov.requiredApprovals(req.ws),
  });
}));

router.post("/", requireRole("ADMIN"), wrap(async (req, res) => {
  const b = parse(
    z.object({
      wallet: walletSchema,
      displayName: z.string().trim().min(1).max(80).default("Workspace Admin"),
      onchainTx: z.string().regex(/^0x[0-9a-fA-F]{64}$/).optional(),
    }).strict(),
    req.body
  );
  if (await M.User.findOne({ workspaceId: req.ws.workspaceId, wallet: b.wallet })) {
    throw new HttpError(409, "Wallet already registered in this workspace", "DUPLICATE");
  }
  const out = await gov.requireApproval(req, "ADD_ADMIN", b);
  if (!out.executed) {
    return res.status(202).json({
      approval: clean(out.approval),
      signMessage: gov.buildApprovalMessage(out.approval),
      message: "Pending second Admin approval",
    });
  }
  res.status(201).json({
    admin: clean(out.result.admin),
    user: clean(out.result.user),
    approval: clean(out.approval),
  });
}));

router.delete("/:userId", requireRole("ADMIN"), wrap(async (req, res) => {
  const count = await gov.activeAdminCount(req.ws.workspaceId);
  if (count <= 1) throw new HttpError(409, "Cannot remove the last active admin", "LAST_ADMIN");
  const target = await M.Admin.findOne({ workspaceId: req.ws.workspaceId, userId: req.params.userId, status: "ACTIVE" });
  if (!target) throw new HttpError(404, "Active admin not found", "NOT_FOUND");
  const out = await gov.requireApproval(req, "REMOVE_ADMIN", { userId: req.params.userId, wallet: target.wallet });
  if (!out.executed) {
    return res.status(202).json({
      approval: clean(out.approval),
      signMessage: gov.buildApprovalMessage(out.approval),
      message: "Pending second Admin approval",
    });
  }
  res.json({ removedUserId: req.params.userId, approval: clean(out.approval) });
}));

module.exports = router;
