const express = require("express");
const { z } = require("zod");
const M = require("../../models");
const chain = require("../../services/chain");
const storage = require("../../services/storage");
const gov = require("../../services/governance");
const { wrap, parse, requireRole, HttpError, clean } = require("../../middleware");
const { audit } = require("../../services/core");

const router = express.Router();

const SENSITIVE_KEYS = [
  "twoAdminApproval",
  "requireTempAccess",
  "maxTempAccessHours",
  "highRiskTransferApproval",
  "blockFrozenTransfers",
  "allowedExtensions",
  "maxUploadMb",
];

router.get("/", wrap(async (req, res) => {
  const [net, requiredApprovals, activeAdmins] = await Promise.all([
    chain.networkInfo(),
    gov.requiredApprovals(req.ws),
    gov.activeAdminCount(req.ws.workspaceId),
  ]);
  res.json({
    workspace: {
      workspaceId: req.ws.workspaceId,
      name: req.ws.name,
      contractAddress: req.ws.contractAddress,
      chainId: req.ws.chainId,
      networkName: req.ws.networkName,
      initialAdmin: req.ws.initialAdmin,
      deploymentTx: req.ws.deploymentTx,
      status: req.ws.status,
      settings: req.ws.settings,
      createdAt: req.ws.createdAt,
    },
    governance: { activeAdmins, requiredApprovals },
    chain: net,
    storage: storage.status(),
  });
}));

router.patch("/", requireRole("ADMIN"), wrap(async (req, res) => {
  const b = parse(
    z.object({
      name: z.string().trim().min(2).max(120).optional(),
      twoAdminApproval: z.boolean().optional(),
      requireTempAccess: z.boolean().optional(),
      maxTempAccessHours: z.number().int().min(1).max(720).optional(),
      highRiskTransferApproval: z.boolean().optional(),
      blockFrozenTransfers: z.boolean().optional(),
      allowedExtensions: z.array(z.string().trim().max(20)).max(50).optional(),
      maxUploadMb: z.number().int().min(1).max(500).optional(),
      monitorIntervalMin: z.number().int().min(5).max(1440).optional(),
      notifications: z.object({ email: z.boolean().optional(), inApp: z.boolean().optional() }).optional(),
    }).strict(),
    req.body
  );

  const sensitive = {};
  const nonSensitive = {};
  for (const [k, v] of Object.entries(b)) {
    if (SENSITIVE_KEYS.includes(k)) sensitive[k] = v;
    else nonSensitive[k] = v;
  }

  // Apply non-sensitive workspace metadata/notification changes directly
  if (Object.keys(nonSensitive).length) {
    const updates = {};
    if (nonSensitive.name) updates.name = nonSensitive.name;
    if (nonSensitive.monitorIntervalMin !== undefined) updates["settings.monitorIntervalMin"] = nonSensitive.monitorIntervalMin;
    if (nonSensitive.notifications) {
      if (nonSensitive.notifications.email !== undefined) updates["settings.notifications.email"] = nonSensitive.notifications.email;
      if (nonSensitive.notifications.inApp !== undefined) updates["settings.notifications.inApp"] = nonSensitive.notifications.inApp;
    }
    req.ws = await M.Workspace.findOneAndUpdate({ workspaceId: req.ws.workspaceId }, { $set: updates }, { new: true });
    await audit(req, "WORKSPACE_SETTINGS_UPDATED", { resource: "workspace", resourceId: req.ws.workspaceId, details: nonSensitive });
  }

  if (Object.keys(sensitive).length) {
    const out = await gov.requireApproval(req, "CHANGE_SECURITY_SETTING", { settings: sensitive });
    if (!out.executed) {
      return res.status(202).json({
        approval: clean(out.approval),
        signMessage: gov.buildApprovalMessage(out.approval),
        message: "Security policy changes require second Admin approval",
      });
    }
    return res.json({ settings: out.result.settings, approval: clean(out.approval) });
  }

  res.json({ workspace: { name: req.ws.name, settings: req.ws.settings } });
}));

router.get("/profile", wrap(async (req, res) => {
  res.json({
    id: req.user.id,
    wallet: req.user.wallet,
    role: req.user.role,
    displayName: req.user.displayName,
    email: req.user.email,
    status: req.user.status,
    lastLoginAt: req.user.lastLoginAt,
    notificationPrefs: req.user.notificationPrefs,
  });
}));

router.patch("/profile", wrap(async (req, res) => {
  const b = parse(
    z.object({
      displayName: z.string().trim().min(1).max(80).optional(),
      email: z.string().email().max(120).or(z.literal("")).optional(),
    }).strict(),
    req.body
  );
  const u = await M.User.findOneAndUpdate({ workspaceId: req.ws.workspaceId, id: req.user.id }, { $set: b }, { new: true });
  await audit(req, "PROFILE_UPDATED", { resource: "user", resourceId: req.user.id });
  res.json({ id: u.id, wallet: u.wallet, role: u.role, displayName: u.displayName, email: u.email, notificationPrefs: u.notificationPrefs });
}));

router.patch("/notifications", wrap(async (req, res) => {
  const b = parse(z.object({ inApp: z.boolean().optional(), email: z.boolean().optional() }).strict(), req.body);
  const merged = { ...(req.user.notificationPrefs || {}), ...b };
  const u = await M.User.findOneAndUpdate({ workspaceId: req.ws.workspaceId, id: req.user.id }, { $set: { notificationPrefs: merged } }, { new: true });
  res.json({ notificationPrefs: u.notificationPrefs });
}));

router.get("/sessions", wrap(async (req, res) => {
  const sessions = await M.Session.find({ workspaceId: req.ws.workspaceId, userId: req.user.id, revoked: false, expiresAt: { $gt: new Date() } }).sort({ createdAt: -1 });
  res.json({
    items: sessions.map((s) => ({
      jti: s.jti,
      ip: s.ip,
      userAgent: s.userAgent,
      createdAt: s.createdAt,
      expiresAt: s.expiresAt,
      current: s.jti === req.session.jti,
    })),
  });
}));

router.post("/sessions/:jti/revoke", wrap(async (req, res) => {
  const s = await M.Session.findOneAndUpdate(
    { workspaceId: req.ws.workspaceId, userId: req.user.id, jti: req.params.jti },
    { $set: { revoked: true } },
    { new: true }
  );
  if (!s) throw new HttpError(404, "Session not found", "NOT_FOUND");
  await audit(req, "SESSION_REVOKED", { resource: "session", resourceId: req.params.jti });
  res.json({ ok: true, jti: s.jti });
}));

module.exports = router;
