const { ethers } = require("ethers");
const M = require("../models");
const { sha256Hex, canonical } = require("./crypto");
const { audit, notify, notifyAdmins, addCustody } = require("./core");
const { HttpError } = require("../middleware");

const APPROVAL_TTL_MS = 72 * 3600 * 1000;

async function activeAdminCount(workspaceId) {
  return M.Admin.countDocuments({ workspaceId, status: "ACTIVE" });
}

async function requiredApprovals(ws) {
  if (!ws.settings?.twoAdminApproval) return 1;
  const count = await activeAdminCount(ws.workspaceId);
  return count >= 2 ? 2 : 1; // single-admin bootstrap & recovery rule
}

function buildApprovalMessage(approval) {
  return [
    "BlockForensics Governance Approval",
    `Workspace: ${approval.workspaceId}`,
    `Approval ID: ${approval.id}`,
    `Operation: ${approval.operation}`,
    `Payload Hash: ${approval.payloadHash}`,
    `Expires At: ${new Date(approval.expiresAt).toISOString()}`,
  ].join("\n");
}

function verifyAdminSignature(approval, wallet, signature) {
  if (!signature || typeof signature !== "string") {
    throw new HttpError(400, "Wallet signature is required", "SIGNATURE_REQUIRED");
  }
  const msg = buildApprovalMessage(approval);
  let recovered;
  try {
    recovered = ethers.verifyMessage(msg, signature).toLowerCase();
  } catch {
    throw new HttpError(401, "Malformed approval signature", "BAD_SIGNATURE");
  }
  if (recovered !== wallet.toLowerCase()) {
    throw new HttpError(401, "Approval signature does not match authenticated wallet", "BAD_SIGNATURE");
  }
}

async function executeOperation(req, operation, payload) {
  const workspaceId = req.ws.workspaceId;

  if (operation === "ADD_ADMIN") {
    const wallet = String(payload.wallet || "").toLowerCase();
    const displayName = payload.displayName || "Workspace Admin";
    if (await M.User.findOne({ workspaceId, wallet })) {
      throw new HttpError(409, "Wallet is already registered in this workspace", "DUPLICATE");
    }
    const user = await M.User.create({ workspaceId, wallet, role: "ADMIN", displayName, status: "ACTIVE" });
    const admin = await M.Admin.create({ workspaceId, userId: user.id, wallet, isInitial: false, addedBy: req.user.id, status: "ACTIVE" });
    await audit(req, "ADMIN_ADDED", { resource: "admin", resourceId: user.id, details: { wallet } });
    await notifyAdmins(workspaceId, "Admin added", `Wallet ${wallet} was authorized as an Admin`, { type: "GOVERNANCE", link: "/settings" });
    return { user, admin };
  }

  if (operation === "REMOVE_ADMIN") {
    const { userId } = payload;
    const count = await activeAdminCount(workspaceId);
    if (count <= 1) throw new HttpError(409, "Cannot remove the last active admin", "LAST_ADMIN");
    const admin = await M.Admin.findOne({ workspaceId, userId, status: "ACTIVE" });
    if (!admin) throw new HttpError(404, "Active admin not found", "NOT_FOUND");
    admin.status = "REVOKED";
    admin.revokedAt = new Date();
    await admin.save();
    await M.User.updateOne({ workspaceId, id: userId }, { $set: { status: "REVOKED" } });
    await M.Session.updateMany({ workspaceId, userId }, { $set: { revoked: true } });
    await audit(req, "ADMIN_REMOVED", { resource: "admin", resourceId: userId, details: { wallet: admin.wallet } });
    await notifyAdmins(workspaceId, "Admin removed", `Admin ${admin.wallet} was revoked`, { type: "GOVERNANCE", link: "/settings" });
    return { removedUserId: userId };
  }

  if (operation === "CHANGE_SECURITY_SETTING") {
    const updates = {};
    for (const [k, v] of Object.entries(payload.settings || {})) {
      updates[`settings.${k}`] = v;
    }
    const ws = await M.Workspace.findOneAndUpdate({ workspaceId }, { $set: updates }, { new: true });
    req.ws = ws;
    await audit(req, "SECURITY_SETTINGS_CHANGED", { resource: "workspace", resourceId: workspaceId, details: payload.settings });
    await notifyAdmins(workspaceId, "Security settings updated", `Updated keys: ${Object.keys(payload.settings || {}).join(", ")}`, { type: "GOVERNANCE", link: "/settings" });
    return { settings: ws.settings };
  }

  if (operation === "HIGH_RISK_TRANSFER") {
    const tr = await M.TransferRequest.findOne({ workspaceId, id: payload.transferId });
    if (!tr) throw new HttpError(404, "Transfer request not found", "NOT_FOUND");
    if (["APPROVED", "REJECTED", "CANCELLED"].includes(tr.status)) {
      throw new HttpError(409, "Transfer already finalized", "ALREADY_FINALIZED");
    }
    const ev = await M.Evidence.findOne({ workspaceId, id: tr.evidenceId });
    if (!ev) throw new HttpError(404, "Evidence not found", "NOT_FOUND");
    if (ev.frozen && req.ws.settings.blockFrozenTransfers) {
      throw new HttpError(409, "Cannot transfer frozen evidence", "EVIDENCE_FROZEN");
    }
    const prevCustodian = ev.custodianId;
    ev.custodianId = tr.toId;
    if (ev.status === "TRANSFER_PENDING") ev.status = ev.txHash ? "REGISTERED" : "PENDING_CHAIN";
    await ev.save();

    tr.status = "APPROVED";
    tr.decidedBy = req.user.id;
    tr.decidedAt = new Date();
    if (payload.txHash) tr.txHash = payload.txHash;
    await tr.save();

    await addCustody(workspaceId, ev, "EVIDENCE_TRANSFERRED", {
      actor: req.user,
      details: { transferId: tr.id, fromId: prevCustodian, toId: tr.toId, reason: tr.reason, highRisk: tr.highRisk },
      txHash: payload.txHash,
    });
    await audit(req, "TRANSFER_APPROVED", { resource: "transfer", resourceId: tr.id, details: { evidenceId: ev.id, toId: tr.toId } });
    await notify(workspaceId, [tr.fromId, tr.toId], "Evidence transfer approved", `Evidence ${ev.fileName} transferred`, { type: "TRANSFER", link: "/transfer-approval" });
    return { transfer: tr, evidence: ev };
  }

  if (operation === "REVOKE_PRIVILEGE") {
    const { userId } = payload;
    const u = await M.User.findOne({ workspaceId, id: userId });
    if (!u) throw new HttpError(404, "User not found", "NOT_FOUND");
    u.status = "REVOKED";
    await u.save();
    await M.Investigator.updateOne({ workspaceId, userId }, { $set: { status: "REVOKED" } });
    await M.Session.updateMany({ workspaceId, userId }, { $set: { revoked: true } });
    await audit(req, "PRIVILEGE_REVOKED", { resource: "user", resourceId: userId });
    return { revokedUserId: userId };
  }

  throw new HttpError(400, `Unsupported governance operation: ${operation}`, "BAD_OPERATION");
}

/**
 * Enforces single-admin bootstrap vs two-admin quorum.
 * If quorum === 1, executes immediately and records an APPROVED AdminApproval.
 * If quorum >= 2, creates a PENDING AdminApproval (with proposer as first approval) and returns { executed: false, approval }.
 */
async function requireApproval(req, operation, payload) {
  const workspaceId = req.ws.workspaceId;
  const reqCount = await requiredApprovals(req.ws);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + APPROVAL_TTL_MS);
  const payloadHash = sha256Hex(canonical({ workspaceId, operation, payload, salt: M.uid("SALT") }));

  if (reqCount <= 1) {
    const result = await executeOperation(req, operation, payload);
    const approval = await M.AdminApproval.create({
      workspaceId,
      operation,
      payload,
      payloadHash,
      requiredApprovals: 1,
      status: "APPROVED",
      proposedBy: req.user.id,
      approvals: [{ adminId: req.user.id, wallet: req.user.wallet, at: now, decision: "APPROVE" }],
      expiresAt,
      executedAt: now,
      onchainTx: payload.onchainTx || payload.txHash,
    });
    return { executed: true, result, approval };
  }

  const approval = await M.AdminApproval.create({
    workspaceId,
    operation,
    payload,
    payloadHash,
    requiredApprovals: reqCount,
    status: "PENDING",
    proposedBy: req.user.id,
    approvals: [{ adminId: req.user.id, wallet: req.user.wallet, at: now, decision: "APPROVE" }],
    expiresAt,
    onchainTx: payload.onchainTx || payload.txHash,
  });
  await audit(req, "APPROVAL_PROPOSED", { resource: "approval", resourceId: approval.id, details: { operation } });
  await notifyAdmins(workspaceId, "Approval required", `${operation} proposed by ${req.user.wallet} requires second Admin approval`, { type: "GOVERNANCE", link: "/settings" });
  return { executed: false, approval };
}

async function expireApprovals(workspaceId) {
  await M.AdminApproval.updateMany(
    { workspaceId, status: "PENDING", expiresAt: { $lte: new Date() } },
    { $set: { status: "EXPIRED" } }
  );
}

module.exports = {
  activeAdminCount,
  requiredApprovals,
  buildApprovalMessage,
  verifyAdminSignature,
  executeOperation,
  requireApproval,
  expireApprovals,
};
