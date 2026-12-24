const express = require("express");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const { ethers } = require("ethers");
const { z } = require("zod");
const config = require("../config");
const M = require("../models");
const chain = require("../services/chain");
const { HttpError, wrap, authenticate, parse, clean } = require("../middleware");
const { audit, ip } = require("../services/core");

const router = express.Router();
const walletSchema = z.string().regex(/^0x[0-9a-fA-F]{40}$/, "Invalid wallet address").transform((s) => s.toLowerCase());

function buildMessage(wallet, nonce, issued, expires) {
  return `BlockForensics wallet login\nWallet: ${wallet}\nNonce: ${nonce}\nIssued At: ${issued.toISOString()}\nExpires At: ${expires.toISOString()}\nSigning proves wallet ownership only. It does not authorize any transaction.`;
}

// Step 1: server-generated, single-use, expiring challenge
router.post("/nonce", wrap(async (req, res) => {
  const { wallet } = parse(z.object({ wallet: walletSchema }), req.body);
  const nonce = crypto.randomBytes(24).toString("hex");
  const issued = new Date(); const expires = new Date(issued.getTime() + config.nonceTtlSec * 1000);
  const message = buildMessage(wallet, nonce, issued, expires);
  await M.AuthNonce.create({ wallet, nonce, message, expiresAt: expires });
  res.json({ nonce, message, expiresAt: expires });
}));

/** Verifies the signature against the stored challenge and atomically consumes it (replay protection). */
async function consumeChallenge(wallet, nonce, signature) {
  const doc = await M.AuthNonce.findOneAndUpdate({ nonce, wallet, used: false, expiresAt: { $gt: new Date() } }, { $set: { used: true } });
  if (!doc) throw new HttpError(401, "Challenge invalid, expired or already used", "BAD_CHALLENGE");
  let recovered;
  try { recovered = ethers.verifyMessage(doc.message, signature).toLowerCase(); } catch { throw new HttpError(401, "Malformed signature", "BAD_SIGNATURE"); }
  if (recovered !== wallet) throw new HttpError(401, "Signature does not match wallet", "BAD_SIGNATURE");
}

async function issueSession(req, res, user, ws) {
  const jti = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + config.sessionHours * 3600 * 1000);
  await M.Session.create({ jti, userId: user.id, workspaceId: ws.workspaceId, wallet: user.wallet, ip: ip(req), userAgent: (req.headers["user-agent"] || "").slice(0, 200), expiresAt });
  const token = jwt.sign({ jti }, config.jwtSecret, { algorithm: "HS256", expiresIn: `${config.sessionHours}h` });
  res.cookie("bf_session", token, { httpOnly: true, sameSite: "lax", secure: config.cookieSecure, maxAge: config.sessionHours * 3600 * 1000, path: "/" });
  await M.User.updateOne({ workspaceId: ws.workspaceId, id: user.id }, { $set: { lastLoginAt: new Date() } });
  return { token, expiresAt };
}
const userView = (u, ws) => ({ id: u.id, wallet: u.wallet, role: u.role, displayName: u.displayName, workspaceId: ws.workspaceId, workspaceName: ws.name, contractAddress: ws.contractAddress });

// Step 2: login (role/workspace derived from DB, never from client claims)
router.post("/login", wrap(async (req, res) => {
  const b = parse(z.object({ wallet: walletSchema, nonce: z.string().min(16).max(200), signature: z.string().min(100).max(200), workspaceId: z.string().optional() }), req.body);
  await consumeChallenge(b.wallet, b.nonce, b.signature);
  const users = await M.User.find({ wallet: b.wallet, status: { $in: ["ACTIVE", "SUSPENDED", "REVOKED"] } }).setOptions({ allowCrossWorkspace: true });
  if (!users.length) throw new HttpError(403, "Wallet is not registered in any workspace", "NOT_REGISTERED");
  let user;
  if (b.workspaceId) user = users.find((u) => u.workspaceId === b.workspaceId);
  else if (users.length === 1) user = users[0];
  else {
    const wss = await M.Workspace.find({ workspaceId: { $in: users.map((u) => u.workspaceId) } });
    return res.status(409).json({ code: "WORKSPACE_CHOICE", error: "Multiple workspaces; choose one and sign in again", workspaces: wss.map((w) => ({ workspaceId: w.workspaceId, name: w.name, role: users.find((u) => u.workspaceId === w.workspaceId).role })) });
  }
  if (!user) throw new HttpError(403, "Not a member of that workspace", "NOT_MEMBER");
  const ws = await M.Workspace.findOne({ workspaceId: user.workspaceId });
  if (!ws || ws.status !== "ACTIVE") throw new HttpError(403, "Workspace inactive", "WORKSPACE_INACTIVE");
  if (user.status !== "ACTIVE") {
    req.user = user; req.ws = ws;
    await audit(req, "LOGIN_DENIED", { outcome: "DENIED", details: { status: user.status } });
    throw new HttpError(403, `Account is ${user.status.toLowerCase()}`, "ACCOUNT_INACTIVE");
  }
  req.user = user; req.ws = ws;
  const s = await issueSession(req, res, user, ws);
  await audit(req, "LOGIN", { resource: "session" });
  res.json({ user: userView(user, ws), expiresAt: s.expiresAt, redirect: user.role === "ADMIN" ? "/dashboard" : "/investigator-dashboard" });
}));

// Workspace bootstrap: the wallet that deployed the contract becomes initial Admin (verified on-chain).
router.post("/bootstrap", wrap(async (req, res) => {
  const b = parse(z.object({ wallet: walletSchema, nonce: z.string(), signature: z.string(), workspaceName: z.string().min(2).max(120), contractAddress: z.string().regex(/^0x[0-9a-fA-F]{40}$/), deploymentTx: z.string().regex(/^0x[0-9a-fA-F]{64}$/).optional() }), req.body);
  await consumeChallenge(b.wallet, b.nonce, b.signature);
  let dep;
  try { dep = await chain.verifyDeployment(b.contractAddress, b.wallet); } catch (e) { throw new HttpError(400, `Contract verification failed: ${e.shortMessage || e.message}`, "BAD_CONTRACT"); }
  if (config.expectedChainId && dep.chainId !== config.expectedChainId) throw new HttpError(400, `Contract is on chain ${dep.chainId}, expected ${config.expectedChainId}`, "WRONG_CHAIN");
  if (await M.Workspace.findOne({ workspaceId: dep.workspaceId })) throw new HttpError(409, "Workspace already initialized for this contract", "WORKSPACE_EXISTS");
  const ws = await M.Workspace.create({ workspaceId: dep.workspaceId, name: b.workspaceName, contractAddress: b.contractAddress.toLowerCase(), chainId: dep.chainId, networkName: config.networkName, initialAdmin: b.wallet, deploymentTx: b.deploymentTx });
  const user = await M.User.create({ workspaceId: ws.workspaceId, wallet: b.wallet, role: "ADMIN", displayName: "Initial Admin" });
  await M.Admin.create({ workspaceId: ws.workspaceId, userId: user.id, wallet: b.wallet, isInitial: true, addedBy: user.id });
  req.user = user; req.ws = ws;
  await audit(req, "WORKSPACE_BOOTSTRAPPED", { resource: "workspace", resourceId: ws.workspaceId, details: { contract: ws.contractAddress } });
  const s = await issueSession(req, res, user, ws);
  res.status(201).json({ user: userView(user, ws), expiresAt: s.expiresAt, redirect: "/dashboard" });
}));

router.get("/me", authenticate, wrap(async (req, res) => {
  res.json({ user: userView(req.user, req.ws), session: { expiresAt: req.session.expiresAt, ip: req.session.ip, createdAt: req.session.createdAt } });
}));

router.post("/logout", authenticate, wrap(async (req, res) => {
  await M.Session.updateOne({ jti: req.session.jti }, { $set: { revoked: true } });
  await audit(req, "LOGOUT", { resource: "session" });
  res.clearCookie("bf_session");
  res.json({ ok: true });
}));

module.exports = router;
