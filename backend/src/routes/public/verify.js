const express = require("express");
const { ethers } = require("ethers");
const { z } = require("zod");
const chain = require("../../services/chain");
const artifact = require("../../abi/BlockForensics.json");
const { wrap, parse, HttpError } = require("../../middleware");

const router = express.Router();
const addrSchema = z.string().regex(/^0x[0-9a-fA-F]{40}$/, "Invalid contract address");

// Unauthenticated public blockchain verification ONLY.
// Never queries MongoDB or exposes private workspace records, files, keys, investigators, or case details.

router.get("/network", wrap(async (req, res) => {
  res.json(await chain.networkInfo());
}));

router.get("/contract", wrap(async (req, res) => {
  const { address } = parse(z.object({ address: addrSchema }), req.query);
  const code = await chain.provider().getCode(address);
  if (!code || code === "0x") {
    return res.json({ verified: false, address, reason: "No contract bytecode at address" });
  }
  try {
    const c = new ethers.Contract(address, artifact.abi, chain.provider());
    const [workspaceId, initialAdmin, adminCount, twoAdminMode] = await Promise.all([
      c.workspaceId(),
      c.initialAdmin(),
      c.adminCount(),
      c.twoAdminMode(),
    ]);
    res.json({
      verified: true,
      address: address.toLowerCase(),
      workspaceId,
      initialAdmin: initialAdmin.toLowerCase(),
      adminCount: Number(adminCount),
      twoAdminMode,
    });
  } catch (e) {
    res.json({ verified: false, address, reason: "Contract does not implement BlockForensics ABI" });
  }
}));

router.get("/tx", wrap(async (req, res) => {
  const { hash, contract } = parse(z.object({
    hash: z.string().regex(/^0x[0-9a-fA-F]{64}$/),
    contract: addrSchema.optional(),
  }), req.query);

  const receipt = await chain.provider().getTransactionReceipt(hash);
  if (!receipt) throw new HttpError(404, "Transaction not found on-chain", "NOT_FOUND");
  if (contract && receipt.to && receipt.to.toLowerCase() !== contract.toLowerCase()) {
    throw new HttpError(404, "Transaction does not target the specified contract", "NOT_FOUND");
  }
  const block = await chain.provider().getBlock(receipt.blockNumber);
  const events = receipt.logs
    .map((l) => { try { const p = chain.iface.parseLog(l); return { name: p.name, address: l.address.toLowerCase() }; } catch { return null; } })
    .filter(Boolean);

  res.json({
    hash: receipt.hash,
    status: receipt.status === 1 ? "CONFIRMED" : "REVERTED",
    blockNumber: receipt.blockNumber,
    timestamp: block ? new Date(block.timestamp * 1000).toISOString() : null,
    contractAddress: receipt.to?.toLowerCase() || null,
    events,
  });
}));

router.get("/commitment", wrap(async (req, res) => {
  const { contract, evidenceId, sha256 } = parse(z.object({
    contract: addrSchema,
    evidenceId: z.string().min(1).max(200),
    sha256: z.string().regex(/^(0x)?[0-9a-fA-F]{64}$/).optional(),
  }), req.query);

  const evIdHash = /^0x[0-9a-fA-F]{64}$/.test(evidenceId) ? evidenceId : ethers.id(evidenceId);
  const c = new ethers.Contract(contract, artifact.abi, chain.provider());
  try {
    const e = await c.getEvidence(evIdHash);
    const onchainSha = e.sha256Hash.toLowerCase();
    const expectedSha = sha256 ? ("0x" + sha256.replace(/^0x/i, "").toLowerCase()) : null;
    res.json({
      registered: true,
      contractAddress: contract.toLowerCase(),
      evidenceIdHash: evIdHash,
      sha256Commitment: onchainSha,
      cid: e.cid,
      registeredAt: new Date(Number(e.registeredAt) * 1000).toISOString(),
      frozen: e.frozen,
      matches: expectedSha ? onchainSha === expectedSha : null,
      note: "Public blockchain commitment verification only. Private files, keys, and workspace metadata are never exposed.",
    });
  } catch {
    res.json({
      registered: false,
      contractAddress: contract.toLowerCase(),
      evidenceIdHash: evIdHash,
      matches: false,
    });
  }
}));

module.exports = router;
