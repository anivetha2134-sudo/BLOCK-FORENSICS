const fs = require("fs");
const path = require("path");
const config = require("../config");
const { sha256Hex } = require("./crypto");

/**
 * Evidence storage. Providers:
 *  - pinata: real IPFS via Pinata (requires PINATA_JWT, server-side only).
 *  - local : content-addressed local store used ONLY when Pinata is not configured.
 *            CIDs are prefixed "local-" so they are never confused with IPFS CIDs.
 */
const provider = () => (config.pinataJwt ? "pinata" : "local");
const status = () => ({ provider: provider(), pinataConfigured: !!config.pinataJwt, gateway: config.pinataGateway, note: config.pinataJwt ? "IPFS via Pinata" : "PINATA_JWT not set: using local content-addressed store (not IPFS)" });

async function put(buffer, name) {
  if (provider() === "pinata") {
    const form = new FormData();
    form.append("file", new Blob([buffer]), name);
    form.append("pinataMetadata", JSON.stringify({ name }));
    const r = await fetch("https://api.pinata.cloud/pinning/pinFileToIPFS", { method: "POST", headers: { Authorization: `Bearer ${config.pinataJwt}` }, body: form });
    if (!r.ok) throw new Error(`Pinata upload failed: ${r.status} ${(await r.text()).slice(0, 200)}`);
    const j = await r.json();
    if (!j.IpfsHash) throw new Error("Pinata returned no CID");
    return { cid: j.IpfsHash, provider: "pinata" };
  }
  const cid = `local-${sha256Hex(buffer)}`;
  fs.writeFileSync(path.join(config.dirs.localIpfs, cid), buffer);
  return { cid, provider: "local" };
}

async function get(cid, prov) {
  if (prov === "local") {
    if (!/^local-[0-9a-f]{64}$/.test(cid)) throw new Error("Invalid local CID");
    const f = path.join(config.dirs.localIpfs, cid);
    if (!fs.existsSync(f)) throw new Error("Object not found in local store");
    return fs.readFileSync(f);
  }
  if (!/^[A-Za-z0-9]{20,120}$/.test(cid)) throw new Error("Invalid CID");
  const r = await fetch(`${config.pinataGateway.replace(/\/$/, "")}/ipfs/${cid}`, { signal: AbortSignal.timeout(30000), headers: config.pinataJwt ? {} : {} });
  if (!r.ok) throw new Error(`IPFS retrieval failed: ${r.status}`);
  return Buffer.from(await r.arrayBuffer());
}

async function exists(cid, prov) {
  if (prov === "local") return /^local-[0-9a-f]{64}$/.test(cid) && fs.existsSync(path.join(config.dirs.localIpfs, cid));
  try {
    const r = await fetch(`${config.pinataGateway.replace(/\/$/, "")}/ipfs/${cid}`, { method: "HEAD", signal: AbortSignal.timeout(15000) });
    return r.ok;
  } catch { return false; }
}

module.exports = { put, get, exists, status, provider };
