// Test harness: starts a local Hardhat node (real EVM), embedded MongoDB, and the Express app.
process.env.NODE_ENV = "test";
const path = require("path");
const fs = require("fs");
const os = require("os");
const { spawn } = require("child_process");
const { ethers } = require("ethers");

const PORT = 18545;
const root = path.join(__dirname, "..", "..");
let node;

async function startChain() {
  node = spawn(process.execPath, [path.join(root, "node_modules", "hardhat", "internal", "cli", "bootstrap.js"), "node", "--port", String(PORT)], { cwd: root, stdio: "ignore" });
  const provider = new ethers.JsonRpcProvider(`http://127.0.0.1:${PORT}`, undefined, { staticNetwork: false });
  for (let i = 0; i < 60; i++) { try { await provider.getBlockNumber(); return provider; } catch { await new Promise((r) => setTimeout(r, 500)); } }
  throw new Error("hardhat node did not start");
}

async function boot() {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), "bf-test-"));
  process.env.BF_DATA_DIR = data;
  process.env.RPC_URL = `http://127.0.0.1:${PORT}`;
  process.env.PINATA_JWT = "";
  const provider = await startChain();
  const db = require("../src/db");
  await db.connect();
  const { createApp } = require("../src/app");
  const app = createApp();
  const artifact = require("../src/abi/BlockForensics.json");
  const accounts = [];
  for (let i = 0; i < 8; i++) accounts.push(new ethers.Wallet(HH_KEYS[i], provider));
  const deploy = async (signer, label) => {
    const f = new ethers.ContractFactory(artifact.abi, artifact.bytecode, signer);
    const c = await f.deploy(ethers.id(label + Date.now()));
    await c.waitForDeployment();
    return c;
  };
  const stop = async () => { await db.disconnect(); node && node.kill(); fs.rmSync(data, { recursive: true, force: true }); };
  return { app, provider, accounts, deploy, stop, data, artifact };
}

// Well-known public Hardhat dev keys (local test chain only; never used elsewhere)
const HH_KEYS = [
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
  "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
  "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
  "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
  "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
  "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356",
];

const request = require("supertest");
/** Wallet login through the real HTTP flow. Returns a supertest agent holding the session cookie. */
async function login(app, wallet, workspaceId) {
  const agent = request.agent(app);
  const n = await agent.post("/api/auth/nonce").send({ wallet: wallet.address });
  const signature = await wallet.signMessage(n.body.message);
  const r = await agent.post("/api/auth/login").send({ wallet: wallet.address, nonce: n.body.nonce, signature, workspaceId });
  return { agent, res: r };
}
async function bootstrap(app, wallet, contract, name) {
  const agent = request.agent(app);
  const n = await agent.post("/api/auth/nonce").send({ wallet: wallet.address });
  const signature = await wallet.signMessage(n.body.message);
  const r = await agent.post("/api/auth/bootstrap").send({ wallet: wallet.address, nonce: n.body.nonce, signature, workspaceName: name, contractAddress: await contract.getAddress() });
  return { agent, res: r };
}

module.exports = { boot, login, bootstrap, request };
