const { test, before, after, describe } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { boot, login, bootstrap, request } = require("./helpers");

let T, A, B, invAgent, invWallet, caseA, caseB, M, ctxA, ctxB, adminA, adminB;
const file = (txt, name = "evidence.txt") => ({ buf: Buffer.from(txt), name });

async function upload(agent, caseId, txt, name = "e.txt") {
  return agent.post("/api/evidence").field("caseId", caseId).attach("file", Buffer.from(txt), name);
}
async function register(agent, signer, ctr, up) {
  const p = up.body.registration.args;
  const tx = await ctr.connect(signer).registerEvidence(p.evidenceId, p.caseId, p.sha256Hash, p.cid);
  await tx.wait();
  return agent.post(`/api/evidence/${up.body.evidence.id}/confirm-registration`).send({ txHash: tx.hash });
}

before(async () => {
  T = await boot();
  M = require("../src/models");
  [adminA, adminB, invWallet] = T.accounts;
  ctxA = await T.deploy(adminA, "A"); ctxB = await T.deploy(adminB, "B");
  A = await bootstrap(T.app, adminA, ctxA, "Workspace A");
  B = await bootstrap(T.app, adminB, ctxB, "Workspace B");
  assert.equal(A.res.status, 201, JSON.stringify(A.res.body));
  assert.equal(B.res.status, 201);
  caseA = (await A.agent.post("/api/cases").send({ title: "Case Alpha", description: "A" })).body;
  caseB = (await B.agent.post("/api/cases").send({ title: "Case Bravo" })).body;
  await (await ctxA.connect(adminA).authorizeInvestigator(invWallet.address)).wait();
  const add = await A.agent.post("/api/investigators").send({ wallet: invWallet.address, displayName: "Inv A1" });
  assert.equal(add.status, 201, JSON.stringify(add.body));
  await A.agent.post(`/api/cases/${caseA.id}/assign`).send({ investigatorIds: [add.body.id] });
  const l = await login(T.app, invWallet);
  assert.equal(l.res.status, 200, JSON.stringify(l.res.body));
  invAgent = l.agent;
  global.invUserId = add.body.id;
});
after(async () => { await T.stop(); });

describe("wallet authentication", () => {
  test("nonce replay rejected", async () => {
    const agent = request.agent(T.app);
    const n = await agent.post("/api/auth/nonce").send({ wallet: adminA.address });
    const sig = await adminA.signMessage(n.body.message);
    const body = { wallet: adminA.address, nonce: n.body.nonce, signature: sig };
    assert.equal((await agent.post("/api/auth/login").send(body)).status, 200);
    assert.equal((await agent.post("/api/auth/login").send(body)).status, 401);
  });
  test("signature from different wallet rejected", async () => {
    const agent = request.agent(T.app);
    const n = await agent.post("/api/auth/nonce").send({ wallet: adminA.address });
    const sig = await adminB.signMessage(n.body.message);
    assert.equal((await agent.post("/api/auth/login").send({ wallet: adminA.address, nonce: n.body.nonce, signature: sig })).status, 401);
  });
  test("unregistered wallet cannot log in; role comes from server", async () => {
    const r = await login(T.app, T.accounts[5]);
    assert.equal(r.res.status, 403);
    assert.equal((await A.agent.get("/api/auth/me")).body.user.role, "ADMIN");
    assert.equal((await invAgent.get("/api/auth/me")).body.user.role, "INVESTIGATOR");
  });
  test("expired challenge rejected", async () => {
    const agent = request.agent(T.app);
    const n = await agent.post("/api/auth/nonce").send({ wallet: adminA.address });
    await M.AuthNonce.updateOne({ nonce: n.body.nonce }, { $set: { expiresAt: new Date(Date.now() - 1000) } });
    const sig = await adminA.signMessage(n.body.message);
    assert.equal((await agent.post("/api/auth/login").send({ wallet: adminA.address, nonce: n.body.nonce, signature: sig })).status, 401);
  });
  test("cannot bootstrap workspace for a contract you did not deploy", async () => {
    const r = await bootstrap(T.app, T.accounts[6], ctxA, "Hijack");
    assert.equal(r.res.status, 400);
  });
  test("unauthenticated API access blocked", async () => {
    assert.equal((await request(T.app).get("/api/cases")).status, 401);
  });
});

describe("workspace isolation (direct API requests with manipulated IDs)", () => {
  test("Admin A cannot read / modify / assign Admin B's case", async () => {
    assert.equal((await A.agent.get(`/api/cases/${caseB.id}`)).status, 404);
    assert.equal((await A.agent.patch(`/api/cases/${caseB.id}`).send({ title: "pwned" })).status, 404);
    assert.equal((await A.agent.post(`/api/cases/${caseB.id}/status`).send({ status: "CLOSED" })).status, 404);
    const list = (await A.agent.get("/api/cases")).body.items;
    assert.ok(list.every((c) => c.workspaceId === A.res.body.user.workspaceId));
    assert.equal((await B.agent.get(`/api/cases/${caseB.id}`)).body.title, "Case Bravo");
  });
  test("workspaceId supplied by client is ignored", async () => {
    const r = await A.agent.post("/api/cases").send({ title: "Sneaky", workspaceId: B.res.body.user.workspaceId });
    assert.equal(r.status, 400); // strict schema rejects
    const r2 = await A.agent.get(`/api/cases?workspaceId=${B.res.body.user.workspaceId}`);
    assert.ok(r2.body.items.every((c) => c.id !== caseB.id));
  });
  test("cannot upload evidence into another workspace's case", async () => {
    assert.equal((await upload(A.agent, caseB.id, "x")).status, 404);
  });
  test("tenant guard blocks unscoped queries at ORM layer", async () => {
    await assert.rejects(() => M.Case.find({}), /Tenant isolation violation/);
    await assert.rejects(() => M.Evidence.deleteMany({}), /Tenant isolation violation/);
  });
  test("Admin B cannot reach Admin A's investigators", async () => {
    assert.equal((await B.agent.get(`/api/investigators/${global.invUserId}`)).status, 404);
    assert.ok((await B.agent.get("/api/investigators")).body.items.length === 0);
  });
});

describe("evidence lifecycle", () => {
  let ev1, up1;
  test("upload -> encrypt -> store -> on-chain registration -> confirmed", async () => {
    up1 = await upload(A.agent, caseA.id, "top secret evidence payload", "secret.txt");
    assert.equal(up1.status, 201, JSON.stringify(up1.body));
    ev1 = up1.body.evidence;
    assert.equal(ev1.status, "PENDING_CHAIN");
    assert.equal(ev1.crypto, undefined); // keys never exposed
    assert.match(ev1.sha256, /^[0-9a-f]{64}$/);
    const stored = fs.readFileSync(path.join(process.env.BF_DATA_DIR, "ipfs-local", ev1.cid));
    assert.ok(!stored.includes(Buffer.from("top secret")), "stored object must be ciphertext");
    const r = await register(A.agent, adminA, ctxA, up1);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.evidence.status, "REGISTERED");
    assert.ok(r.body.evidence.txHash);
  });
  test("registration cannot be faked: bad tx / wrong sender rejected, evidence stays pending", async () => {
    const up = await upload(A.agent, caseA.id, "another file", "b.txt");
    const fake = await A.agent.post(`/api/evidence/${up.body.evidence.id}/confirm-registration`).send({ txHash: "0x" + "ab".repeat(32) });
    assert.equal(fake.status, 422);
    // valid on-chain tx but sent by a different wallet than the authenticated one
    const p = up.body.registration.args;
    await (await ctxA.connect(adminA).authorizeInvestigator(T.accounts[3].address)).wait();
    const tx = await ctxA.connect(T.accounts[3]).registerEvidence(p.evidenceId, p.caseId, p.sha256Hash, p.cid); await tx.wait();
    const wrong = await A.agent.post(`/api/evidence/${up.body.evidence.id}/confirm-registration`).send({ txHash: tx.hash });
    assert.equal(wrong.status, 422);
    assert.equal((await A.agent.get(`/api/evidence/${up.body.evidence.id}`)).body.evidence.status, "PENDING_CHAIN");
  });
  test("duplicate file in same case rejected", async () => {
    assert.equal((await upload(A.agent, caseA.id, "top secret evidence payload", "dup.txt")).status, 409);
  });
  test("verification INTACT only when all crypto checks pass", async () => {
    const r = await A.agent.post(`/api/evidence/${ev1.id}/verify`);
    assert.equal(r.body.verification.result, "INTACT", JSON.stringify(r.body));
    assert.equal(r.body.verification.recalculatedHash, ev1.sha256);
    assert.equal(r.body.verification.chainMatch, true);
  });
  test("authorized download returns original bytes", async () => {
    const r = await A.agent.get(`/api/evidence/${ev1.id}/download`).buffer(true).parse((res, cb) => { const c = []; res.on("data", (d) => c.push(d)); res.on("end", () => cb(null, Buffer.concat(c))); });
    assert.equal(r.status, 200);
    assert.equal(r.body.toString(), "top secret evidence payload");
  });
  test("Admin B cannot view, verify or download Admin A's evidence", async () => {
    for (const [m, u] of [["get", ""], ["get", "/download"], ["post", "/verify"], ["get", "/custody"]]) {
      assert.equal((await B.agent[m](`/api/evidence/${ev1.id}${u}`)).status, 404, u);
    }
    assert.equal((await B.agent.get("/api/evidence")).body.total, 0);
  });
  test("custody chain is hash-linked and tamper-evident", async () => {
    const c = await A.agent.get(`/api/evidence/${ev1.id}/custody`);
    assert.equal(c.body.integrity.valid, true);
    assert.ok(c.body.events.map((e) => e.action).includes("EVIDENCE_REGISTERED"));
    await M.CustodyEvent.collection.updateOne({ workspaceId: A.res.body.user.workspaceId, evidenceId: ev1.id, seq: 2 }, { $set: { actorWallet: "0x" + "1".repeat(40) } });
    const c2 = await A.agent.get(`/api/evidence/${ev1.id}/custody`);
    assert.equal(c2.body.integrity.valid, false);
    assert.equal(c2.body.integrity.brokenAt, 2);
  });
  test("tampering with stored ciphertext is detected (COMPROMISED) and raises critical alert", async () => {
    const up = await upload(A.agent, caseA.id, "tamper target file", "t.txt");
    await register(A.agent, adminA, ctxA, up);
    const f = path.join(process.env.BF_DATA_DIR, "ipfs-local", up.body.evidence.cid);
    const b = fs.readFileSync(f); b[0] ^= 0xff; fs.writeFileSync(f, b);
    const r = await A.agent.post(`/api/evidence/${up.body.evidence.id}/verify`);
    assert.equal(r.body.verification.result, "COMPROMISED");
    const e = await A.agent.get(`/api/evidence/${up.body.evidence.id}`);
    assert.equal(e.body.evidence.integrity, "COMPROMISED");
    assert.ok(await M.AIAlert.findOne({ workspaceId: A.res.body.user.workspaceId, evidenceId: up.body.evidence.id, category: "INTEGRITY_MISMATCH" }));
  });
  test("missing storage object yields VERIFICATION_FAILED, not INTACT", async () => {
    const up = await upload(A.agent, caseA.id, "will vanish", "v.txt");
    await register(A.agent, adminA, ctxA, up);
    fs.unlinkSync(path.join(process.env.BF_DATA_DIR, "ipfs-local", up.body.evidence.cid));
    assert.equal((await A.agent.post(`/api/evidence/${up.body.evidence.id}/verify`)).body.verification.result, "VERIFICATION_FAILED");
  });
});

describe("investigator authorization", () => {
  let evInv;
  test("investigator cannot manage admins / investigators / cases", async () => {
    assert.equal((await invAgent.post("/api/investigators").send({ wallet: T.accounts[4].address, displayName: "x" })).status, 403);
    assert.equal((await invAgent.post("/api/cases").send({ title: "nope nope" })).status, 403);
    assert.equal((await invAgent.post(`/api/investigators/${global.invUserId}/reactivate`)).status, 403);
    assert.equal((await invAgent.patch(`/api/investigators/${global.invUserId}/permissions`).send({ permissions: ["UPLOAD"] })).status, 403);
  });
  test("unassigned case is invisible", async () => {
    const other = (await A.agent.post("/api/cases").send({ title: "Unassigned Case" })).body;
    assert.equal((await invAgent.get(`/api/cases/${other.id}`)).status, 404);
    assert.equal((await upload(invAgent, other.id, "zzz")).status, 404);
    assert.ok((await invAgent.get("/api/cases")).body.items.every((c) => c.id !== other.id));
  });
  test("assigned investigator uploads and registers with own wallet", async () => {
    const up = await upload(invAgent, caseA.id, "inv evidence", "inv.txt");
    assert.equal(up.status, 201);
    const r = await register(invAgent, invWallet, ctxA, up);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    evInv = up.body.evidence;
  });
  test("content access: no grant denied; valid grant ok; expired grant rejected and alerted; revoked rejected", async () => {
    const ws = A.res.body.user.workspaceId;
    let r = await invAgent.get(`/api/evidence/${evInv.id}/download`);
    assert.equal(r.status, 403); assert.equal(r.body.code, "NO_ACCESS_GRANT");
    const base = { workspaceId: ws, investigatorId: global.invUserId, evidenceId: evInv.id, caseId: caseA.id, reason: "analysis", status: "APPROVED", startTime: new Date(Date.now() - 7200e3) };
    const g = await M.AccessRequest.create({ ...base, expiryTime: new Date(Date.now() - 1000) });
    r = await invAgent.post(`/api/evidence/${evInv.id}/verify`);
    assert.equal(r.status, 403); assert.equal(r.body.code, "ACCESS_EXPIRED");
    assert.ok(await M.AIAlert.findOne({ workspaceId: ws, category: "EXPIRED_ACCESS_USAGE" }));
    await M.AccessRequest.deleteOne({ workspaceId: ws, id: g.id });
    const ok = await M.AccessRequest.create({ ...base, expiryTime: new Date(Date.now() + 3600e3) });
    r = await invAgent.post(`/api/evidence/${evInv.id}/verify`);
    assert.equal(r.status, 200); assert.equal(r.body.verification.result, "INTACT");
    await M.AccessRequest.updateOne({ workspaceId: ws, id: ok.id }, { $set: { revoked: true, status: "REVOKED" } });
    assert.equal((await invAgent.post(`/api/evidence/${evInv.id}/verify`)).status, 403);
  });
  test("suspended investigator loses session immediately", async () => {
    const x = await login(T.app, invWallet);
    assert.equal((await A.agent.post(`/api/investigators/${global.invUserId}/suspend`)).status, 200);
    assert.equal((await x.agent.get("/api/cases")).status, 401);
    assert.equal((await login(T.app, invWallet)).res.status, 403);
    await A.agent.post(`/api/investigators/${global.invUserId}/reactivate`);
  });
  test("manipulated IDs / injection are rejected safely", async () => {
    assert.equal((await A.agent.get("/api/evidence/EV-..%2f..%2fetc")).status, 404);
    assert.equal((await A.agent.get('/api/cases?status[$ne]=OPEN')).status, 400);
    assert.equal((await A.agent.get("/api/evidence?caseId[$ne]=x")).status, 400);
  });
});
