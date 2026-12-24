const { test, before, after, describe } = require("node:test");
const assert = require("node:assert/strict");
const { boot, login, bootstrap } = require("./helpers");

let T, M, adminA, adminA2, adminA3, adminB, inv1, inv2;
let ctxA, ctxB, A, A2, B, inv1Agent, inv2Agent;
let caseA, ev1, inv1User, inv2User;

async function uploadAndReg(agent, signer, ctr, caseId, txt, name) {
  const up = await agent.post("/api/evidence").field("caseId", caseId).attach("file", Buffer.from(txt), name);
  assert.equal(up.status, 201, JSON.stringify(up.body));
  const p = up.body.registration.args;
  const tx = await ctr.connect(signer).registerEvidence(p.evidenceId, p.caseId, p.sha256Hash, p.cid);
  await tx.wait();
  const c = await agent.post(`/api/evidence/${up.body.evidence.id}/confirm-registration`).send({ txHash: tx.hash });
  assert.equal(c.status, 200);
  return c.body.evidence;
}

before(async () => {
  T = await boot();
  M = require("../src/models");
  [adminA, adminA2, adminA3, adminB, inv1, inv2] = T.accounts;
  ctxA = await T.deploy(adminA, "GovA");
  ctxB = await T.deploy(adminB, "GovB");
  A = await bootstrap(T.app, adminA, ctxA, "Gov Workspace A");
  B = await bootstrap(T.app, adminB, ctxB, "Gov Workspace B");
  assert.equal(A.res.status, 201);
  assert.equal(B.res.status, 201);

  caseA = (await A.agent.post("/api/cases").send({ title: "Gov Case 1" })).body;
  await (await ctxA.connect(adminA).authorizeInvestigator(inv1.address)).wait();
  await (await ctxA.connect(adminA).authorizeInvestigator(inv2.address)).wait();
  inv1User = (await A.agent.post("/api/investigators").send({ wallet: inv1.address, displayName: "Inv One" })).body;
  inv2User = (await A.agent.post("/api/investigators").send({ wallet: inv2.address, displayName: "Inv Two" })).body;
  await A.agent.post(`/api/cases/${caseA.id}/assign`).send({ investigatorIds: [inv1User.id, inv2User.id] });
  inv1Agent = (await login(T.app, inv1)).agent;
  inv2Agent = (await login(T.app, inv2)).agent;

  ev1 = await uploadAndReg(inv1Agent, inv1, ctxA, caseA.id, "governed evidence bytes", "gov.bin");
});
after(async () => { await T.stop(); });

describe("multi-admin governance & two-admin quorum", () => {
  test("single-admin bootstrap adds 2nd admin immediately; cannot remove last admin", async () => {
    const admins = await A.agent.get("/api/admins");
    assert.equal(admins.body.activeCount, 1);
    const delLast = await A.agent.delete(`/api/admins/${A.res.body.user.id}`);
    assert.equal(delLast.status, 409);

    const add2 = await A.agent.post("/api/admins").send({ wallet: adminA2.address, displayName: "Admin Two" });
    assert.equal(add2.status, 201, JSON.stringify(add2.body));
    A2 = await login(T.app, adminA2);
    assert.equal(A2.res.status, 200);
    assert.equal(A2.res.body.user.role, "ADMIN");

    // Enable two-admin approval (currently quorum is 1 because twoAdminApproval is false)
    const set = await A.agent.patch("/api/settings").send({ twoAdminApproval: true });
    assert.equal(set.status, 200, JSON.stringify(set.body));
    assert.equal(set.body.settings.twoAdminApproval, true);
  });

  test("two-admin quorum: pending on 1st, duplicate/outsider/investigator rejected, 2nd distinct admin executes", async () => {
    const prop = await A.agent.post("/api/admins").send({ wallet: adminA3.address, displayName: "Admin Three" });
    assert.equal(prop.status, 202, JSON.stringify(prop.body));
    const appId = prop.body.approval.id;
    const msg = prop.body.signMessage;
    assert.equal(prop.body.approval.status, "PENDING");

    // Duplicate approval by proposer rejected
    const sigA = await adminA.signMessage(msg);
    const dup = await A.agent.post(`/api/approvals/${appId}/approve`).send({ signature: sigA });
    assert.equal(dup.status, 409);

    // Investigator rejected (403)
    const sigInv = await inv1.signMessage(msg);
    assert.equal((await inv1Agent.post(`/api/approvals/${appId}/approve`).send({ signature: sigInv })).status, 403);

    // Admin from Workspace B cannot even see or approve Workspace A's approval (404)
    const sigB = await adminB.signMessage(msg);
    assert.equal((await B.agent.post(`/api/approvals/${appId}/approve`).send({ signature: sigB })).status, 404);

    // Second distinct Admin completes quorum
    const sigA2 = await adminA2.signMessage(msg);
    const ok = await A2.agent.post(`/api/approvals/${appId}/approve`).send({ signature: sigA2 });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal(ok.body.executed, true);
    assert.equal(ok.body.approval.status, "APPROVED");

    // Admin 3 can now log in
    const l3 = await login(T.app, adminA3);
    assert.equal(l3.res.status, 200);

    // Replay on already executed approval rejected
    const sigA3 = await adminA3.signMessage(msg);
    assert.equal((await l3.agent.post(`/api/approvals/${appId}/approve`).send({ signature: sigA3 })).status, 409);

    // Revoke Admin 3 via 2-admin approval and verify revoked admin cannot approve future requests
    const del3 = await A.agent.delete(`/api/admins/${l3.res.body.user.id}`);
    assert.equal(del3.status, 202);
    const delSig2 = await adminA2.signMessage(del3.body.signMessage);
    const delOk = await A2.agent.post(`/api/approvals/${del3.body.approval.id}/approve`).send({ signature: delSig2 });
    assert.equal(delOk.body.executed, true);

    // Session of revoked admin is invalid
    assert.equal((await l3.agent.get("/api/approvals")).status, 401);
  });

  test("sensitive setting change requires 2-admin approval; expired approval rejected; replay of old signature rejected", async () => {
    const p1 = await A.agent.patch("/api/settings").send({ maxUploadMb: 50 });
    assert.equal(p1.status, 202);

    // Replaying a signature from a different message fails
    const badSig = await adminA2.signMessage("some other message");
    assert.equal((await A2.agent.post(`/api/approvals/${p1.body.approval.id}/approve`).send({ signature: badSig })).status, 401);

    // Force expire
    await M.AdminApproval.updateOne(
      { workspaceId: A.res.body.user.workspaceId, id: p1.body.approval.id },
      { $set: { expiresAt: new Date(Date.now() - 1000) } }
    );
    const sig = await adminA2.signMessage(p1.body.signMessage);
    assert.equal((await A2.agent.post(`/api/approvals/${p1.body.approval.id}/approve`).send({ signature: sig })).status, 409);
  });
});

describe("temporary access, transfers, and evidence freeze", () => {
  test("temporary access request -> approve -> verify succeeds -> revoke -> blocked", async () => {
    const req1 = await inv1Agent.post("/api/access-requests").send({ evidenceId: ev1.id, reason: "Need integrity check", hours: 2 });
    assert.equal(req1.status, 201, JSON.stringify(req1.body));
    const app = await A.agent.post(`/api/access-requests/${req1.body.id}/approve`).send({ note: "Approved for 2h" });
    assert.equal(app.status, 200);
    assert.equal((await inv1Agent.post(`/api/evidence/${ev1.id}/verify`)).status, 200);

    const rev = await A.agent.post(`/api/access-requests/${req1.body.id}/revoke`);
    assert.equal(rev.status, 200);
    assert.equal((await inv1Agent.post(`/api/evidence/${ev1.id}/verify`)).status, 403);
  });

  test("freeze blocks modification, deletion, and transfers; investigator cannot freeze or unfreeze", async () => {
    // Investigator cannot freeze
    const invFrz = await inv1Agent.post("/api/freezes").send({ evidenceId: ev1.id, reason: "Unauthorized freeze" });
    assert.equal(invFrz.status, 403);

    // Admin freezes
    const frz = await A.agent.post("/api/freezes").send({ evidenceId: ev1.id, reason: "Legal hold" });
    assert.equal(frz.status, 201, JSON.stringify(frz.body));

    // Frozen blocks PATCH, DELETE, and transfer request
    assert.equal((await A.agent.patch(`/api/evidence/${ev1.id}`).send({ description: "altered" })).status, 409);
    assert.equal((await A.agent.delete(`/api/evidence/${ev1.id}`)).status, 409);
    assert.equal((await inv1Agent.post("/api/transfers").send({ evidenceId: ev1.id, toUserId: inv2User.id, reason: "handoff" })).status, 409);

    // Investigator cannot unfreeze
    assert.equal((await inv1Agent.post(`/api/freezes/${frz.body.id}/unfreeze`).send({ reason: "trying" })).status, 403);

    // Admin unfreezes -> PATCH works, DELETE still blocked because evidence is REGISTERED
    assert.equal((await A.agent.post(`/api/freezes/${frz.body.id}/unfreeze`).send({ reason: "Hold lifted" })).status, 200);
    assert.equal((await A.agent.patch(`/api/evidence/${ev1.id}`).send({ description: "updated after unfreeze" })).status, 200);
    assert.equal((await A.agent.delete(`/api/evidence/${ev1.id}`)).status, 409);
  });

  test("high-risk transfer requires two-admin approval and updates custodian", async () => {
    // Non-custodian investigator cannot initiate transfer
    assert.equal((await inv2Agent.post("/api/transfers").send({ evidenceId: ev1.id, toUserId: inv1User.id, reason: "steal" })).status, 403);

    const tr = await inv1Agent.post("/api/transfers").send({ evidenceId: ev1.id, toUserId: inv2User.id, reason: "Handing off high-risk disk image", highRisk: true });
    assert.equal(tr.status, 201, JSON.stringify(tr.body));

    const first = await A.agent.post(`/api/transfers/${tr.body.id}/approve`).send({ note: "First admin ok" });
    assert.equal(first.status, 202, JSON.stringify(first.body));
    assert.equal(first.body.transfer.status, "AWAITING_SECOND_APPROVAL");

    const sig2 = await adminA2.signMessage(first.body.signMessage);
    const second = await A2.agent.post(`/api/approvals/${first.body.approval.id}/approve`).send({ signature: sig2 });
    assert.equal(second.status, 200, JSON.stringify(second.body));
    assert.equal(second.body.executed, true);

    const evCheck = await A.agent.get(`/api/evidence/${ev1.id}`);
    assert.equal(evCheck.body.evidence.custodianId, inv2User.id);
  });
});
