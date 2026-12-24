const { test, before, after, describe } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { boot, bootstrap, request } = require("./helpers");

let T, M, adminA, adminB, ctxA, ctxB, A, B, caseA, ev1;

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
  [adminA, adminB] = T.accounts;
  ctxA = await T.deploy(adminA, "DataA");
  ctxB = await T.deploy(adminB, "DataB");
  A = await bootstrap(T.app, adminA, ctxA, "Data Workspace A");
  B = await bootstrap(T.app, adminB, ctxB, "Data Workspace B");
  caseA = (await A.agent.post("/api/cases").send({ title: "Forensic Case A", description: "Disk image analysis" })).body;
  ev1 = await uploadAndReg(A.agent, adminA, ctxA, caseA.id, "original forensic disk artifact", "disk.img");
});
after(async () => { await T.stop(); });

describe("dashboard, blockchain, custody, lineage, attestation", () => {
  test("dashboard returns real workspace counts and isolates Workspace B", async () => {
    const da = await A.agent.get("/api/dashboard");
    const db = await B.agent.get("/api/dashboard");
    assert.equal(da.status, 200);
    assert.equal(da.body.totals.cases, 1);
    assert.equal(da.body.totals.evidence, 1);
    assert.equal(da.body.blockchain.registered, 1);
    assert.equal(db.body.totals.cases, 0);
    assert.equal(db.body.totals.evidence, 0);
  });

  test("custody event on-chain commitment and tamper detection", async () => {
    const list = await A.agent.get(`/api/custody?evidenceId=${ev1.id}`);
    assert.equal(list.status, 200);
    const ev0 = list.body.items[0];
    const p = ev0.commitParams.args;
    const tx = await ctxA.connect(adminA).commitCustodyEvent(p.evidenceId, p.eventHash);
    await tx.wait();
    const com = await A.agent.post(`/api/custody/events/${ev0.id}/commit`).send({ txHash: tx.hash });
    assert.equal(com.status, 200, JSON.stringify(com.body));
    const ver = await A.agent.get(`/api/custody/${ev1.id}/verify`);
    assert.equal(ver.body.local.valid, true);
    assert.equal(ver.body.onchain.count, 1);
    assert.equal(ver.body.onchain.allPresentLocally, true);
  });

  test("lineage upload creates derived evidence linked to parent and returns graph", async () => {
    const der = await A.agent
      .post("/api/lineage")
      .field("parentEvidenceId", ev1.id)
      .field("relation", "DERIVED")
      .field("operation", "STRING_EXTRACTION")
      .field("notes", "Extracted ASCII strings")
      .attach("file", Buffer.from("extracted strings output"), "strings.txt");
    assert.equal(der.status, 201, JSON.stringify(der.body));
    const graph = await A.agent.get(`/api/lineage/${ev1.id}`);
    assert.equal(graph.status, 200);
    assert.equal(graph.body.nodes.length, 2);
    assert.equal(graph.body.edges.length, 1);
    assert.equal(graph.body.edges[0].source, ev1.id);
    assert.equal(graph.body.edges[0].target, der.body.evidence.id);
    assert.equal(graph.body.edges[0].operation, "STRING_EXTRACTION");
  });

  test("process attestation commits on-chain and rejects fake tx", async () => {
    const att = await A.agent.post("/api/attestations").send({
      evidenceId: ev1.id,
      processName: "MEMORY_ANALYSIS",
      tool: "Volatility3",
      toolVersion: "2.5.0",
      inputHash: ev1.sha256,
      notes: "pslist scan",
    });
    assert.equal(att.status, 201, JSON.stringify(att.body));
    // Fake tx rejected
    const fake = await A.agent.post(`/api/attestations/${att.body.attestation.id}/commit`).send({ txHash: "0x" + "11".repeat(32) });
    assert.equal(fake.status, 422);
    // Real tx accepted
    const a = att.body.registration.args;
    const tx = await ctxA.connect(adminA).attestProcess(a.processId, a.evidenceId, a.inputHash, a.outputHash, a.processNameHash);
    await tx.wait();
    const ok = await A.agent.post(`/api/attestations/${att.body.attestation.id}/commit`).send({ txHash: tx.hash });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.attestation.status, "COMMITTED");
  });

  test("blockchain registry confirms live on-chain commitment", async () => {
    const reg = await A.agent.get("/api/blockchain/registry");
    assert.equal(reg.status, 200);
    assert.ok(reg.body.items.length >= 1);
    const ver = await A.agent.post(`/api/blockchain/evidence/${ev1.id}/verify-commitment`);
    assert.equal(ver.body.registered, true);
    assert.equal(ver.body.matches, true);
  });
});

describe("preservation monitoring, reports, and public verification", () => {
  test("preservation reports HEALTHY only after real verification + check, and FAILED when object vanishes", async () => {
    // Before check -> UNKNOWN
    const beforeRun = await A.agent.get("/api/preservation");
    assert.ok(beforeRun.body.summary.unknown >= 1);

    // Verify ev1 so integrity = INTACT, then run preservation check
    assert.equal((await A.agent.post(`/api/evidence/${ev1.id}/verify`)).body.verification.result, "INTACT");
    const run1 = await A.agent.post("/api/preservation/run");
    assert.equal(run1.status, 200);
    const ev1Rec = run1.body.records.find((r) => r.evidenceId === ev1.id);
    assert.equal(ev1Rec.health, "HEALTHY");

    // Delete stored object -> next check must report FAILED
    fs.unlinkSync(path.join(process.env.BF_DATA_DIR, "ipfs-local", ev1.cid));
    const run2 = await A.agent.post("/api/preservation/run");
    const ev1Rec2 = run2.body.records.find((r) => r.evidenceId === ev1.id);
    assert.equal(ev1Rec2.health, "FAILED");
    assert.equal(ev1Rec2.ipfsAvailable, false);
  });

  test("reports generate valid PDF and JSON and enforce workspace isolation", async () => {
    const jsonRep = await A.agent.post("/api/reports").send({ type: "EVIDENCE", format: "JSON", subjectId: ev1.id });
    assert.equal(jsonRep.status, 201, JSON.stringify(jsonRep.body));
    const dlJson = await A.agent.get(`/api/reports/${jsonRep.body.id}/download`);
    assert.equal(dlJson.status, 200);
    const parsed = JSON.parse(dlJson.text);
    assert.equal(parsed.evidence.sha256, ev1.sha256);
    assert.equal(parsed.evidence.cid, ev1.cid);
    assert.equal(parsed.blockchainDetails.txHash, ev1.txHash);

    const pdfRep = await A.agent.post("/api/reports").send({ type: "CASE", format: "PDF", subjectId: caseA.id });
    assert.equal(pdfRep.status, 201, JSON.stringify(pdfRep.body));
    const dlPdf = await A.agent.get(`/api/reports/${pdfRep.body.id}/download`).buffer(true).parse((res, cb) => { const c = []; res.on("data", (d) => c.push(d)); res.on("end", () => cb(null, Buffer.concat(c))); });
    assert.equal(dlPdf.status, 200);
    assert.equal(dlPdf.body.subarray(0, 4).toString(), "%PDF");

    // Workspace B cannot download Workspace A's report
    assert.equal((await B.agent.get(`/api/reports/${jsonRep.body.id}/download`)).status, 404);
  });

  test("public verification matches commitment on-chain without exposing private workspace details", async () => {
    const addr = await ctxA.getAddress();
    const ctr = await request(T.app).get(`/api/public/verify/contract?address=${addr}`);
    assert.equal(ctr.status, 200);
    assert.equal(ctr.body.verified, true);

    const ok = await request(T.app).get(`/api/public/verify/commitment?contract=${addr}&evidenceId=${ev1.id}&sha256=${ev1.sha256}`);
    assert.equal(ok.status, 200);
    assert.equal(ok.body.registered, true);
    assert.equal(ok.body.matches, true);
    assert.equal(ok.body.fileName, undefined);
    assert.equal(ok.body.caseId, undefined);
    assert.equal(ok.body.crypto, undefined);

    const bad = await request(T.app).get(`/api/public/verify/commitment?contract=${addr}&evidenceId=${ev1.id}&sha256=${"a".repeat(64)}`);
    assert.equal(bad.body.matches, false);
  });
});
