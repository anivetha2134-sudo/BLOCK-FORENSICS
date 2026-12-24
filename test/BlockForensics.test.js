const { expect } = require("chai");
const { ethers } = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");

const H = (s) => ethers.id(s);
const EV = H("ev1"), CASE = H("case1"), SHA = ethers.sha256(ethers.toUtf8Bytes("file"));
const A = { AddAdmin: 0, RemoveAdmin: 1, SetTwoAdminMode: 2, AuthorizeTransfer: 3 };
const ONE = ethers.zeroPadValue("0x01", 32);

describe("BlockForensics", () => {
  let c, admin, admin2, admin3, inv, inv2, outsider;
  beforeEach(async () => {
    [admin, admin2, admin3, inv, inv2, outsider] = await ethers.getSigners();
    c = await (await ethers.getContractFactory("BlockForensics")).deploy(H("ws"));
    await c.authorizeInvestigator(inv.address);
  });

  it("deployer (msg.sender) becomes initial admin; not hardcoded", async () => {
    expect(await c.initialAdmin()).to.equal(admin.address);
    expect(await c.isAdmin(admin.address)).to.equal(true);
    const c2 = await (await ethers.getContractFactory("BlockForensics")).connect(admin2).deploy(H("ws2"));
    expect(await c2.initialAdmin()).to.equal(admin2.address);
    expect(await c2.isAdmin(admin.address)).to.equal(false); // workspace isolation on-chain
  });

  it("rejects zero workspace id", async () => {
    await expect((await ethers.getContractFactory("BlockForensics")).deploy(ethers.ZeroHash)).to.be.reverted;
  });

  describe("evidence", () => {
    it("registers, reads, verifies commitment; rejects duplicates and bad input", async () => {
      await expect(c.connect(inv).registerEvidence(EV, CASE, SHA, "bafyCID")).to.emit(c, "EvidenceRegistered");
      const e = await c.getEvidence(EV);
      expect(e.sha256Hash).to.equal(SHA);
      expect(e.cid).to.equal("bafyCID");
      expect(await c.verifyCommitment(EV, SHA)).to.equal(true);
      expect(await c.verifyCommitment(EV, H("x"))).to.equal(false);
      await expect(c.registerEvidence(EV, CASE, SHA, "x")).to.be.revertedWithCustomError(c, "AlreadyExists");
      await expect(c.registerEvidence(H("e2"), CASE, ethers.ZeroHash, "x")).to.be.revertedWithCustomError(c, "InvalidInput");
      await expect(c.registerEvidence(H("e2"), CASE, SHA, "")).to.be.revertedWithCustomError(c, "InvalidInput");
      await expect(c.getEvidence(H("nope"))).to.be.revertedWithCustomError(c, "UnknownEvidence");
    });
    it("rejects outsiders, suspended and revoked investigators", async () => {
      await expect(c.connect(outsider).registerEvidence(EV, CASE, SHA, "c")).to.be.revertedWithCustomError(c, "NotAuthorizedActor");
      await c.setInvestigatorStatus(inv.address, 2);
      await expect(c.connect(inv).registerEvidence(EV, CASE, SHA, "c")).to.be.revertedWithCustomError(c, "NotAuthorizedActor");
      await c.setInvestigatorStatus(inv.address, 1);
      await c.connect(inv).registerEvidence(EV, CASE, SHA, "c");
      await c.setInvestigatorStatus(inv.address, 3);
      await expect(c.connect(inv).commitCustodyEvent(EV, H("e"))).to.be.revertedWithCustomError(c, "NotAuthorizedActor");
    });
    it("investigator cannot manage investigators or admins", async () => {
      await expect(c.connect(inv).authorizeInvestigator(inv2.address)).to.be.revertedWithCustomError(c, "NotAdmin");
      await expect(c.connect(inv).propose(A.AddAdmin, inv.address, ethers.ZeroHash)).to.be.revertedWithCustomError(c, "NotAdmin");
      await expect(c.connect(inv).setInvestigatorStatus(inv.address, 2)).to.be.revertedWithCustomError(c, "NotAdmin");
    });
  });

  describe("custody + attestation", () => {
    beforeEach(async () => { await c.connect(inv).registerEvidence(EV, CASE, SHA, "cid"); });
    it("chains custody event commitments", async () => {
      await c.connect(inv).commitCustodyEvent(EV, H("e1"));
      await expect(c.connect(inv).commitCustodyEvent(EV, H("e2"))).to.emit(c, "CustodyEventCommitted").withArgs(EV, H("e2"), H("e1"), 2, inv.address);
      expect(await c.custodyEventCount(EV)).to.equal(2);
      expect(await c.lastCustodyHash(EV)).to.equal(H("e2"));
      await expect(c.commitCustodyEvent(H("nope"), H("e"))).to.be.revertedWithCustomError(c, "UnknownEvidence");
    });
    it("attests process once", async () => {
      await expect(c.connect(inv).attestProcess(H("p1"), EV, SHA, ethers.ZeroHash, H("hash"))).to.emit(c, "ProcessAttested");
      await expect(c.connect(inv).attestProcess(H("p1"), EV, SHA, ethers.ZeroHash, H("hash"))).to.be.revertedWithCustomError(c, "AlreadyExists");
      await expect(c.connect(outsider).attestProcess(H("p2"), EV, SHA, ethers.ZeroHash, H("hash"))).to.be.revertedWithCustomError(c, "NotAuthorizedActor");
    });
  });

  describe("freeze", () => {
    beforeEach(async () => { await c.connect(inv).registerEvidence(EV, CASE, SHA, "cid"); });
    it("admin freezes/unfreezes; frozen blocks transfer", async () => {
      await expect(c.connect(inv).freezeEvidence(EV, H("r"))).to.be.revertedWithCustomError(c, "NotAdmin");
      await c.freezeEvidence(EV, H("r"));
      expect((await c.getEvidence(EV)).frozen).to.equal(true);
      await expect(c.freezeEvidence(EV, H("r"))).to.be.revertedWithCustomError(c, "EvidenceIsFrozen");
      await expect(c.transferCustody(EV, inv.address)).to.be.revertedWithCustomError(c, "EvidenceIsFrozen");
      await expect(c.connect(inv).unfreezeEvidence(EV, H("r"))).to.be.revertedWithCustomError(c, "NotAdmin");
      await c.unfreezeEvidence(EV, H("r"));
      await expect(c.unfreezeEvidence(EV, H("r"))).to.be.revertedWithCustomError(c, "NotFrozen");
      await c.transferCustody(EV, inv.address);
    });
  });

  describe("governance", () => {
    it("single admin bootstrap: add admin executes immediately; cannot remove last admin", async () => {
      await c.propose(A.AddAdmin, admin2.address, ethers.ZeroHash);
      expect(await c.isAdmin(admin2.address)).to.equal(true);
      expect(await c.adminCount()).to.equal(2);
      await c.connect(admin2).propose(A.RemoveAdmin, admin.address, ethers.ZeroHash);
      expect(await c.adminCount()).to.equal(1);
      await expect(c.connect(admin2).propose(A.RemoveAdmin, admin2.address, ethers.ZeroHash)).to.be.revertedWithCustomError(c, "LastAdmin");
    });

    async function twoAdminSetup() {
      await c.propose(A.AddAdmin, admin2.address, ethers.ZeroHash);
      await c.propose(A.SetTwoAdminMode, ethers.ZeroAddress, ONE);
      expect(await c.twoAdminMode()).to.equal(true);
      expect(await c.requiredApprovals()).to.equal(2);
    }

    it("two-admin mode: needs two distinct approvals; duplicates rejected", async () => {
      await twoAdminSetup();
      await c.propose(A.AddAdmin, admin3.address, ethers.ZeroHash); // id 3, 1 approval
      expect(await c.isAdmin(admin3.address)).to.equal(false);
      await expect(c.approve(3)).to.be.revertedWithCustomError(c, "DuplicateApproval");
      await expect(c.connect(outsider).approve(3)).to.be.revertedWithCustomError(c, "NotAdmin");
      await expect(c.connect(inv).approve(3)).to.be.revertedWithCustomError(c, "NotAdmin");
      await expect(c.connect(admin2).approve(3)).to.emit(c, "ProposalExecuted");
      expect(await c.isAdmin(admin3.address)).to.equal(true);
      await expect(c.connect(admin3).approve(3)).to.be.revertedWithCustomError(c, "ProposalNotPending"); // replay
    });

    it("revoked admin cannot approve", async () => {
      await twoAdminSetup();
      await c.propose(A.AddAdmin, admin3.address, ethers.ZeroHash);
      await c.connect(admin2).approve(3);
      // remove admin3 (needs both)
      await c.propose(A.RemoveAdmin, admin3.address, ethers.ZeroHash); // id 4
      await c.connect(admin2).approve(4);
      expect(await c.isAdmin(admin3.address)).to.equal(false);
      await c.propose(A.AddAdmin, outsider.address, ethers.ZeroHash); // id 5
      await expect(c.connect(admin3).approve(5)).to.be.revertedWithCustomError(c, "NotAdmin");
    });

    it("proposals expire", async () => {
      await twoAdminSetup();
      await c.propose(A.AddAdmin, admin3.address, ethers.ZeroHash);
      await time.increase(3 * 24 * 3600 + 5);
      await expect(c.connect(admin2).approve(3)).to.be.revertedWithCustomError(c, "ProposalExpired");
      expect((await c.proposals(3)).status).to.equal(1); // revert rolls back state; stays Pending on-chain, still unusable
      await expect(c.connect(admin2).approve(3)).to.be.revertedWithCustomError(c, "ProposalExpired");
      expect(await c.isAdmin(admin3.address)).to.equal(false);
    });

    it("high-risk transfer requires two-admin authorization when quorum active", async () => {
      await c.connect(inv).registerEvidence(EV, CASE, SHA, "cid");
      await twoAdminSetup();
      await expect(c.transferCustody(EV, inv2.address)).to.be.revertedWithCustomError(c, "NotAuthorizedActor");
      await c.authorizeInvestigator(inv2.address);
      await expect(c.transferCustody(EV, inv2.address)).to.be.revertedWithCustomError(c, "ApprovalRequired");
      await c.propose(A.AuthorizeTransfer, inv2.address, EV); // id 3
      await expect(c.transferCustody(EV, inv2.address)).to.be.revertedWithCustomError(c, "ApprovalRequired"); // 1/2
      await c.connect(admin2).approve(3);
      await expect(c.transferCustody(EV, inv2.address)).to.emit(c, "CustodyTransferred").withArgs(EV, inv.address, inv2.address, admin.address);
      await expect(c.transferCustody(EV, inv.address)).to.be.revertedWithCustomError(c, "ApprovalRequired"); // one-time authorization
    });

    it("validates proposal inputs", async () => {
      await expect(c.propose(A.AddAdmin, ethers.ZeroAddress, ethers.ZeroHash)).to.be.revertedWithCustomError(c, "ZeroAddress");
      await expect(c.propose(A.AddAdmin, admin.address, ethers.ZeroHash)).to.be.revertedWithCustomError(c, "AlreadyExists");
      await expect(c.propose(A.RemoveAdmin, outsider.address, ethers.ZeroHash)).to.be.revertedWithCustomError(c, "InvalidInput");
      await expect(c.propose(A.AuthorizeTransfer, inv.address, H("none"))).to.be.revertedWithCustomError(c, "UnknownEvidence");
    });
  });
});
