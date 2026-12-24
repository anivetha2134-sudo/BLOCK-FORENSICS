// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/**
 * BlockForensics - one deployment == one independent workspace.
 * The deployer (msg.sender) becomes the initial Admin. Nothing is hardcoded.
 * Only commitments (hashes / CIDs) are stored. No raw evidence or keys on-chain.
 */
contract BlockForensics is ReentrancyGuard {
    enum Action { AddAdmin, RemoveAdmin, SetTwoAdminMode, AuthorizeTransfer }
    enum ProposalStatus { None, Pending, Executed, Expired }
    enum InvStatus { None, Active, Suspended, Revoked }

    struct Proposal {
        Action action;
        address target;      // admin address or new custodian
        bytes32 data;        // evidenceId for transfer, 0/1 for mode
        address proposer;
        uint64 createdAt;
        uint64 expiresAt;
        uint32 approvals;
        ProposalStatus status;
    }

    struct Evidence {
        bytes32 sha256Hash;  // SHA-256 of ORIGINAL file (commitment)
        bytes32 caseId;
        string cid;          // IPFS CID of ENCRYPTED file
        address registrant;
        address custodian;
        uint64 registeredAt;
        bool frozen;
        bool exists;
    }

    bytes32 public immutable workspaceId;
    address public immutable initialAdmin;
    uint64 public constant PROPOSAL_TTL = 3 days;

    mapping(address => bool) public isAdmin;
    uint256 public adminCount;
    bool public twoAdminMode;

    mapping(address => InvStatus) public investigators;

    mapping(bytes32 => Evidence) private evidences;
    mapping(bytes32 => bytes32) public lastCustodyHash;
    mapping(bytes32 => uint256) public custodyEventCount;
    mapping(bytes32 => bool) public attestationExists;

    uint256 public proposalCount;
    mapping(uint256 => Proposal) public proposals;
    mapping(uint256 => mapping(address => bool)) public hasApproved;
    mapping(bytes32 => mapping(address => bool)) public transferAuthorized;

    event AdminAdded(address indexed admin, address indexed by);
    event AdminRemoved(address indexed admin, address indexed by);
    event TwoAdminModeSet(bool enabled);
    event InvestigatorAuthorized(address indexed inv, address indexed by);
    event InvestigatorStatusChanged(address indexed inv, InvStatus status, address indexed by);
    event EvidenceRegistered(bytes32 indexed evidenceId, bytes32 indexed caseId, bytes32 sha256Hash, string cid, address indexed registrant);
    event CustodyEventCommitted(bytes32 indexed evidenceId, bytes32 eventHash, bytes32 previousHash, uint256 index, address indexed actor);
    event ProcessAttested(bytes32 indexed processId, bytes32 indexed evidenceId, bytes32 inputHash, bytes32 outputHash, bytes32 processNameHash, address indexed investigator);
    event EvidenceFrozen(bytes32 indexed evidenceId, bytes32 reasonHash, address indexed by);
    event EvidenceUnfrozen(bytes32 indexed evidenceId, bytes32 reasonHash, address indexed by);
    event CustodyTransferred(bytes32 indexed evidenceId, address indexed from, address indexed to, address by);
    event ProposalCreated(uint256 indexed id, Action action, address target, bytes32 data, address indexed proposer, uint64 expiresAt);
    event ProposalApproved(uint256 indexed id, address indexed approver, uint32 approvals);
    event ProposalExecuted(uint256 indexed id);

    error NotAdmin();
    error NotAuthorizedActor();
    error ZeroAddress();
    error AlreadyExists();
    error UnknownEvidence();
    error EvidenceIsFrozen();
    error NotFrozen();
    error InvalidInput();
    error ApprovalRequired();
    error DuplicateApproval();
    error ProposalNotPending();
    error ProposalExpired();
    error LastAdmin();

    modifier onlyAdmin() {
        if (!isAdmin[msg.sender]) revert NotAdmin();
        _;
    }

    modifier onlyActor() {
        if (!isAdmin[msg.sender] && investigators[msg.sender] != InvStatus.Active) revert NotAuthorizedActor();
        _;
    }

    constructor(bytes32 workspaceId_) {
        if (workspaceId_ == bytes32(0)) revert InvalidInput();
        workspaceId = workspaceId_;
        initialAdmin = msg.sender;
        isAdmin[msg.sender] = true;
        adminCount = 1;
        emit AdminAdded(msg.sender, msg.sender);
    }

    // ---------- governance ----------

    /// Approvals required for a sensitive op right now. 1 for bootstrap/recovery (single admin), else 2 in two-admin mode.
    function requiredApprovals() public view returns (uint32) {
        return (twoAdminMode && adminCount >= 2) ? 2 : 1;
    }

    function propose(Action action, address target, bytes32 data) external onlyAdmin returns (uint256 id) {
        if (action == Action.AddAdmin || action == Action.RemoveAdmin || action == Action.AuthorizeTransfer) {
            if (target == address(0)) revert ZeroAddress();
        }
        if (action == Action.AddAdmin && isAdmin[target]) revert AlreadyExists();
        if (action == Action.RemoveAdmin && !isAdmin[target]) revert InvalidInput();
        if (action == Action.AuthorizeTransfer && !evidences[data].exists) revert UnknownEvidence();
        if (action == Action.SetTwoAdminMode && data > bytes32(uint256(1))) revert InvalidInput();

        id = ++proposalCount;
        proposals[id] = Proposal(action, target, data, msg.sender, uint64(block.timestamp), uint64(block.timestamp) + PROPOSAL_TTL, 0, ProposalStatus.Pending);
        emit ProposalCreated(id, action, target, data, msg.sender, uint64(block.timestamp) + PROPOSAL_TTL);
        _approve(id); // proposer's approval counts as the first
    }

    function approve(uint256 id) external onlyAdmin {
        _approve(id);
    }

    function _approve(uint256 id) internal {
        Proposal storage p = proposals[id];
        if (p.status != ProposalStatus.Pending) revert ProposalNotPending();
        if (block.timestamp > p.expiresAt) {
            p.status = ProposalStatus.Expired;
            revert ProposalExpired();
        }
        if (hasApproved[id][msg.sender]) revert DuplicateApproval(); // replay / duplicate protection
        hasApproved[id][msg.sender] = true;
        p.approvals += 1;
        emit ProposalApproved(id, msg.sender, p.approvals);
        if (p.approvals >= requiredApprovals()) _execute(id, p);
    }

    function _execute(uint256 id, Proposal storage p) internal {
        p.status = ProposalStatus.Executed;
        if (p.action == Action.AddAdmin) {
            if (!isAdmin[p.target]) {
                isAdmin[p.target] = true;
                adminCount += 1;
                emit AdminAdded(p.target, msg.sender);
            }
        } else if (p.action == Action.RemoveAdmin) {
            if (adminCount <= 1) revert LastAdmin();
            if (isAdmin[p.target]) {
                isAdmin[p.target] = false;
                adminCount -= 1;
                emit AdminRemoved(p.target, msg.sender);
            }
        } else if (p.action == Action.SetTwoAdminMode) {
            twoAdminMode = (p.data == bytes32(uint256(1)));
            emit TwoAdminModeSet(twoAdminMode);
        } else if (p.action == Action.AuthorizeTransfer) {
            transferAuthorized[p.data][p.target] = true;
        }
        emit ProposalExecuted(id);
    }

    // ---------- investigators ----------

    function authorizeInvestigator(address inv) external onlyAdmin {
        if (inv == address(0)) revert ZeroAddress();
        investigators[inv] = InvStatus.Active;
        emit InvestigatorAuthorized(inv, msg.sender);
        emit InvestigatorStatusChanged(inv, InvStatus.Active, msg.sender);
    }

    function setInvestigatorStatus(address inv, InvStatus status) external onlyAdmin {
        if (investigators[inv] == InvStatus.None || status == InvStatus.None) revert InvalidInput();
        investigators[inv] = status;
        emit InvestigatorStatusChanged(inv, status, msg.sender);
    }

    // ---------- evidence ----------

    function registerEvidence(bytes32 evidenceId, bytes32 caseId, bytes32 sha256Hash, string calldata cid) external onlyActor {
        if (evidenceId == bytes32(0) || sha256Hash == bytes32(0) || bytes(cid).length == 0 || bytes(cid).length > 128) revert InvalidInput();
        if (evidences[evidenceId].exists) revert AlreadyExists();
        evidences[evidenceId] = Evidence(sha256Hash, caseId, cid, msg.sender, msg.sender, uint64(block.timestamp), false, true);
        emit EvidenceRegistered(evidenceId, caseId, sha256Hash, cid, msg.sender);
    }

    function getEvidence(bytes32 evidenceId) external view returns (Evidence memory) {
        if (!evidences[evidenceId].exists) revert UnknownEvidence();
        return evidences[evidenceId];
    }

    function verifyCommitment(bytes32 evidenceId, bytes32 sha256Hash) external view returns (bool) {
        Evidence storage e = evidences[evidenceId];
        return e.exists && e.sha256Hash == sha256Hash;
    }

    // ---------- custody ----------

    function commitCustodyEvent(bytes32 evidenceId, bytes32 eventHash) external onlyActor {
        if (!evidences[evidenceId].exists) revert UnknownEvidence();
        if (eventHash == bytes32(0)) revert InvalidInput();
        bytes32 prev = lastCustodyHash[evidenceId];
        lastCustodyHash[evidenceId] = eventHash;
        uint256 idx = ++custodyEventCount[evidenceId];
        emit CustodyEventCommitted(evidenceId, eventHash, prev, idx, msg.sender);
    }

    function transferCustody(bytes32 evidenceId, address to) external onlyAdmin nonReentrant {
        Evidence storage e = evidences[evidenceId];
        if (!e.exists) revert UnknownEvidence();
        if (e.frozen) revert EvidenceIsFrozen();
        if (to == address(0)) revert ZeroAddress();
        if (!isAdmin[to] && investigators[to] != InvStatus.Active) revert NotAuthorizedActor();
        if (requiredApprovals() > 1) {
            if (!transferAuthorized[evidenceId][to]) revert ApprovalRequired();
            transferAuthorized[evidenceId][to] = false; // one-time use
        }
        address from = e.custodian;
        e.custodian = to;
        emit CustodyTransferred(evidenceId, from, to, msg.sender);
    }

    // ---------- freeze ----------

    function freezeEvidence(bytes32 evidenceId, bytes32 reasonHash) external onlyAdmin {
        Evidence storage e = evidences[evidenceId];
        if (!e.exists) revert UnknownEvidence();
        if (e.frozen) revert EvidenceIsFrozen();
        e.frozen = true;
        emit EvidenceFrozen(evidenceId, reasonHash, msg.sender);
    }

    function unfreezeEvidence(bytes32 evidenceId, bytes32 reasonHash) external onlyAdmin {
        Evidence storage e = evidences[evidenceId];
        if (!e.exists) revert UnknownEvidence();
        if (!e.frozen) revert NotFrozen();
        e.frozen = false;
        emit EvidenceUnfrozen(evidenceId, reasonHash, msg.sender);
    }

    // ---------- process attestation ----------

    function attestProcess(bytes32 processId, bytes32 evidenceId, bytes32 inputHash, bytes32 outputHash, bytes32 processNameHash) external onlyActor {
        if (!evidences[evidenceId].exists) revert UnknownEvidence();
        if (processId == bytes32(0) || inputHash == bytes32(0) || processNameHash == bytes32(0)) revert InvalidInput();
        if (attestationExists[processId]) revert AlreadyExists();
        attestationExists[processId] = true;
        emit ProcessAttested(processId, evidenceId, inputHash, outputHash, processNameHash, msg.sender);
    }
}
