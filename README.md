# BlockForensics

**A Blockchain-Based Digital Evidence Lifecycle and Forensic Process Attestation Framework with AI-Driven Investigation**

## Overview
BlockForensics is a multi-tenant cybersecurity and digital forensics platform combining:
- **Ethereum Smart Contracts (Solidity 0.8.24 + OpenZeppelin 5.1 + Hardhat)** for tamper-evident evidence commitments, chained custody commitments, process attestation, freeze/unfreeze controls, and two-admin governance.
- **Node.js + Express + MongoDB (Mongoose)** backend with strict server-side tenant isolation (`workspaceId` enforced on every query via ORM middleware), wallet signature authentication, AES-256-GCM envelope encryption (per-workspace HKDF keys), SHA-256 integrity verification, IPFS/Pinata storage, preservation monitoring, and PDF/JSON forensic reporting.
- **Python FastAPI + scikit-learn** AI anomaly & risk assessment microservice with a clearly labelled rule-based fallback.
- **React + Vite + Tailwind CSS + Recharts + Ethers.js v6** dark cybersecurity frontend implementing all 20 modules.
- **Electron + Electron Builder** Windows desktop application using `app.getPath('userData')` for all writable runtime data (no Administrator privileges required).

## Project Structure
```
BlockForensics/
├── contracts/          # BlockForensics.sol (workspace-per-deployment smart contract)
├── scripts/            # Hardhat deployment script (deploy.js)
├── test/               # Hardhat smart contract tests (14 tests)
├── backend/            # Express API, Mongoose schemas, encryption, IPFS, reports, tests (43 tests)
├── ai-service/         # Python FastAPI + IsolationForest ML service + pytest (3 tests)
├── frontend/           # React + Vite + Tailwind UI (all 20 modules) + Vitest (21 tests)
├── desktop/            # Electron desktop app & Windows NSIS installer config
├── docs/               # API.md, AI.md
└── .env.example        # Environment variable template (no real secrets)
```

## Multi-Admin & Workspace Isolation
- Each independent workspace deploys its own `BlockForensics` smart contract; `msg.sender` at deployment becomes the Initial Admin (no hardcoded addresses).
- Every tenant-scoped MongoDB collection enforces `workspaceId` via a Mongoose pre-query guard.
- Sessions derive `workspaceId` and `role` strictly from server-side records; client-supplied workspace IDs are ignored.
- Two-admin governance requires distinct wallet signatures verified on the backend (`ethers.verifyMessage`) and prevents duplicates, replays, expired approvals, and removal of the last active Admin.

## Quick Start (Development)
1. **Configure environment**: copy `.env.example` to `backend/.env` and set `SEPOLIA_RPC_URL`, `PINATA_JWT` (optional — falls back to local content-addressed store when unset), and `MONGO_URI` (optional — falls back to embedded persistent MongoDB).
2. **Smart contracts**:
   ```powershell
   npm test
   # Deploy to Sepolia (requires SEPOLIA_RPC_URL & DEPLOYER_PRIVATE_KEY in .env):
   npx hardhat run scripts/deploy.js --network sepolia
   ```
3. **Backend**:
   ```powershell
   cd backend
   npm test
   npm start
   ```
4. **Python AI Service**:
   ```powershell
   cd ai-service
   .\.venv\Scripts\python.exe -m pytest -v
   .\.venv\Scripts\uvicorn app.main:app --host 127.0.0.1 --port 8001
   ```
5. **Frontend**:
   ```powershell
   cd frontend
   npm test
   npm run dev
   ```
6. **Windows Desktop App & Installer**:
   ```powershell
   cd desktop
   npm start          # Run desktop app
   npm run dist:win   # Build Windows NSIS installer (.exe) in desktop/dist/
   ```
   All runtime data (uploads, reports, logs, keys, embedded MongoDB) is stored in `%APPDATA%\BlockForensics` (`app.getPath('userData')`), so standard Windows users can install and run without Administrator privileges.

## Documentation
- [API Contract & Endpoints](docs/API.md)
- [AI Anomaly & Risk Engine](docs/AI.md)
