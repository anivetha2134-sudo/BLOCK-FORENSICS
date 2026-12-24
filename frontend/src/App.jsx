import React, { useEffect, useState } from "react";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { api } from "./api";
import { Layout } from "./components/Layout";
import { Loading } from "./components/UI";

import DashboardPage from "./pages/DashboardPage";
import CasesPage from "./pages/CasesPage";
import EvidenceListPage from "./pages/EvidenceListPage";
import EvidenceUploadPage from "./pages/EvidenceUploadPage";
import IntegrityVerificationPage from "./pages/IntegrityVerificationPage";
import BlockchainRegistryPage from "./pages/BlockchainRegistryPage";
import ChainOfCustodyPage from "./pages/ChainOfCustodyPage";
import EvidenceLineagePage from "./pages/EvidenceLineagePage";
import ProcessAttestationPage from "./pages/ProcessAttestationPage";
import InvestigatorsPage from "./pages/InvestigatorsPage";
import TemporaryAccessPage from "./pages/TemporaryAccessPage";
import TransferApprovalPage from "./pages/TransferApprovalPage";
import EvidenceFreezePage from "./pages/EvidenceFreezePage";
import AIAnalysisPage from "./pages/AIAnalysisPage";
import AIAlertsPage from "./pages/AIAlertsPage";
import PreservationMonitorPage from "./pages/PreservationMonitorPage";
import ReportsPage from "./pages/ReportsPage";
import PublicVerificationPage from "./pages/PublicVerificationPage";
import WalletLoginPage from "./pages/WalletLoginPage";
import SettingsPage from "./pages/SettingsPage";

function Protected({ user, adminOnly = false, children }) {
  if (!user) return <Navigate to="/wallet-login" replace />;
  if (adminOnly && user.role !== "ADMIN") return <Navigate to="/dashboard" replace />;
  return children;
}

export function AppRoutes({ initialUser = undefined }) {
  const [user, setUser] = useState(initialUser);
  const [checking, setChecking] = useState(initialUser === undefined);

  useEffect(() => {
    if (initialUser !== undefined) return;
    api.get("/auth/me")
      .then((d) => setUser(d.user))
      .catch(() => setUser(null))
      .finally(() => setChecking(false));
  }, [initialUser]);

  if (checking) return <div className="p-10"><Loading text="Verifying authenticated session..." /></div>;

  return (
    <Layout user={user} onLogout={() => setUser(null)}>
      <Routes>
        <Route path="/" element={<Navigate to={user ? "/dashboard" : "/wallet-login"} replace />} />
        <Route path="/wallet-login" element={<WalletLoginPage onLogin={setUser} />} />
        <Route path="/public-verification" element={<PublicVerificationPage />} />

        <Route path="/dashboard" element={<Protected user={user}><DashboardPage user={user} /></Protected>} />
        <Route path="/investigator-dashboard" element={<Protected user={user}><DashboardPage user={user} /></Protected>} />
        <Route path="/cases" element={<Protected user={user}><CasesPage user={user} /></Protected>} />
        <Route path="/evidence" element={<Protected user={user}><EvidenceListPage user={user} /></Protected>} />
        <Route path="/evidence-upload" element={<Protected user={user}><EvidenceUploadPage user={user} /></Protected>} />
        <Route path="/integrity-verification" element={<Protected user={user}><IntegrityVerificationPage user={user} /></Protected>} />

        <Route path="/blockchain-registry" element={<Protected user={user}><BlockchainRegistryPage user={user} /></Protected>} />
        <Route path="/chain-of-custody" element={<Protected user={user}><ChainOfCustodyPage user={user} /></Protected>} />
        <Route path="/evidence-lineage" element={<Protected user={user}><EvidenceLineagePage user={user} /></Protected>} />
        <Route path="/process-attestation" element={<Protected user={user}><ProcessAttestationPage user={user} /></Protected>} />

        <Route path="/investigators" element={<Protected user={user} adminOnly><InvestigatorsPage user={user} /></Protected>} />
        <Route path="/temporary-access" element={<Protected user={user}><TemporaryAccessPage user={user} /></Protected>} />
        <Route path="/transfer-approval" element={<Protected user={user}><TransferApprovalPage user={user} /></Protected>} />
        <Route path="/evidence-freeze" element={<Protected user={user}><EvidenceFreezePage user={user} /></Protected>} />

        <Route path="/ai-analysis" element={<Protected user={user}><AIAnalysisPage user={user} /></Protected>} />
        <Route path="/ai-alerts" element={<Protected user={user}><AIAlertsPage user={user} /></Protected>} />
        <Route path="/preservation-monitor" element={<Protected user={user}><PreservationMonitorPage user={user} /></Protected>} />

        <Route path="/reports" element={<Protected user={user}><ReportsPage user={user} /></Protected>} />
        <Route path="/settings" element={<Protected user={user}><SettingsPage user={user} /></Protected>} />
        <Route path="*" element={<Navigate to={user ? "/dashboard" : "/wallet-login"} replace />} />
      </Routes>
    </Layout>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AppRoutes />
    </BrowserRouter>
  );
}
