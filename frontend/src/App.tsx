import { Suspense, lazy, useEffect } from 'react';
import { Routes, Route, Navigate, useLocation } from 'react-router-dom';
import { Toaster } from 'react-hot-toast';
import { useAuthStore } from './store/auth';
import { useThemeStore } from './store/theme';
import { Layout } from './components/Layout';
import { Login } from './pages/Login';
import { Dashboard } from './pages/Dashboard';
import { Findings } from './pages/Findings';
import { FindingDetail } from './pages/FindingDetail';
import { Scans } from './pages/Scans';
import { ScanDetail } from './pages/ScanDetail';
import { Repositories } from './pages/Repositories';
import { RepositoryDetail } from './pages/RepositoryDetail';
import { Users } from './pages/Users';
import { Settings } from './pages/Settings';
import { Compliance } from './pages/Compliance';
import { SupplyChain } from './pages/SupplyChain';
import { LLMSecurity } from './pages/LLMSecurity';
import { AttackPaths } from './pages/AttackPaths';
import { ASPM } from './pages/ASPM';
import { Remediation } from './pages/Remediation';
import { Enterprise } from './pages/Enterprise';
import { HA } from './pages/HA';
import { DAST } from './pages/DAST';
import { Policy } from './pages/Policy';
import { RemediationPage } from './pages/RemediationPage';
import { Profile } from './pages/Profile';
import { NotFound } from './pages/NotFound';
import { LoadingSpinner } from './components/LoadingSpinner';
import { Header } from './components/Header';
import { Sidebar } from './components/Sidebar';

const ProtectedRoute = ({ children }: { children: React.ReactNode }) => {
  const { isAuthenticated, isLoading } = useAuthStore();

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-screen">
        <LoadingSpinner size="lg" />
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }

  return <>{children}</>;
};

const PublicRoute = ({ children }: { children: React.ReactNode }) => {
  const { isAuthenticated, isLoading } = useAuthStore();

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-screen">
        <LoadingSpinner size="lg" />
      </div>
    );
  }

  if (isAuthenticated) {
    return <Navigate to="/dashboard" replace />;
  }

  return <>{children}</>;
}

function App() {
  const { checkAuth } = useAuthStore();
  const { initialize } = useThemeStore();
  const location = useLocation();

  useEffect(() => {
    checkAuth();
    initialize();
  }, [checkAuth, initialize]);

  return (
    <div className="min-h-screen bg-dark-bg">
      <Routes>
        <Route path="/login" element={<PublicRoute><Login /></PublicRoute>} />
        <Route
          path="/*"
          element={
            <ProtectedRoute>
              <Layout>
                <Routes>
                  <Route path="/" element={<Navigate to="/dashboard" replace />} />
                  <Route path="/dashboard" element={<Dashboard />} />
                  <Route path="/findings" element={<Findings />} />
                  <Route path="/findings/:id" element={<FindingDetail />} />
                  <Route path="/scans" element={<Scans />} />
                  <Route path="/scans/:id" element={<ScanDetail />} />
                  <Route path="/repositories" element={<Repositories />} />
                  <Route path="/repositories/:id" element={<RepositoryDetail />} />
                  <Route path="/users" element={<Users />} />
                  <Route path="/settings" element={<Settings />} />
                  <Route path="/compliance" element={<Compliance />} />
                  <Route path="/supply-chain" element={<SupplyChain />} />
                  <Route path="/llm-security" element={<LLMSecurity />} />
                  <Route path="/attack-paths" element={<AttackPaths />} />
                  <Route path="/aspm" element={<ASPM />} />
                  <Route path="/remediation" element={<Remediation />} />
                  <Route path="/remediation/:id" element={<RemediationPage />} />
                  <Route path="/enterprise" element={<Enterprise />} />
                  <Route path="/ha" element={<HA />} />
                  <Route path="/dast" element={<DAST />} />
                  <Route path="/policy" element={<Policy />} />
                  <Route path="/remediation-page" element={<RemediationPage />} />
                  <Route path="/profile" element={<Profile />} />
                  <Route path="*" element={<NotFound />} />
                </Routes>
              </Layout>
            </ProtectedRoute>
          }
        />
      </Routes>
    </div>
  );
}

export default App;