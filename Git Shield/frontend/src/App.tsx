import { useEffect } from 'react';
import type { ReactNode } from 'react';
import { Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useAuthStore } from './store/auth';
import { useThemeStore } from './store/theme';
import { Layout } from './components/Layout';
import { LoadingSpinner } from './components/LoadingSpinner';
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
import { Dspm } from './pages/Dspm';
import { Graph } from './pages/Graph';
import { Vector } from './pages/Vector';
import { Ueba } from './pages/Ueba';
import { Ebpf } from './pages/Ebpf';
import { Policies } from './pages/Policies';
import { AiRemediation } from './pages/AiRemediation';
import { Platform } from './pages/Platform';
import { SprintOps } from './pages/SprintOps';
import { FutureTech } from './pages/FutureTech';
import { DarkWeb } from './pages/DarkWeb';
import { Activity } from './pages/Activity';
import { Incidents } from './pages/Incidents';
import { Nhi } from './pages/Nhi';
import { Rotation } from './pages/Rotation';
import { Rules } from './pages/Rules';
import { AuditObservability } from './pages/AuditObservability';
import { Profile } from './pages/Profile';
import { NotFound } from './pages/NotFound';
import { SuperAdmin } from './pages/SuperAdmin';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
      staleTime: 15000,
    },
  },
});

function destinationForRole(role?: string) {
  const normalized = String(role || 'viewer').toLowerCase();
  if (normalized === 'admin') return '/super-admin-dashboard';
  if (normalized === 'analyst') return '/Analyst-dashboard';
  return '/viewer-dashboard';
}



function ExternalRedirect({ to }: { to: string }) {
  useEffect(() => {
    window.location.replace(to);
  }, [to]);
  return <FullScreenLoader />;
}
function FullScreenLoader() {
  return (
    <div className="flex items-center justify-center h-screen bg-dark-bg">
      <LoadingSpinner size="lg" />
    </div>
  );
}

function ProtectedRoute() {
  const { isAuthenticated, isLoading } = useAuthStore();
  const location = useLocation();

  if (isLoading) return <FullScreenLoader />;
  if (!isAuthenticated) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  return <Outlet />;
}

function PublicRoute({ children }: { children: ReactNode }) {
  const { isAuthenticated, isLoading } = useAuthStore();
  if (isLoading) return <FullScreenLoader />;
  const { user } = useAuthStore();
  if (isAuthenticated) return <Navigate to={destinationForRole(user?.role)} replace />;
  return <>{children}</>;
}

export default function App() {
  const { checkAuth } = useAuthStore();
  const { initialize } = useThemeStore();

  useEffect(() => {
    initialize();
    void checkAuth();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <QueryClientProvider client={queryClient}>
      <Routes>
        <Route
          path="/login"
          element={
            <PublicRoute>
              <Login />
            </PublicRoute>
          }
        />
        <Route element={<ProtectedRoute />}>
          <Route element={<Layout />}>
            <Route path="/" element={<Navigate to="/IRM-dashboard" replace />} />
            <Route path="/dashboard" element={<Navigate to="/IRM-dashboard" replace />} />
            <Route path="/irm-dashboard" element={<Navigate to="/IRM-dashboard" replace />} />
            <Route path="/IRM-dashboard" element={<Dashboard />} />
            <Route path="/Analyst-dashboard" element={<Dashboard />} />
            <Route path="/analyst-dashboard" element={<Navigate to="/Analyst-dashboard" replace />} />
            <Route path="/viewer-dashboard" element={<Dashboard />} />
            <Route path="/monitor" element={<ExternalRedirect to="/monitor" />} />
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
            <Route path="/remediation-page" element={<RemediationPage />} />
            <Route path="/enterprise" element={<Enterprise />} />
            <Route path="/ha" element={<HA />} />
            <Route path="/dast" element={<DAST />} />
            <Route path="/policy" element={<Policy />} />
            <Route path="/dspm" element={<Dspm />} />
            <Route path="/graph" element={<Graph />} />
            <Route path="/vector" element={<Vector />} />
            <Route path="/ueba" element={<Ueba />} />
            <Route path="/ebpf" element={<Ebpf />} />
            <Route path="/policies" element={<Policies />} />
            <Route path="/ai-remediation" element={<AiRemediation />} />
            <Route path="/platform" element={<Platform />} />
            <Route path="/sprint-ops" element={<SprintOps />} />
            <Route path="/future-tech" element={<FutureTech />} />
            <Route path="/dark-web" element={<DarkWeb />} />
            <Route path="/activity" element={<Activity />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/nhi" element={<Nhi />} />
            <Route path="/rotation" element={<Rotation />} />
            <Route path="/rules" element={<Rules />} />
            <Route path="/audit-observability" element={<AuditObservability />} />
            <Route path="/profile" element={<Profile />} />
            <Route path="/super-admin" element={<Navigate to="/super-admin-dashboard" replace />} />
            <Route path="/super-admin-dashboard" element={<SuperAdmin />} />
            <Route path="*" element={<NotFound />} />
          </Route>
        </Route>
      </Routes>
    </QueryClientProvider>
  );
}
