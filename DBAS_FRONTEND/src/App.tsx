import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider } from './lib/auth'
import { ProtectedRoute } from './components/ProtectedRoute'
import { LandingPage } from './pages/LandingPage'
import { FeaturesPage } from './pages/FeaturesPage'
import { CompliancePage } from './pages/CompliancePage'
import { PricingPage } from './pages/PricingPage'
import { DashboardPage } from './pages/DashboardPage'
import { PentestsPage } from './pages/PentestsPage'
import { FindingsPage } from './pages/FindingsPage'
import { PRReviewsPage } from './pages/PRReviewsPage'
import { IntegrationsPage } from './pages/IntegrationsPage'
import { NetworksPage } from './pages/NetworksPage'
import { DomainsPage } from './pages/DomainsPage'
import { RepositoriesPage } from './pages/RepositoriesPage'
import { SupplyChainPage } from './pages/SupplyChainPage'
import { AssetDiscoveryPage } from './pages/AssetDiscoveryPage'
import { KnowledgePage } from './pages/KnowledgePage'
import { SettingsPage } from './pages/SettingsPage'
import { DevelopersPage } from './pages/DevelopersPage'
import { ScanTypePage } from './pages/ScanTypePage'
import { NewScanPage } from './pages/NewScanPage'
import { CodeReviewScanPage } from './pages/CodeReviewScanPage'
import { LiveScanPage } from './pages/LiveScanPage'
import { ReportPage } from './pages/ReportPage'
import { FindingDetailPage } from './pages/FindingDetailPage'
import { LoginPage } from './pages/LoginPage'
import { AcceptInvitePage } from './pages/AcceptInvitePage'
import { TeamPage } from './pages/TeamPage'
import { ResetPasswordPage, VerifyEmailPage } from './pages/EmailLinkPages'
import { BillingPage } from './pages/BillingPage'
import { LegalPage } from './pages/LegalPage'
import { PlatformPage } from './pages/PlatformPage'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
})

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AuthProvider>
          <Routes>
            <Route path="/" element={<LandingPage />} />
            <Route path="/features" element={<FeaturesPage />} />
            <Route path="/compliance" element={<CompliancePage />} />
            <Route path="/pricing" element={<PricingPage />} />
            <Route path="/login" element={<LoginPage />} />
            <Route path="/accept-invite" element={<AcceptInvitePage />} />
            <Route path="/verify-email" element={<VerifyEmailPage />} />
            <Route path="/legal/:doc" element={<LegalPage />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />

            <Route path="/dashboard" element={<ProtectedRoute><DashboardPage /></ProtectedRoute>} />
            <Route path="/pentests" element={<ProtectedRoute><PentestsPage /></ProtectedRoute>} />
            <Route path="/findings" element={<ProtectedRoute><FindingsPage /></ProtectedRoute>} />
            <Route path="/pr-reviews" element={<ProtectedRoute><PRReviewsPage /></ProtectedRoute>} />
            <Route path="/domains" element={<ProtectedRoute><DomainsPage /></ProtectedRoute>} />
            <Route path="/repositories" element={<ProtectedRoute><RepositoriesPage /></ProtectedRoute>} />
            <Route path="/supply-chain" element={<ProtectedRoute><SupplyChainPage /></ProtectedRoute>} />
            <Route path="/asset-discovery" element={<ProtectedRoute><AssetDiscoveryPage /></ProtectedRoute>} />
            <Route path="/knowledge" element={<ProtectedRoute><KnowledgePage /></ProtectedRoute>} />
            <Route path="/integrations" element={<ProtectedRoute><IntegrationsPage /></ProtectedRoute>} />
            {/* Containers: deliberately no route -- locked in the sidebar nav (see Sidebar.tsx)
                while under review. ContainersPage.tsx still exists on disk, unwired. */}
            <Route path="/networks" element={<ProtectedRoute><NetworksPage /></ProtectedRoute>} />
            <Route path="/developers" element={<ProtectedRoute><DevelopersPage /></ProtectedRoute>} />
            <Route path="/settings" element={<ProtectedRoute><SettingsPage /></ProtectedRoute>} />
            <Route path="/scan/new" element={<ProtectedRoute requireRole={['admin', 'analyst']}><ScanTypePage /></ProtectedRoute>} />
            <Route path="/scan/new/web" element={<ProtectedRoute requireRole={['admin', 'analyst']}><NewScanPage /></ProtectedRoute>} />
            <Route path="/scan/new/code" element={<ProtectedRoute requireRole={['admin', 'analyst']}><CodeReviewScanPage /></ProtectedRoute>} />
            <Route path="/scan/:scanId" element={<ProtectedRoute><LiveScanPage /></ProtectedRoute>} />
            <Route path="/scan/:scanId/report" element={<ProtectedRoute><ReportPage /></ProtectedRoute>} />
            <Route path="/scan/:scanId/finding/:findingIndex" element={<ProtectedRoute><FindingDetailPage /></ProtectedRoute>} />
            <Route path="/billing" element={<ProtectedRoute><BillingPage /></ProtectedRoute>} />
            <Route path="/platform" element={<ProtectedRoute><PlatformPage /></ProtectedRoute>} />
            <Route path="/team" element={<ProtectedRoute requireRole={['admin']}><TeamPage /></ProtectedRoute>} />

            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </AuthProvider>
      </BrowserRouter>
    </QueryClientProvider>
  )
}
