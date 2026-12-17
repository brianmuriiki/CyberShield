import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { AuthProvider } from './auth'
import { Layout, RequireAuth } from './Layout'
import { HomePage } from './pages/Home'
import { AuthLayout } from './AuthLayout'
import { NotFoundPage } from './pages/NotFound'
import { ProjectPage } from './pages/Project'
import { OrganisationPage } from './pages/Organisation'
import { AccountPage } from './pages/Account'
import { ForgotPasswordPage, ResetPasswordPage, VerifyEmailPage } from './pages/EmailFlows'
import { AlertCenterPage } from './pages/AlertCenter'
import { ThemeProvider } from './theme'

export default function App() {
  return (
    <BrowserRouter>
      <ThemeProvider>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<AuthLayout />} />
            <Route path="/register" element={<AuthLayout />} />
            <Route path="/forgot-password" element={<ForgotPasswordPage />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />
            <Route path="/verify-email" element={<VerifyEmailPage />} />
            <Route element={<RequireAuth />}>
              <Route element={<Layout />}>
                <Route index element={<HomePage />} />
                <Route path="alerts" element={<AlertCenterPage />} />
                <Route path="projects/:projectId/:section?" element={<ProjectPage />} />
                <Route path="orgs/:orgId/:section?" element={<OrganisationPage />} />
                <Route path="account" element={<AccountPage />} />
              </Route>
            </Route>
            <Route path="*" element={<NotFoundPage />} />
          </Routes>
        </AuthProvider>
      </ThemeProvider>
    </BrowserRouter>
  )
}
