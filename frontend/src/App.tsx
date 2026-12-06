import { lazy, Suspense, useEffect, useState } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { consumeOAuthFragment, getToken } from "./api";
import { RouteFallback, SplashFallback } from "./components";
import ErrorBoundary from "./components/ErrorBoundary";
import Layout from "./components/Layout";
import { ToastProvider } from "./components/Toast";

/* ══════════════════════════════════════════════════════════════════════════
   Route-level code splitting.

   The public landing and auth pages must not ship the investigation console:
   LiveLab and SampleDetail alone are ~2,000 lines. Splitting per route keeps
   the first paint of the marketing page small and loads each console view only
   when an analyst opens it.
   ══════════════════════════════════════════════════════════════════════════ */
const Landing = lazy(() => import("./pages/Landing"));
const Login = lazy(() => import("./pages/Login"));
const Register = lazy(() => import("./pages/Register"));
const ForgotPassword = lazy(() => import("./pages/ForgotPassword"));
const ResetPassword = lazy(() => import("./pages/ResetPassword"));

const AdminDashboard = lazy(() => import("./pages/AdminDashboard"));
const Arena = lazy(() => import("./pages/Arena"));
const Autopsy = lazy(() => import("./pages/Autopsy"));
const Innovation = lazy(() => import("./pages/Innovation"));
const Strata = lazy(() => import("./pages/Strata"));
const Consilium = lazy(() => import("./pages/Consilium"));
const Veritas = lazy(() => import("./pages/Veritas"));
const CaseDetail = lazy(() => import("./pages/CaseDetail"));
const Cases = lazy(() => import("./pages/Cases"));
const ConfidenceLab = lazy(() => import("./pages/ConfidenceLab"));
const Dashboard = lazy(() => import("./pages/Dashboard"));
const LiveLab = lazy(() => import("./pages/LiveLab"));
const MalwareMindLab = lazy(() => import("./pages/MalwareMindLab"));
const Nexus = lazy(() => import("./pages/Nexus"));
const Operations = lazy(() => import("./pages/Operations"));
const Sentinel = lazy(() => import("./pages/Sentinel"));
const News = lazy(() => import("./pages/News"));
const RetroHunt = lazy(() => import("./pages/RetroHunt"));
const SampleDetail = lazy(() => import("./pages/SampleDetail"));
const Samples = lazy(() => import("./pages/Samples"));
const Settings = lazy(() => import("./pages/Settings"));
const ThreatFeed = lazy(() => import("./pages/ThreatFeed"));
const ThreatFoxFeed = lazy(() => import("./pages/ThreatFoxFeed"));
const URLhausFeed = lazy(() => import("./pages/URLhausFeed"));
const YaraRules = lazy(() => import("./pages/YaraRules"));
const MFASetup = lazy(() => import("./pages/MFASetup"));
const Billing = lazy(() => import("./pages/Billing"));
const OrgSwitch = lazy(() => import("./pages/OrgSwitch"));
const EmailVerification = lazy(() => import("./pages/EmailVerification"));
const Onboarding = lazy(() => import("./pages/Onboarding"));

export default function App() {
  const [authed, setAuthed] = useState(() => !!getToken());
  const location = useLocation();

  useEffect(() => {
    if (authed) return;
    if (consumeOAuthFragment()) {
      setAuthed(true);
    }
  }, [authed, location.key]);

  if (!authed) {
    return (
      <ToastProvider>
        <ErrorBoundary key={location.pathname}>
          <Suspense fallback={<SplashFallback />}>
            <Routes>
              <Route path="/login" element={<Login onLogin={() => setAuthed(true)} />} />
              <Route path="/register" element={<Register onAuthed={() => setAuthed(true)} />} />
              <Route path="/forgot-password" element={<ForgotPassword />} />
              <Route path="/reset-password" element={<ResetPassword />} />
              <Route path="/verify-email" element={<EmailVerification />} />
              <Route path="*" element={<Landing />} />
            </Routes>
          </Suspense>
        </ErrorBoundary>
      </ToastProvider>
    );
  }

  return (
    <ToastProvider>
      <Routes>
        <Route element={<Layout onLogout={() => setAuthed(false)} />}>
        {/* Keying the boundary by pathname lets an analyst navigate away from a
            crashed view instead of being stuck behind its error screen. */}
        <Route
          path="*"
          element={
            <ErrorBoundary key={location.pathname}>
              <Suspense fallback={<RouteFallback />}>
                <Routes>
                  <Route path="/" element={<Dashboard />} />
                  <Route path="/innovation" element={<Innovation />} />
                  <Route path="/autopsy" element={<Autopsy />} />
                  <Route path="/arena" element={<Arena />} />
                  <Route path="/strata" element={<Strata />} />
                  <Route path="/consilium" element={<Consilium />} />
                  <Route path="/veritas" element={<Veritas />} />
                  <Route path="/nexus" element={<Nexus />} />
                  <Route path="/samples" element={<Samples />} />
                  <Route path="/samples/:ref" element={<SampleDetail />} />
                  <Route path="/sandbox/live" element={<LiveLab />} />
                  <Route path="/malwaremind-lab" element={<MalwareMindLab />} />
                  <Route path="/confidence" element={<ConfidenceLab />} />
                  <Route path="/sentinel" element={<Sentinel />} />
                  <Route path="/operations" element={<Operations />} />
                  <Route path="/news" element={<News />} />
                  <Route path="/threat-feed" element={<ThreatFeed />} />
                  <Route path="/urlhaus" element={<URLhausFeed />} />
                  <Route path="/threatfox" element={<ThreatFoxFeed />} />
                  <Route path="/cases" element={<Cases />} />
                  <Route path="/cases/:number" element={<CaseDetail />} />
                  <Route path="/yara" element={<YaraRules />} />
                  <Route path="/retro-hunt" element={<RetroHunt />} />
                  <Route path="/settings" element={<Settings />} />
                  <Route path="/mfa" element={<MFASetup />} />
                  <Route path="/billing" element={<Billing />} />
                  <Route path="/organizations" element={<OrgSwitch />} />
                  <Route path="/onboarding" element={<Onboarding />} />
                  <Route path="/admin" element={<AdminDashboard />} />
                  <Route path="/login" element={<Navigate to="/" replace />} />
                  <Route path="/register" element={<Navigate to="/" replace />} />
                  <Route path="/forgot-password" element={<Navigate to="/" replace />} />
                  <Route path="/reset-password" element={<Navigate to="/" replace />} />
                  <Route path="*" element={<Navigate to="/" replace />} />
                </Routes>
              </Suspense>
            </ErrorBoundary>
          }
        />
        </Route>
      </Routes>
    </ToastProvider>
  );
}
