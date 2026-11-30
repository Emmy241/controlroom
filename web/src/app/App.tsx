import { useId, useState } from "react";
import { NavLink, Route, Routes, useLocation } from "react-router";
import { Button } from "../components/Button";
import { DemoBadge, RoleBadge } from "../components/RoleBadge";
import { EmptyState } from "../components/States";
import { AssessmentDetailPage } from "../features/assessments/AssessmentDetailPage";
import { AssessmentsPage } from "../features/assessments/AssessmentsPage";
import { AuthProvider, useAuth } from "../features/auth/AuthProvider";
import { LoginPage } from "../features/auth/LoginPage";
import { EvidenceDetailPage } from "../features/evidence/EvidenceDetailPage";
import { EvidencePage } from "../features/evidence/EvidencePage";
import { Overview } from "../features/overview/Overview";
import { AssetDetailPage } from "../features/register/AssetDetailPage";
import { AssetsPage } from "../features/register/AssetsPage";
import { ControlDetailPage } from "../features/register/ControlDetailPage";
import { ControlsPage } from "../features/register/ControlsPage";
import { RiskDetailPage } from "../features/register/RiskDetailPage";
import { RisksPage } from "../features/register/RisksPage";
import { RemediationDetailPage } from "../features/remediation/RemediationDetailPage";
import { RemediationPage } from "../features/remediation/RemediationPage";
import { ReportsPage } from "../features/reports/ReportsPage";
import { FindingDetailPage } from "../features/findings/FindingDetailPage";
import { ImportsPage } from "../features/findings/ImportsPage";
import { SettingsPage } from "../features/settings/SettingsPage";
import { WorkspaceProvider, useWorkspace } from "../features/workspaces/WorkspaceProvider";
import { NAV_ITEMS } from "./navigation";

export function App() {
  return (
    <AuthProvider>
      <AuthGate />
    </AuthProvider>
  );
}

function AuthGate() {
  const { state } = useAuth();
  if (state.status === "loading") {
    return (
      <div role="status" className="p-6 text-sm text-muted">
        Checking your session…
      </div>
    );
  }
  if (state.status === "anonymous") return <LoginPage reason={state.reason} />;
  return (
    <WorkspaceProvider>
      <Shell />
    </WorkspaceProvider>
  );
}

function crumbFor(pathname: string): string {
  if (pathname.startsWith("/settings/imports") || pathname.startsWith("/findings"))
    return "Settings / Imports";
  if (pathname.startsWith("/settings")) return "Settings";
  if (pathname.startsWith("/risks")) return "Risks";
  if (pathname.startsWith("/assets")) return "Assets";
  if (pathname.startsWith("/controls")) return "Controls";
  if (pathname.startsWith("/evidence")) return "Evidence";
  if (pathname.startsWith("/assessments")) return "Assessments";
  if (pathname.startsWith("/remediation")) return "Remediation";
  if (pathname.startsWith("/reports")) return "Reports";
  if (pathname === "/") return "Overview";
  return "Not found";
}

function WorkspaceSwitcher() {
  const id = useId();
  const { workspaces, current, select } = useWorkspace();
  if (workspaces.kind !== "ok" || !current) return null;
  return (
    <div className="flex items-center gap-2">
      <label htmlFor={id} className="sr-only">
        Workspace
      </label>
      {workspaces.data.length > 1 ? (
        <select
          id={id}
          value={current.id}
          onChange={(e) => select(e.target.value)}
          className="rounded-sm border border-border bg-surface px-2 py-1 text-sm"
        >
          {workspaces.data.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </select>
      ) : (
        <span id={id} className="text-sm font-medium">
          {current.name}
        </span>
      )}
      <RoleBadge role={current.my_role} />
      {current.is_demo && <DemoBadge />}
    </div>
  );
}

function SyntheticBadge() {
  return (
    <span className="rounded-sm border border-border bg-surface-muted px-2 py-0.5 text-xs font-medium text-ink">
      Synthetic data only
    </span>
  );
}

function Shell() {
  const { state, logout } = useAuth();
  const location = useLocation();
  const [navOpen, setNavOpen] = useState(false);
  const user = state.status === "authenticated" ? state.user : null;

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[240px_1fr]">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded-sm focus:bg-surface focus:px-3 focus:py-2"
      >
        Skip to content
      </a>

      <aside
        id="primary-nav"
        className={`${navOpen ? "block" : "hidden"} bg-nav text-white lg:block`}
        aria-label="Primary"
      >
        <div className="px-5 py-5 text-lg font-semibold tracking-tight">ControlRoom</div>
        <nav>
          <ul className="space-y-0.5 px-2 pb-4">
            {NAV_ITEMS.map((item) => (
              <li key={item.label}>
                {item.to ? (
                  <NavLink
                    to={item.to}
                    end={item.to === "/"}
                    onClick={() => setNavOpen(false)}
                    className={({ isActive }) =>
                      `block rounded-sm px-3 py-2 text-sm ${isActive ? "bg-nav-hover font-medium text-white" : "text-white/80 hover:bg-nav-hover hover:text-white"}`
                    }
                  >
                    {item.label}
                  </NavLink>
                ) : (
                  <span
                    aria-disabled="true"
                    className="flex items-center justify-between rounded-sm px-3 py-2 text-sm text-white/60"
                  >
                    {item.label}
                    <span className="text-xs">Planned · {item.milestone}</span>
                  </span>
                )}
              </li>
            ))}
          </ul>
        </nav>
      </aside>

      <div className="flex min-w-0 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-surface px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="rounded-sm border border-border px-2 py-1 text-sm lg:hidden"
              aria-expanded={navOpen}
              aria-controls="primary-nav"
              onClick={() => setNavOpen((open) => !open)}
            >
              Menu
            </button>
            <nav aria-label="Breadcrumb" className="text-sm text-muted">
              ControlRoom / <span className="text-ink">{crumbFor(location.pathname)}</span>
            </nav>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <WorkspaceSwitcher />
            <SyntheticBadge />
            <span className="rounded-sm border border-accent/40 bg-accent-soft px-2 py-0.5 text-xs font-medium text-warning">
              Local environment
            </span>
            {user && (
              <span className="hidden text-sm sm:inline" title={user.email}>
                {user.display_name}
              </span>
            )}
            <Button variant="secondary" onClick={() => void logout()}>
              Sign out
            </Button>
          </div>
        </header>

        <main id="main" className="mx-auto w-full max-w-5xl px-4 py-6 sm:px-6">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/risks" element={<RisksPage />} />
            <Route path="/risks/:riskId" element={<RiskDetailPage />} />
            <Route path="/assets" element={<AssetsPage />} />
            <Route path="/assets/:assetId" element={<AssetDetailPage />} />
            <Route path="/controls" element={<ControlsPage />} />
            <Route path="/controls/:controlId" element={<ControlDetailPage />} />
            <Route path="/assessments" element={<AssessmentsPage />} />
            <Route path="/assessments/:assessmentId" element={<AssessmentDetailPage />} />
            <Route path="/remediation" element={<RemediationPage />} />
            <Route path="/remediation/:actionId" element={<RemediationDetailPage />} />
            <Route path="/evidence" element={<EvidencePage />} />
            <Route path="/evidence/:evidenceId" element={<EvidenceDetailPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="/settings/imports" element={<ImportsPage />} />
            <Route path="/findings/:findingId" element={<FindingDetailPage />} />
            <Route path="*" element={<EmptyState title="Page not found" />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}
