import { useEffect, useState } from 'react';
import {
  Activity,
  Briefcase,
  Cpu,
  FileSearch,
  Network,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import { apiClient, getStoredToken, setStoredToken } from './api/client';
import { DocumentForensicsPage } from './pages/DocumentForensicsPage';
import { JobAnalyzerPage } from './pages/JobAnalyzerPage';
import { MLModelsPage } from './pages/MLModelsPage';
import { NetworkAndReportsPage } from './pages/NetworkAndReportsPage';
import { OverviewPage } from './pages/OverviewPage';
import { RecruiterAndCommsPage } from './pages/RecruiterAndCommsPage';
import { SecurityAdminPage } from './pages/SecurityAdminPage';
import type { AnalyticsSummary, UserProfile } from './types';

type TabKey = 'overview' | 'jobs' | 'documents' | 'recruiters' | 'network' | 'ml' | 'security';

const NAV_ITEMS: Array<{ key: TabKey; label: string; icon: typeof Activity }> = [
  { key: 'overview', label: 'Threat Overview', icon: Activity },
  { key: 'jobs', label: 'Job Offer Analyzer', icon: Briefcase },
  { key: 'documents', label: 'Document Forensics', icon: FileSearch },
  { key: 'recruiters', label: 'Recruiter & Comms Shield', icon: UserCheck },
  { key: 'network', label: 'Scam Network & Reports', icon: Network },
  { key: 'ml', label: 'ML Engine & Datasets', icon: Cpu },
  { key: 'security', label: 'Auth, Alerts & Admin', icon: ShieldAlert },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<TabKey>('overview');
  const [user, setUser] = useState<UserProfile | null>(null);
  const [analytics, setAnalytics] = useState<AnalyticsSummary | null>(null);
  const [analyticsLoading, setAnalyticsLoading] = useState(false);
  const [analyticsError, setAnalyticsError] = useState<string | null>(null);
  const [healthStatus, setHealthStatus] = useState<string>('checking');

  const refreshTelemetry = async () => {
    setAnalyticsLoading(true);
    setAnalyticsError(null);
    try {
      const [summary, health] = await Promise.all([apiClient.getAnalytics(), apiClient.getHealth()]);
      setAnalytics(summary);
      setHealthStatus(health.status);
    } catch (err) {
      setAnalyticsError(err instanceof Error ? err.message : 'Unable to reach FakeGuard API');
      setHealthStatus('offline');
    } finally {
      setAnalyticsLoading(false);
    }
  };

  useEffect(() => {
    refreshTelemetry();
    if (getStoredToken()) {
      apiClient
        .me()
        .then(setUser)
        .catch(() => setStoredToken(null));
    }
  }, []);

  const currentNav = NAV_ITEMS.find((n) => n.key === activeTab)!;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-header">
          <div className="brand-mark">
            <ShieldCheck size={18} />
          </div>
          <div>
            <div className="brand-title">FakeGuard</div>
            <div className="brand-sub">Recruitment Defense</div>
          </div>
        </div>

        <nav className="nav-list" aria-label="Primary Navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.key}
                type="button"
                className={`nav-btn ${activeTab === item.key ? 'active' : ''}`}
                onClick={() => setActiveTab(item.key)}
              >
                <Icon size={16} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div
          style={{
            borderTop: '1px solid var(--border-subtle)',
            paddingTop: 12,
            fontSize: 11,
            color: 'var(--text-muted)',
          }}
        >
          <div>Engine Status: {healthStatus.toUpperCase()}</div>
          <div>Local-First ML + NLP + OCR</div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-title">{currentNav.label}</div>
          <div className="topbar-meta">
            <span className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
              {user ? `${user.full_name} [${user.role}]` : 'Guest Analyst Mode'}
            </span>
            <button
              type="button"
              className="btn"
              onClick={() => setActiveTab('security')}
            >
              {user ? 'Session & Alerts' : 'Sign In'}
            </button>
          </div>
        </header>

        <main className="content-body">
          {activeTab === 'overview' && (
            <OverviewPage
              analytics={analytics}
              loading={analyticsLoading}
              error={analyticsError}
              onRefresh={refreshTelemetry}
            />
          )}
          {activeTab === 'jobs' && <JobAnalyzerPage onAnalyzed={refreshTelemetry} />}
          {activeTab === 'documents' && (
            <DocumentForensicsPage user={user} onAnalyzed={refreshTelemetry} />
          )}
          {activeTab === 'recruiters' && (
            <RecruiterAndCommsPage user={user} onAnalyzed={refreshTelemetry} />
          )}
          {activeTab === 'network' && (
            <NetworkAndReportsPage user={user} onReported={refreshTelemetry} />
          )}
          {activeTab === 'ml' && <MLModelsPage user={user} />}
          {activeTab === 'security' && (
            <SecurityAdminPage user={user} onAuthChange={setUser} />
          )}
        </main>
      </div>
    </div>
  );
}
