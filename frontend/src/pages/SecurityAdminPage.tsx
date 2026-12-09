import { FormEvent, useEffect, useState } from 'react';
import { apiClient, setStoredToken } from '../api/client';
import type { UserProfile } from '../types';

export function SecurityAdminPage({
  user,
  onAuthChange,
}: {
  user: UserProfile | null;
  onAuthChange: (u: UserProfile | null) => void;
}) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('candidate');
  const [error, setError] = useState<string | null>(null);

  const [notifications, setNotifications] = useState<Array<Record<string, unknown>>>([]);
  const [cases, setCases] = useState<Array<Record<string, unknown>>>([]);
  const [auditLogs, setAuditLogs] = useState<Array<Record<string, unknown>>>([]);

  const loadPrivilegedData = async () => {
    if (!user) return;
    try {
      setNotifications(await apiClient.listNotifications());
    } catch {
      // ignore
    }
    if (user.role === 'admin' || user.role === 'analyst') {
      try {
        setCases(await apiClient.listCases());
      } catch {
        // ignore
      }
    }
    if (user.role === 'admin') {
      try {
        setAuditLogs(await apiClient.listAuditLogs());
      } catch {
        // ignore
      }
    }
  };

  useEffect(() => {
    loadPrivilegedData();
  }, [user]);

  const handleAuthSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const res =
        mode === 'login'
          ? await apiClient.login({ email, password })
          : await apiClient.register({ email, full_name: fullName, password, role });
      setStoredToken(res.access_token);
      onAuthChange(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    }
  };

  const handleLogout = () => {
    setStoredToken(null);
    onAuthChange(null);
    setNotifications([]);
    setCases([]);
    setAuditLogs([]);
  };

  const handleCaseStatus = async (caseId: number, status: string) => {
    await apiClient.updateCase(caseId, { status });
    await loadPrivilegedData();
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">{user ? 'Active Security Session' : 'Sign In / Register Account'}</h2>
            {user && (
              <button className="btn" onClick={handleLogout}>
                Sign Out
              </button>
            )}
          </div>
          {user ? (
            <div className="indicator-list">
              <div className="indicator-item">
                <div>
                  <strong>{user.full_name}</strong> ({user.email})
                </div>
                <div className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                  Role: {user.role.toUpperCase()} | Verified: {user.is_verified ? 'YES' : 'NO'}
                </div>
              </div>
            </div>
          ) : (
            <form onSubmit={handleAuthSubmit} className="form-grid">
              {error && (
                <div className="form-field full">
                  <div className="alert-banner alert-error" style={{ marginBottom: 0 }}>
                    {error}
                  </div>
                </div>
              )}
              <div className="form-field full" style={{ flexDirection: 'row', gap: 8 }}>
                <button
                  type="button"
                  className={`btn ${mode === 'login' ? 'btn-primary' : ''}`}
                  onClick={() => setMode('login')}
                >
                  Login
                </button>
                <button
                  type="button"
                  className={`btn ${mode === 'register' ? 'btn-primary' : ''}`}
                  onClick={() => setMode('register')}
                >
                  Register
                </button>
              </div>
              {mode === 'register' && (
                <>
                  <div className="form-field">
                    <label>Full Name</label>
                    <input required value={fullName} onChange={(e) => setFullName(e.target.value)} />
                  </div>
                  <div className="form-field">
                    <label>Role</label>
                    <select value={role} onChange={(e) => setRole(e.target.value)}>
                      <option value="candidate">Candidate</option>
                      <option value="recruiter_verifier">Recruiter Verifier</option>
                      <option value="analyst">Trust &amp; Safety Analyst</option>
                    </select>
                  </div>
                </>
              )}
              <div className="form-field">
                <label>Email</label>
                <input required type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
              </div>
              <div className="form-field">
                <label>Password</label>
                <input
                  required
                  type="password"
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>
              <div className="form-field full">
                <button type="submit" className="btn btn-primary">
                  {mode === 'login' ? 'Authenticate' : 'Create Account'}
                </button>
              </div>
            </form>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Real-Time Fraud Alerts</h2>
          </div>
          {!user ? (
            <p style={{ color: 'var(--text-secondary)' }}>Sign in to view personalized fraud alert notifications.</p>
          ) : notifications.length === 0 ? (
            <p style={{ color: 'var(--text-secondary)' }}>No alerts generated for this account yet.</p>
          ) : (
            <div className="indicator-list">
              {notifications.slice(0, 6).map((n) => (
                <div key={String(n.id)} className="indicator-item">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong style={{ fontSize: 12 }}>{String(n.title)}</strong>
                    {!n.is_read && (
                      <button
                        className="btn"
                        style={{ padding: '2px 8px', fontSize: 11 }}
                        onClick={async () => {
                          await apiClient.markNotificationRead(Number(n.id));
                          await loadPrivilegedData();
                        }}
                      >
                        Mark Read
                      </button>
                    )}
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                    {String(n.message)}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {user && (user.role === 'admin' || user.role === 'analyst') && (
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Investigation Cases</h2>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Code</th>
                  <th>Title</th>
                  <th>Priority</th>
                  <th>Status</th>
                  <th>Update</th>
                </tr>
              </thead>
              <tbody>
                {cases.map((c) => (
                  <tr key={String(c.id)}>
                    <td className="mono">{String(c.case_code)}</td>
                    <td>{String(c.title)}</td>
                    <td className="mono">{String(c.priority)}</td>
                    <td className="mono">{String(c.status)}</td>
                    <td>
                      <select
                        value={String(c.status)}
                        onChange={(e) => handleCaseStatus(Number(c.id), e.target.value)}
                      >
                        <option value="open">Open</option>
                        <option value="in_review">In Review</option>
                        <option value="escalated">Escalated</option>
                        <option value="resolved_fraud">Resolved Fraud</option>
                        <option value="resolved_benign">Resolved Benign</option>
                      </select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {user?.role === 'admin' && (
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Security Audit Logs</h2>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Resource</th>
                  <th>Actor ID</th>
                  <th>Outcome</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.slice(0, 20).map((log) => (
                  <tr key={String(log.id)}>
                    <td className="mono">{String(log.action)}</td>
                    <td className="mono">
                      {String(log.resource_type)} #{String(log.resource_id ?? '-')}
                    </td>
                    <td className="mono">{String(log.actor_user_id ?? 'anon')}</td>
                    <td className="mono">{String(log.outcome)}</td>
                    <td className="mono">{String(log.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
