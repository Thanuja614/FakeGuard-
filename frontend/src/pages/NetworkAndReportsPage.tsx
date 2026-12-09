import { FormEvent, useEffect, useState } from 'react';
import { apiClient } from '../api/client';
import type { NetworkGraph, UserProfile } from '../types';

export function NetworkAndReportsPage({
  user,
  onReported,
}: {
  user: UserProfile | null;
  onReported: () => void;
}) {
  const [targetType, setTargetType] = useState('recruiter');
  const [targetName, setTargetName] = useState('');
  const [companyName, setCompanyName] = useState('');
  const [contactEmail, setContactEmail] = useState('');
  const [contactPhone, setContactPhone] = useState('');
  const [amountDemanded, setAmountDemanded] = useState('');
  const [severity, setSeverity] = useState('high');
  const [description, setDescription] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const [reports, setReports] = useState<Array<Record<string, unknown>>>([]);
  const [network, setNetwork] = useState<NetworkGraph | null>(null);

  const loadData = async () => {
    try {
      const [repRows, net] = await Promise.all([apiClient.listReports(), apiClient.getNetworkGraph()]);
      setReports(repRows);
      setNetwork(net);
    } catch {
      // handled gracefully
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    try {
      await apiClient.submitReport({
        target_type: targetType,
        target_name: targetName,
        company_name: companyName || null,
        contact_email: contactEmail || null,
        contact_phone: contactPhone || null,
        amount_demanded: amountDemanded ? Number(amountDemanded) : null,
        severity,
        description,
      });
      setSuccess('Fraud report logged and investigation case opened.');
      setTargetName('');
      setDescription('');
      await loadData();
      onReported();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Report submission failed');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Community Fraud Reporting &amp; Case Filing</h2>
          </div>
          {error && <div className="alert-banner alert-error">{error}</div>}
          {success && <div className="alert-banner alert-info">{success}</div>}
          <form onSubmit={handleSubmit} className="form-grid">
            <div className="form-field">
              <label>Target Type</label>
              <select value={targetType} onChange={(e) => setTargetType(e.target.value)}>
                <option value="recruiter">Recruiter</option>
                <option value="job_posting">Job Posting</option>
                <option value="company">Fake Company</option>
                <option value="document">Fraudulent Document</option>
                <option value="payment">Payment Demand</option>
              </select>
            </div>
            <div className="form-field">
              <label>Severity</label>
              <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
            <div className="form-field">
              <label>Target Name / Job Title</label>
              <input required value={targetName} onChange={(e) => setTargetName(e.target.value)} />
            </div>
            <div className="form-field">
              <label>Company Name</label>
              <input value={companyName} onChange={(e) => setCompanyName(e.target.value)} />
            </div>
            <div className="form-field">
              <label>Suspicious Email</label>
              <input value={contactEmail} onChange={(e) => setContactEmail(e.target.value)} />
            </div>
            <div className="form-field">
              <label>Phone / Fee Demanded (USD)</label>
              <div style={{ display: 'flex', gap: 8 }}>
                <input
                  style={{ flex: 1 }}
                  placeholder="Phone"
                  value={contactPhone}
                  onChange={(e) => setContactPhone(e.target.value)}
                />
                <input
                  style={{ width: 95 }}
                  type="number"
                  placeholder="Fee $"
                  value={amountDemanded}
                  onChange={(e) => setAmountDemanded(e.target.value)}
                />
              </div>
            </div>
            <div className="form-field full">
              <label>Incident Description</label>
              <textarea
                required
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Describe how the scam occurred, payment demands, channels used..."
              />
            </div>
            <div className="form-field full">
              <button type="submit" className="btn btn-primary" disabled={!user}>
                {user ? 'Submit Fraud Report' : 'Sign in to Submit Fraud Report'}
              </button>
            </div>
          </form>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Recruitment Scam Network Graph</h2>
            <button className="btn" onClick={loadData}>
              Refresh Graph
            </button>
          </div>
          {network ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="grid-2">
                <div className="indicator-item">
                  <div className="kpi-label">Network Entities</div>
                  <div className="kpi-value">{network.summary.total_nodes}</div>
                </div>
                <div className="indicator-item">
                  <div className="kpi-label">Linked Edges</div>
                  <div className="kpi-value">{network.summary.total_edges}</div>
                </div>
              </div>
              <div>
                <h3 style={{ fontSize: 13, margin: '4px 0 8px' }}>Top Connected Scam Hubs</h3>
                {network.summary.top_connected_hubs.length === 0 ? (
                  <p style={{ color: 'var(--text-secondary)', fontSize: 12 }}>
                    No cross-linked scam entities recorded yet.
                  </p>
                ) : (
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Entity</th>
                          <th>Type</th>
                          <th>Links</th>
                        </tr>
                      </thead>
                      <tbody>
                        {network.summary.top_connected_hubs.map((h, i) => (
                          <tr key={i}>
                            <td>{h.node}</td>
                            <td className="mono">{h.type}</td>
                            <td className="mono">{h.connections}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          ) : (
            <p style={{ color: 'var(--text-secondary)' }}>Loading scam network linkages...</p>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Submitted Community Fraud Reports</h2>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Type</th>
                <th>Target</th>
                <th>Company</th>
                <th>Channel</th>
                <th>Severity</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {reports.map((r) => (
                <tr key={String(r.id)}>
                  <td className="mono">{String(r.target_type)}</td>
                  <td>{String(r.target_name)}</td>
                  <td>{String(r.company_name ?? '-')}</td>
                  <td className="mono">{String(r.scam_channel)}</td>
                  <td className="mono">{String(r.severity).toUpperCase()}</td>
                  <td className="mono">{String(r.status)}</td>
                </tr>
              ))}
              {reports.length === 0 && (
                <tr>
                  <td colSpan={6} style={{ color: 'var(--text-secondary)' }}>
                    No community fraud reports submitted yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
