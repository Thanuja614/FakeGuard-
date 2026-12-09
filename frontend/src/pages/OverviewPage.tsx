import { Bar, BarChart, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { RiskBadge } from '../components/RiskBadge';
import type { AnalyticsSummary } from '../types';

interface OverviewPageProps {
  analytics: AnalyticsSummary | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}

export function OverviewPage({ analytics, loading, error, onRefresh }: OverviewPageProps) {
  if (loading && !analytics) {
    return <div className="panel">Loading platform telemetry...</div>;
  }

  if (error) {
    return (
      <div className="panel">
        <div className="alert-banner alert-error">{error}</div>
        <button className="btn" onClick={onRefresh}>
          Retry Telemetry Fetch
        </button>
      </div>
    );
  }

  const totals = analytics?.totals ?? {
    jobs_analyzed: 0,
    fraudulent: 0,
    suspicious: 0,
    genuine: 0,
    documents_verified: 0,
    community_reports: 0,
  };

  const pieData = [
    { name: 'Genuine', value: totals.genuine, color: '#10b981' },
    { name: 'Suspicious', value: totals.suspicious, color: '#f59e0b' },
    { name: 'Fraudulent', value: totals.fraudulent, color: '#ef4444' },
  ].filter((d) => d.value > 0);

  return (
    <div>
      <div className="kpi-grid">
        <div className="panel">
          <div className="kpi-label">Jobs Analyzed</div>
          <div className="kpi-value">{totals.jobs_analyzed}</div>
        </div>
        <div className="panel">
          <div className="kpi-label">Flagged Fraudulent</div>
          <div className="kpi-value" style={{ color: '#f87171' }}>
            {totals.fraudulent}
          </div>
        </div>
        <div className="panel">
          <div className="kpi-label">Suspicious Reviews</div>
          <div className="kpi-value" style={{ color: '#fbbf24' }}>
            {totals.suspicious}
          </div>
        </div>
        <div className="panel">
          <div className="kpi-label">Documents Audited</div>
          <div className="kpi-value">{totals.documents_verified}</div>
        </div>
        <div className="panel">
          <div className="kpi-label">Community Reports</div>
          <div className="kpi-value">{totals.community_reports}</div>
        </div>
      </div>

      <div className="grid-2" style={{ marginBottom: 18 }}>
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Detection Breakdown by Module</h2>
            <button className="btn" onClick={onRefresh}>
              Refresh
            </button>
          </div>
          {analytics && analytics.module_breakdown.length > 0 ? (
            <div style={{ width: '100%', height: 240 }}>
              <ResponsiveContainer>
                <BarChart data={analytics.module_breakdown}>
                  <XAxis dataKey="module" stroke="#98a6ba" fontSize={11} />
                  <YAxis stroke="#98a6ba" fontSize={11} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#111927', borderColor: '#2d3e58', color: '#e6edf6' }}
                  />
                  <Bar dataKey="total" name="Total Scans" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="flagged" name="Flagged" fill="#ef4444" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p style={{ color: 'var(--text-secondary)' }}>
              No scans recorded yet. Run a job, document, or message verification to populate telemetry.
            </p>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Job Classification Distribution</h2>
          </div>
          {pieData.length > 0 ? (
            <div style={{ width: '100%', height: 240 }}>
              <ResponsiveContainer>
                <PieChart>
                  <Pie data={pieData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={88} label>
                    {pieData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ backgroundColor: '#111927', borderColor: '#2d3e58', color: '#e6edf6' }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p style={{ color: 'var(--text-secondary)' }}>
              Awaiting analyzed job listings to plot risk distribution.
            </p>
          )}
        </div>
      </div>

      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Emerging Fraud Pattern Intelligence</h2>
          </div>
          {analytics && analytics.top_fraud_patterns.length > 0 ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Pattern</th>
                    <th>Category</th>
                    <th>Hits</th>
                  </tr>
                </thead>
                <tbody>
                  {analytics.top_fraud_patterns.map((p) => (
                    <tr key={p.pattern_key}>
                      <td>{p.title}</td>
                      <td className="mono">{p.category}</td>
                      <td className="mono">{p.occurrence_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p style={{ color: 'var(--text-secondary)' }}>No fraud patterns observed yet.</p>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Recent Detection Feed</h2>
          </div>
          {analytics && analytics.recent_detections.length > 0 ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Module</th>
                    <th>Summary</th>
                    <th>Score</th>
                    <th>Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {analytics.recent_detections.map((item) => (
                    <tr key={item.id}>
                      <td className="mono">{item.module}</td>
                      <td>{item.summary}</td>
                      <td className="mono">{item.risk_score.toFixed(1)}</td>
                      <td>
                        <RiskBadge label={item.risk_label} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p style={{ color: 'var(--text-secondary)' }}>No recent detections available.</p>
          )}
        </div>
      </div>
    </div>
  );
}
