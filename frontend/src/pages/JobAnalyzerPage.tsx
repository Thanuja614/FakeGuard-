import { FormEvent, useEffect, useState } from 'react';
import { apiClient } from '../api/client';
import { RiskBadge } from '../components/RiskBadge';
import type { JobAnalysisResult } from '../types';

export function JobAnalyzerPage({ onAnalyzed }: { onAnalyzed: () => void }) {
  const [title, setTitle] = useState('');
  const [companyName, setCompanyName] = useState('');
  const [location, setLocation] = useState('Remote');
  const [employmentType, setEmploymentType] = useState('full_time');
  const [isInternship, setIsInternship] = useState(false);
  const [isPlacementDrive, setIsPlacementDrive] = useState(false);
  const [salaryMin, setSalaryMin] = useState('');
  const [salaryMax, setSalaryMax] = useState('');
  const [contactEmail, setContactEmail] = useState('');
  const [applicationUrl, setApplicationUrl] = useState('');
  const [companyWebsite, setCompanyWebsite] = useState('');
  const [description, setDescription] = useState('');
  const [requirements, setRequirements] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<JobAnalysisResult | null>(null);

  const [history, setHistory] = useState<Array<Record<string, unknown>>>([]);
  const [filterRisk, setFilterRisk] = useState('');
  const [searchQuery, setSearchQuery] = useState('');

  const loadHistory = async () => {
    try {
      const rows = await apiClient.listJobs(filterRisk, searchQuery);
      setHistory(rows);
    } catch {
      // handled silently in history list
    }
  };

  useEffect(() => {
    loadHistory();
  }, [filterRisk, searchQuery]);

  const loadSampleScam = () => {
    setTitle('Remote Data Entry Specialist - Earn $4,200 Weekly');
    setCompanyName('Global Horizon Recruitment');
    setLocation('Remote');
    setEmploymentType('remote');
    setSalaryMin('180000');
    setSalaryMax('220000');
    setContactEmail('hr.fasttrack.desk@gmail.com');
    setApplicationUrl('http://bit.ly/claim-offer-deposit');
    setCompanyWebsite('');
    setDescription(
      'Urgent hiring! Work 2 hours daily from home with guaranteed weekly payouts. No experience or interview required. Pay a refundable security deposit and registration fee of $150 via WhatsApp or gift card within 24 hours to activate your employee portal.'
    );
    setRequirements('Any graduate, smartphone required, immediate joining.');
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await apiClient.analyzeJob({
        title,
        company_name: companyName,
        location,
        employment_type: employmentType,
        is_internship: isInternship,
        is_placement_drive: isPlacementDrive,
        salary_min: salaryMin ? Number(salaryMin) : null,
        salary_max: salaryMax ? Number(salaryMax) : null,
        contact_email: contactEmail || null,
        application_url: applicationUrl || null,
        company_website: companyWebsite || null,
        description,
        requirements: requirements || null,
      });
      setResult(res);
      await loadHistory();
      onAnalyzed();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Job analysis failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Multi-Layer Job &amp; Internship Risk Analyzer</h2>
            <button type="button" className="btn" onClick={loadSampleScam}>
              Load Scam Sample
            </button>
          </div>
          {error && <div className="alert-banner alert-error">{error}</div>}
          <form onSubmit={handleSubmit} className="form-grid">
            <div className="form-field">
              <label htmlFor="job-title">Job Title</label>
              <input
                id="job-title"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. Backend Software Engineer"
              />
            </div>
            <div className="form-field">
              <label htmlFor="job-company">Company Name</label>
              <input
                id="job-company"
                required
                value={companyName}
                onChange={(e) => setCompanyName(e.target.value)}
                placeholder="e.g. Northstar Fintech"
              />
            </div>
            <div className="form-field">
              <label htmlFor="job-email">Recruiter Contact Email</label>
              <input
                id="job-email"
                value={contactEmail}
                onChange={(e) => setContactEmail(e.target.value)}
                placeholder="careers@company.com"
              />
            </div>
            <div className="form-field">
              <label htmlFor="job-website">Company Website</label>
              <input
                id="job-website"
                value={companyWebsite}
                onChange={(e) => setCompanyWebsite(e.target.value)}
                placeholder="https://company.com"
              />
            </div>
            <div className="form-field">
              <label htmlFor="job-sal-min">Salary Min (USD)</label>
              <input
                id="job-sal-min"
                type="number"
                value={salaryMin}
                onChange={(e) => setSalaryMin(e.target.value)}
              />
            </div>
            <div className="form-field">
              <label htmlFor="job-sal-max">Salary Max (USD)</label>
              <input
                id="job-sal-max"
                type="number"
                value={salaryMax}
                onChange={(e) => setSalaryMax(e.target.value)}
              />
            </div>
            <div className="form-field">
              <label htmlFor="job-url">Application URL</label>
              <input
                id="job-url"
                value={applicationUrl}
                onChange={(e) => setApplicationUrl(e.target.value)}
                placeholder="https://jobs.company.com/123"
              />
            </div>
            <div className="form-field">
              <label htmlFor="job-type">Employment Type</label>
              <select
                id="job-type"
                value={employmentType}
                onChange={(e) => setEmploymentType(e.target.value)}
              >
                <option value="full_time">Full Time</option>
                <option value="remote">Remote</option>
                <option value="contract">Contract</option>
                <option value="internship">Internship</option>
              </select>
            </div>
            <div className="form-field full" style={{ flexDirection: 'row', gap: 18 }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <input
                  type="checkbox"
                  checked={isInternship}
                  onChange={(e) => setIsInternship(e.target.checked)}
                />
                Internship Posting
              </label>
              <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <input
                  type="checkbox"
                  checked={isPlacementDrive}
                  onChange={(e) => setIsPlacementDrive(e.target.checked)}
                />
                Campus Placement Drive
              </label>
            </div>
            <div className="form-field full">
              <label htmlFor="job-desc">Job Description</label>
              <textarea
                id="job-desc"
                required
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Paste full job advertisement text..."
              />
            </div>
            <div className="form-field full">
              <label htmlFor="job-req">Requirements</label>
              <textarea
                id="job-req"
                value={requirements}
                onChange={(e) => setRequirements(e.target.value)}
                placeholder="Stated qualifications, interview steps..."
              />
            </div>
            <div className="form-field full">
              <button type="submit" className="btn btn-primary" disabled={submitting}>
                {submitting ? 'Running 5-Layer Verification...' : 'Analyze Job Posting'}
              </button>
            </div>
          </form>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Explainable AI Risk Assessment</h2>
            {result && <RiskBadge label={result.risk_label} />}
          </div>
          {!result ? (
            <p style={{ color: 'var(--text-secondary)' }}>
              Submit a job posting to inspect ML fraud probability, NLP urgency/payment indicators,
              duplicate scam similarity, and rule breakdown.
            </p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div className="grid-3">
                <div className="indicator-item">
                  <div className="kpi-label">Fraud Intelligence Score</div>
                  <div className="kpi-value">{result.overall_risk_score.toFixed(1)}/100</div>
                </div>
                <div className="indicator-item">
                  <div className="kpi-label">ML Fraud Probability</div>
                  <div className="kpi-value">{(result.fraud_probability * 100).toFixed(1)}%</div>
                </div>
                <div className="indicator-item">
                  <div className="kpi-label">Duplicate Scam Match</div>
                  <div className="kpi-value">{result.is_duplicate_scam ? 'YES' : 'NO'}</div>
                </div>
              </div>

              <div className="alert-banner alert-info">{result.explainable_summary}</div>

              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                Layer Scores — ML: {result.layer_breakdown.ml_probability}% | NLP:{' '}
                {result.layer_breakdown.nlp_score}% | Rules: {result.layer_breakdown.rule_score}% |
                Network: {result.layer_breakdown.network_score}%
              </div>

              <div>
                <h3 style={{ fontSize: 13, margin: '0 0 8px' }}>
                  Detected Risk Indicators ({result.indicators.length})
                </h3>
                {result.indicators.length === 0 ? (
                  <p style={{ color: 'var(--text-secondary)', margin: 0 }}>
                    No fraud indicators triggered.
                  </p>
                ) : (
                  <div className="indicator-list">
                    {result.indicators.map((ind, idx) => (
                      <div key={`${ind.code}-${idx}`} className="indicator-item">
                        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                          <span className="mono" style={{ fontWeight: 600, fontSize: 12 }}>
                            {ind.code}
                          </span>
                          <span className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                            {ind.severity.toUpperCase()}
                          </span>
                        </div>
                        <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{ind.explanation}</div>
                        {ind.evidence && (
                          <div className="mono" style={{ fontSize: 11, color: '#fbbf24', marginTop: 4 }}>
                            Evidence: {ind.evidence}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{result.evidence_disclaimer}</div>
            </div>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Analyzed Job Archive</h2>
          <div style={{ display: 'flex', gap: 10 }}>
            <input
              placeholder="Search title or company..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            <select value={filterRisk} onChange={(e) => setFilterRisk(e.target.value)}>
              <option value="">All Verdicts</option>
              <option value="fraudulent">Fraudulent</option>
              <option value="suspicious">Suspicious</option>
              <option value="genuine">Genuine</option>
            </select>
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Title</th>
                <th>Company</th>
                <th>ML Prob</th>
                <th>Duplicate</th>
                <th>Verdict</th>
              </tr>
            </thead>
            <tbody>
              {history.map((row) => (
                <tr key={String(row.id)}>
                  <td>{String(row.title)}</td>
                  <td>{String(row.company_name)}</td>
                  <td className="mono">{(Number(row.fraud_probability) * 100).toFixed(1)}%</td>
                  <td className="mono">{row.is_duplicate_scam ? 'Yes' : 'No'}</td>
                  <td>
                    <RiskBadge label={String(row.risk_label)} />
                  </td>
                </tr>
              ))}
              {history.length === 0 && (
                <tr>
                  <td colSpan={5} style={{ color: 'var(--text-secondary)' }}>
                    No analyzed job postings match the current filter.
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
