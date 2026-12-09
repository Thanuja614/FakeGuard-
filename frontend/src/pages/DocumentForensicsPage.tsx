import { FormEvent, useEffect, useState } from 'react';
import { apiClient } from '../api/client';
import { RiskBadge } from '../components/RiskBadge';
import type { DocumentForensicsResult, UserProfile } from '../types';

export function DocumentForensicsPage({
  user,
  onAnalyzed,
}: {
  user: UserProfile | null;
  onAnalyzed: () => void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [category, setCategory] = useState('offer_letter');
  const [claimedCompany, setClaimedCompany] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DocumentForensicsResult | null>(null);
  const [docs, setDocs] = useState<Array<Record<string, unknown>>>([]);

  const loadDocs = async () => {
    if (!user) return;
    try {
      setDocs(await apiClient.listDocuments());
    } catch {
      // handled on auth
    }
  };

  useEffect(() => {
    loadDocs();
  }, [user]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!file) {
      setError('Select an offer letter, appointment letter, or certificate (.pdf, .png, .jpg, .txt).');
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      const res = await apiClient.analyzeDocument(file, category, claimedCompany);
      setResult(res);
      await loadDocs();
      onAnalyzed();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Document analysis failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {!user && (
        <div className="alert-banner alert-info">
          Sign in from the top bar to upload private recruitment documents into the encrypted-ACL Evidence Vault.
        </div>
      )}
      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Document OCR &amp; Offer Letter Forensics</h2>
          </div>
          {error && <div className="alert-banner alert-error">{error}</div>}
          <form onSubmit={handleSubmit} className="form-grid">
            <div className="form-field">
              <label htmlFor="doc-cat">Document Category</label>
              <select id="doc-cat" value={category} onChange={(e) => setCategory(e.target.value)}>
                <option value="offer_letter">Offer Letter</option>
                <option value="appointment_letter">Appointment Letter</option>
                <option value="experience_certificate">Experience Certificate</option>
                <option value="internship_certificate">Internship Certificate</option>
              </select>
            </div>
            <div className="form-field">
              <label htmlFor="doc-company">Expected Company (Optional)</label>
              <input
                id="doc-company"
                value={claimedCompany}
                onChange={(e) => setClaimedCompany(e.target.value)}
                placeholder="e.g. Microsoft"
              />
            </div>
            <div className="form-field full">
              <label htmlFor="doc-file">Upload File (PDF, PNG, JPG, TXT — max 10 MB)</label>
              <input
                id="doc-file"
                type="file"
                accept=".pdf,.png,.jpg,.jpeg,.txt"
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              />
            </div>
            <div className="form-field full">
              <button type="submit" className="btn btn-primary" disabled={!user || submitting}>
                {submitting ? 'Inspecting Metadata & OCR...' : 'Verify Document Authenticity'}
              </button>
            </div>
          </form>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Forensics Report</h2>
            {result && <RiskBadge label={result.risk_label} />}
          </div>
          {!result ? (
            <p style={{ color: 'var(--text-secondary)' }}>
              Upload a recruitment document to inspect PDF/EXIF editor traces, SHA-256 evidence digest,
              extracted fields, and consistency anomalies.
            </p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="grid-2">
                <div className="indicator-item">
                  <div className="kpi-label">Authenticity Score</div>
                  <div className="kpi-value">{result.authenticity_score.toFixed(1)}/100</div>
                </div>
                <div className="indicator-item">
                  <div className="kpi-label">OCR Engine</div>
                  <div className="mono" style={{ fontSize: 12 }}>
                    {result.ocr_engine}
                  </div>
                </div>
              </div>
              <div className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)', wordBreak: 'break-all' }}>
                SHA-256: {result.sha256_hash}
              </div>
              {result.tampering_indicators.length > 0 && (
                <div>
                  <strong style={{ fontSize: 12 }}>Tampering Signals</strong>
                  <ul style={{ margin: '4px 0', paddingLeft: 18, color: '#f87171', fontSize: 12 }}>
                    {result.tampering_indicators.map((t, i) => (
                      <li key={i}>{t}</li>
                    ))}
                  </ul>
                </div>
              )}
              {result.inconsistencies.length > 0 && (
                <div>
                  <strong style={{ fontSize: 12 }}>Consistency Findings</strong>
                  <ul style={{ margin: '4px 0', paddingLeft: 18, color: '#fbbf24', fontSize: 12 }}>
                    {result.inconsistencies.map((t, i) => (
                      <li key={i}>{t}</li>
                    ))}
                  </ul>
                </div>
              )}
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{result.evidence_disclaimer}</div>
            </div>
          )}
        </div>
      </div>

      {user && (
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Protected Evidence Vault Records</h2>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Filename</th>
                  <th>Category</th>
                  <th>SHA-256 (Prefix)</th>
                  <th>Authenticity</th>
                  <th>Verdict</th>
                </tr>
              </thead>
              <tbody>
                {docs.map((d) => (
                  <tr key={String(d.id)}>
                    <td>{String(d.original_filename)}</td>
                    <td className="mono">{String(d.document_category)}</td>
                    <td className="mono">{String(d.sha256_hash).slice(0, 16)}...</td>
                    <td className="mono">{Number(d.authenticity_score).toFixed(1)}</td>
                    <td>
                      <RiskBadge label={String(d.risk_label)} />
                    </td>
                  </tr>
                ))}
                {docs.length === 0 && (
                  <tr>
                    <td colSpan={5} style={{ color: 'var(--text-secondary)' }}>
                      No uploaded documents yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
