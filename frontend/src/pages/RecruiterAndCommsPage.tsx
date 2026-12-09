import { FormEvent, useState } from 'react';
import { apiClient } from '../api/client';
import { RiskBadge } from '../components/RiskBadge';
import type { MessageScamResult, RecruiterVerifyResult, UserProfile } from '../types';

export function RecruiterAndCommsPage({
  user,
  onAnalyzed,
}: {
  user: UserProfile | null;
  onAnalyzed: () => void;
}) {
  // Recruiter Verifier state
  const [recName, setRecName] = useState('');
  const [recEmail, setRecEmail] = useState('');
  const [recPhone, setRecPhone] = useState('');
  const [recCompany, setRecCompany] = useState('');
  const [recSite, setRecSite] = useState('');
  const [recResult, setRecResult] = useState<RecruiterVerifyResult | null>(null);
  const [recError, setRecError] = useState<string | null>(null);

  // Communication Channel state
  const [channel, setChannel] = useState('whatsapp');
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [msgContent, setMsgContent] = useState('');
  const [msgResult, setMsgResult] = useState<MessageScamResult | null>(null);
  const [msgError, setMsgError] = useState<string | null>(null);

  // Resume PII Redactor state
  const [resumeText, setResumeText] = useState('');
  const [redactedResult, setRedactedResult] = useState<{
    redacted_text: string;
    redaction_counts: Record<string, number>;
    safety_recommendation: string;
  } | null>(null);

  const handleRecruiterSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setRecError(null);
    try {
      const res = await apiClient.verifyRecruiter({
        full_name: recName,
        email: recEmail || null,
        phone: recPhone || null,
        claimed_company_name: recCompany,
        company_website: recSite || null,
      });
      setRecResult(res);
      onAnalyzed();
    } catch (err) {
      setRecError(err instanceof Error ? err.message : 'Recruiter check failed');
    }
  };

  const handleMessageSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setMsgError(null);
    try {
      const res = await apiClient.analyzeMessage({
        channel,
        sender: sender || undefined,
        subject: subject || undefined,
        content: msgContent,
      });
      setMsgResult(res);
      onAnalyzed();
    } catch (err) {
      setMsgError(err instanceof Error ? err.message : 'Message scan failed');
    }
  };

  const handleResumeProtect = async (e: FormEvent) => {
    e.preventDefault();
    if (!user) return;
    const res = await apiClient.protectResume(resumeText);
    setRedactedResult(res);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Recruiter &amp; Company Impersonation Check</h2>
          </div>
          {recError && <div className="alert-banner alert-error">{recError}</div>}
          <form onSubmit={handleRecruiterSubmit} className="form-grid">
            <div className="form-field">
              <label>Recruiter Name</label>
              <input required value={recName} onChange={(e) => setRecName(e.target.value)} placeholder="Alex Mercer" />
            </div>
            <div className="form-field">
              <label>Claimed Company</label>
              <input required value={recCompany} onChange={(e) => setRecCompany(e.target.value)} placeholder="Amazon" />
            </div>
            <div className="form-field">
              <label>Recruiter Email</label>
              <input value={recEmail} onChange={(e) => setRecEmail(e.target.value)} placeholder="hr.desk@gmail.com" />
            </div>
            <div className="form-field">
              <label>Company Website</label>
              <input value={recSite} onChange={(e) => setRecSite(e.target.value)} placeholder="https://amazon.com" />
            </div>
            <div className="form-field full">
              <label>Phone Number (Optional)</label>
              <input value={recPhone} onChange={(e) => setRecPhone(e.target.value)} placeholder="+1-555-0142" />
            </div>
            <div className="form-field full">
              <button type="submit" className="btn btn-primary">
                Verify Recruiter Profile
              </button>
            </div>
          </form>

          {recResult && (
            <div style={{ marginTop: 14, borderTop: '1px solid var(--border-subtle)', paddingTop: 12 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="mono">
                  Risk: {recResult.risk_score.toFixed(1)}/100 | Company Rep: {recResult.company_reputation_score.toFixed(1)}
                </span>
                <RiskBadge label={recResult.risk_label} />
              </div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 6 }}>
                Impersonation Detected: <strong>{recResult.impersonation_detected ? 'YES' : 'NO'}</strong>
              </div>
              <ul style={{ margin: '6px 0 0', paddingLeft: 18, fontSize: 12 }}>
                {recResult.indicators.map((ind, idx) => (
                  <li key={idx}>{ind.explanation}</li>
                ))}
              </ul>
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Email / SMS / WhatsApp / URL / QR Scam Scanner</h2>
          </div>
          {msgError && <div className="alert-banner alert-error">{msgError}</div>}
          <form onSubmit={handleMessageSubmit} className="form-grid">
            <div className="form-field">
              <label>Channel</label>
              <select value={channel} onChange={(e) => setChannel(e.target.value)}>
                <option value="whatsapp">WhatsApp</option>
                <option value="sms">SMS</option>
                <option value="email">Email</option>
                <option value="url">Suspicious URL</option>
                <option value="qr">QR Decoded Payload</option>
              </select>
            </div>
            <div className="form-field">
              <label>Sender / Number</label>
              <input value={sender} onChange={(e) => setSender(e.target.value)} placeholder="talent@outlook.com" />
            </div>
            <div className="form-field full">
              <label>Subject / Header (Optional)</label>
              <input value={subject} onChange={(e) => setSubject(e.target.value)} placeholder="Immediate Offer Letter Verification" />
            </div>
            <div className="form-field full">
              <label>Message or QR URL Content</label>
              <textarea
                required
                value={msgContent}
                onChange={(e) => setMsgContent(e.target.value)}
                placeholder="Paste outreach message, SMS, WhatsApp text, or decoded QR URL..."
              />
            </div>
            <div className="form-field full">
              <button type="submit" className="btn btn-primary">
                Analyze Communication
              </button>
            </div>
          </form>

          {msgResult && (
            <div style={{ marginTop: 14, borderTop: '1px solid var(--border-subtle)', paddingTop: 12 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="mono">
                  Score: {msgResult.overall_risk_score.toFixed(1)}/100 | Urgency: {(msgResult.urgency_score * 100).toFixed(0)}%
                </span>
                <RiskBadge label={msgResult.risk_label} />
              </div>
              <p style={{ fontSize: 12, color: 'var(--text-secondary)', margin: '6px 0' }}>
                {msgResult.explainable_summary}
              </p>
            </div>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Candidate Resume PII Protection Shield</h2>
        </div>
        <form onSubmit={handleResumeProtect} className="form-grid">
          <div className="form-field full">
            <label>Paste Resume Text to Strip Sensitive Contact &amp; ID Identifiers</label>
            <textarea
              value={resumeText}
              onChange={(e) => setResumeText(e.target.value)}
              placeholder="Paste resume content (emails, phone numbers, SSN-like IDs will be masked)..."
            />
          </div>
          <div className="form-field full">
            <button type="submit" className="btn" disabled={!user || resumeText.length < 20}>
              {user ? 'Redact Candidate PII' : 'Sign in to Use Resume Shield'}
            </button>
          </div>
        </form>
        {redactedResult && (
          <div style={{ marginTop: 12 }}>
            <div className="alert-banner alert-info">{redactedResult.safety_recommendation}</div>
            <pre
              className="mono"
              style={{
                background: 'var(--bg-input)',
                border: '1px solid var(--border-subtle)',
                padding: 12,
                borderRadius: 6,
                whiteSpace: 'pre-wrap',
                fontSize: 12,
              }}
            >
              {redactedResult.redacted_text}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
