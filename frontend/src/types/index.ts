export type UserRole = 'candidate' | 'analyst' | 'recruiter_verifier' | 'admin';
export type RiskLabel = 'genuine' | 'suspicious' | 'fraudulent';

export interface UserProfile {
  id: number;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  is_verified: boolean;
  privacy_consent: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in_minutes: number;
  user: UserProfile;
}

export interface RiskIndicator {
  code: string;
  category: string;
  severity: string;
  weight: number;
  explanation: string;
  evidence?: string | null;
}

export interface JobAnalysisResult {
  job_id: number;
  title: string;
  company_name: string;
  overall_risk_score: number;
  fraud_probability: number;
  risk_label: RiskLabel;
  is_duplicate_scam: boolean;
  similar_scam_matches: Array<{
    job_id: number;
    title: string;
    company_name: string;
    similarity: number;
    risk_label: string;
  }>;
  layer_breakdown: {
    ml_probability: number;
    nlp_score: number;
    rule_score: number;
    recruiter_score: number;
    network_score: number;
  };
  indicators: RiskIndicator[];
  explainable_summary: string;
  evidence_disclaimer: string;
  created_at: string;
}

export interface DocumentForensicsResult {
  document_id: number;
  evidence_id: number;
  original_filename: string;
  sha256_hash: string;
  document_category: string;
  ocr_engine: string;
  extracted_text_preview: string;
  authenticity_score: number;
  risk_label: RiskLabel;
  extracted_fields: Record<string, string | null>;
  tampering_indicators: string[];
  inconsistencies: string[];
  forensics_metadata: Record<string, unknown>;
  indicators: RiskIndicator[];
  evidence_disclaimer: string;
  created_at: string;
}

export interface RecruiterVerifyResult {
  recruiter_id: number;
  company_id: number;
  full_name: string;
  claimed_company_name: string;
  email_domain: string | null;
  risk_score: number;
  risk_label: RiskLabel;
  impersonation_detected: boolean;
  company_reputation_score: number;
  indicators: RiskIndicator[];
  evidence_disclaimer: string;
}

export interface MessageScamResult {
  history_id: number;
  channel: string;
  overall_risk_score: number;
  risk_label: RiskLabel;
  urgency_score: number;
  payment_request_detected: boolean;
  suspicious_urls: Array<{
    url: string;
    host: string;
    flags: string[];
    risk_score: number;
    is_suspicious: boolean;
  }>;
  indicators: RiskIndicator[];
  explainable_summary: string;
  evidence_disclaimer: string;
}

export interface MLModelMetrics {
  id: number;
  model_name: string;
  algorithm: string;
  version_tag: string;
  dataset_name: string;
  training_samples: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  confusion_matrix: number[][];
  is_active: boolean;
  created_at: string;
}

export interface AnalyticsSummary {
  totals: {
    jobs_analyzed: number;
    fraudulent: number;
    suspicious: number;
    genuine: number;
    documents_verified: number;
    community_reports: number;
  };
  module_breakdown: Array<{ module: string; total: number; flagged: number }>;
  top_fraud_patterns: Array<{
    pattern_key: string;
    title: string;
    category: string;
    occurrence_count: number;
    severity_weight: number;
    samples: string[];
  }>;
  recent_detections: Array<{
    id: number;
    module: string;
    summary: string;
    risk_score: number;
    risk_label: RiskLabel;
    created_at: string;
  }>;
}

export interface NetworkGraph {
  nodes: Array<{ id: string; label: string; type: string; risk: number }>;
  edges: Array<{ source: string; target: string; relation: string }>;
  summary: {
    total_nodes: number;
    total_edges: number;
    top_connected_hubs: Array<{ node: string; type: string; connections: number }>;
  };
}
