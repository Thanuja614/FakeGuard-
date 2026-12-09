# FakeGuard System Architecture & Database Schema

## 1. Multi-Layer Verification Pipeline

```mermaid
flowchart LR
    Input["Job Posting / Document / Message / Recruiter"] --> Sanitize["Input Sanitization & Rate Limiter"]
    Sanitize --> L1["Layer 1: Rule & Salary Anomaly Engine"]
    Sanitize --> L2["Layer 2: NLP Urgency, Fee & URL/QR Engine"]
    Sanitize --> L3["Layer 3: Active ML Model (TF-IDF + Tabular)"]
    Sanitize --> L4["Layer 4: Scam Network Graph Linkage"]
    Sanitize --> L5["Layer 5: Duplicate Scam Jaccard Similarity"]
    L1 --> Fuse["Risk Fusion & Explainable AI Summary"]
    L2 --> Fuse
    L3 --> Fuse
    L4 --> Fuse
    L5 --> Fuse
    Fuse --> Alert["Real-Time Alert + Audit Log + DB Persistence"]
```

## 2. Database Entities (`backend/app/db/models.py`)

Implemented relational tables with foreign keys, constraints, and indexes:
- `users`, `administrators`
- `companies`, `recruiters`
- `job_listings`, `job_applications`
- `uploaded_documents`, `offer_letters`
- `suspicious_contacts`, `fraud_reports`, `investigation_cases`, `evidence_records`
- `ml_model_versions`, `datasets`, `fraud_predictions`, `risk_scores`
- `detection_history`, `fraud_patterns`, `notifications`, `audit_logs`, `user_feedback`

## 3. Evidence Integrity Disclaimer

Where external commercial verification APIs (e.g., paid corporate registries or live domain WHOIS feeds) are not configured, FakeGuard explicitly attaches an evidence disclaimer noting that risk scores are derived from submitted artifacts, local ML/NLP models, and internal fraud reports.
