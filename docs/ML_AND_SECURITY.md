# FakeGuard Security & ML Documentation

## Security Controls
- **Password Hashing**: `bcrypt` with per-user salt (cost factor 12).
- **Authentication & RBAC**: Signed HS256 JWT bearer tokens; role checks (`candidate`, `recruiter_verifier`, `analyst`, `admin`) enforced via FastAPI dependencies.
- **Public Registration Guard**: Once the initial bootstrap user exists, self-registration cannot escalate to `admin`.
- **Upload & Evidence Vault**: Enforces extension allowlist (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`), 10 MB size ceiling, UUID randomized storage names, SHA-256 integrity hashing, and owner/staff ACL checks on `/api/v1/documents/evidence/{id}`.
- **XSS & PII Protection**: HTML/script stripping on text inputs plus regex-based email/phone/ID redaction on `/api/v1/jobs/resume/protect`.
- **Rate Limiting & Audit Logging**: Sliding-window per-IP rate limiter (`RateLimitMiddleware`) and structured `AuditLog` entries for authentication, scans, reports, case updates, and model changes.

## Machine Learning Evaluation Methodology
All 7 models (`logistic_regression`, `random_forest`, `decision_tree`, `svm`, `naive_bayes`, `xgboost`, `nlp_tfidf_classifier`) are trained on an 80/20 stratified train/test split of `fakeguard_recruitment_corpus_v1.csv` (or user-provided EMSCAD CSVs) using `TfidfVectorizer(max_features=1200, ngram_range=(1, 2))` combined with 12 engineered tabular fraud features. No metrics are hardcoded; all accuracy, precision, recall, F1-score, and confusion matrix values are computed directly from `y_test` predictions.
