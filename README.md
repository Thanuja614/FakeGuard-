# FakeGuard — AI-Powered Fake Job, Fraudulent Document & Recruitment Fraud Detection Platform

FakeGuard is a local-first cybersecurity and recruitment verification platform combining Machine Learning, Natural Language Processing (NLP), PDF/EXIF document forensics, recruiter domain validation, scam network linkage analysis, and role-based investigation workflows.

## Implemented Architecture

- **Backend (`backend/app/`)**: FastAPI, SQLAlchemy 2.0, Alembic migrations, PyJWT + bcrypt authentication, Role-Based Access Control (`candidate`, `recruiter_verifier`, `analyst`, `admin`), sliding-window rate limiting, XSS sanitization, resume PII redaction, and SHA-256 evidence vaulting.
- **ML & NLP Engine (`backend/app/services/ml_pipeline.py`, `nlp_scam_engine.py`)**:
  - 7 trained & evaluated models on a 2,400-row stratified EMSCAD-compatible recruitment fraud corpus: `LogisticRegression`, `RandomForestClassifier`, `DecisionTreeClassifier`, `SVC`, `MultinomialNB`, `XGBClassifier`, and `NLP TF-IDF Logistic Classifier`.
  - Reports real test-split Accuracy, Precision, Recall, F1-score, and confusion matrices with joblib model versioning.
- **Document Forensics (`backend/app/services/document_forensics.py`)**: PDF text/metadata extraction (`pypdf`), image EXIF/Tesseract OCR inspection (`Pillow`), tampering software trace checks, and offer-letter consistency validation.
- **Frontend (`frontend/src/`)**: React 18, TypeScript, Vite, Recharts cybersecurity intelligence console covering Threat Overview, Job Offer Analyzer, Document Forensics, Recruiter & Message Shield, Scam Network & Reports, ML Benchmark Registry, and Admin/Audit Console.

## Quick Start (Local, Zero Paid APIs)

### 1. Backend
```powershell
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
Set-Location backend
..\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```

### 2. Frontend
```powershell
Set-Location frontend
npm.cmd install
npm.cmd run dev
```

### 3. Run Automated Tests
```powershell
# Backend Pytest
Set-Location backend
..\.venv\Scripts\pytest.exe -v

# Frontend Vitest
Set-Location frontend
npm.cmd run test
```
