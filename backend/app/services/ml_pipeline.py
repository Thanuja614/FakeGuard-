"""Module 5: Multi-model Machine Learning & NLP Training, Evaluation, Versioning, and Inference."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from scipy.sparse import hstack
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.preprocessing import MaxAbsScaler
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier
from sqlalchemy.orm import Session
from xgboost import XGBClassifier

from app.core.config import get_settings
from app.data.recruitment_dataset import extract_tabular_features, load_and_clean_dataset
from app.db.models import DatasetRecord, MLModelVersion


FEATURE_NAMES = [
    "telecommuting",
    "has_company_logo",
    "has_questions",
    "salary_midpoint",
    "salary_spread",
    "fee_keyword_signal",
    "urgency_keyword_signal",
    "off_platform_chat_signal",
    "sensitive_pii_lure_signal",
    "freemail_or_lookalike_domain",
    "exclamation_count",
    "text_length",
]


def _build_classifiers(random_state: int) -> dict[str, tuple[str, Any, str]]:
    """Return (algorithm_label, estimator, feature_mode) for all 7 required models."""
    return {
        "logistic_regression": (
            "LogisticRegression",
            LogisticRegression(max_iter=600, C=1.2, random_state=random_state),
            "hybrid",
        ),
        "random_forest": (
            "RandomForestClassifier",
            RandomForestClassifier(n_estimators=140, max_depth=16, random_state=random_state),
            "hybrid",
        ),
        "decision_tree": (
            "DecisionTreeClassifier",
            DecisionTreeClassifier(max_depth=12, min_samples_leaf=4, random_state=random_state),
            "hybrid",
        ),
        "svm": (
            "Calibrated LinearSVC",
            CalibratedClassifierCV(LinearSVC(C=1.0, random_state=random_state), cv=3),
            "hybrid",
        ),
        "naive_bayes": (
            "MultinomialNB",
            MultinomialNB(alpha=0.5),
            "tfidf_only",
        ),
        "xgboost": (
            "XGBClassifier",
            XGBClassifier(
                n_estimators=120,
                max_depth=5,
                learning_rate=0.1,
                eval_metric="logloss",
                random_state=random_state,
            ),
            "hybrid",
        ),
        "nlp_tfidf_classifier": (
            "NLP TF-IDF Logistic Classifier",
            LogisticRegression(max_iter=700, C=2.0, class_weight="balanced", random_state=random_state),
            "tfidf_only",
        ),
    }


def train_and_evaluate_all_models(
    db: Session,
    dataset_name: str = "fakeguard_recruitment_corpus_v1",
    test_size: float = 0.2,
    random_state: int = 42,
) -> list[MLModelVersion]:
    """Train, evaluate, persist, and version all 7 ML/NLP fraud detection models."""
    settings = get_settings()
    df, csv_path = load_and_clean_dataset(dataset_name)
    y = df["fraudulent"].to_numpy(dtype=int)
    tabular = extract_tabular_features(df)
    texts = df["combined_text"].tolist()

    X_text_train, X_text_test, X_tab_train, X_tab_test, y_train, y_test = train_test_split(
        texts,
        tabular,
        y,
        test_size=test_size,
        random_state=random_state,
        stratify=y,
    )

    vectorizer = TfidfVectorizer(max_features=1200, ngram_range=(1, 2), stop_words="english")
    X_tfidf_train = vectorizer.fit_transform(X_text_train)
    X_tfidf_test = vectorizer.transform(X_text_test)

    scaler = MaxAbsScaler()
    X_tab_train_scaled = scaler.fit_transform(X_tab_train)
    X_tab_test_scaled = scaler.transform(X_tab_test)

    X_hybrid_train = hstack([X_tfidf_train, X_tab_train_scaled])
    X_hybrid_test = hstack([X_tfidf_test, X_tab_test_scaled])

    version_tag = datetime.now(timezone.utc).strftime("v%Y%m%d%H%M%S")
    artifact_bundle_dir = settings.models_storage_dir / version_tag
    artifact_bundle_dir.mkdir(parents=True, exist_ok=True)

    # Save shared preprocessing transformers
    preproc_path = artifact_bundle_dir / "preprocessor.joblib"
    joblib.dump({"vectorizer": vectorizer, "scaler": scaler}, preproc_path)

    # Record dataset metadata
    existing_ds = db.query(DatasetRecord).filter(DatasetRecord.name == dataset_name).first()
    fraud_ratio = float(y.mean()) if len(y) else 0.0
    if existing_ds is None:
        existing_ds = DatasetRecord(
            name=dataset_name,
            source_description="Structured recruitment fraud benchmark dataset (EMSCAD-compatible schema)",
            file_path=str(csv_path),
            row_count=len(df),
            fraud_ratio=round(fraud_ratio, 4),
            schema_columns=list(df.columns),
        )
        db.add(existing_ds)
    else:
        existing_ds.row_count = len(df)
        existing_ds.fraud_ratio = round(fraud_ratio, 4)

    # Deactivate prior versions before marking best model active
    db.query(MLModelVersion).update({MLModelVersion.is_active: False})

    trained_records: list[MLModelVersion] = []
    best_f1 = -1.0
    best_record: MLModelVersion | None = None

    for model_key, (algo_label, estimator, feature_mode) in _build_classifiers(random_state).items():
        if feature_mode == "tfidf_only":
            X_tr, X_te = X_tfidf_train, X_tfidf_test
        else:
            X_tr, X_te = X_hybrid_train, X_hybrid_test

        estimator.fit(X_tr, y_train)
        y_pred = estimator.predict(X_te)

        acc = float(accuracy_score(y_test, y_pred))
        prec = float(precision_score(y_test, y_pred, zero_division=0))
        rec = float(recall_score(y_test, y_pred, zero_division=0))
        f1 = float(f1_score(y_test, y_pred, zero_division=0))
        cm = confusion_matrix(y_test, y_pred).tolist()

        model_path = artifact_bundle_dir / f"{model_key}.joblib"
        joblib.dump(
            {
                "model": estimator,
                "feature_mode": feature_mode,
                "preprocessor_path": str(preproc_path),
            },
            model_path,
        )

        rec_obj = MLModelVersion(
            model_name=model_key,
            algorithm=algo_label,
            version_tag=version_tag,
            dataset_name=dataset_name,
            training_samples=len(X_text_train),
            accuracy=round(acc, 4),
            precision=round(prec, 4),
            recall=round(rec, 4),
            f1_score=round(f1, 4),
            confusion_matrix=cm,
            artifact_path=str(model_path),
            is_active=False,
        )
        db.add(rec_obj)
        trained_records.append(rec_obj)

        if f1 > best_f1:
            best_f1 = f1
            best_record = rec_obj

    if best_record is not None:
        best_record.is_active = True

    db.commit()
    for item in trained_records:
        db.refresh(item)
    return trained_records


def ensure_active_model(db: Session) -> MLModelVersion:
    """Return the active trained ML model, training the suite on first use if absent."""
    active = (
        db.query(MLModelVersion)
        .filter(MLModelVersion.is_active.is_(True))
        .order_by(MLModelVersion.id.desc())
        .first()
    )
    if active is not None and Path(active.artifact_path).exists():
        return active
    records = train_and_evaluate_all_models(db)
    active = next((r for r in records if r.is_active), records[0])
    return active


def predict_job_fraud_probability(
    db: Session,
    *,
    title: str,
    company_name: str,
    description: str,
    requirements: str,
    salary_min: float | None,
    salary_max: float | None,
    telecommuting: bool,
    has_company_logo: bool,
    has_questions: bool,
    contact_domain_type: str,
) -> tuple[float, MLModelVersion, list[dict[str, Any]]]:
    """Run inference with the active ML model and return probability + feature explanations."""
    import pandas as pd

    model_record = ensure_active_model(db)
    bundle = joblib.load(model_record.artifact_path)
    preproc = joblib.load(bundle["preprocessor_path"])
    vectorizer: TfidfVectorizer = preproc["vectorizer"]
    scaler: MaxAbsScaler = preproc["scaler"]
    estimator = bundle["model"]
    feature_mode = bundle["feature_mode"]

    combined_text = f"{title} {company_name} {description} {requirements}".strip()
    row_df = pd.DataFrame(
        [
            {
                "combined_text": combined_text,
                "salary_min": salary_min or 0.0,
                "salary_max": salary_max or 0.0,
                "telecommuting": 1 if telecommuting else 0,
                "has_company_logo": 1 if has_company_logo else 0,
                "has_questions": 1 if has_questions else 0,
                "contact_domain_type": contact_domain_type,
            }
        ]
    )
    X_tfidf = vectorizer.transform([combined_text])
    X_tab = extract_tabular_features(row_df)
    X_tab_scaled = scaler.transform(X_tab)

    X_input = X_tfidf if feature_mode == "tfidf_only" else hstack([X_tfidf, X_tab_scaled])

    if hasattr(estimator, "predict_proba"):
        prob = float(estimator.predict_proba(X_input)[0][1])
    else:
        prob = float(estimator.predict(X_input)[0])

    contributions: list[dict[str, Any]] = []
    raw_tab = X_tab[0]
    for name, val in zip(FEATURE_NAMES, raw_tab):
        if val > 0:
            contributions.append({"feature": name, "value": round(float(val), 3)})

    return round(prob, 4), model_record, contributions
