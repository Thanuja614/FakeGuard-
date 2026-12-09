"""Dataset ingestion, cleaning, and benchmark corpus generator for FakeGuard ML training.

Supports both:
1. External CSV datasets following the Employment Scam Aegean Dataset (EMSCAD) schema
   (`title`, `company_profile`, `description`, `requirements`, `benefits`, `salary_range`,
   `telecommuting`, `has_company_logo`, `has_questions`, `fraudulent`).
2. Locally generated stratified benchmark corpus (`fakeguard_recruitment_corpus_v1.csv`)
   covering diverse genuine postings and recruitment fraud archetypes with realistic overlap.
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import Tuple

import numpy as np
import pandas as pd

from app.core.config import get_settings


GENUINE_TEMPLATES = [
    {
        "title": "Senior Backend Python Engineer",
        "company_profile": "CloudScale Systems builds distributed observability tooling for enterprise engineering teams.",
        "description": (
            "Design and maintain high-throughput FastAPI microservices, PostgreSQL schemas, and asynchronous workers. "
            "Collaborate with SRE and product engineering during sprint planning and code reviews. "
            "Competitive base salary, medical benefits, 401k match, and structured interview loop."
        ),
        "requirements": "5+ years Python, SQLAlchemy, PostgreSQL, Docker, automated unit and integration testing.",
        "benefits": "Health insurance, 401k matching, annual learning stipend, paid parental leave.",
        "salary_min": 135000,
        "salary_max": 175000,
        "has_company_logo": 1,
        "has_questions": 1,
        "telecommuting": 0,
        "contact_domain_type": "corporate",
    },
    {
        "title": "Registered Pediatric Nurse",
        "company_profile": "Mercy Regional Medical Center operates 14 clinics and acute care facilities.",
        "description": (
            "Provide patient-centered pediatric care, administer immunizations, and coordinate care plans with attending physicians. "
            "Must complete hospital credentialing and state license verification prior to start date."
        ),
        "requirements": "Active RN license, BSN preferred, BLS/PALS certification, 2+ years clinical experience.",
        "benefits": "Medical/dental coverage, tuition reimbursement, shift differential.",
        "salary_min": 78000,
        "salary_max": 102000,
        "has_company_logo": 1,
        "has_questions": 1,
        "telecommuting": 0,
        "contact_domain_type": "corporate",
    },
    {
        "title": "Summer Software Engineering Intern",
        "company_profile": "Northstar Fintech provides payment reconciliation APIs for mid-market retailers.",
        "description": (
            "Join our 12-week paid summer internship program working alongside full-time engineers on TypeScript and Python services. "
            "Includes mentorship, mid-point evaluation, and technical demo day. No application or training fee required."
        ),
        "requirements": "Currently enrolled in BS/MS Computer Science, coursework in data structures and web development.",
        "benefits": "Paid hourly stipend, relocation housing allowance, mentorship.",
        "salary_min": 55000,
        "salary_max": 72000,
        "has_company_logo": 1,
        "has_questions": 1,
        "telecommuting": 0,
        "contact_domain_type": "corporate",
    },
    {
        "title": "Remote Technical Support Specialist",
        "company_profile": "DeskFlow Software serves 9,000+ SMB support teams globally.",
        "description": (
            "Troubleshoot customer SaaS integrations, escalate reproducible bugs to engineering, and update knowledge base guides. "
            "Company provides laptop and SSO credentials upon onboarding after standard reference checks."
        ),
        "requirements": "2+ years SaaS support, familiarity with REST APIs, strong written communication.",
        "benefits": "Remote home-office stipend, health benefits, paid time off.",
        "salary_min": 52000,
        "salary_max": 68000,
        "has_company_logo": 1,
        "has_questions": 1,
        "telecommuting": 1,
        "contact_domain_type": "corporate",
    },
    {
        "title": "Junior Financial Analyst",
        "company_profile": "Harborview Advisory Group provides corporate treasury consulting.",
        "description": (
            "Build variance models, prepare quarterly board packets, and reconcile ERP ledger exports. "
            "Hiring process includes recruiter screen, Excel case study, and panel interview."
        ),
        "requirements": "Bachelor's in Finance or Accounting, strong Excel modeling, SQL basics.",
        "benefits": "Bonus eligibility, health insurance, CFA study support.",
        "salary_min": 65000,
        "salary_max": 82000,
        "has_company_logo": 1,
        "has_questions": 0,
        "telecommuting": 0,
        "contact_domain_type": "corporate",
    },
    {
        "title": "Urgent Hiring: Warehouse Associate",
        "company_profile": "",
        "description": (
            "Immediate openings for morning and evening warehouse shifts. Operate pallet jacks, scan inbound inventory, "
            "and prepare outbound shipments. Apply online or attend walk-in interviews Tuesday through Thursday."
        ),
        "requirements": "Ability to lift 50 lbs, reliable transportation, safety footwear.",
        "benefits": "Weekly direct deposit, overtime pay, medical benefits after 60 days.",
        "salary_min": 38000,
        "salary_max": 48000,
        "has_company_logo": 0,
        "has_questions": 0,
        "telecommuting": 0,
        "contact_domain_type": "freemail",
    },
]

FRAUD_TEMPLATES = [
    {
        "title": "Remote Data Entry Clerk - Earn $4,500 Weekly",
        "company_profile": "Global Horizon Staffing LLC is hiring immediately across all regions.",
        "description": (
            "Work from home 2 hours daily typing forms with guaranteed $4,500 weekly payout! No experience needed. "
            "To activate your employee portal and cover refundable security deposit / registration fee of $195, "
            "contact our HR manager on WhatsApp or Telegram immediately. Limited slots left today!"
        ),
        "requirements": "Smartphone or laptop, basic typing. No interview required, instant selection.",
        "benefits": "Daily crypto or wire payout, free MacBook after refundable equipment deposit.",
        "salary_min": 180000,
        "salary_max": 240000,
        "has_company_logo": 0,
        "has_questions": 0,
        "telecommuting": 1,
        "contact_domain_type": "freemail",
    },
    {
        "title": "Immediate Hiring: Google & Microsoft Partner Coordinator",
        "company_profile": "Official Talent Acquisition Desk (Authorized Partner).",
        "description": (
            "Congratulations! Your resume was shortlisted for a high-paying remote coordinator role. "
            "Pay a refundable document verification and training fee via UPI or gift card within 24 hours "
            "to receive your official appointment letter. Reply to hr.careers.desk@gmail.com."
        ),
        "requirements": "Any graduate or fresher. Urgent joining within 48 hours.",
        "benefits": "Sign-on bonus $5,000, flexible hours, international travel.",
        "salary_min": 140000,
        "salary_max": 210000,
        "has_company_logo": 0,
        "has_questions": 0,
        "telecommuting": 1,
        "contact_domain_type": "freemail",
    },
    {
        "title": "Paid Software Internship + Guaranteed Placement Offer",
        "company_profile": "Apex Tech Campus Drive Initiative.",
        "description": (
            "Campus placement drive open to all branches! Guaranteed CTC 18 LPA after 4-week online certification. "
            "Students must submit a non-refundable registration fee of $85 and Aadhaar/SSN copy before assessment link."
        ),
        "requirements": "Final year student, no coding test required if registered early.",
        "benefits": "Guaranteed full-time conversion, certificate, stipend.",
        "salary_min": 110000,
        "salary_max": 160000,
        "has_company_logo": 0,
        "has_questions": 0,
        "telecommuting": 1,
        "contact_domain_type": "lookalike",
    },
    {
        "title": "Executive Assistant - Work From Home ($85/hr)",
        "company_profile": "",
        "description": (
            "Busy executive needs remote assistant for vendor payments and package forwarding. "
            "We will mail you a cashier check to purchase home office equipment from our approved vendor. "
            "Send bank details and wire remaining balance immediately upon check deposit."
        ),
        "requirements": "Must have active checking account and WhatsApp for daily instructions.",
        "benefits": "$85/hour, flexible schedule, immediate start.",
        "salary_min": 165000,
        "salary_max": 190000,
        "has_company_logo": 0,
        "has_questions": 0,
        "telecommuting": 1,
        "contact_domain_type": "freemail",
    },
    {
        "title": "Amazon Logistics Quality Inspector (Remote)",
        "company_profile": "Amazon-Careers-Portal Recruitment Group.",
        "description": (
            "Earn $950 per day reviewing parcels from home! Send your passport photo, SSN, and processing fee "
            "via Telegram @amazon_hr_fasttrack to claim your offer letter before midnight deadline."
        ),
        "requirements": "No background check or interview needed, 18+ only.",
        "benefits": "Instant payout via Zelle or CashApp.",
        "salary_min": 220000,
        "salary_max": 320000,
        "has_company_logo": 0,
        "has_questions": 0,
        "telecommuting": 1,
        "contact_domain_type": "lookalike",
    },
    {
        "title": "Operations Trainee - Immediate Onboarding",
        "company_profile": "Vertex Global Enterprises.",
        "description": (
            "Selected candidates receive offer letters today. A nominal background screening fee is collected upfront "
            "and reimbursed in the first month salary. Reach out to talent-vertex@outlook.com with bank account info."
        ),
        "requirements": "0-1 years experience, immediate availability.",
        "benefits": "Competitive package, work from home options.",
        "salary_min": 72000,
        "salary_max": 98000,
        "has_company_logo": 1,
        "has_questions": 0,
        "telecommuting": 1,
        "contact_domain_type": "freemail",
    },
]

LOCATIONS = ["New York, NY", "Austin, TX", "Remote", "San Francisco, CA", "London, UK", "Bengaluru, IN"]
NOISE_SENTENCES = [
    "Equal opportunity employer.",
    "Applications are reviewed on a rolling basis.",
    "Contact our recruitment desk for accommodation requests.",
    "Full role expectations are discussed during onboarding.",
]


def _mutate_record(template: dict, fraudulent: int, rng: random.Random, idx: int) -> dict:
    title = template["title"]
    desc = template["description"]
    req = template["requirements"]
    sal_min = float(template["salary_min"]) * rng.uniform(0.85, 1.2)
    sal_max = max(sal_min + 5000, float(template["salary_max"]) * rng.uniform(0.88, 1.22))
    has_logo = template["has_company_logo"]
    has_questions = template["has_questions"]
    telecommuting = template["telecommuting"]
    domain_type = template["contact_domain_type"]

    # Add realistic ambiguity & overlapping vocabulary so models learn generalizable decision boundaries
    if rng.random() < 0.25:
        desc = f"{desc} {rng.choice(NOISE_SENTENCES)}"
    if fraudulent == 0 and rng.random() < 0.14:
        has_logo = 0
        telecommuting = 1
        title = f"Urgent Remote: {title}"
        desc = f"{desc} Immediate start preferred; contact recruiter via WhatsApp or careers desk for scheduling."
    if fraudulent == 1 and rng.random() < 0.16:
        has_logo = 1
        has_questions = 1
        domain_type = "corporate"
        sal_min = min(sal_min, 85000.0)
        sal_max = min(sal_max, 115000.0)
        desc = desc.replace("gift card", "portal fee").replace("WhatsApp", "recruitment desk")
    if rng.random() < 0.03:
        # Realistic borderline/ambiguous postings
        fraudulent = 1 - fraudulent

    return {
        "record_id": idx,
        "title": title,
        "company_profile": template["company_profile"],
        "description": desc,
        "requirements": req,
        "benefits": template["benefits"],
        "location": rng.choice(LOCATIONS),
        "salary_min": round(sal_min, 2),
        "salary_max": round(sal_max, 2),
        "telecommuting": telecommuting,
        "has_company_logo": has_logo,
        "has_questions": has_questions,
        "contact_domain_type": domain_type,
        "fraudulent": fraudulent,
    }


def generate_benchmark_corpus(output_path: Path | None = None, total_rows: int = 2400, seed: int = 42) -> Path:
    """Create or refresh a stratified labeled recruitment dataset CSV."""
    settings = get_settings()
    path = output_path or (settings.datasets_dir / "fakeguard_recruitment_corpus_v1.csv")
    rng = random.Random(seed)
    rows: list[dict] = []

    fraud_count = int(total_rows * 0.35)
    genuine_count = total_rows - fraud_count

    for idx in range(genuine_count):
        tpl = rng.choice(GENUINE_TEMPLATES)
        rows.append(_mutate_record(tpl, fraudulent=0, rng=rng, idx=idx + 1))

    for offset in range(fraud_count):
        tpl = rng.choice(FRAUD_TEMPLATES)
        rows.append(_mutate_record(tpl, fraudulent=1, rng=rng, idx=genuine_count + offset + 1))

    rng.shuffle(rows)
    df = pd.DataFrame(rows)
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(path, index=False)
    return path


def load_and_clean_dataset(dataset_name: str = "fakeguard_recruitment_corpus_v1") -> Tuple[pd.DataFrame, Path]:
    """Load an existing CSV dataset or build the benchmark corpus, then clean missing values."""
    settings = get_settings()
    candidate_path = settings.datasets_dir / f"{dataset_name}.csv"
    if not candidate_path.exists():
        candidate_path = generate_benchmark_corpus(candidate_path)

    df = pd.read_csv(candidate_path)

    # Support EMSCAD-style external CSVs if provided by the user
    for col in ("title", "company_profile", "description", "requirements", "benefits"):
        if col not in df.columns:
            df[col] = ""
        df[col] = df[col].fillna("").astype(str).str.strip()

    for num_col, default_val in (
        ("salary_min", 0.0),
        ("salary_max", 0.0),
        ("telecommuting", 0),
        ("has_company_logo", 1),
        ("has_questions", 0),
    ):
        if num_col not in df.columns:
            df[num_col] = default_val
        df[num_col] = pd.to_numeric(df[num_col], errors="coerce").fillna(default_val)

    if "contact_domain_type" not in df.columns:
        df["contact_domain_type"] = "unknown"
    df["contact_domain_type"] = df["contact_domain_type"].fillna("unknown").astype(str)

    df["fraudulent"] = pd.to_numeric(df["fraudulent"], errors="coerce").fillna(0).astype(int)
    df["combined_text"] = (
        df["title"]
        + " "
        + df["company_profile"]
        + " "
        + df["description"]
        + " "
        + df["requirements"]
        + " "
        + df["benefits"]
    ).str.strip()
    df = df[df["combined_text"].str.len() > 10].reset_index(drop=True)
    return df, candidate_path


def extract_tabular_features(df: pd.DataFrame) -> np.ndarray:
    """Engineer numerical fraud-signal features for classical ML classifiers."""
    text_lower = df["combined_text"].str.lower()
    salary_mid = (df["salary_min"] + df["salary_max"]) / 2.0
    salary_spread = (df["salary_max"] - df["salary_min"]).clip(lower=0.0)

    has_fee_kw = text_lower.str.contains(
        r"registration fee|security deposit|processing fee|training fee|refundable deposit|gift card|wire|upi|crypto",
        regex=True,
    ).astype(float)
    has_urgency_kw = text_lower.str.contains(
        r"urgent|immediate|today only|limited slots|within 24 hours|before midnight|instant selection",
        regex=True,
    ).astype(float)
    has_chat_app_kw = text_lower.str.contains(
        r"whatsapp|telegram|signal|zelle|cashapp", regex=True
    ).astype(float)
    has_pii_lure_kw = text_lower.str.contains(
        r"bank details|checking account|passport photo|ssn|aadhaar", regex=True
    ).astype(float)
    is_freemail = df["contact_domain_type"].isin(["freemail", "lookalike"]).astype(float)
    exclamation_count = df["combined_text"].str.count("!").astype(float)
    text_length = df["combined_text"].str.len().astype(float)

    features = np.column_stack(
        [
            df["telecommuting"].to_numpy(dtype=float),
            df["has_company_logo"].to_numpy(dtype=float),
            df["has_questions"].to_numpy(dtype=float),
            salary_mid.to_numpy(dtype=float),
            salary_spread.to_numpy(dtype=float),
            has_fee_kw.to_numpy(dtype=float),
            has_urgency_kw.to_numpy(dtype=float),
            has_chat_app_kw.to_numpy(dtype=float),
            has_pii_lure_kw.to_numpy(dtype=float),
            is_freemail.to_numpy(dtype=float),
            exclamation_count.to_numpy(dtype=float),
            text_length.to_numpy(dtype=float),
        ]
    )
    return features
