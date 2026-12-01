"""Feature engineering + preprocessing for JobShield AI.

The same code is used at training time and at inference time, so predictions on
new postings are processed identically to the training data.
"""
import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, OrdinalEncoder, StandardScaler

TARGET = "is_fake_posting"
LEAKY_COLS = ["fraud_score"]            # AUC = 1.0 vs target -> never used as a feature
DROP_COLS = ["fraud_score", "company_name", "posting_date", "unrealistic_salary_flag", TARGET]

RAW_NUMERIC = [
    "company_age", "domain_age_months", "stipend", "registration_fee",
    "job_description_length", "grammatical_errors", "vague_description_score",
    "urgency_score", "keyword_spam_score", "recruiter_experience_years",
    "recruiter_response_time_hours", "emotional_manipulation_score",
    "phishing_language_score", "trust_signal_score",
]
RAW_BINARY = [
    "linkedin_presence", "website_available", "verification_status",
    "payment_required", "fake_certificate_offer", "suspicious_email_domain",
    "social_media_presence",
]
RAW_CATEGORICAL = [
    "internship_title", "employment_type", "work_mode", "industry",
    "location", "company_size", "recruiter_email_type",
]
DERIVED_NUMERIC = [
    "missing_company_age", "missing_stipend", "missing_trust_signal",
    "missing_company_info_count", "has_registration_fee", "log_registration_fee",
    "log_stipend", "domain_age_years", "new_domain", "short_description",
    "red_flag_count", "text_risk_mean", "text_risk_max",
]
ALL_RAW = RAW_NUMERIC + RAW_BINARY + RAW_CATEGORICAL
NUMERIC_FEATURES = RAW_NUMERIC + RAW_BINARY + DERIVED_NUMERIC
CATEGORICAL_FEATURES = RAW_CATEGORICAL
_NON_NEGATIVE = ["company_age", "domain_age_months", "stipend", "registration_fee",
                 "job_description_length", "recruiter_experience_years",
                 "recruiter_response_time_hours"]
_TEXT_SCORES = ["vague_description_score", "urgency_score", "keyword_spam_score",
                "emotional_manipulation_score", "phishing_language_score"]


def to_frame(X):
    """Accept a dict, list of dicts or DataFrame and return a DataFrame."""
    if isinstance(X, pd.DataFrame):
        return X
    if isinstance(X, dict):
        return pd.DataFrame([X])
    if isinstance(X, (list, tuple)) and len(X) > 0 and all(isinstance(r, dict) for r in X):
        return pd.DataFrame(list(X))
    raise TypeError("Input must be a dict, a non-empty list of dicts, or a pandas DataFrame.")


class JobShieldFeatures(BaseEstimator, TransformerMixin):
    """Stateless cleaning + feature engineering (nothing is learned from data)."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        df = to_frame(X).reindex(columns=ALL_RAW)      # missing fields become NaN
        out = pd.DataFrame(index=df.index)
        for c in RAW_NUMERIC + RAW_BINARY:
            out[c] = pd.to_numeric(df[c], errors="coerce")
        for c in _NON_NEGATIVE:
            out[c] = out[c].clip(lower=0)
        for c in RAW_BINARY:
            out[c] = out[c].where(out[c].isin([0, 1]) | out[c].isna(), np.nan)
        for c in RAW_CATEGORICAL:                       # text normalisation
            s = df[c].astype("object").where(df[c].notna(), "missing")
            out[c] = s.astype(str).str.strip().replace({"": "missing", "nan": "missing", "None": "missing"})

        # ---- derived features (none of them proves fraud on its own) ----
        out["missing_company_age"] = out["company_age"].isna().astype("float32")
        out["missing_stipend"] = out["stipend"].isna().astype("float32")
        out["missing_trust_signal"] = out["trust_signal_score"].isna().astype("float32")
        out["missing_company_info_count"] = (
            out[["missing_company_age", "missing_trust_signal"]].sum(axis=1)
            + (out["website_available"] == 0) + (out["linkedin_presence"] == 0)
            + (out["social_media_presence"] == 0)).astype("float32")
        out["has_registration_fee"] = (out["registration_fee"].fillna(0) > 0).astype("float32")
        out["log_registration_fee"] = np.log1p(out["registration_fee"])
        out["log_stipend"] = np.log1p(out["stipend"])
        out["domain_age_years"] = out["domain_age_months"] / 12.0
        out["new_domain"] = (out["domain_age_months"] < 12).astype("float32")
        out.loc[out["domain_age_months"].isna(), "new_domain"] = np.nan
        out["short_description"] = (out["job_description_length"] < 400).astype("float32")
        out.loc[out["job_description_length"].isna(), "short_description"] = np.nan
        out["red_flag_count"] = (
            out["payment_required"].fillna(0) + out["has_registration_fee"]
            + out["fake_certificate_offer"].fillna(0) + out["suspicious_email_domain"].fillna(0)
            + (out["recruiter_email_type"] == "Free") + (out["website_available"] == 0)
            + (out["verification_status"] == 0)).astype("float32")
        out["text_risk_mean"] = out[_TEXT_SCORES].mean(axis=1)
        out["text_risk_max"] = out[_TEXT_SCORES].max(axis=1)

        for c in NUMERIC_FEATURES:
            out[c] = out[c].astype("float32")
        return out[NUMERIC_FEATURES + CATEGORICAL_FEATURES]


def build_preprocessor(kind="tree"):
    """kind='linear' -> scaling + one-hot (LR / SVM); kind='tree' -> ordinal codes (RF / XGB / LGBM)."""
    if kind == "linear":
        num = Pipeline([("imp", SimpleImputer(strategy="median")), ("sc", StandardScaler())])
        cat = OneHotEncoder(handle_unknown="ignore", sparse_output=False, dtype=np.float32)
    elif kind == "tree":
        num = SimpleImputer(strategy="median")
        cat = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1, dtype=np.float32)
    else:
        raise ValueError("kind must be 'linear' or 'tree'")
    return ColumnTransformer(
        [("num", num, NUMERIC_FEATURES), ("cat", cat, CATEGORICAL_FEATURES)],
        verbose_feature_names_out=False)


def make_pipeline(kind, clf):
    return Pipeline([("features", JobShieldFeatures()),
                     ("prep", build_preprocessor(kind)),
                     ("clf", clf)])
