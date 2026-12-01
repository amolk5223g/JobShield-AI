"""Per-prediction explanations that do not need an LLM.

model_indicators : what the fitted model used (log-odds contributions, model-derived).
input_signals    : plain rules on the submitted fields. NOT independently verified evidence.
"""
import numpy as np
import pandas as pd

LABELS = {
    "payment_required": "Applicant is asked to pay", "registration_fee": "Registration fee amount",
    "has_registration_fee": "Registration fee present", "log_registration_fee": "Registration fee (log)",
    "fake_certificate_offer": "Certificate offered", "suspicious_email_domain": "Suspicious recruiter email domain",
    "recruiter_email_type": "Recruiter email type", "website_available": "Company website available",
    "linkedin_presence": "Company LinkedIn presence", "social_media_presence": "Social media presence",
    "verification_status": "Company verified", "trust_signal_score": "Trust signal score",
    "phishing_language_score": "Phishing-style language score", "vague_description_score": "Vague description score",
    "urgency_score": "Urgency language score", "keyword_spam_score": "Keyword spam score",
    "emotional_manipulation_score": "Emotional manipulation score", "grammatical_errors": "Grammatical errors",
    "job_description_length": "Description length", "short_description": "Very short description",
    "domain_age_months": "Domain age (months)", "domain_age_years": "Domain age (years)", "new_domain": "Domain younger than 1 year",
    "company_age": "Company age", "stipend": "Stipend", "log_stipend": "Stipend (log)",
    "recruiter_experience_years": "Recruiter experience (years)", "recruiter_response_time_hours": "Recruiter response time (h)",
    "work_mode": "Work mode", "employment_type": "Employment type", "industry": "Industry",
    "location": "Location", "company_size": "Company size", "internship_title": "Job title",
    "red_flag_count": "Number of red flags", "text_risk_mean": "Average text-risk score",
    "text_risk_max": "Highest text-risk score", "missing_company_age": "Company age missing",
    "missing_stipend": "Stipend missing", "missing_trust_signal": "Trust score missing",
    "missing_company_info_count": "Missing company information count",
}
_CAT = ["internship_title", "employment_type", "work_mode", "industry", "location",
        "company_size", "recruiter_email_type"]


def _contribs(pipe, Xt):
    """Return (contrib [n, f], bias) in log-odds, or None if the model type has no cheap native method."""
    clf = pipe.named_steps["clf"]
    name = type(clf).__name__
    if name == "LGBMClassifier":
        c = clf.booster_.predict(Xt, pred_contrib=True)
        return c[:, :-1], c[:, -1]
    if name == "XGBClassifier":
        import xgboost as xgb
        c = clf.get_booster().predict(xgb.DMatrix(Xt), pred_contribs=True)
        return c[:, :-1], c[:, -1]
    if name == "LogisticRegression":
        return Xt * clf.coef_[0], np.full(len(Xt), clf.intercept_[0])
    return None


def _value_of(feat, row):
    if feat in row.index:
        return row[feat]
    for c in _CAT:                                   # one-hot name like recruiter_email_type_Free
        if feat.startswith(c + "_"):
            return feat[len(c) + 1:]
    return None


def _fmt(v):
    if v is None or (isinstance(v, float) and np.isnan(v)):
        return "missing"
    if isinstance(v, (float, np.floating)):
        return f"{v:.1f}" if abs(v) < 1000 else f"{v:,.0f}"
    return str(v)


def input_signals(row):
    """Heuristic flags from the submitted fields (row = one engineered feature row)."""
    s = []
    g = lambda k: row.get(k, np.nan)
    if g("payment_required") == 1: s.append("Posting requires the applicant to pay money.")
    if g("has_registration_fee") == 1: s.append(f"A registration fee is requested ({_fmt(g('registration_fee'))}).")
    if g("fake_certificate_offer") == 1: s.append("Offers a certificate as an incentive.")
    if g("suspicious_email_domain") == 1: s.append("Recruiter email domain looks suspicious.")
    if row.get("recruiter_email_type") == "Free": s.append("Recruiter uses a free email provider.")
    if g("website_available") == 0: s.append("No company website.")
    if g("linkedin_presence") == 0: s.append("No company LinkedIn presence.")
    if g("verification_status") == 0: s.append("Company is not verified.")
    if g("new_domain") == 1: s.append("Company domain is less than a year old.")
    if g("short_description") == 1: s.append("Very short job description.")
    for k, msg in [("phishing_language_score", "phishing-style language"), ("urgency_score", "urgency language"),
                   ("vague_description_score", "vague wording"), ("keyword_spam_score", "keyword stuffing"),
                   ("emotional_manipulation_score", "emotionally manipulative wording")]:
        if g(k) >= 70: s.append(f"High score for {msg} ({_fmt(g(k))}/100).")
    if g("trust_signal_score") <= 30: s.append(f"Low trust signal score ({_fmt(g('trust_signal_score'))}/100).")
    if g("missing_company_info_count") >= 2: s.append("Several pieces of company information are missing.")
    return s


def explain(pipe, X_raw, top_k=5):
    """Explanations for every row of X_raw -> list of dicts."""
    fe = pipe.named_steps["features"].transform(X_raw)
    Xt = pipe.named_steps["prep"].transform(fe)
    names = list(pipe.named_steps["prep"].get_feature_names_out())
    cb = _contribs(pipe, Xt)
    res = []
    for i in range(len(fe)):
        row = fe.iloc[i]
        item = {"input_signals": input_signals(row), "model_indicators": [], "explanation_method": None}
        if cb is not None:
            c = cb[0][i]
            order = np.argsort(-np.abs(c))
            for j in order[: top_k * 2]:
                if abs(c[j]) < 1e-6:
                    continue
                v = _value_of(names[j], row)
                item["model_indicators"].append({
                    "feature": names[j], "label": LABELS.get(names[j], names[j].replace("_", " ")),
                    "value": _fmt(v), "log_odds_contribution": round(float(c[j]), 4),
                    "direction": "raises fraud risk" if c[j] > 0 else "lowers fraud risk"})
            item["model_indicators"] = item["model_indicators"][:top_k]
            item["explanation_method"] = "native tree/linear contributions (model-derived)"
        else:
            item["explanation_method"] = "rule-based input signals only (model type has no native contributions)"
        res.append(item)
    return res
