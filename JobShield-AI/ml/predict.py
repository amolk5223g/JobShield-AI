"""Prediction interface for JobShield AI (independent of any LLM).

    from ml.predict import predict_job
    result = predict_job({"work_mode": "Remote", "payment_required": 1, ...})

Single dict -> dict. List of dicts / DataFrame -> list of dicts.
"""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from ml.explainability import explain
from ml.feature_engineering import ALL_RAW, to_frame

DEFAULT_DIR = Path(__file__).resolve().parents[1] / "trained_models"
DISCLAIMER = ("Statistical risk estimate from a trained model; model indicators are not verified "
              "evidence. Verify the employer independently before sharing money or personal data.")


class JobShieldPredictor:
    def __init__(self, model_dir=DEFAULT_DIR):
        model_dir = Path(model_dir)
        try:
            self.pipe = joblib.load(model_dir / "jobshield_best_model.joblib")
            self.meta = json.loads((model_dir / "model_metadata.json").read_text())
        except FileNotFoundError as e:
            raise FileNotFoundError(f"Model files not found in {model_dir}. Train and save the model first.") from e
        self.threshold = float(self.meta["classification_threshold"])
        self.version = str(self.meta["model_version"])
        self.label_map = {int(k): v for k, v in self.meta["label_mapping"].items()}

    def risk_category(self, p):
        if p >= self.threshold: return "High Risk"
        if p >= self.threshold / 2: return "Medium Risk"
        return "Low Risk"

    def predict_batch(self, postings, explain_top_k=5, with_explanations=True):
        try:
            df = to_frame(postings)
        except TypeError as e:
            raise ValueError(str(e)) from e
        if len(df) == 0:
            raise ValueError("No postings supplied.")
        known = [c for c in df.columns if c in ALL_RAW]
        if not known:
            raise ValueError("None of the supplied fields are recognised. Expected fields include: "
                             + ", ".join(ALL_RAW[:8]) + ", ...")
        ignored = [c for c in df.columns if c not in ALL_RAW]
        p = self.pipe.predict_proba(df)[:, 1]
        exps = explain(self.pipe, df, explain_top_k) if with_explanations else [{}] * len(df)
        out = []
        for i, pf in enumerate(p):
            pf = float(np.clip(pf, 0.0, 1.0))
            filled = float(df.iloc[i][known].notna().mean()) if known else 0.0
            warn = []
            if len(known) / len(ALL_RAW) < 0.5 or filled < 0.5:
                warn.append("Many fields are missing; the estimate is less reliable.")
            if ignored: warn.append(f"Ignored unrecognised fields: {ignored}")
            out.append({
                "prediction": self.label_map[int(pf >= self.threshold)],
                "fraud_probability": round(pf, 4),
                "legitimate_probability": round(1 - pf, 4),
                "risk_category": self.risk_category(pf),
                "threshold": self.threshold,
                "model_version": self.version,
                "input_completeness": round(len(known) / len(ALL_RAW), 2),
                "warnings": warn,
                "model_indicators": exps[i].get("model_indicators", []),
                "input_signals": exps[i].get("input_signals", []),
                "explanation_method": exps[i].get("explanation_method"),
                "disclaimer": DISCLAIMER,
            })
        return out

    def predict(self, posting, **kw):
        if isinstance(posting, dict):
            return self.predict_batch([posting], **kw)[0]
        return self.predict_batch(posting, **kw)


_SINGLETON = None


def predict_job(posting, model_dir=DEFAULT_DIR, **kw):
    """Convenience entry point for FastAPI / LangGraph. Loads the model once."""
    global _SINGLETON
    if _SINGLETON is None:
        _SINGLETON = JobShieldPredictor(model_dir)
    return _SINGLETON.predict(posting, **kw)


if __name__ == "__main__":
    import sys
    print(json.dumps(predict_job(json.load(open(sys.argv[1]))), indent=2))
