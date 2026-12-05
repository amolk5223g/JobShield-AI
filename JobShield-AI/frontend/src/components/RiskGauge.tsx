import React from "react";
import { Activity, AlertTriangle, CheckCircle2, Cpu, Gauge, ShieldAlert, Target } from "lucide-react";
import type { AnalysisResponse } from "../types/jobshield";

interface RiskGaugeProps {
  analysis: AnalysisResponse | null;
}

export const RiskGauge: React.FC<RiskGaugeProps> = ({ analysis }) => {
  if (!analysis) {
    return (
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">
              <Activity size={18} color="#ff4d00" />
              Live Risk Telemetry
            </h2>
            <p className="card-subtitle">
              Awaiting scan. XGBoost calibrated verdict and sector timings will appear here.
            </p>
          </div>
        </div>

        <div className="telemetry-tiles">
          <div className="tele-tile">
            <div className="tele-icon gold">
              <Cpu size={16} />
            </div>
            <div>
              <div className="tele-k">XGB v1.0</div>
              <div className="tele-sub">Model</div>
            </div>
          </div>
          <div className="tele-tile">
            <div className="tele-icon orange">
              <Target size={16} />
            </div>
            <div>
              <div className="tele-k">69.9%</div>
              <div className="tele-sub">Cutoff</div>
            </div>
          </div>
          <div className="tele-tile">
            <div className="tele-icon cyan">
              <Gauge size={16} />
            </div>
            <div>
              <div className="tele-k">28 Fields</div>
              <div className="tele-sub">Vector</div>
            </div>
          </div>
        </div>

        <div className="hero-neutral-card" style={{ textAlign: "center", padding: "36px 16px" }}>
          <div className="display" style={{ fontSize: 22, fontWeight: 800, textTransform: "uppercase" }}>
            Ready For Telemetry Scan
          </div>
          <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 4 }}>
            Tap <strong>LEGIT CORP</strong>, <strong>BAIT BASELINE</strong>, or <strong>SCAM ALERT &gt;&gt;</strong> to
            run an instant benchmark.
          </div>
        </div>
      </section>
    );
  }

  const { ml_result: ml, agent_trace: trace, job_analysis: jobAnalysis } = analysis;
  const isUnverified =
    ml.prediction === "Unverified" ||
    ml.fraud_probability === null ||
    jobAnalysis?.status === "NOT_PERFORMED";

  const probPct = ml.fraud_probability !== null ? Math.round(ml.fraud_probability * 1000) / 10 : null;
  const thresholdPct = Math.round(ml.threshold * 1000) / 10;
  const filledTicks =
    ml.fraud_probability !== null
      ? Math.max(1, Math.min(20, Math.round(ml.fraud_probability * 20)))
      : 0;

  const badgeClass = isUnverified
    ? "badge-neutral"
    : ml.risk_category === "High Risk"
    ? "badge-high"
    : ml.risk_category === "Medium Risk"
    ? "badge-med"
    : "badge-low";

  const heroBoxClass = isUnverified
    ? "hero-neutral-card"
    : ml.risk_category === "High Risk"
    ? "hero-orange-card"
    : "hero-gold-card";

  return (
    <section className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title">
            {isUnverified ? (
              <AlertTriangle size={18} color="#d97706" />
            ) : ml.prediction === "Fraudulent" ? (
              <ShieldAlert size={18} color="#ff4d00" />
            ) : (
              <CheckCircle2 size={18} color="#10b981" />
            )}
            {analysis.title}
          </h2>
          <p className="card-subtitle">
            {analysis.company_name ? `${analysis.company_name} · ` : ""}
            Source: <span className="mono">{analysis.source_type}</span> · Extractor:{" "}
            <span className="mono">{analysis.extraction_provider}</span>
          </p>
        </div>
        <span className={`badge ${badgeClass}`}>
          {isUnverified ? "Unverified" : ml.risk_category}
        </span>
      </div>

      {/* 3 Telemetry Status Tiles matching SOFT / FUEL / TEMP */}
      <div className="telemetry-tiles">
        <div className="tele-tile">
          <div className="tele-icon gold">
            <Cpu size={16} />
          </div>
          <div>
            <div className="tele-k">XGB v{ml.model_version}</div>
            <div className="tele-sub">Engine</div>
          </div>
        </div>
        <div className="tele-tile">
          <div className="tele-icon orange">
            <Target size={16} />
          </div>
          <div>
            <div className="tele-k">{Math.round(ml.input_completeness * 100)}%</div>
            <div className="tele-sub">Fields</div>
          </div>
        </div>
        <div className="tele-tile">
          <div className="tele-icon cyan">
            <Gauge size={16} />
          </div>
          <div>
            <div className="tele-k">{thresholdPct.toFixed(1)}%</div>
            <div className="tele-sub">Threshold</div>
          </div>
        </div>
      </div>

      {/* Hero Split Readout matching 278 KM/H Gold Card + 7 GEAR Card */}
      <div className="hero-split">
        <div className={heroBoxClass}>
          <div
            className="display"
            style={{ fontSize: 12, fontWeight: 800, textTransform: "uppercase", opacity: 0.85 }}
          >
            {isUnverified ? "AI Risk Score" : "Fraud Probability"}
          </div>
          <div className="hero-big-num" style={{ marginTop: 4 }}>
            {probPct !== null ? (
              <>
                {probPct.toFixed(1)}
                <span style={{ fontSize: 22, marginLeft: 3 }}>%</span>
              </>
            ) : (
              <span style={{ fontSize: 30 }}>N/A</span>
            )}
          </div>
          <div className="tick-bar" aria-label="Probability meter">
            {Array.from({ length: 20 }).map((_, idx) => (
              <span
                key={idx}
                className={`tick-seg ${
                  idx < filledTicks
                    ? ml.risk_category === "High Risk"
                      ? "on-white"
                      : "on-black"
                    : ""
                }`}
              />
            ))}
          </div>
        </div>

        <div className="hero-neutral-card" style={{ display: "flex", flexDirection: "column", justifyContent: "center", alignItems: "center", textAlign: "center" }}>
          <div className="display" style={{ fontSize: 12, fontWeight: 800, textTransform: "uppercase", color: "var(--text-muted)" }}>
            Job Legitimacy
          </div>
          <div
            className="display"
            style={{
              fontSize: isUnverified ? 24 : 30,
              fontWeight: 800,
              textTransform: "uppercase",
              color: isUnverified
                ? "#d97706"
                : ml.prediction === "Fraudulent"
                ? "var(--racing-orange)"
                : "#065f46",
              marginTop: 2,
            }}
          >
            {isUnverified ? "UNVERIFIED" : ml.prediction}
          </div>
          <div className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)", marginTop: 2 }}>
            {isUnverified || ml.legitimate_probability === null
              ? "Analysis Not Performed"
              : `Legit: ${(ml.legitimate_probability * 100).toFixed(1)}%`}
          </div>
        </div>
      </div>

      {ml.warnings.length > 0 && (
        <div className="signal-item" style={{ marginBottom: 10 }}>
          <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{ml.warnings.join(" ")}</span>
        </div>
      )}

      {/* Agent Sector Timings matching S1 / S2 / S3 */}
      <div className="trace-list">
        <div className="label" style={{ marginBottom: 2 }}>
          Agent Pipeline Sectors
        </div>
        {trace.map((step, idx) => (
          <div key={`${step.agent}-${idx}`} className="trace-item">
            <div>
              <span className="mono" style={{ fontWeight: 700, color: "var(--racing-orange)" }}>
                S{idx + 1} · {step.agent}
              </span>
              <span style={{ color: "var(--text-secondary)", marginLeft: 8 }}>{step.summary}</span>
            </div>
            <span className="mono" style={{ color: "var(--text-primary)", fontWeight: 700, flexShrink: 0 }}>
              {step.duration_ms}ms
            </span>
          </div>
        ))}
      </div>

      <div className="disclaimer-box">{ml.disclaimer}</div>
    </section>
  );
};
