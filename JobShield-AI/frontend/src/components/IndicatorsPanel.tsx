import React, { useState } from "react";
import { AlertCircle, BarChart3, ChevronDown, ChevronUp } from "lucide-react";
import type { AnalysisResponse } from "../types/jobshield";

interface IndicatorsPanelProps {
  analysis: AnalysisResponse | null;
}

export const IndicatorsPanel: React.FC<IndicatorsPanelProps> = ({ analysis }) => {
  const [showRawFeatures, setShowRawFeatures] = useState(false);

  if (!analysis) {
    return null;
  }

  const { ml_result: ml, extracted_features: features, job_analysis: jobAnalysis } = analysis;
  if (ml.prediction === "Unverified" || jobAnalysis?.status === "NOT_PERFORMED") {
    return (
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">
              <BarChart3 size={18} color="#d97706" />
              AI Scam Analysis Not Performed
            </h2>
            <p className="card-subtitle">
              ML scoring and feature extraction were stopped because URL verification did not pass.
            </p>
          </div>
        </div>
        <div className="signal-item">
          <AlertCircle size={15} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{ml.disclaimer}</span>
        </div>
      </section>
    );
  }
  const maxContrib = Math.max(
    1,
    ...ml.model_indicators.map((m) => Math.abs(m.log_odds_contribution))
  );

  // Build telemetry SVG polyline points for the orange telemetry chart card
  const chartPoints = ml.model_indicators.slice(0, 5);
  const svgW = 320;
  const svgH = 96;
  const polyCoords = chartPoints
    .map((ind, idx) => {
      const x = chartPoints.length <= 1 ? 160 : 20 + (idx * (svgW - 40)) / (chartPoints.length - 1);
      const norm = (ind.log_odds_contribution / maxContrib + 1) / 2; // 0..1
      const y = svgH - 14 - norm * (svgH - 28);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");

  return (
    <section className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title">
            <BarChart3 size={18} color="#ff4d00" />
            Signal Telemetry &amp; Explanations
          </h2>
          <p className="card-subtitle">
            {ml.explanation_method ?? "Native XGBoost log-odds contributions + rule-based flags"}
          </p>
        </div>
      </div>

      {/* Orange Telemetry Chart Block matching screenshot #3 */}
      {chartPoints.length > 0 && (
        <div className="orange-chart-box">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
            <span className="display" style={{ fontSize: 13, fontWeight: 800, textTransform: "uppercase" }}>
              XGBoost Log-Odds Curve
            </span>
            <span className="mono" style={{ fontSize: 11, opacity: 0.9 }}>
              TOP {chartPoints.length} DRIVERS
            </span>
          </div>
          <svg viewBox={`0 0 ${svgW} ${svgH}`} width="100%" height="96" aria-label="Log-odds telemetry chart">
            <line x1="16" y1={svgH / 2} x2={svgW - 16} y2={svgH / 2} stroke="rgba(255,255,255,0.35)" strokeDasharray="4 4" />
            {chartPoints.length > 1 && (
              <polyline
                fill="none"
                stroke="#0b0c0e"
                strokeWidth="3"
                strokeLinejoin="round"
                strokeLinecap="round"
                points={polyCoords}
              />
            )}
            {chartPoints.map((ind, idx) => {
              const x = chartPoints.length <= 1 ? 160 : 20 + (idx * (svgW - 40)) / (chartPoints.length - 1);
              const norm = (ind.log_odds_contribution / maxContrib + 1) / 2;
              const y = svgH - 14 - norm * (svgH - 28);
              return (
                <g key={ind.feature}>
                  <circle cx={x} cy={y} r="4.5" fill="#ffffff" stroke="#0b0c0e" strokeWidth="2" />
                  <text
                    x={x}
                    y={svgH - 2}
                    textAnchor="middle"
                    fill="#ffffff"
                    fontSize="9.5"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    F{idx + 1}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      )}

      <div className="indicator-list">
        {ml.model_indicators.length === 0 ? (
          <div style={{ fontSize: 13, color: "var(--text-muted)" }}>
            No major log-odds contributions returned.
          </div>
        ) : (
          ml.model_indicators.map((ind, idx) => {
            const raises = ind.log_odds_contribution > 0;
            const activeTicks = Math.max(
              1,
              Math.min(12, Math.round((Math.abs(ind.log_odds_contribution) / maxContrib) * 12))
            );
            return (
              <div key={ind.feature} className="indicator-row">
                <div className="indicator-top">
                  <div>
                    <span className="mono" style={{ color: "var(--text-muted)", marginRight: 6 }}>
                      F{idx + 1}
                    </span>
                    <strong>{ind.label}</strong>
                    <span className="mono" style={{ marginLeft: 8, color: "var(--text-secondary)" }}>
                      = {ind.value}
                    </span>
                  </div>
                  <span
                    className="mono"
                    style={{
                      fontWeight: 700,
                      color: raises ? "var(--racing-orange)" : "#065f46",
                    }}
                  >
                    {raises ? "+" : ""}
                    {ind.log_odds_contribution.toFixed(3)}
                  </span>
                </div>
                <div className="tick-bar">
                  {Array.from({ length: 12 }).map((_, t) => (
                    <span
                      key={t}
                      className={`tick-seg ${
                        t < activeTicks ? (raises ? "on-orange" : "on-black") : ""
                      }`}
                    />
                  ))}
                </div>
              </div>
            );
          })
        )}
      </div>

      <div style={{ marginTop: 16 }}>
        <div className="label" style={{ marginBottom: 8 }}>
          Heuristic Input Signals ({ml.input_signals.length})
        </div>
        {ml.input_signals.length === 0 ? (
          <div style={{ fontSize: 12.5, fontWeight: 600, color: "#065f46" }}>
            No high-risk rule-based red flags detected in submitted fields.
          </div>
        ) : (
          <ul className="signal-list">
            {ml.input_signals.map((sig, i) => (
              <li key={i} className="signal-item">
                <AlertCircle size={14} style={{ flexShrink: 0, marginTop: 2 }} />
                <span>{sig}</span>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div style={{ marginTop: 14 }}>
        <button
          type="button"
          className="btn btn-sm"
          onClick={() => setShowRawFeatures((v) => !v)}
        >
          {showRawFeatures ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
          {showRawFeatures ? "Hide" : "Inspect"} 28-Field Vector ({Object.keys(features).length} populated)
        </button>

        {showRawFeatures && (
          <div className="feature-chips">
            {Object.entries(features).map(([k, v]) => (
              <span key={k} className="feature-chip mono">
                {k}: <strong style={{ color: "var(--text-primary)" }}>{String(v)}</strong>
              </span>
            ))}
          </div>
        )}
      </div>
    </section>
  );
};
