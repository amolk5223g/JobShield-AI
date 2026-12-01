import React, { useState } from "react";
import { Flag, GitCompare, ShieldAlert, Sparkles, Wrench } from "lucide-react";
import type { AnalysisResponse, FollowUpResponse } from "../types/jobshield";

interface BaitAndSwitchTrackerProps {
  analysis: AnalysisResponse | null;
  followUpResult: FollowUpResponse | null;
  loading: boolean;
  onSubmitFollowUp: (payload: {
    listing_id: string;
    follow_up_text: string;
    channel: string;
  }) => Promise<void>;
  onReportScam: (listingId: string, note: string) => Promise<void>;
}

const DEMO_FOLLOWUP =
  "Hi! Congratulations, you are shortlisted for the Data Analytics Remote Internship at NexaGrow Solutions. " +
  "Before we release your official offer letter and guaranteed completion certificate, please pay a refundable " +
  "registration and training kit fee of INR 1,999 within 2 hours via UPI (nexagrow.hr@okaxis) and confirm on WhatsApp.";

export const BaitAndSwitchTracker: React.FC<BaitAndSwitchTrackerProps> = ({
  analysis,
  followUpResult,
  loading,
  onSubmitFollowUp,
  onReportScam,
}) => {
  const [channel, setChannel] = useState("whatsapp");
  const [message, setMessage] = useState("");
  const [reportFeedback, setReportFeedback] = useState<string | null>(null);

  if (!analysis || !analysis.listing_id) {
    return null;
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!analysis.listing_id || !message.trim()) return;
    await onSubmitFollowUp({
      listing_id: analysis.listing_id,
      follow_up_text: message.trim(),
      channel,
    });
  };

  const handleReport = async () => {
    if (!analysis.listing_id) return;
    const note = followUpResult
      ? followUpResult.drift_report.summary
      : `User flagged ${analysis.title} (${analysis.ml_result.risk_category}).`;
    try {
      await onReportScam(analysis.listing_id, note);
      setReportFeedback("Report saved to listing audit log.");
    } catch (err) {
      setReportFeedback(err instanceof Error ? `Failed to save report: ${err.message}` : "Failed to save report.");
    }
    setTimeout(() => setReportFeedback(null), 4000);
  };

  const report = followUpResult?.drift_report;

  return (
    <section className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title">
            <GitCompare size={18} color="#ff4d00" />
            Free-to-Paid Drift Strategy
          </h2>
          <p className="card-subtitle">
            Compare follow-up recruiter messages against baseline{" "}
            <span className="mono">#{analysis.listing_id.slice(0, 8)}</span>.
          </p>
        </div>
        <button type="button" className="btn btn-orange btn-sm" onClick={handleReport}>
          <Flag size={13} /> Flag
        </button>
      </div>

      {reportFeedback && (
        <div style={{ fontSize: 12, fontWeight: 600, color: "#065f46", marginBottom: 10 }}>
          {reportFeedback}
        </div>
      )}

      <form onSubmit={handleSubmit}>
        <div className="field-grid">
          <div>
            <label className="label">Follow-up Channel</label>
            <select
              className="select"
              value={channel}
              onChange={(e) => setChannel(e.target.value)}
            >
              <option value="whatsapp">WhatsApp</option>
              <option value="email">Email</option>
              <option value="telegram">Telegram</option>
              <option value="phone">Phone / SMS</option>
              <option value="other">Other</option>
            </select>
          </div>
          <div style={{ display: "flex", alignItems: "flex-end" }}>
            <button
              type="button"
              className="btn"
              style={{ width: "100%" }}
              onClick={() => {
                setChannel("whatsapp");
                setMessage(DEMO_FOLLOWUP);
              }}
            >
              <Sparkles size={13} /> Demo Bait Message
            </button>
          </div>
        </div>

        <label className="label">Recruiter Follow-up Message</label>
        <textarea
          className="textarea"
          style={{ minHeight: 94 }}
          placeholder="Paste a message where the recruiter asks for a registration fee, training deposit, or UPI payment..."
          value={message}
          onChange={(e) => setMessage(e.target.value)}
        />

        <button
          type="submit"
          className="btn btn-black"
          style={{ marginTop: 10, width: "100%" }}
          disabled={loading || !message.trim()}
        >
          <Wrench size={14} />
          {loading ? "Running Drift Check..." : "Run Drift Check >>"}
        </button>
      </form>

      {report && (
        <>
          {/* Decision Cards matching STAY OUT (grey) vs PIT NOW (orange) */}
          <div className="decision-stack">
            <div className="decision-card neutral">
              <div>
                <div className="display" style={{ fontSize: 16, fontWeight: 800, textTransform: "uppercase" }}>
                  Baseline Posting
                </div>
                <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                  {report.baseline_risk_category}
                </div>
              </div>
              <div className="display" style={{ fontSize: 26, fontWeight: 800 }}>
                {(report.baseline_fraud_prob * 100).toFixed(1)}%
              </div>
            </div>

            <div className={`decision-card ${report.bait_and_switch_detected ? "alert-orange" : "neutral"}`}>
              <div>
                <div className="display" style={{ fontSize: 17, fontWeight: 800, textTransform: "uppercase", display: "flex", alignItems: "center", gap: 6 }}>
                  {report.bait_and_switch_detected && <ShieldAlert size={16} />}
                  {report.bait_and_switch_detected ? "BAIT-AND-SWITCH DETECTED" : "FOLLOW-UP VERDICT"}
                </div>
                <div className="mono" style={{ fontSize: 12, opacity: 0.9 }}>
                  {report.prob_delta >= 0 ? "+" : ""}
                  {(report.prob_delta * 100).toFixed(1)}% DRIFT · SEVERITY: {report.drift_severity.toUpperCase()}
                </div>
              </div>
              <div className="display" style={{ fontSize: 30, fontWeight: 800 }}>
                {(report.new_fraud_prob * 100).toFixed(1)}%
              </div>
            </div>
          </div>

          {/* Drift Window Timeline matching PIN WINDOW */}
          <div className="window-box">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="label" style={{ margin: 0 }}>
                Escalation Window
              </span>
              <span className="badge badge-high">{report.drift_severity}</span>
            </div>
            <div className="window-track">
              <div className="window-line" />
              <span className="window-node" />
              <span className="window-node" />
              <span className={`window-node ${report.bait_and_switch_detected ? "hot" : ""}`} />
              <span className="window-node" />
            </div>
            <div className="window-labels">
              <span>Baseline</span>
              <span>Channel</span>
              <span style={{ color: report.bait_and_switch_detected ? "var(--racing-orange)" : "inherit" }}>
                Fee Trigger
              </span>
              <span>Verdict</span>
            </div>
            <p style={{ margin: "10px 0 0", fontSize: 12.5 }}>{report.summary}</p>
          </div>

          {report.changed_fields.length > 0 && (
            <table className="diff-table">
              <thead>
                <tr>
                  <th>Feature</th>
                  <th>Baseline</th>
                  <th>Follow-up</th>
                  <th>Impact</th>
                </tr>
              </thead>
              <tbody>
                {report.changed_fields.map((cf) => (
                  <tr key={cf.field}>
                    <td>{cf.label}</td>
                    <td className="mono">{String(cf.baseline_value ?? "—")}</td>
                    <td className="mono">{String(cf.new_value ?? "—")}</td>
                    <td style={{ color: cf.severity === "critical" ? "var(--racing-orange)" : "var(--text-secondary)", fontWeight: cf.severity === "critical" ? 700 : 400 }}>
                      {cf.note}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {report.drift_reasons.length > 0 && (
            <div style={{ marginTop: 10 }}>
              <div className="label">Escalation Signals</div>
              <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5 }}>
                {report.drift_reasons.map((r, idx) => (
                  <li key={idx}>{r}</li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
    </section>
  );
};
