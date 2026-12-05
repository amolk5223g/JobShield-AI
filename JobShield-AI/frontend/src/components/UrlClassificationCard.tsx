import React from "react";
import {
  Briefcase,
  CheckCircle2,
  FileText,
  Globe,
  HelpCircle,
  Link2,
  ShieldBan,
} from "lucide-react";
import type { AnalysisResponse } from "../types/jobshield";

interface UrlClassificationCardProps {
  analysis: AnalysisResponse | null;
  onSubmitJobUrl: () => void;
  onSwitchToText: () => void;
}

export const UrlClassificationCard: React.FC<UrlClassificationCardProps> = ({
  analysis,
  onSubmitJobUrl,
  onSwitchToText,
}) => {
  const uc = analysis?.url_classification;
  if (!uc || uc.status === "NOT_PERFORMED") return null;

  if (uc.status === "JOB_RELATED") {
    return (
      <section
        className="card url-cls-card url-cls-ok"
        style={{ padding: "12px 16px" }}
        aria-label="Job URL Classification"
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 10,
            flexWrap: "wrap",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <CheckCircle2 size={16} color="#10b981" />
            <span className="display" style={{ fontWeight: 800, fontSize: 13.5, textTransform: "uppercase" }}>
              Job-Related URL Verified
            </span>
            <span className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
              · Category: {uc.category_label} ({Math.round(uc.confidence * 100)}%)
            </span>
          </div>
          <span className="badge badge-low">Job Related</span>
        </div>
      </section>
    );
  }

  const isNotJob = uc.status === "NOT_A_JOB_URL";

  return (
    <section
      className={`card url-cls-card ${isNotJob ? "url-cls-reject" : "url-cls-unconfirmed"}`}
      aria-label="Job URL Classification Result"
    >
      <div className="card-header" style={{ marginBottom: 10 }}>
        <div>
          <h2 className="card-title">
            {isNotJob ? (
              <ShieldBan size={19} color="#ff4d00" />
            ) : (
              <HelpCircle size={19} color="#d97706" />
            )}
            {isNotJob ? "Not a Job-Related URL" : "Job Relevance Unconfirmed"}
          </h2>
          <p className="card-subtitle">
            <Globe size={12} style={{ verticalAlign: "-2px", marginRight: 5 }} />
            <span className="mono">{analysis?.source_url || "Submitted URL"}</span>
          </p>
        </div>
        <span className={`badge ${isNotJob ? "badge-high" : "badge-med"}`}>
          {isNotJob ? "Not a Job URL" : "Unconfirmed"}
        </span>
      </div>

      <p className="url-ver-message">{uc.message}</p>

      <div className="url-cls-meta-grid">
        <div className="url-ver-cell">
          <span className="url-ver-k">Submitted URL</span>
          <span className="url-ver-v mono" style={{ wordBreak: "break-all" }}>
            {analysis?.source_url || "N/A"}
          </span>
        </div>
        <div className="url-ver-cell">
          <span className="url-ver-k">Detected Category</span>
          <span className="url-ver-v">{uc.category_label}</span>
        </div>
        <div className="url-ver-cell">
          <span className="url-ver-k">Status</span>
          <span className="url-ver-v">{isNotJob ? "Not a Job URL" : "Job Relevance Unconfirmed"}</span>
        </div>
      </div>

      <div className="url-cls-notice">
        <Briefcase size={14} style={{ flexShrink: 0, marginTop: 2 }} />
        <span>
          JobShield AI only evaluates job vacancies, internships, company careers portals, and recruitment forms.
          No scam or legitimacy score was generated for this link.
        </span>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 10, marginTop: 14 }}>
        <button type="button" className="btn btn-black" onClick={onSubmitJobUrl}>
          <Link2 size={14} /> Submit a Job URL
        </button>
        {!isNotJob && (
          <button type="button" className="btn" onClick={onSwitchToText}>
            <FileText size={14} /> Paste Job Description Instead
          </button>
        )}
      </div>
    </section>
  );
};
