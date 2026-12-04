import React, { useState } from "react";
import {
  AlertTriangle,
  Camera,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  CreditCard,
  EyeOff,
  FileSearch,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { FormWalkResult, FormWalkStep } from "../types/jobshield";

interface FormWalkTimelineProps {
  formWalk: FormWalkResult | null | undefined;
}

function stateLabel(step: FormWalkStep): string {
  if (!step.inspected || step.status_state === "gray") return "Not Inspected";
  if (step.status_state === "red") {
    return step.risk_severity === "critical" ? "Critical Risk" : "High Risk";
  }
  if (step.status_state === "yellow") {
    return step.risk_severity === "high" ? "Privacy Risk (High)" : "Privacy Concern";
  }
  return "Clean Step";
}

function severityBadgeClass(step: FormWalkStep): string {
  if (!step.inspected || step.status_state === "gray") return "badge-neutral";
  if (step.status_state === "red") return "badge-high";
  if (step.status_state === "yellow") return "badge-med";
  return "badge-low";
}

function formatRiskTitle(riskType: string | null | undefined): string {
  if (!riskType) return "Suspicious Requirement";
  return riskType
    .toLowerCase()
    .replace(/_/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export const FormWalkTimeline: React.FC<FormWalkTimelineProps> = ({ formWalk }) => {
  const [evidenceExpanded, setEvidenceExpanded] = useState(true);

  if (!formWalk) {
    return null;
  }

  const screenshotSrc = formWalk.screenshot_base64
    ? formWalk.screenshot_base64.startsWith("data:image/")
      ? formWalk.screenshot_base64
      : `data:${formWalk.screenshot_mime_type || "image/jpeg"};base64,${formWalk.screenshot_base64}`
    : null;

  const statusText =
    formWalk.status === "ats_read_only"
      ? "ATS Read-Only"
      : formWalk.status === "blocked"
      ? "Blocked"
      : formWalk.status === "unsupported"
      ? "Unsupported"
      : formWalk.status === "incomplete"
      ? "Incomplete"
      : formWalk.status === "disabled"
      ? "Disabled"
      : formWalk.status === "error"
      ? "Error"
      : "Completed";

  const paymentSummary =
    formWalk.status === "disabled" || formWalk.status === "ats_read_only"
      ? "Not Walked"
      : formWalk.status === "blocked" || formWalk.status === "unsupported"
      ? "Not Inspected"
      : formWalk.hidden_fee_found || formWalk.payment_required
      ? formWalk.registration_fee
        ? `Fee: ${formWalk.registration_fee}`
        : "Payment Trap"
      : "None Found";

  const piiSummary =
    formWalk.status === "disabled" || formWalk.status === "ats_read_only"
      ? "Not Walked"
      : formWalk.status === "blocked" || formWalk.status === "unsupported"
      ? "Not Inspected"
      : formWalk.sensitive_data_requested
      ? `${formWalk.sensitive_data_findings.length || 1} Flag(s)`
      : "None Found";

  return (
    <section className="card" style={{ marginTop: 16 }}>
      <div className="card-header">
        <div>
          <h2 className="card-title">
            <FileSearch size={18} color="#ff4d00" />
            Application Form Investigation
          </h2>
          <p className="card-subtitle">
            Multi-step application journey inspection (up to 4 form steps, sandbox persona only, never submitted).
          </p>
        </div>
        <span
          className={`badge ${
            formWalk.hidden_fee_found || formWalk.payment_required
              ? "badge-high"
              : formWalk.sensitive_data_requested
              ? "badge-med"
              : formWalk.ats_protected
              ? "badge-low"
              : formWalk.status === "blocked" || formWalk.status === "incomplete" || formWalk.status === "unsupported"
              ? "badge-neutral"
              : "badge-low"
          }`}
        >
          {statusText}
        </span>
      </div>

      {/* ATS Read-Only Mode Notice */}
      {formWalk.ats_protected && (
        <div className="fw-banner fw-banner-ats">
          <Lock size={16} style={{ flexShrink: 0, marginTop: 2 }} />
          <div>
            <strong>ATS Read-Only Protection Active ({formWalk.ats_domain})</strong>
            <div style={{ fontSize: 12.5, marginTop: 2 }}>
              {formWalk.status_reason ||
                "Established Applicant Tracking System detected. Read-only inspection was used; no form fields were filled and no buttons were clicked."}
            </div>
          </div>
        </div>
      )}

      {/* Blocked / Incomplete / Unsupported Status Warning */}
      {(formWalk.status === "blocked" ||
        formWalk.status === "unsupported" ||
        formWalk.status === "incomplete" ||
        formWalk.status === "error") && (
        <div className="fw-banner fw-banner-warn">
          <EyeOff size={16} style={{ flexShrink: 0, marginTop: 2 }} />
          <div>
            <strong>
              Inspection {statusText} — Do Not Assume Safe
            </strong>
            <div style={{ fontSize: 12.5, marginTop: 2 }}>
              {formWalk.status_reason ||
                "The application flow could not be fully inspected due to access restrictions or unsupported controls."}
            </div>
          </div>
        </div>
      )}

      {/* Disabled Notice */}
      {formWalk.status === "disabled" && (
        <div className="fw-banner fw-banner-neutral">
          <ShieldCheck size={16} style={{ flexShrink: 0, marginTop: 2 }} />
          <div>
            <strong>Deep Form-Walk Check Disabled</strong>
            <div style={{ fontSize: 12.5, marginTop: 2 }}>
              Standard single-page URL extraction was used. Enable Deep Form-Walk Check in the URL tab to inspect multi-step forms.
            </div>
          </div>
        </div>
      )}

      {/* Summary Telemetry Tiles */}
      <div className="fw-kpi-grid">
        <div className="tele-tile">
          <div className="tele-icon cyan">
            <FileSearch size={16} />
          </div>
          <div>
            <div className="tele-k">{formWalk.steps_visited} / 4</div>
            <div className="tele-sub">Pages Inspected</div>
          </div>
        </div>
        <div className="tele-tile">
          <div className={`tele-icon ${formWalk.hidden_fee_found ? "orange" : "gold"}`}>
            <CreditCard size={16} />
          </div>
          <div>
            <div className="tele-k">{paymentSummary}</div>
            <div className="tele-sub">Payment Trap</div>
          </div>
        </div>
        <div className="tele-tile">
          <div className={`tele-icon ${formWalk.sensitive_data_requested ? "orange" : "gold"}`}>
            <ShieldAlert size={16} />
          </div>
          <div>
            <div className="tele-k">{piiSummary}</div>
            <div className="tele-sub">Sensitive Info</div>
          </div>
        </div>
      </div>

      {/* Step-by-Step Timeline */}
      {formWalk.form_walk_trace.length > 0 && (
        <div className="fw-timeline">
          {formWalk.form_walk_trace.map((step) => {
            const stepSensitiveDetails = formWalk.sensitive_data_findings.filter(
              (f) => f.step_number === step.step_number
            );
            const showScreenshotHere =
              Boolean(screenshotSrc) &&
              (formWalk.screenshot_step === step.step_number ||
                (formWalk.screenshot_step == null && step.trap_detected));

            return (
              <div
                key={step.step_number}
                className={`fw-step-card fw-state-${step.status_state}`}
              >
                <div className="fw-step-rail">
                  <span className={`fw-step-dot fw-dot-${step.status_state}`}>
                    {step.step_number}
                  </span>
                </div>

                <div className="fw-step-body">
                  <div className="fw-step-header">
                    <div>
                      <div className="fw-step-title">
                        Page {step.step_number} – {step.page_summary}
                      </div>
                      <div className="fw-step-meta">
                        Trap Status:{" "}
                        <strong>
                          {step.trap_detected
                            ? "Trap Detected"
                            : step.inspected
                            ? "No Trap Triggered"
                            : "Not Inspected"}
                        </strong>
                        {step.action_taken ? ` · ${step.action_taken}` : ""}
                      </div>
                    </div>
                    <span className={`badge ${severityBadgeClass(step)}`}>
                      {stateLabel(step)}
                    </span>
                  </div>

                  {/* Highlighted Trap / Suspicious Details Box */}
                  {(step.trap_detected || step.risk_details) && (
                    <div
                      className={`fw-evidence-box ${
                        step.status_state === "red"
                          ? "fw-evidence-red"
                          : step.status_state === "yellow"
                          ? "fw-evidence-yellow"
                          : "fw-evidence-gray"
                      }`}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 700, marginBottom: 4 }}>
                        {step.status_state === "red" ? (
                          <ShieldAlert size={15} />
                        ) : (
                          <AlertTriangle size={15} />
                        )}
                        <span>
                          Detected: {formatRiskTitle(step.risk_type)}
                        </span>
                      </div>
                      <ul className="fw-evidence-list">
                        {step.amount_text && (
                          <li>
                            <strong>Amount:</strong> <span className="mono">{step.amount_text}</span>
                          </li>
                        )}
                        {step.risk_details && (
                          <li>
                            <strong>Details:</strong> {step.risk_details}
                          </li>
                        )}
                        {step.evidence_text && (
                          <li>
                            <strong>Evidence:</strong> &ldquo;{step.evidence_text}&rdquo;
                          </li>
                        )}
                        {step.action_taken && (
                          <li>
                            <strong>Action:</strong> {step.action_taken}
                          </li>
                        )}
                      </ul>
                    </div>
                  )}

                  {/* Detected Form Fields */}
                  {step.fields_detected.length > 0 && (
                    <div className="fw-row-section">
                      <span className="fw-row-label">Detected Fields:</span>
                      <div className="fw-chips">
                        {step.fields_detected.map((fld, idx) => (
                          <span key={`${fld}-${idx}`} className="feature-chip mono">
                            {fld}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Payment Indicators */}
                  {step.payment_indicators.length > 0 && (
                    <div className="fw-row-section">
                      <span className="fw-row-label" style={{ color: "#b91c1c" }}>
                        Payment Indicators:
                      </span>
                      <div className="fw-chips">
                        {step.payment_indicators.map((pi, idx) => (
                          <span key={`${pi}-${idx}`} className="fw-pill fw-pill-red">
                            {pi}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Sensitive Information Requests */}
                  {(step.sensitive_requests.length > 0 || stepSensitiveDetails.length > 0) && (
                    <div className="fw-row-section">
                      <span className="fw-row-label" style={{ color: "#92400e" }}>
                        Sensitive Data Requests:
                      </span>
                      <div className="fw-chips">
                        {step.sensitive_requests.map((sr, idx) => (
                          <span key={`${sr}-${idx}`} className="fw-pill fw-pill-yellow">
                            {sr}
                          </span>
                        ))}
                      </div>
                      {stepSensitiveDetails.length > 0 && (
                        <ul className="fw-sens-reasons">
                          {stepSensitiveDetails.map((sd, idx) => (
                            <li key={`${sd.category}-${idx}`}>
                              <strong>{sd.label}</strong> ({sd.severity}): {sd.reason}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}

                  {/* Clean step confirmation */}
                  {step.status_state === "green" && (
                    <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, color: "#065f46", marginTop: 6 }}>
                      <CheckCircle2 size={14} />
                      <span>No payment trap or sensitive credential harvesting detected on this page.</span>
                    </div>
                  )}

                  {/* Screenshot Evidence Viewer tied to this suspicious step */}
                  {showScreenshotHere && screenshotSrc && (
                    <div className="fw-screenshot-card">
                      <div className="fw-screenshot-header">
                        <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 700, fontSize: 12.5 }}>
                          <Camera size={15} color="#ff4d00" />
                          Captured Evidence Screenshot (Page {formWalk.screenshot_step ?? step.step_number})
                        </div>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setEvidenceExpanded((v) => !v)}
                        >
                          {evidenceExpanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                          {evidenceExpanded ? "Collapse Evidence" : "Expand Evidence"}
                        </button>
                      </div>
                      {evidenceExpanded && (
                        <div className="fw-screenshot-body">
                          <img
                            src={screenshotSrc}
                            alt={`Captured evidence on Page ${formWalk.screenshot_step ?? step.step_number}`}
                            className="fw-screenshot-img"
                          />
                          {step.evidence_text && (
                            <div className="fw-extracted-text">
                              <strong>Extracted Suspicious Text:</strong> &ldquo;{step.evidence_text}&rdquo;
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
};
