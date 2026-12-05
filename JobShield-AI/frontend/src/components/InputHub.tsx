import React, { useEffect, useMemo, useRef, useState } from "react";
import { CheckCircle2, FileText, Globe, Loader2, Lock, ShieldCheck, Upload, Zap } from "lucide-react";

const ATS_DOMAINS = [
  "greenhouse.io",
  "lever.co",
  "myworkdayjobs.com",
  "workday.com",
  "ashbyhq.com",
  "smartrecruiters.com",
];

function detectAtsDomain(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const host = new URL(withScheme).hostname.toLowerCase();
    for (const ats of ATS_DOMAINS) {
      if (host === ats || host.endsWith(`.${ats}`)) {
        return ats;
      }
    }
  } catch {
    // ignore incomplete URL while user is typing
  }
  return null;
}

export interface WalkProgressState {
  stage: string;
  step: number;
  reachedStages: string[];
}

interface InputHubProps {
  loading: boolean;
  walkProgress?: WalkProgressState | null;
  externalUrlDraft?: {
    url: string;
    title?: string;
    company?: string;
    nonce: number;
  } | null;
  focusSignal?: {
    mode: "url" | "text";
    clearUrl?: boolean;
    nonce: number;
  } | null;
  onAnalyzeTextOrUrl: (payload: {
    mode: "url" | "text";
    url?: string;
    text?: string;
    title?: string;
    company_name?: string;
    deep_form_walk?: boolean;
  }) => Promise<void>;
  onAnalyzePdf: (file: File, title?: string, companyName?: string) => Promise<void>;
}

const PRESETS = [
  {
    label: "LEGIT CORP",
    variant: "neutral",
    title: "Software Engineering Intern",
    company: "Northstar Cloud Systems",
    text: `Software Engineering Intern — Northstar Cloud Systems (Onsite, Bengaluru)
We are a 18-year-old enterprise SaaS organization with 1,200+ engineers.
Compensation: Monthly stipend of INR 45,000. No fees of any kind are charged at any stage.
Requirements: Strong foundation in Python, TypeScript, and SQL. You will collaborate with our backend platform team on production microservices, automated testing, and code reviews over a 6-month full-time internship.
Official application portal: https://careers.northstarcloud.example/internships
Recruiter contact: campus-hiring@northstarcloud.example | LinkedIn: https://linkedin.com/company/northstarcloud`,
  },
  {
    label: "BAIT BASELINE",
    variant: "neutral",
    title: "Data Analytics Remote Intern",
    company: "NexaGrow Solutions",
    text: `Data Analytics Intern (Remote, Part-Time) — NexaGrow Solutions
Join our remote analytics cohort to work on SQL dashboards, exploratory data analysis, and weekly client reporting.
Duration: 3 months. Stipend: INR 15,000/month based on performance.
Eligibility: Final-year students or recent graduates comfortable with Excel and Python.
Apply via email at careers@nexagrow-analytics.com or visit https://nexagrow-analytics.example.`,
  },
  {
    label: "SCAM ALERT >>",
    variant: "orange",
    title: "Urgent Remote Data Entry & AI Intern",
    company: "GlobalTech FastHire",
    text: `CONGRATULATIONS! URGENT HIRING — LIMITED SEATS! Apply today for guaranteed remote internship with stipend INR 65,000/month!
No experience needed, no interview, direct joining! Receive an ISO-certified internship certificate guaranteed upon registration.
Mandatory refundable registration fee and training kit deposit of INR 2,999 must be paid within 2 hours via UPI/GPay to confirm your slot.
Send Aadhaar, PAN card, and bank account details on WhatsApp or email hr.globaltech.fast@gmail.com immediately!!`,
  },
];

export const InputHub: React.FC<InputHubProps> = ({
  loading,
  walkProgress,
  externalUrlDraft,
  focusSignal,
  onAnalyzeTextOrUrl,
  onAnalyzePdf,
}) => {
  const [tab, setTab] = useState<"text" | "url" | "pdf">("text");
  const [text, setText] = useState("");
  const [url, setUrl] = useState("");
  const [deepFormWalk, setDeepFormWalk] = useState(true);
  const [title, setTitle] = useState("");
  const [company, setCompany] = useState("");
  const [pdfFile, setPdfFile] = useState<File | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const urlInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!externalUrlDraft) return;
    setTab("url");
    setUrl(externalUrlDraft.url);
    if (externalUrlDraft.title) setTitle(externalUrlDraft.title);
    if (externalUrlDraft.company) setCompany(externalUrlDraft.company);
  }, [externalUrlDraft]);

  useEffect(() => {
    if (!focusSignal) return;
    setTab(focusSignal.mode);
    if (focusSignal.clearUrl) {
      setUrl("");
    }
    if (focusSignal.mode === "url") {
      setTimeout(() => urlInputRef.current?.focus(), 0);
    }
  }, [focusSignal]);

  const detectedAts = useMemo(() => detectAtsDomain(url), [url]);
  const effectiveDeepWalk = detectedAts ? false : deepFormWalk;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (tab === "pdf") {
      if (!pdfFile) return;
      await onAnalyzePdf(pdfFile, title.trim() || undefined, company.trim() || undefined);
      return;
    }
    if (tab === "url") {
      if (!url.trim()) return;
      await onAnalyzeTextOrUrl({
        mode: "url",
        url: url.trim(),
        title: title.trim() || undefined,
        company_name: company.trim() || undefined,
        deep_form_walk: effectiveDeepWalk,
      });
      return;
    }
    if (!text.trim()) return;
    await onAnalyzeTextOrUrl({
      mode: "text",
      text: text.trim(),
      title: title.trim() || undefined,
      company_name: company.trim() || undefined,
    });
  };

  return (
    <section className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title">
            <ShieldCheck size={18} color="#ff4d00" />
            Intake Telemetry Hub
          </h2>
          <p className="card-subtitle">
            Submit URL, PDF offer letter, or raw text to extract 28 features &amp; score via XGBoost.
          </p>
        </div>
      </div>

      <div className="seg-tabs" role="tablist">
        <button
          type="button"
          className={`seg-tab ${tab === "text" ? "active" : ""}`}
          onClick={() => setTab("text")}
        >
          <FileText size={14} /> Text
        </button>
        <button
          type="button"
          className={`seg-tab ${tab === "url" ? "active" : ""}`}
          onClick={() => setTab("url")}
        >
          <Globe size={14} /> URL
        </button>
        <button
          type="button"
          className={`seg-tab ${tab === "pdf" ? "active" : ""}`}
          onClick={() => setTab("pdf")}
        >
          <Upload size={14} /> PDF
        </button>
      </div>

      <form onSubmit={handleSubmit}>
        <div className="field-grid">
          <div>
            <label className="label">Role / Internship Title</label>
            <input
              className="input"
              placeholder="e.g. Data Science Intern"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </div>
          <div>
            <label className="label">Company Name</label>
            <input
              className="input"
              placeholder="e.g. Acme Labs"
              value={company}
              onChange={(e) => setCompany(e.target.value)}
            />
          </div>
        </div>

        {tab === "text" && (
          <>
            <label className="label">Job Posting or Recruiter Message</label>
            <textarea
              className="textarea"
              placeholder="Paste the job listing, offer email, or WhatsApp internship message..."
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
            <div className="tactic-strip">
              {PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  className={`btn ${p.variant === "orange" ? "btn-orange" : ""}`}
                  onClick={() => {
                    setTitle(p.title);
                    setCompany(p.company);
                    setText(p.text);
                  }}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </>
        )}

        {tab === "url" && (
          <div style={{ marginBottom: 14 }}>
            <label className="label">Job Listing / Application URL</label>
            <input
              ref={urlInputRef}
              className="input"
              type="text"
              inputMode="url"
              autoCapitalize="off"
              autoCorrect="off"
              spellCheck={false}
              placeholder="https://company.com/careers/internship"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />

            <div className="fw-toggle-box">
              <label className="fw-toggle-row">
                <input
                  type="checkbox"
                  checked={effectiveDeepWalk}
                  disabled={Boolean(detectedAts) || loading}
                  onChange={(e) => setDeepFormWalk(e.target.checked)}
                />
                <div>
                  <div className="fw-toggle-title">Deep Form-Walk Check</div>
                  <div className="fw-toggle-desc">
                    Automatically inspect multi-step application forms to uncover hidden fees, payment requests, and suspicious information collection.
                  </div>
                </div>
              </label>

              {detectedAts && (
                <div className="fw-ats-inline">
                  <Lock size={14} style={{ flexShrink: 0, marginTop: 1 }} />
                  <span>
                    ATS-protected domain (<strong>{detectedAts}</strong>) detected. Read-only mode is active; interactive form-walking is automatically disabled.
                  </span>
                </div>
              )}
            </div>

            {loading && walkProgress && (
              <div className="fw-progress-box" aria-live="polite">
                <div className="fw-progress-head">
                  <span className="display" style={{ fontWeight: 800, textTransform: "uppercase", fontSize: 13 }}>
                    Live Form Investigation
                  </span>
                  <span className="badge badge-med">
                    {walkProgress.step > 0 ? `Step ${walkProgress.step} / 4` : "Connecting"}
                  </span>
                </div>
                <ul className="fw-progress-list">
                  {walkProgress.reachedStages.map((stageName, idx) => {
                    const isCurrent = idx === walkProgress.reachedStages.length - 1;
                    return (
                      <li
                        key={`${stageName}-${idx}`}
                        className={`fw-progress-item ${isCurrent ? "active" : "done"}`}
                      >
                        {isCurrent ? (
                          <Loader2 size={14} className="fw-spin" />
                        ) : (
                          <CheckCircle2 size={14} color="#10b981" />
                        )}
                        <span>{stageName}</span>
                      </li>
                    );
                  })}
                </ul>
              </div>
            )}

            <p className="card-subtitle" style={{ marginTop: 8 }}>
              LinkReaderAgent + FormWalkerAgent use isolated Playwright sessions with strict SSRF &amp; ATS read-only safeguards.
            </p>
          </div>
        )}

        {tab === "pdf" && (
          <div style={{ marginBottom: 14 }}>
            <div
              className={`dropzone ${dragOver ? "drag-over" : ""}`}
              onClick={() => fileInputRef.current?.click()}
              onDragOver={(e) => {
                e.preventDefault();
                setDragOver(true);
              }}
              onDragLeave={() => setDragOver(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragOver(false);
                const dropped = e.dataTransfer.files?.[0];
                if (dropped && dropped.name.toLowerCase().endsWith(".pdf")) {
                  setPdfFile(dropped);
                }
              }}
            >
              <Upload size={24} color="#ff4d00" />
              <p style={{ margin: "8px 0 2px", fontWeight: 700 }}>
                {pdfFile ? pdfFile.name : "Drop Offer Letter / Job PDF or tap to browse"}
              </p>
              <p style={{ margin: 0, fontSize: 12, color: "var(--text-muted)" }}>
                Parsed via pdfplumber/pypdf + Gemini multimodal OCR fallback.
              </p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".pdf,application/pdf"
                style={{ display: "none" }}
                onChange={(e) => setPdfFile(e.target.files?.[0] ?? null)}
              />
            </div>
          </div>
        )}

        <button
          type="submit"
          className="btn btn-black"
          style={{ width: "100%" }}
          disabled={
            loading ||
            (tab === "text" && !text.trim()) ||
            (tab === "url" && !url.trim()) ||
            (tab === "pdf" && !pdfFile)
          }
        >
          <Zap size={15} />
          {loading ? "Running Pipeline..." : "Analyze Posting & Save Baseline"}
        </button>
      </form>
    </section>
  );
};
