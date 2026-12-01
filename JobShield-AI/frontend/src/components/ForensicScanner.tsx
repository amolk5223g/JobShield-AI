import React, { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CreditCard,
  Eye,
  FileSearch,
  Fingerprint,
  Image as ImageIcon,
  ShieldAlert,
  Upload,
  Zap,
} from "lucide-react";
import type { ForensicAnalysisResponse, ListingSummary } from "../types/jobshield";
import styles from "./ForensicScanner.module.css";

interface ForensicScannerProps {
  loading: boolean;
  listings: ListingSummary[];
  result: ForensicAnalysisResponse | null;
  onAnalyzeForensic: (file: File, listingId?: string) => Promise<void>;
}

const ACCEPTED_EXT = [".png", ".jpg", ".jpeg", ".webp", ".pdf"];

export const ForensicScanner: React.FC<ForensicScannerProps> = ({
  loading,
  listings,
  result,
  onAnalyzeForensic,
}) => {
  const [file, setFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [selectedListingId, setSelectedListingId] = useState<string>("");
  const [dragOver, setDragOver] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!file || !file.type.startsWith("image/")) {
      setPreviewUrl(null);
      return;
    }
    const objUrl = URL.createObjectURL(file);
    setPreviewUrl(objUrl);
    return () => URL.revokeObjectURL(objUrl);
  }, [file]);

  const acceptFile = (candidate: File | undefined | null) => {
    if (!candidate) return;
    const lower = candidate.name.toLowerCase();
    if (ACCEPTED_EXT.some((ext) => lower.endsWith(ext))) {
      setFile(candidate);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;
    await onAnalyzeForensic(file, selectedListingId || undefined);
  };

  const report = result?.forensic_report;
  const verdictClass =
    report?.forensic_verdict === "High-Risk Fraud"
      ? "badge-high"
      : report?.forensic_verdict === "Suspicious"
      ? "badge-med"
      : "badge-low";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">
              <FileSearch size={18} color="#ff4d00" />
              Offer &amp; Screenshot Forensics
            </h2>
            <p className="card-subtitle">
              Inspect PNG/JPG/WEBP screenshots or PDF offer letters for visual forgery, PII harvesting, and payment traps.
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit}>
          <div
            className={`dropzone ${dragOver ? "drag-over" : ""}`}
            onClick={() => inputRef.current?.click()}
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              acceptFile(e.dataTransfer.files?.[0]);
            }}
          >
            <Upload size={24} color="#ff4d00" />
            <p style={{ margin: "8px 0 2px", fontWeight: 700 }}>
              {file ? file.name : "Drop screenshot or offer letter (.png, .jpg, .webp, .pdf)"}
            </p>
            <p style={{ margin: 0, fontSize: 12, color: "var(--text-muted)" }}>
              Gemini Multimodal Forensics + XGBoost ML Scoring
            </p>
            <input
              ref={inputRef}
              type="file"
              accept=".png,.jpg,.jpeg,.webp,.pdf,image/png,image/jpeg,image/webp,application/pdf"
              style={{ display: "none" }}
              onChange={(e) => acceptFile(e.target.files?.[0])}
            />
          </div>

          {file && (
            <div className={styles.previewWrap}>
              {previewUrl ? (
                <img src={previewUrl} alt="Uploaded preview" className={styles.previewImage} />
              ) : (
                <div style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--text-secondary)" }}>
                  <ImageIcon size={18} color="#ff4d00" />
                  <span className="mono">{file.name}</span>
                  <span>({Math.max(1, Math.round(file.size / 1024))} KB)</span>
                </div>
              )}
            </div>
          )}

          <div style={{ marginTop: 12 }}>
            <label className="label">Compare Against Baseline (Optional)</label>
            <select
              className="select"
              value={selectedListingId}
              onChange={(e) => setSelectedListingId(e.target.value)}
            >
              <option value="">Standalone Forensic Scan (Save as New Baseline)</option>
              {listings.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.title} ({item.risk_category} — {(item.fraud_probability * 100).toFixed(1)}%)
                </option>
              ))}
            </select>
          </div>

          <button
            type="submit"
            className="btn btn-black"
            style={{ width: "100%", marginTop: 12 }}
            disabled={loading || !file}
          >
            <Zap size={15} />
            {loading ? "Inspecting Document..." : "Run Forensic Inspection >>"}
          </button>
        </form>
      </section>

      {report && result && (
        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">
                <ShieldAlert size={18} color="#ff4d00" />
                Forensic Findings — {result.filename}
              </h2>
              <p className="card-subtitle">
                Type: <span className="mono">{report.document_type}</span> · Extractor:{" "}
                <span className="mono">{result.extraction_provider}</span>
              </p>
            </div>
            <span className={`badge ${verdictClass}`}>{report.forensic_verdict}</span>
          </div>

          <div className={styles.findingsGrid}>
            <div className={styles.findingBox}>
              <div className={styles.findingTitle}>
                <Eye size={15} color="#00a8e8" /> Visual Flags ({report.visual_anomalies.length})
              </div>
              {report.visual_anomalies.length === 0 ? (
                <div style={{ fontSize: 12, color: "var(--text-muted)" }}>No visual anomalies flagged.</div>
              ) : (
                <ul className={styles.findingList}>
                  {report.visual_anomalies.map((item, i) => (
                    <li key={i}>{item}</li>
                  ))}
                </ul>
              )}
            </div>

            <div className={styles.findingBox}>
              <div className={styles.findingTitle}>
                <Fingerprint size={15} color="#ff4d00" /> PII Traps ({report.pii_harvesting_flags.length})
              </div>
              {report.pii_harvesting_flags.length === 0 ? (
                <div style={{ fontSize: 12, color: "var(--text-muted)" }}>No PII harvesting detected.</div>
              ) : (
                <ul className={styles.findingList}>
                  {report.pii_harvesting_flags.map((item, i) => (
                    <li key={i}>{item}</li>
                  ))}
                </ul>
              )}
            </div>

            <div className={styles.findingBox}>
              <div className={styles.findingTitle}>
                <CreditCard size={15} color="#ff4d00" /> Payment Traps ({report.payment_trap_flags.length})
              </div>
              {report.payment_trap_flags.length === 0 ? (
                <div style={{ fontSize: 12, color: "var(--text-muted)" }}>No upfront payment traps.</div>
              ) : (
                <ul className={styles.findingList}>
                  {report.payment_trap_flags.map((item, i) => (
                    <li key={i}>{item}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {result.drift_report && (
            <div className="decision-card alert-orange" style={{ marginTop: 12 }}>
              <div>
                <div className="display" style={{ fontSize: 15, fontWeight: 800, display: "flex", alignItems: "center", gap: 6 }}>
                  <AlertTriangle size={15} /> BASELINE DRIFT: {result.drift_report.drift_severity}
                </div>
                <div style={{ fontSize: 12, marginTop: 3 }}>{result.drift_report.summary}</div>
              </div>
            </div>
          )}

          {report.extracted_text && (
            <div className={styles.ocrPreview}>
              <div style={{ fontWeight: 700, color: "var(--text-primary)", marginBottom: 4 }}>
                Extracted Document Text
              </div>
              {report.extracted_text}
            </div>
          )}

          <p className="card-subtitle" style={{ marginTop: 10 }}>
            {report.confidence_notes}
          </p>
        </section>
      )}
    </div>
  );
};
