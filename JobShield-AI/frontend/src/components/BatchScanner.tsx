import React, { useMemo, useRef, useState } from "react";
import { ArrowUpDown, Download, FileSpreadsheet, Table2, Upload, Zap } from "lucide-react";
import { apiClient } from "../api/client";
import type { BatchAnalysisResponse, RiskCategory } from "../types/jobshield";
import styles from "./BatchScanner.module.css";

interface BatchScannerProps {
  loading: boolean;
  result: BatchAnalysisResponse | null;
  onAnalyzeBatch: (file: File, useLlm: boolean) => Promise<void>;
}

export const BatchScanner: React.FC<BatchScannerProps> = ({
  loading,
  result,
  onAnalyzeBatch,
}) => {
  const [file, setFile] = useState<File | null>(null);
  const [useLlm, setUseLlm] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [riskFilter, setRiskFilter] = useState<"ALL" | RiskCategory>("ALL");
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState<"row_index" | "fraud_probability">("fraud_probability");
  const [sortDesc, setSortDesc] = useState(true);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const acceptFile = (candidate: File | undefined | null) => {
    if (!candidate) return;
    const lower = candidate.name.toLowerCase();
    if (lower.endsWith(".csv") || lower.endsWith(".xlsx") || lower.endsWith(".xls")) {
      setFile(candidate);
    }
  };

  const filteredRows = useMemo(() => {
    if (!result) return [];
    const q = search.trim().toLowerCase();
    return result.rows
      .filter((r) => (riskFilter === "ALL" ? true : r.risk_category === riskFilter))
      .filter((r) =>
        !q
          ? true
          : r.title.toLowerCase().includes(q) ||
            r.company.toLowerCase().includes(q) ||
            r.top_red_flags.some((f) => f.toLowerCase().includes(q))
      )
      .sort((a, b) => {
        const cmp = sortBy === "fraud_probability"
          ? a.fraud_probability - b.fraud_probability
          : a.row_index - b.row_index;
        return sortDesc ? -cmp : cmp;
      });
  }, [result, riskFilter, search, sortBy, sortDesc]);

  const exportFlaggedCsv = () => {
    if (!result) return;
    const rowsToExport = filteredRows.length > 0 ? filteredRows : result.rows;
    const esc = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const header = ["row_index", "title", "company", "prediction", "risk_category", "fraud_probability", "top_red_flags"];
    const lines = [
      header.join(","),
      ...rowsToExport.map((r) =>
        [
          r.row_index,
          esc(r.title),
          esc(r.company),
          esc(r.prediction),
          esc(r.risk_category),
          r.fraud_probability.toFixed(4),
          esc(r.top_red_flags.join(" | ")),
        ].join(",")
      ),
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "jobshield_flagged_report.csv";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">
              <FileSpreadsheet size={18} color="#ff4d00" />
              Batch Placement Drive Scanner
            </h2>
            <p className="card-subtitle">
              Score 50–500 campus internships in milliseconds via vectorized `predict_job(list[dict])`.
            </p>
          </div>
          <a className="btn btn-gold btn-sm" href={apiClient.batchSampleUrl()} download="jobshield_batch_sample.csv">
            <Download size={13} /> Sample CSV
          </a>
        </div>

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
            {file ? file.name : "Drop placement drive CSV or Excel (.csv, .xlsx)"}
          </p>
          <p style={{ margin: 0, fontSize: 12, color: "var(--text-muted)" }}>
            Auto-detects structured 28-field sheets or raw posting columns (`title`, `company`, `description`, `stipend`, `fee`)
          </p>
          <input
            ref={inputRef}
            type="file"
            accept=".csv,.xlsx,.xls"
            style={{ display: "none" }}
            onChange={(e) => acceptFile(e.target.files?.[0])}
          />
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 12 }}>
          <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12.5, color: "var(--text-secondary)", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={useLlm}
              onChange={(e) => setUseLlm(e.target.checked)}
            />
            Enrich raw text rows with LLM extraction (uncheck for instant deterministic + XGBoost speed)
          </label>
        </div>

        <button
          type="button"
          className="btn btn-black"
          style={{ width: "100%", marginTop: 12 }}
          disabled={loading || !file}
          onClick={() => file && onAnalyzeBatch(file, useLlm)}
        >
          <Zap size={15} />
          {loading ? "Scoring Batch..." : "Scan Placement Spreadsheet >>"}
        </button>
      </section>

      {result && (
        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">
                <Table2 size={18} color="#ff4d00" />
                Batch Telemetry Results
              </h2>
              <p className="card-subtitle">
                Mode: <span className="mono">{result.mode}</span> · Total:{" "}
                <span className="mono">{result.processing_time_ms}ms</span> · ML Inference:{" "}
                <span className="mono">{result.ml_inference_ms}ms</span>
              </p>
            </div>
            <button type="button" className="btn btn-black btn-sm" onClick={exportFlaggedCsv}>
              <Download size={13} /> Export Flagged CSV
            </button>
          </div>

          <div className={styles.kpiGrid}>
            <div className={styles.kpiCard}>
              <div className={styles.kpiLabel}>Total Scanned</div>
              <div className={styles.kpiValue}>{result.total_rows}</div>
            </div>
            <div className={styles.kpiCardOrange}>
              <div className={styles.kpiLabel}>High Risk</div>
              <div className={styles.kpiValue}>{result.high_risk_count}</div>
            </div>
            <div className={styles.kpiCardGold}>
              <div className={styles.kpiLabel}>Medium Risk</div>
              <div className={styles.kpiValue}>{result.medium_risk_count}</div>
            </div>
            <div className={styles.kpiCard}>
              <div className={styles.kpiLabel}>Safe / Low</div>
              <div className={styles.kpiValue} style={{ color: "#065f46" }}>
                {result.low_risk_count}
              </div>
            </div>
            <div className={styles.kpiCard}>
              <div className={styles.kpiLabel}>Avg Prob</div>
              <div className={styles.kpiValue}>
                {(result.avg_fraud_probability * 100).toFixed(1)}%
              </div>
            </div>
          </div>

          <div className={styles.toolbar}>
            <div className={styles.filterGroup}>
              {(["ALL", "High Risk", "Medium Risk", "Low Risk"] as const).map((lvl) => (
                <button
                  key={lvl}
                  type="button"
                  className={`btn btn-sm ${riskFilter === lvl ? "btn-black" : ""}`}
                  onClick={() => setRiskFilter(lvl)}
                >
                  {lvl}
                </button>
              ))}
            </div>
            <input
              className="input"
              style={{ maxWidth: 260 }}
              placeholder="Filter title, company, red flag..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <div className={styles.tableWrap}>
            <table className={styles.batchTable}>
              <thead>
                <tr>
                  <th
                    onClick={() => {
                      if (sortBy === "row_index") setSortDesc(!sortDesc);
                      else {
                        setSortBy("row_index");
                        setSortDesc(false);
                      }
                    }}
                  >
                    Row <ArrowUpDown size={11} style={{ verticalAlign: "-1px" }} />
                  </th>
                  <th>Role &amp; Company</th>
                  <th>Risk</th>
                  <th
                    onClick={() => {
                      if (sortBy === "fraud_probability") setSortDesc(!sortDesc);
                      else {
                        setSortBy("fraud_probability");
                        setSortDesc(true);
                      }
                    }}
                  >
                    Prob <ArrowUpDown size={11} style={{ verticalAlign: "-1px" }} />
                  </th>
                  <th>Top Red Flags</th>
                </tr>
              </thead>
              <tbody>
                {filteredRows.map((row) => {
                  const badgeCls =
                    row.risk_category === "High Risk"
                      ? "badge-high"
                      : row.risk_category === "Medium Risk"
                      ? "badge-med"
                      : "badge-low";
                  return (
                    <tr key={row.row_index}>
                      <td className="mono">#{row.row_index}</td>
                      <td>
                        <div style={{ fontWeight: 700 }}>{row.title}</div>
                        <div style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>{row.company}</div>
                      </td>
                      <td>
                        <span className={`badge ${badgeCls}`}>{row.risk_category}</span>
                      </td>
                      <td className="mono" style={{ fontWeight: 700 }}>
                        {(row.fraud_probability * 100).toFixed(1)}%
                      </td>
                      <td>
                        {row.top_red_flags.length === 0 ? (
                          <span style={{ color: "var(--text-muted)", fontSize: 12 }}>None flagged</span>
                        ) : (
                          row.top_red_flags.map((f, idx) => (
                            <span key={idx} className={styles.flagPill}>
                              {f}
                            </span>
                          ))
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
};
