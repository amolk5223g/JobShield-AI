import React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FileWarning,
  Globe,
  HelpCircle,
  LockKeyhole,
  ShieldX,
  WifiOff,
} from "lucide-react";
import type { AnalysisResponse, URLVerificationStatus } from "../types/jobshield";

interface UrlVerificationCardProps {
  analysis: AnalysisResponse | null;
}

const COPY_MAP: Partial<
  Record<
    URLVerificationStatus,
    { title: string; message: string; statusLabel: string; badgeClass: string }
  >
> = {
  VALID_AND_ACCESSIBLE: {
    title: "Valid & Accessible Website",
    message:
      "Domain exists and the page responded cleanly. Website reachability does not prove employer legitimacy—review the separate AI Scam Analysis below.",
    statusLabel: "Valid & Accessible",
    badgeClass: "badge-low",
  },
  INVALID_URL: {
    title: "Invalid URL",
    message:
      "The URL you submitted is not formatted correctly. Please check the link and try again.",
    statusLabel: "Invalid URL",
    badgeClass: "badge-high",
  },
  DOMAIN_NOT_FOUND: {
    title: "Website Does Not Exist",
    message:
      "We could not find this domain. The website may not exist or the domain name may be incorrect. This job application link cannot be verified.",
    statusLabel: "Domain Not Found",
    badgeClass: "badge-high",
  },
  PAGE_NOT_FOUND: {
    title: "Application Page Not Found",
    message:
      "The website exists, but the requested job application page could not be found. Verify the application link before proceeding.",
    statusLabel: "Page Not Found",
    badgeClass: "badge-med",
  },
  WEBSITE_UNREACHABLE: {
    title: "Website Currently Unreachable",
    message:
      "We could not connect to this website. It may be temporarily unavailable or blocking automated requests. We cannot verify this application link right now.",
    statusLabel: "Unreachable",
    badgeClass: "badge-med",
  },
  SSL_VERIFICATION_FAILED: {
    title: "Secure Connection Failed",
    message:
      "The website's HTTPS certificate could not be verified. Avoid submitting personal information until the issue is resolved.",
    statusLabel: "SSL Verification Failed",
    badgeClass: "badge-high",
  },
  VERIFICATION_INCONCLUSIVE: {
    title: "Website Verification Inconclusive",
    message:
      "The website prevented automated verification or did not provide a conclusive response. Its legitimacy remains unverified.",
    statusLabel: "Inconclusive",
    badgeClass: "badge-neutral",
  },
};

function renderStatusIcon(status: URLVerificationStatus) {
  switch (status) {
    case "VALID_AND_ACCESSIBLE":
      return <CheckCircle2 size={18} color="#10b981" />;
    case "INVALID_URL":
    case "DOMAIN_NOT_FOUND":
      return <ShieldX size={18} color="#ff4d00" />;
    case "PAGE_NOT_FOUND":
      return <FileWarning size={18} color="#d97706" />;
    case "WEBSITE_UNREACHABLE":
      return <WifiOff size={18} color="#d97706" />;
    case "SSL_VERIFICATION_FAILED":
      return <LockKeyhole size={18} color="#ff4d00" />;
    case "VERIFICATION_INCONCLUSIVE":
    default:
      return <HelpCircle size={18} color="#64748b" />;
  }
}

export const UrlVerificationCard: React.FC<UrlVerificationCardProps> = ({ analysis }) => {
  const uv = analysis?.url_verification;
  if (!uv || uv.status === "NOT_PERFORMED" || uv.status === "PENDING") return null;

  const meta = COPY_MAP[uv.status] ?? COPY_MAP.VERIFICATION_INCONCLUSIVE!;
  const displayMessage =
    uv.status === "WEBSITE_UNREACHABLE" && uv.ssrf_blocked
      ? uv.message
      : meta.message;

  return (
    <section
      className={`card url-ver-card ${
        uv.status === "VALID_AND_ACCESSIBLE" ? "url-ver-ok" : "url-ver-warn"
      }`}
      aria-label="URL Verification Status"
    >
      <div className="card-header" style={{ marginBottom: 10 }}>
        <div>
          <h2 className="card-title">
            {renderStatusIcon(uv.status)}
            {meta.title}
          </h2>
          <p className="card-subtitle">
            <Globe size={12} style={{ verticalAlign: "-2px", marginRight: 5 }} />
            <span className="mono">{uv.final_url || uv.normalized_url || analysis?.source_url || "N/A"}</span>
          </p>
        </div>
        <span className={`badge ${meta.badgeClass}`}>{meta.statusLabel}</span>
      </div>

      <p className="url-ver-message">{displayMessage}</p>

      <div className="url-ver-metrics">
        <div className="url-ver-cell">
          <span className="url-ver-k">Syntax</span>
          <span className="url-ver-v mono">{uv.is_valid ? "VALID" : "INVALID"}</span>
        </div>
        <div className="url-ver-cell">
          <span className="url-ver-k">Domain DNS</span>
          <span className="url-ver-v mono">{uv.domain_exists ? "RESOLVED" : "NOT FOUND"}</span>
        </div>
        <div className="url-ver-cell">
          <span className="url-ver-k">Reachable</span>
          <span className="url-ver-v mono">{uv.website_accessible ? "YES" : "NO"}</span>
        </div>
        <div className="url-ver-cell">
          <span className="url-ver-k">HTTP Status</span>
          <span className="url-ver-v mono">{uv.http_status != null ? uv.http_status : "N/A"}</span>
        </div>
        <div className="url-ver-cell">
          <span className="url-ver-k">Job Analysis</span>
          <span className="url-ver-v mono">
            {analysis?.job_analysis?.status === "NOT_PERFORMED" ? "STOPPED" : "COMPLETED"}
          </span>
        </div>
      </div>

      {uv.status === "WEBSITE_UNREACHABLE" && uv.http_status != null && uv.http_status >= 500 && (
        <div className="url-ver-footnote">
          <AlertTriangle size={13} />
          <span>Remote server responded with HTTP {uv.http_status}. Temporary server errors do not imply fraud.</span>
        </div>
      )}
      {uv.redirects_followed > 0 && (
        <div className="url-ver-footnote">
          <Globe size={13} />
          <span>Followed {uv.redirects_followed} verified redirect(s) with SSRF &amp; DNS revalidation.</span>
        </div>
      )}
    </section>
  );
};
