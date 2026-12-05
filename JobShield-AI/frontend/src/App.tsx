import React, { useCallback, useEffect, useState } from "react";
import {
  Briefcase,
  Database,
  FileSearch,
  FileSpreadsheet,
  History,
  LayoutGrid,
  LogIn,
  ShieldCheck,
  User as UserIcon,
} from "lucide-react";
import { apiClient, getAuthToken, setAuthToken } from "./api/client";
import { AuthModal } from "./components/AuthModal";
import { BaitAndSwitchTracker } from "./components/BaitAndSwitchTracker";
import { BatchScanner } from "./components/BatchScanner";
import { ForensicScanner } from "./components/ForensicScanner";
import { FormWalkTimeline } from "./components/FormWalkTimeline";
import { HistoryDrawer } from "./components/HistoryDrawer";
import { IndicatorsPanel } from "./components/IndicatorsPanel";
import { InputHub, type WalkProgressState } from "./components/InputHub";
import { ProfileWorkspace } from "./components/ProfileWorkspace";
import { RiskGauge } from "./components/RiskGauge";
import { UrlClassificationCard } from "./components/UrlClassificationCard";
import { UrlVerificationCard } from "./components/UrlVerificationCard";
import type {
  AnalysisResponse,
  BatchAnalysisResponse,
  FollowUpResponse,
  ForensicAnalysisResponse,
  FormWalkResult,
  HealthResponse,
  JobRecommendationsResponse,
  ListingSummary,
  ResumeRecord,
  UserProfile,
  UserStats,
} from "./types/jobshield";

type WorkspaceTab = "single" | "forensic" | "batch" | "profile";

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("single");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [userStats, setUserStats] = useState<UserStats | null>(null);
  const [resume, setResume] = useState<ResumeRecord | null>(null);
  const [recommendations, setRecommendations] = useState<JobRecommendationsResponse | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authModalMode, setAuthModalMode] = useState<"login" | "register">("login");
  const [urlDraft, setUrlDraft] = useState<{
    url: string;
    title?: string;
    company?: string;
    nonce: number;
  } | null>(null);
  const [focusSignal, setFocusSignal] = useState<{
    mode: "url" | "text";
    clearUrl?: boolean;
    nonce: number;
  } | null>(null);
  const [analysis, setAnalysis] = useState<AnalysisResponse | null>(null);
  const [forensicResult, setForensicResult] = useState<ForensicAnalysisResponse | null>(null);
  const [batchResult, setBatchResult] = useState<BatchAnalysisResponse | null>(null);
  const [followUpResult, setFollowUpResult] = useState<FollowUpResponse | null>(null);
  const [listings, setListings] = useState<ListingSummary[]>([]);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [walkProgress, setWalkProgress] = useState<WalkProgressState | null>(null);
  const [forensicLoading, setForensicLoading] = useState(false);
  const [batchLoading, setBatchLoading] = useState(false);
  const [trackingDrift, setTrackingDrift] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refreshListings = useCallback(async () => {
    try {
      const res = await apiClient.listListings(30);
      setListings(res.items);
    } catch {
      // ignore initial fetch failure before backend starts
    }
  }, []);

  const loadAccountData = useCallback(async () => {
    if (!getAuthToken()) {
      setUser(null);
      setUserStats(null);
      setResume(null);
      setRecommendations(null);
      return;
    }
    try {
      const [me, res, recs] = await Promise.all([
        apiClient.getMe(),
        apiClient.getResume(),
        apiClient.getSavedJobRecommendations(),
      ]);
      setUser(me.user);
      setUserStats(me.stats);
      setResume(res);
      setRecommendations(recs);
    } catch {
      setAuthToken(null);
      setUser(null);
      setUserStats(null);
      setResume(null);
      setRecommendations(null);
    }
  }, []);

  useEffect(() => {
    apiClient
      .health()
      .then(setHealth)
      .catch(() => setHealth(null));
    loadAccountData().then(() => refreshListings());
  }, [loadAccountData, refreshListings]);

  const handleAuthenticated = async (signedInUser: UserProfile) => {
    setUser(signedInUser);
    setAnalysis(null);
    setFollowUpResult(null);
    setForensicResult(null);
    await Promise.all([loadAccountData(), refreshListings()]);
  };

  const handleLogout = async () => {
    setAuthToken(null);
    setUser(null);
    setUserStats(null);
    setResume(null);
    setRecommendations(null);
    setAnalysis(null);
    setFollowUpResult(null);
    setForensicResult(null);
    await refreshListings();
  };

  const openAuth = (mode: "login" | "register" = "login") => {
    setAuthModalMode(mode);
    setAuthModalOpen(true);
  };

  const handleAnalyzeTextOrUrl = async (payload: {
    mode: "url" | "text";
    url?: string;
    text?: string;
    title?: string;
    company_name?: string;
    deep_form_walk?: boolean;
  }) => {
    setError(null);
    setAnalyzing(true);
    setFollowUpResult(null);
    if (payload.mode === "url" && payload.deep_form_walk !== false) {
      setWalkProgress({
        stage: "Connecting to application website",
        step: 0,
        reachedStages: ["Connecting to application website"],
      });
    } else {
      setWalkProgress(null);
    }

    try {
      const res =
        payload.mode === "url"
          ? await apiClient.analyzeTextOrUrlStream(
              { ...payload, save_baseline: true },
              (ev) => {
                setWalkProgress((prev) => {
                  const prevStages = prev?.reachedStages ?? [];
                  const last = prevStages[prevStages.length - 1];
                  const nextStages =
                    last === ev.stage ? prevStages : [...prevStages, ev.stage];
                  return {
                    stage: ev.stage,
                    step: ev.step,
                    reachedStages: nextStages,
                  };
                });
              }
            )
          : await apiClient.analyzeTextOrUrl({ ...payload, save_baseline: true });
      setAnalysis(res);
      await refreshListings();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Analysis failed");
    } finally {
      setAnalyzing(false);
      setWalkProgress(null);
    }
  };

  const handleAnalyzePdf = async (file: File, title?: string, companyName?: string) => {
    setError(null);
    setAnalyzing(true);
    setFollowUpResult(null);
    try {
      const res = await apiClient.analyzePdf(file, title, companyName);
      setAnalysis(res);
      await refreshListings();
    } catch (err) {
      setError(err instanceof Error ? err.message : "PDF analysis failed");
    } finally {
      setAnalyzing(false);
    }
  };

  const handleAnalyzeForensic = async (file: File, listingId?: string) => {
    setError(null);
    setForensicLoading(true);
    try {
      const res = await apiClient.analyzeForensic(file, listingId);
      setForensicResult(res);
      await refreshListings();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Forensic analysis failed");
    } finally {
      setForensicLoading(false);
    }
  };

  const handleAnalyzeBatch = async (file: File, useLlm: boolean) => {
    setError(null);
    setBatchLoading(true);
    try {
      const res = await apiClient.analyzeBatch(file, useLlm);
      setBatchResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Batch scan failed");
    } finally {
      setBatchLoading(false);
    }
  };

  const handleFollowUp = async (payload: {
    listing_id: string;
    follow_up_text: string;
    channel: string;
  }) => {
    setError(null);
    setTrackingDrift(true);
    try {
      const res = await apiClient.submitFollowUp(payload);
      setFollowUpResult(res);
      await refreshListings();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Follow-up drift analysis failed");
    } finally {
      setTrackingDrift(false);
    }
  };

  const handleSelectListing = async (listingId: string) => {
    setError(null);
    setActiveTab("single");
    try {
      const detail = await apiClient.getListing(listingId);
      const fwStep = detail.agent_trace?.find((s) => s.agent === "FormWalkerAgent");
      const restoredFormWalk =
        (fwStep?.metadata?.form_walk_snapshot as FormWalkResult | undefined) ?? null;
      setAnalysis({
        listing_id: detail.id,
        snapshot_id: null,
        title: detail.title,
        company_name: detail.company_name,
        source_type: detail.source_type,
        source_url: detail.source_url,
        raw_text_preview: (detail.raw_text || "").slice(0, 600),
        extracted_features: detail.extracted_features,
        ml_result: detail.ml_result,
        form_walk: restoredFormWalk,
        agent_trace: detail.agent_trace,
        extraction_provider: "saved_baseline",
      });
      if (detail.follow_ups && detail.follow_ups.length > 0) {
        const latest = detail.follow_ups[0];
        setFollowUpResult({
          follow_up_id: latest.id,
          listing_id: detail.id,
          channel: latest.channel,
          drift_report: {
            listing_id: detail.id,
            baseline_fraud_prob: latest.baseline_fraud_prob,
            new_fraud_prob: latest.new_fraud_prob,
            prob_delta: latest.prob_delta,
            baseline_risk_category: detail.risk_category,
            new_risk_category:
              latest.new_fraud_prob >= (detail.ml_result.threshold || 0.6994)
                ? "High Risk"
                : latest.new_fraud_prob >= (detail.ml_result.threshold || 0.6994) / 2
                ? "Medium Risk"
                : "Low Risk",
            bait_and_switch_detected: latest.bait_and_switch_detected,
            drift_severity: latest.drift_severity,
            changed_fields: latest.changed_fields,
            drift_reasons: latest.drift_reasons,
            summary: latest.summary,
            recommended_actions: [],
          },
          followup_features: detail.extracted_features,
          followup_ml_result: detail.ml_result,
          agent_trace: [],
        });
      } else {
        setFollowUpResult(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load saved listing");
    }
  };

  const handleDeleteListing = async (listingId: string) => {
    try {
      await apiClient.deleteListing(listingId);
      if (analysis?.listing_id === listingId) {
        setAnalysis(null);
        setFollowUpResult(null);
      }
      await refreshListings();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete listing");
    }
  };

  const handleReportScam = async (listingId: string, note: string) => {
    await apiClient.submitReport({
      listing_id: listingId,
      report_type: "bait_and_switch_flag",
      reporter_note: note,
    });
  };

  const forensicAsAnalysis: AnalysisResponse | null = forensicResult
    ? {
        listing_id: forensicResult.listing_id,
        snapshot_id: forensicResult.snapshot_id,
        title: forensicResult.title,
        company_name: forensicResult.company_name,
        source_type: forensicResult.mime_type,
        source_url: null,
        raw_text_preview: forensicResult.forensic_report.extracted_text.slice(0, 600),
        extracted_features: forensicResult.extracted_features,
        ml_result: forensicResult.ml_result,
        agent_trace: forensicResult.agent_trace,
        extraction_provider: forensicResult.extraction_provider,
      }
    : null;

  return (
    <div className="app-shell">
      <header className="top-bar">
        <div className="brand">
          <div className="brand-mark">
            JS<span>//</span>
          </div>
          <div className="brand-text">
            <h1>JobShield AI</h1>
            <p>Fraud &amp; Bait-and-Switch Telemetry</p>
          </div>
        </div>

        <div className="top-actions">
          <span className="status-pill">
            <span className={`dot ${health ? "" : "dot-warn"}`} />
            {health
              ? `${health.ml_engine.model_name ?? "XGBoost"} v${health.ml_engine.version ?? "1.0"}`
              : "Connecting..."}
          </span>
          <span className="status-pill hide-mobile">
            <Database size={13} />
            {health?.database.backend ?? "pending"}
          </span>
          <button type="button" className="btn btn-sm" onClick={() => setDrawerOpen(true)}>
            <History size={14} /> History ({listings.length})
          </button>
          {user ? (
            <button
              type="button"
              className="btn btn-black btn-sm"
              onClick={() => setActiveTab("profile")}
              title={`Signed in as ${user.email}`}
            >
              <UserIcon size={14} /> {user.full_name.split(" ")[0]}
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-orange btn-sm"
              onClick={() => openAuth("login")}
            >
              <LogIn size={14} /> Sign In
            </button>
          )}
        </div>
      </header>

      {/* Desktop Navigation Pills */}
      <nav className="desktop-nav" aria-label="Workspace Modules">
        <button
          type="button"
          className={`nav-pill ${activeTab === "single" ? "active" : ""}`}
          onClick={() => setActiveTab("single")}
        >
          <ShieldCheck size={15} /> Live Scanner &amp; Drift
        </button>
        <button
          type="button"
          className={`nav-pill ${activeTab === "forensic" ? "active" : ""}`}
          onClick={() => setActiveTab("forensic")}
        >
          <FileSearch size={15} /> Forensic Analyzer
        </button>
        <button
          type="button"
          className={`nav-pill ${activeTab === "batch" ? "active" : ""}`}
          onClick={() => setActiveTab("batch")}
        >
          <FileSpreadsheet size={15} /> Batch CSV Scanner
        </button>
        <button
          type="button"
          className={`nav-pill ${activeTab === "profile" ? "active" : ""}`}
          onClick={() => setActiveTab("profile")}
        >
          <Briefcase size={15} /> Profile &amp; Resume Jobs
        </button>
      </nav>

      {error && <div className="alert-error">{error}</div>}

      {activeTab === "single" && (
        <>
          {(() => {
            const clsStatus = analysis?.url_classification?.status;
            const verStatus = analysis?.url_verification?.status;
            const hasHardVerFailure =
              verStatus === "INVALID_URL" ||
              verStatus === "DOMAIN_NOT_FOUND" ||
              verStatus === "PAGE_NOT_FOUND" ||
              verStatus === "SSL_VERIFICATION_FAILED" ||
              Boolean(analysis?.url_verification?.ssrf_blocked);
            const hideJobRiskTelemetry =
              clsStatus === "NOT_A_JOB_URL" ||
              (clsStatus === "JOB_RELEVANCE_UNCONFIRMED" && !hasHardVerFailure);

            return (
              <>
                <div className="main-grid">
                  <InputHub
                    loading={analyzing}
                    walkProgress={walkProgress}
                    externalUrlDraft={urlDraft}
                    focusSignal={focusSignal}
                    onAnalyzeTextOrUrl={handleAnalyzeTextOrUrl}
                    onAnalyzePdf={handleAnalyzePdf}
                  />
                  <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
                    {!hasHardVerFailure && (
                      <UrlClassificationCard
                        analysis={analysis}
                        onSubmitJobUrl={() => {
                          setAnalysis(null);
                          setFocusSignal({ mode: "url", clearUrl: true, nonce: Date.now() });
                        }}
                        onSwitchToText={() => {
                          setAnalysis(null);
                          setFocusSignal({ mode: "text", clearUrl: false, nonce: Date.now() });
                        }}
                      />
                    )}
                    {!hideJobRiskTelemetry && <UrlVerificationCard analysis={analysis} />}
                    {!hideJobRiskTelemetry && <RiskGauge analysis={analysis} />}
                  </div>
                </div>

                {!hideJobRiskTelemetry && analysis?.form_walk && (
                  <FormWalkTimeline formWalk={analysis.form_walk} />
                )}

                {!hideJobRiskTelemetry && analysis && (
                  <div className="results-grid">
                    <IndicatorsPanel analysis={analysis} />
                    <BaitAndSwitchTracker
                      analysis={analysis}
                      followUpResult={followUpResult}
                      loading={trackingDrift}
                      onSubmitFollowUp={handleFollowUp}
                      onReportScam={handleReportScam}
                    />
                  </div>
                )}
              </>
            );
          })()}
        </>
      )}

      {activeTab === "forensic" && (
        <>
          <div className="main-grid">
            <ForensicScanner
              loading={forensicLoading}
              listings={listings}
              result={forensicResult}
              onAnalyzeForensic={handleAnalyzeForensic}
            />
            <RiskGauge analysis={forensicAsAnalysis} />
          </div>
          {forensicAsAnalysis && (
            <div style={{ marginTop: 16 }}>
              <IndicatorsPanel analysis={forensicAsAnalysis} />
            </div>
          )}
        </>
      )}

      {activeTab === "batch" && (
        <BatchScanner
          loading={batchLoading}
          result={batchResult}
          onAnalyzeBatch={handleAnalyzeBatch}
        />
      )}

      {activeTab === "profile" && (
        <ProfileWorkspace
          user={user}
          stats={userStats}
          resume={resume}
          recommendations={recommendations}
          onOpenAuth={openAuth}
          onLogout={handleLogout}
          onProfileUpdated={(u, s) => {
            setUser(u);
            setUserStats(s);
          }}
          onResumeUpdated={setResume}
          onRecommendationsUpdated={setRecommendations}
          onScanJobUrl={(jobUrl, jobTitle, jobCompany) => {
            setActiveTab("single");
            setUrlDraft({
              url: jobUrl,
              title: jobTitle,
              company: jobCompany,
              nonce: Date.now(),
            });
            handleAnalyzeTextOrUrl({
              mode: "url",
              url: jobUrl,
              title: jobTitle,
              company_name: jobCompany,
              deep_form_walk: true,
            });
          }}
        />
      )}

      {/* Mobile Fixed Bottom Navigation Bar matching reference UI */}
      <nav className="mobile-bottom-nav" aria-label="Mobile Navigation">
        <button
          type="button"
          className={`mobile-nav-btn ${activeTab === "single" ? "active" : ""}`}
          onClick={() => setActiveTab("single")}
        >
          <ShieldCheck size={18} />
          <span>Live</span>
        </button>
        <button
          type="button"
          className={`mobile-nav-btn ${activeTab === "forensic" ? "active" : ""}`}
          onClick={() => setActiveTab("forensic")}
        >
          <FileSearch size={18} />
          <span>Forensic</span>
        </button>
        <button
          type="button"
          className={`mobile-nav-btn ${activeTab === "batch" ? "active" : ""}`}
          onClick={() => setActiveTab("batch")}
        >
          <FileSpreadsheet size={18} />
          <span>Batch</span>
        </button>
        <button
          type="button"
          className={`mobile-nav-btn ${activeTab === "profile" ? "active" : ""}`}
          onClick={() => setActiveTab("profile")}
        >
          <Briefcase size={18} />
          <span>Profile</span>
        </button>
        <button
          type="button"
          className={`mobile-nav-btn ${drawerOpen ? "active" : ""}`}
          onClick={() => setDrawerOpen(true)}
        >
          <LayoutGrid size={18} />
          <span>History</span>
        </button>
      </nav>

      <HistoryDrawer
        open={drawerOpen}
        items={listings}
        userEmail={user?.email ?? null}
        onOpenAuth={() => openAuth("login")}
        onClose={() => setDrawerOpen(false)}
        onSelect={handleSelectListing}
        onDelete={handleDeleteListing}
      />

      <AuthModal
        open={authModalOpen}
        initialMode={authModalMode}
        onClose={() => setAuthModalOpen(false)}
        onAuthenticated={handleAuthenticated}
      />
    </div>
  );
};
