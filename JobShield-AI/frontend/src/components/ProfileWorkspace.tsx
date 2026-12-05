import React, { useEffect, useRef, useState } from "react";
import {
  Briefcase,
  CheckCircle2,
  ExternalLink,
  FileText,
  KeyRound,
  LogIn,
  LogOut,
  MapPin,
  Save,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
  User as UserIcon,
} from "lucide-react";
import { apiClient } from "../api/client";
import type {
  JobRecommendationsResponse,
  ResumeRecord,
  UserProfile,
  UserStats,
} from "../types/jobshield";

interface ProfileWorkspaceProps {
  user: UserProfile | null;
  stats: UserStats | null;
  resume: ResumeRecord | null;
  recommendations: JobRecommendationsResponse | null;
  onOpenAuth: (mode?: "login" | "register") => void;
  onLogout: () => void;
  onProfileUpdated: (user: UserProfile, stats: UserStats) => void;
  onResumeUpdated: (resume: ResumeRecord | null) => void;
  onRecommendationsUpdated: (recs: JobRecommendationsResponse) => void;
  onScanJobUrl: (url: string, title?: string, company?: string) => void;
}

export const ProfileWorkspace: React.FC<ProfileWorkspaceProps> = ({
  user,
  stats,
  resume,
  recommendations,
  onOpenAuth,
  onLogout,
  onProfileUpdated,
  onResumeUpdated,
  onRecommendationsUpdated,
  onScanJobUrl,
}) => {
  const [fullName, setFullName] = useState("");
  const [headline, setHeadline] = useState("");
  const [location, setLocation] = useState("");
  const [targetRolesText, setTargetRolesText] = useState("");
  const [skillsText, setSkillsText] = useState("");
  const [profileSaving, setProfileSaving] = useState(false);
  const [profileMsg, setProfileMsg] = useState<string | null>(null);

  const [showPwForm, setShowPwForm] = useState(false);
  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [pwMsg, setPwMsg] = useState<string | null>(null);

  const [resumeMode, setResumeMode] = useState<"upload" | "paste">("upload");
  const [resumeFile, setResumeFile] = useState<File | null>(null);
  const [resumePaste, setResumePaste] = useState("");
  const [resumeSaving, setResumeSaving] = useState(false);
  const [resumeMsg, setResumeMsg] = useState<string | null>(null);
  const [showRawResume, setShowRawResume] = useState(false);

  const [roleOverride, setRoleOverride] = useState("");
  const [locOverride, setLocOverride] = useState("");
  const [workMode, setWorkMode] = useState<"any" | "remote" | "onsite" | "hybrid">("any");
  const [jobsLoading, setJobsLoading] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!user) return;
    setFullName(user.full_name || "");
    setHeadline(user.headline || "");
    setLocation(user.location || "");
    setTargetRolesText((user.target_roles || []).join(", "));
    setSkillsText((user.skills || []).join(", "));
  }, [user]);

  useEffect(() => {
    if (resume?.raw_text) {
      setResumePaste(resume.raw_text);
    } else {
      setResumePaste("");
    }
  }, [resume]);

  if (!user) {
    return (
      <section className="card" style={{ maxWidth: 680, margin: "12px auto" }}>
        <div className="card-header">
          <div>
            <h2 className="card-title">
              <UserIcon size={18} color="#ff4d00" />
              User Account, Stored Resume &amp; Personalized Jobs
            </h2>
            <p className="card-subtitle">
              Sign in with your email and password to access your private scan history, manage your profile &amp; resume in the database, and discover matching jobs via Tavily + LLM.
            </p>
          </div>
        </div>

        <div className="hero-neutral-card" style={{ padding: "24px 18px", textAlign: "center" }}>
          <div className="display" style={{ fontSize: 22, fontWeight: 800, textTransform: "uppercase" }}>
            Sign In Required For Profile &amp; Private History
          </div>
          <p style={{ fontSize: 13, color: "var(--text-secondary)", margin: "6px 0 18px" }}>
            Each account maintains an isolated scan history, saved resume profile, and personalized job recommendations.
          </p>
          <div style={{ display: "flex", justifyContent: "center", gap: 10, flexWrap: "wrap" }}>
            <button type="button" className="btn btn-black" onClick={() => onOpenAuth("login")}>
              <LogIn size={15} /> Sign In with Email
            </button>
            <button type="button" className="btn btn-orange" onClick={() => onOpenAuth("register")}>
              <Sparkles size={15} /> Create Free Account
            </button>
          </div>
        </div>
      </section>
    );
  }

  const initials = (user.full_name || user.email || "U")
    .split(/\s+/)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() || "")
    .join("");

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    setProfileMsg(null);
    setProfileSaving(true);
    try {
      const roles = targetRolesText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const skills = skillsText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await apiClient.updateProfile({
        full_name: fullName.trim(),
        headline: headline.trim(),
        location: location.trim(),
        target_roles: roles,
        skills,
      });
      onProfileUpdated(res.user, res.stats);
      setProfileMsg("Profile saved.");
      setTimeout(() => setProfileMsg(null), 3500);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : "Failed to save profile");
    } finally {
      setProfileSaving(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    setPwMsg(null);
    try {
      await apiClient.changePassword({
        current_password: currentPw,
        new_password: newPw,
      });
      setCurrentPw("");
      setNewPw("");
      setShowPwForm(false);
      setPwMsg("Password updated successfully.");
      setTimeout(() => setPwMsg(null), 3500);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : "Password change failed");
    }
  };

  const handleUploadResume = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    setResumeMsg(null);
    setResumeSaving(true);
    try {
      const saved =
        resumeMode === "upload"
          ? resumeFile
            ? await apiClient.uploadResumeFile(resumeFile)
            : null
          : await apiClient.saveResumeText({
              raw_text: resumePaste,
              filename: "pasted_resume.txt",
            });
      if (!saved) return;
      onResumeUpdated(saved);
      setResumeFile(null);
      const me = await apiClient.getMe();
      onProfileUpdated(me.user, me.stats);
      setResumeMsg(`Resume stored & analyzed (${saved.extraction_provider}).`);
      setTimeout(() => setResumeMsg(null), 4000);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : "Failed to save resume");
    } finally {
      setResumeSaving(false);
    }
  };

  const handleDeleteResume = async () => {
    setLocalError(null);
    try {
      await apiClient.deleteResume();
      onResumeUpdated(null);
      const me = await apiClient.getMe();
      onProfileUpdated(me.user, me.stats);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : "Failed to delete resume");
    }
  };

  const handleRecommendJobs = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    setJobsLoading(true);
    try {
      const res = await apiClient.recommendJobs({
        role_override: roleOverride.trim() || undefined,
        location_override: locOverride.trim() || undefined,
        work_mode: workMode,
        max_results: 8,
      });
      onRecommendationsUpdated(res);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : "Job search failed");
    } finally {
      setJobsLoading(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {localError && <div className="alert-error">{localError}</div>}

      <div className="main-grid">
        {/* Left: User Profile & Account Controls */}
        <section className="card">
          <div className="card-header">
            <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
              <div className="profile-avatar">{initials}</div>
              <div>
                <h2 className="card-title">{user.full_name}</h2>
                <p className="card-subtitle">
                  <span className="mono">{user.email}</span>
                  {user.created_at
                    ? ` · Joined ${new Date(user.created_at).toLocaleDateString()}`
                    : ""}
                </p>
              </div>
            </div>
            <button type="button" className="btn btn-sm" onClick={onLogout}>
              <LogOut size={13} /> Sign Out
            </button>
          </div>

          <div className="profile-stats-grid">
            <div className="tele-tile">
              <div className="tele-icon cyan">
                <ShieldCheck size={15} />
              </div>
              <div>
                <div className="tele-k">{stats?.total_scans ?? 0}</div>
                <div className="tele-sub">My Scans</div>
              </div>
            </div>
            <div className="tele-tile">
              <div className="tele-icon orange">
                <ShieldAlert size={15} />
              </div>
              <div>
                <div className="tele-k">{stats?.high_risk_count ?? 0}</div>
                <div className="tele-sub">High Risk</div>
              </div>
            </div>
            <div className="tele-tile">
              <div className="tele-icon gold">
                <FileText size={15} />
              </div>
              <div>
                <div className="tele-k">{resume ? "Saved" : "None"}</div>
                <div className="tele-sub">Resume DB</div>
              </div>
            </div>
          </div>

          <form onSubmit={handleSaveProfile}>
            <div className="field-grid">
              <div>
                <label className="label">Full Name</label>
                <input
                  className="input"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  required
                />
              </div>
              <div>
                <label className="label">Preferred Location</label>
                <input
                  className="input"
                  placeholder="e.g. Bengaluru / Remote"
                  value={location}
                  onChange={(e) => setLocation(e.target.value)}
                />
              </div>
            </div>

            <div style={{ marginBottom: 12 }}>
              <label className="label">Career Headline</label>
              <input
                className="input"
                placeholder="e.g. Final-year CS student specializing in Python & ML"
                value={headline}
                onChange={(e) => setHeadline(e.target.value)}
              />
            </div>

            <div style={{ marginBottom: 12 }}>
              <label className="label">Target Roles (comma-separated)</label>
              <input
                className="input"
                placeholder="Backend Developer, Machine Learning Intern"
                value={targetRolesText}
                onChange={(e) => setTargetRolesText(e.target.value)}
              />
            </div>

            <div style={{ marginBottom: 12 }}>
              <label className="label">Skills (comma-separated)</label>
              <input
                className="input"
                placeholder="Python, FastAPI, React, SQL, XGBoost"
                value={skillsText}
                onChange={(e) => setSkillsText(e.target.value)}
              />
            </div>

            {profileMsg && (
              <div style={{ fontSize: 12.5, fontWeight: 700, color: "#065f46", marginBottom: 8 }}>
                {profileMsg}
              </div>
            )}
            {pwMsg && (
              <div style={{ fontSize: 12.5, fontWeight: 700, color: "#065f46", marginBottom: 8 }}>
                {pwMsg}
              </div>
            )}

            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button type="submit" className="btn btn-black" style={{ flex: 1 }} disabled={profileSaving}>
                <Save size={14} />
                {profileSaving ? "Saving..." : "Save Profile"}
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => setShowPwForm((v) => !v)}
              >
                <KeyRound size={14} /> Password
              </button>
            </div>
          </form>

          {showPwForm && (
            <form onSubmit={handleChangePassword} className="fw-toggle-box" style={{ marginTop: 12 }}>
              <div className="field-grid">
                <div>
                  <label className="label">Current Password</label>
                  <input
                    className="input"
                    type="password"
                    required
                    value={currentPw}
                    onChange={(e) => setCurrentPw(e.target.value)}
                  />
                </div>
                <div>
                  <label className="label">New Password</label>
                  <input
                    className="input"
                    type="password"
                    required
                    minLength={6}
                    value={newPw}
                    onChange={(e) => setNewPw(e.target.value)}
                  />
                </div>
              </div>
              <button type="submit" className="btn btn-black btn-sm">
                Update Password
              </button>
            </form>
          )}
        </section>

        {/* Right: Resume Database Storage & AI Extraction */}
        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">
                <FileText size={18} color="#ff4d00" />
                My Stored Resume
              </h2>
              <p className="card-subtitle">
                Upload your PDF resume or paste text. Stored securely in your account database and parsed by LLM for job matching.
              </p>
            </div>
            {resume && (
              <button type="button" className="btn btn-sm" onClick={handleDeleteResume} title="Delete resume">
                <Trash2 size={13} />
              </button>
            )}
          </div>

          <div className="seg-tabs" style={{ gridTemplateColumns: "1fr 1fr" }}>
            <button
              type="button"
              className={`seg-tab ${resumeMode === "upload" ? "active" : ""}`}
              onClick={() => setResumeMode("upload")}
            >
              <Upload size={14} /> Upload PDF / TXT
            </button>
            <button
              type="button"
              className={`seg-tab ${resumeMode === "paste" ? "active" : ""}`}
              onClick={() => setResumeMode("paste")}
            >
              <FileText size={14} /> Paste Resume Text
            </button>
          </div>

          <form onSubmit={handleUploadResume}>
            {resumeMode === "upload" ? (
              <div
                className="dropzone"
                style={{ marginBottom: 12 }}
                onClick={() => fileInputRef.current?.click()}
              >
                <Upload size={22} color="#ff4d00" />
                <p style={{ margin: "6px 0 2px", fontWeight: 700 }}>
                  {resumeFile ? resumeFile.name : "Tap to select Resume (.pdf, .txt, .md)"}
                </p>
                <p style={{ margin: 0, fontSize: 12, color: "var(--text-muted)" }}>
                  Extracted via pdfplumber/pypdf + Gemini OCR fallback
                </p>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".pdf,.txt,.md,application/pdf,text/plain"
                  style={{ display: "none" }}
                  onChange={(e) => setResumeFile(e.target.files?.[0] ?? null)}
                />
              </div>
            ) : (
              <textarea
                className="textarea"
                style={{ marginBottom: 12 }}
                placeholder="Paste your resume summary, education, projects, skills, and experience..."
                value={resumePaste}
                onChange={(e) => setResumePaste(e.target.value)}
              />
            )}

            {resumeMsg && (
              <div style={{ fontSize: 12.5, fontWeight: 700, color: "#065f46", marginBottom: 8 }}>
                {resumeMsg}
              </div>
            )}

            <button
              type="submit"
              className="btn btn-black"
              style={{ width: "100%" }}
              disabled={
                resumeSaving ||
                (resumeMode === "upload" ? !resumeFile : resumePaste.trim().length < 30)
              }
            >
              <Save size={14} />
              {resumeSaving ? "Parsing & Storing Resume..." : "Save Resume to Database >>"}
            </button>
          </form>

          {resume && (
            <div className="resume-summary-box">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                <span className="display" style={{ fontSize: 14, fontWeight: 800, textTransform: "uppercase" }}>
                  Stored: {resume.filename}
                </span>
                <span className="badge badge-low">{resume.parsed_profile.experience_level}</span>
              </div>
              <p style={{ fontSize: 12.5, color: "var(--text-secondary)", margin: "6px 0 10px" }}>
                {resume.parsed_profile.summary}
              </p>

              {resume.parsed_profile.preferred_roles.length > 0 && (
                <div style={{ marginBottom: 8 }}>
                  <div className="fw-row-label">Recommended Role Tracks</div>
                  <div className="fw-chips">
                    {resume.parsed_profile.preferred_roles.map((r) => (
                      <span key={r} className="badge badge-med">
                        {r}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {resume.parsed_profile.skills.length > 0 && (
                <div>
                  <div className="fw-row-label">Extracted Skills ({resume.parsed_profile.skills.length})</div>
                  <div className="fw-chips">
                    {resume.parsed_profile.skills.map((sk) => (
                      <span key={sk} className="feature-chip mono">
                        {sk}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              <div style={{ marginTop: 10 }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setShowRawResume((v) => !v)}
                >
                  {showRawResume ? "Hide Stored Text" : "View Stored Text"}
                </button>
                {showRawResume && (
                  <pre className="resume-raw-preview">{resume.raw_text_preview}</pre>
                )}
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Bottom Full-Width Section: Tavily + LLM Job Recommendations */}
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">
              <Briefcase size={18} color="#ff4d00" />
              AI Job Recommendations From Your Resume
            </h2>
            <p className="card-subtitle">
              Searches live web listings via Tavily API and ranks roles with Gemini / Groq LLMs based on your stored resume. Click &ldquo;Scan with JobShield&rdquo; on any result to check it for scams.
            </p>
          </div>
          {recommendations?.provider && recommendations.jobs.length > 0 && (
            <span className="badge badge-neutral">{recommendations.provider}</span>
          )}
        </div>

        <form onSubmit={handleRecommendJobs} className="job-filter-bar">
          <div>
            <label className="label">Role Filter (Optional)</label>
            <input
              className="input"
              placeholder={resume?.parsed_profile.preferred_roles?.[0] || "e.g. Python Intern"}
              value={roleOverride}
              onChange={(e) => setRoleOverride(e.target.value)}
            />
          </div>
          <div>
            <label className="label">Location (Optional)</label>
            <input
              className="input"
              placeholder={user.location || "e.g. Bengaluru / India"}
              value={locOverride}
              onChange={(e) => setLocOverride(e.target.value)}
            />
          </div>
          <div>
            <label className="label">Work Mode</label>
            <select
              className="select"
              value={workMode}
              onChange={(e) => setWorkMode(e.target.value as typeof workMode)}
            >
              <option value="any">Any Mode</option>
              <option value="remote">Remote</option>
              <option value="hybrid">Hybrid</option>
              <option value="onsite">Onsite</option>
            </select>
          </div>
          <div style={{ display: "flex", alignItems: "flex-end" }}>
            <button
              type="submit"
              className="btn btn-orange"
              style={{ width: "100%" }}
              disabled={jobsLoading || !resume}
            >
              <Sparkles size={14} />
              {jobsLoading ? "Searching Tavily + AI..." : "Find Matching Jobs >>"}
            </button>
          </div>
        </form>

        {!resume ? (
          <div className="hero-neutral-card" style={{ textAlign: "center", padding: "24px 14px", marginTop: 12 }}>
            Save your resume above first to unlock personalized Tavily + LLM job recommendations.
          </div>
        ) : !recommendations || recommendations.jobs.length === 0 ? (
          <div className="hero-neutral-card" style={{ textAlign: "center", padding: "24px 14px", marginTop: 12 }}>
            Click <strong>Find Matching Jobs &gt;&gt;</strong> to discover open jobs tailored to your resume.
          </div>
        ) : (
          <div className="job-cards-grid">
            {recommendations.jobs.map((job, idx) => {
              const scoreCls =
                job.match_score >= 75 ? "badge-low" : job.match_score >= 50 ? "badge-med" : "badge-neutral";
              return (
                <article key={`${job.url}-${idx}`} className="job-rec-card">
                  <div className="job-rec-head">
                    <div>
                      <h3 className="job-rec-title">{job.title}</h3>
                      <div className="job-rec-meta">
                        <strong>{job.company}</strong> · <MapPin size={12} style={{ verticalAlign: "-2px" }} />{" "}
                        {job.location} · <span className="mono">{job.work_mode}</span>
                      </div>
                    </div>
                    <span className={`badge ${scoreCls}`}>{job.match_score}% Match</span>
                  </div>

                  <p className="job-rec-reason">{job.match_reason}</p>

                  {job.matching_skills.length > 0 && (
                    <div className="fw-chips" style={{ marginBottom: 8 }}>
                      {job.matching_skills.map((s) => (
                        <span key={s} className="fw-pill fw-pill-green">
                          <CheckCircle2 size={11} style={{ marginRight: 3, verticalAlign: "-1px" }} />
                          {s}
                        </span>
                      ))}
                      {job.missing_skills.map((s) => (
                        <span key={s} className="feature-chip mono">
                          +{s}
                        </span>
                      ))}
                    </div>
                  )}

                  {job.snippet && <p className="job-rec-snippet">{job.snippet}</p>}

                  <div className="job-rec-actions">
                    <a
                      href={job.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="btn btn-sm"
                    >
                      <ExternalLink size={13} /> Open ({job.source_domain})
                    </a>
                    <button
                      type="button"
                      className="btn btn-black btn-sm"
                      onClick={() => onScanJobUrl(job.url, job.title, job.company)}
                    >
                      <ShieldCheck size={13} /> Scan with JobShield &gt;&gt;
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
};
