import type {
  AnalysisResponse,
  AuthResponse,
  BatchAnalysisResponse,
  FollowUpResponse,
  ForensicAnalysisResponse,
  HealthResponse,
  JobRecommendationsResponse,
  ListingDetail,
  ListingSummary,
  ProfileMeResponse,
  ResumeRecord,
} from "../types/jobshield";

const API_BASE = String(import.meta.env.VITE_API_BASE ?? "").trim().replace(/\/+$/, "");
const TOKEN_STORAGE_KEY = "jobshield_auth_token";

export function getAuthToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setAuthToken(token: string | null): void {
  try {
    if (token) {
      localStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // ignore storage failures
  }
}

function withAuthHeaders(headers?: HeadersInit): Headers {
  const merged = new Headers(headers);
  const token = getAuthToken();
  if (token && !merged.has("Authorization")) {
    merged.set("Authorization", `Bearer ${token}`);
  }
  return merged;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: withAuthHeaders(init?.headers),
  });
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (body?.detail) detail = String(body.detail);
    } catch {
      // ignore non-json error bodies
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export const apiClient = {
  health(): Promise<HealthResponse> {
    return request<HealthResponse>("/api/health");
  },

  analyzeTextOrUrl(payload: {
    mode?: "auto" | "url" | "text";
    url?: string;
    text?: string;
    title?: string;
    company_name?: string;
    save_baseline?: boolean;
    deep_form_walk?: boolean;
  }): Promise<AnalysisResponse> {
    return request<AnalysisResponse>("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  async analyzeTextOrUrlStream(
    payload: {
      mode?: "auto" | "url" | "text";
      url?: string;
      text?: string;
      title?: string;
      company_name?: string;
      save_baseline?: boolean;
      deep_form_walk?: boolean;
    },
    onProgress?: (event: { stage: string; step: number }) => void
  ): Promise<AnalysisResponse> {
    const res = await fetch(`${API_BASE}/api/analyze/stream`, {
      method: "POST",
      headers: withAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      let detail = `Request failed (${res.status})`;
      try {
        const body = await res.json();
        if (body?.detail) detail = String(body.detail);
      } catch {
        // ignore non-json error bodies
      }
      throw new Error(detail);
    }
    if (!res.body) {
      return this.analyzeTextOrUrl(payload);
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let finalResult: AnalysisResponse | null = null;

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n");
      buffer = lines.pop() ?? "";
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line) continue;
        const msg = JSON.parse(line) as
          | { type: "progress"; stage: string; step: number }
          | { type: "result"; data: AnalysisResponse }
          | { type: "error"; detail?: string };
        if (msg.type === "progress") {
          onProgress?.({ stage: msg.stage, step: msg.step });
        } else if (msg.type === "error") {
          throw new Error(msg.detail || "Analysis failed");
        } else if (msg.type === "result") {
          finalResult = msg.data;
        }
      }
    }

    if (buffer.trim()) {
      const msg = JSON.parse(buffer.trim()) as
        | { type: "result"; data: AnalysisResponse }
        | { type: "error"; detail?: string };
      if (msg.type === "error") {
        throw new Error(msg.detail || "Analysis failed");
      }
      if (msg.type === "result") {
        finalResult = msg.data;
      }
    }

    if (!finalResult) {
      throw new Error("Stream ended before analysis result was received.");
    }
    return finalResult;
  },

  analyzePdf(file: File, title?: string, companyName?: string): Promise<AnalysisResponse> {
    const form = new FormData();
    form.append("file", file);
    if (title) form.append("title", title);
    if (companyName) form.append("company_name", companyName);
    form.append("save_baseline", "true");
    return request<AnalysisResponse>("/api/analyze/pdf", {
      method: "POST",
      body: form,
    });
  },

  submitFollowUp(payload: {
    listing_id: string;
    follow_up_text: string;
    channel: string;
  }): Promise<FollowUpResponse> {
    return request<FollowUpResponse>("/api/follow-up", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  listListings(limit = 30): Promise<{ items: ListingSummary[] }> {
    return request<{ items: ListingSummary[] }>(`/api/listings?limit=${limit}`);
  },

  getListing(listingId: string): Promise<ListingDetail> {
    return request<ListingDetail>(`/api/listings/${listingId}`);
  },

  deleteListing(listingId: string): Promise<{ deleted: boolean; id: string }> {
    return request<{ deleted: boolean; id: string }>(`/api/listings/${listingId}`, {
      method: "DELETE",
    });
  },

  submitReport(payload: {
    listing_id: string;
    report_type?: string;
    reporter_note: string;
    evidence?: Record<string, unknown>;
  }): Promise<{ id: string; listing_id: string; status: string }> {
    return request("/api/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  analyzeForensic(file: File, listingId?: string): Promise<ForensicAnalysisResponse> {
    const form = new FormData();
    form.append("file", file);
    if (listingId) form.append("listing_id", listingId);
    form.append("save_baseline", listingId ? "false" : "true");
    return request<ForensicAnalysisResponse>("/api/analyze-forensic", {
      method: "POST",
      body: form,
    });
  },

  analyzeBatch(file: File, useLlm = false): Promise<BatchAnalysisResponse> {
    const form = new FormData();
    form.append("file", file);
    form.append("use_llm", String(useLlm));
    return request<BatchAnalysisResponse>("/api/analyze-batch", {
      method: "POST",
      body: form,
    });
  },

  batchSampleUrl(): string {
    return `${API_BASE}/api/templates/batch-sample.csv`;
  },

  register(payload: {
    full_name: string;
    email: string;
    password: string;
  }): Promise<AuthResponse> {
    return request<AuthResponse>("/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  login(payload: { email: string; password: string }): Promise<AuthResponse> {
    return request<AuthResponse>("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  getMe(): Promise<ProfileMeResponse> {
    return request<ProfileMeResponse>("/api/auth/me");
  },

  updateProfile(payload: {
    full_name?: string;
    headline?: string;
    location?: string;
    target_roles?: string[];
    skills?: string[];
  }): Promise<ProfileMeResponse> {
    return request<ProfileMeResponse>("/api/profile", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  changePassword(payload: {
    current_password: string;
    new_password: string;
  }): Promise<{ updated: boolean }> {
    return request<{ updated: boolean }>("/api/auth/change-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  uploadResumeFile(file: File): Promise<ResumeRecord> {
    const form = new FormData();
    form.append("file", file);
    return request<ResumeRecord>("/api/resume", {
      method: "POST",
      body: form,
    });
  },

  saveResumeText(payload: {
    raw_text: string;
    filename?: string;
  }): Promise<ResumeRecord> {
    return request<ResumeRecord>("/api/resume/text", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  getResume(): Promise<ResumeRecord | null> {
    return request<ResumeRecord | null>("/api/resume");
  },

  deleteResume(): Promise<{ deleted: boolean }> {
    return request<{ deleted: boolean }>("/api/resume", {
      method: "DELETE",
    });
  },

  recommendJobs(payload: {
    role_override?: string;
    location_override?: string;
    work_mode?: "any" | "remote" | "onsite" | "hybrid";
    max_results?: number;
  }): Promise<JobRecommendationsResponse> {
    return request<JobRecommendationsResponse>("/api/jobs/recommend", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  getSavedJobRecommendations(): Promise<JobRecommendationsResponse> {
    return request<JobRecommendationsResponse>("/api/jobs/recommendations");
  },
};
