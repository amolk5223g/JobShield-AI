import type {
  AnalysisResponse,
  BatchAnalysisResponse,
  FollowUpResponse,
  ForensicAnalysisResponse,
  HealthResponse,
  ListingDetail,
  ListingSummary,
} from "../types/jobshield";

const API_BASE = String(import.meta.env.VITE_API_BASE ?? "").trim().replace(/\/+$/, "");

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, init);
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
      headers: { "Content-Type": "application/json" },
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
};
