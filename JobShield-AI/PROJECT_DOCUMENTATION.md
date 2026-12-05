# JobShield AI — Complete Project Guide & Technical Documentation

> **JobShield AI** is an AI-powered internship and job fraud detection platform. It protects students and job seekers from scams that hide **registration fees, certificate charges, UPI/QR payment traps, or sensitive personal-data harvesting** inside multi-step application forms, recruiter follow-up messages, offer letters, or bulk campus placement spreadsheets.

---

## 1. Why JobShield AI Exists (Simple Overview)

Traditional scam detectors only look at the first page of a job posting. Modern fraudsters bypass simple checks using three common tricks:

1. **Multi-Step Application Traps:** Page 1 looks normal (asks for Name, Email, College). Page 2 asks for internship track. **Page 3 suddenly demands ₹499 for an "internship certificate" or ₹999 "registration fee" via UPI/QR.**
2. **"Free-to-Paid" Bait-and-Switch:** A public job listing says "Free / Stipend ₹25,000", then days later the recruiter messages the candidate on WhatsApp or Telegram asking for a "refundable laptop deposit" or Aadhaar/PAN/OTP.
3. **Fake Offer Letters & Screenshots:** Scammers send Canva-made offer PDFs or QR payment screenshots claiming fake ISO/MSME/AICTE badges.

**JobShield AI solves all three** by combining:
- **Multi-Agent Automation** (inspects text, PDFs, links, screenshots, and even walks multi-step web forms safely with Playwright)
- **Calibrated Machine Learning (XGBoost)** (scores postings across 28 raw + 13 derived signals with transparent log-odds explanations)
- **Drift & Forensic Telemetry** (compares later recruiter messages/documents against the original saved job baseline)

---

## 2. Technology Stack at a Glance

| Layer | Technologies Used | Purpose |
| :--- | :--- | :--- |
| **Backend API** | **FastAPI**, **Uvicorn**, **Pydantic v2**, **Python 3.11+** | Async REST & NDJSON streaming API, strict schema validation |
| **Machine Learning** | **XGBoost**, **scikit-learn**, **pandas**, **NumPy**, **joblib** | Pre-trained binary fraud classifier (`v1.0`), preprocessing pipeline, native log-odds feature contributions |
| **Browser & Web Agents** | **Playwright** (headless Chromium), **HTTPX**, **BeautifulSoup4**, **python-whois**, **Tavily** | Multi-step form walking, JS-rendered page scraping, domain age lookup, web search fallback |
| **Document & Vision OCR** | **pdfplumber**, **pypdf**, **Google Gemini (`google-genai`)**, **Groq (`groq`)**, **Pillow** | PDF text extraction, multimodal image/PDF forensic inspection, structured LLM feature enrichment |
| **Database** | **PostgreSQL (Supabase)** + **SQLite fallback** (`psycopg2-binary`, `sqlite3`) | Stores job baselines, snapshots, follow-up drift logs, and user scam reports |
| **Frontend Dashboard** | **React 18**, **TypeScript 5**, **Vite 6**, **Lucide React**, custom CSS | Interactive Swiss-Telemetry UI with live scan progress, step timeline, charts, and history drawer |
| **Browser Extension** | **Chrome Manifest V3** (`activeTab`, `scripting`, `sidePanel`, `storage`) | Scans already-logged-in tabs (LinkedIn, Internshala, Indeed, Google Forms) directly from DOM |
| **Testing & Deploy** | **Pytest**, **Docker**, **Render** (`render.yaml`), **Vercel**, **Netlify** | Automated end-to-end & mock-browser test suite (`17` tests), cloud deployment ready |

---

## 3. System Architecture (How Everything Connects)

```mermaid
flowchart TD
    UI["Frontend UI (React + Vite) / Chrome Extension / API Client"] --> API["FastAPI Backend (api/main.py)"]
    API --> Router["RouterAgent (url | pdf | text | follow_up)"]

    Router -->|URL| LinkReader["LinkReaderAgent (Playwright / HTTPX / Tavily / WHOIS)"]
    Router -->|URL + Deep Walk| FormWalker["FormWalkerAgent (Playwright 4-Step Sandbox)"]
    Router -->|PDF| PDFReader["PDFReaderAgent (pdfplumber / pypdf / Gemini OCR)"]
    Router -->|Follow-up| Drift["DriftAgent (Baseline vs Follow-up Diff)"]
    API -->|Forensic File| Forensic["ForensicAgent (Gemini Vision + Deterministic Scan)"]
    API -->|CSV / Excel| Batch["BatchScanner (Vectorized Scoring)"]

    LinkReader --> Analyst["AnalystAgent (Deterministic Rules + Gemini/Groq LLM)"]
    FormWalker --> Analyst
    PDFReader --> Analyst
    Forensic --> Analyst
    Drift --> Analyst

    Analyst -->|28 Structured Raw Features| ML["XGBoost ML Engine (ml/predict.py)"]
    Batch -->|Vectorized DataFrame| ML
    ML -->|Score, Risk Category, Log-Odds| API
    API <--> DB["DatabaseManager (Supabase PostgreSQL / SQLite)"]
```

---

## 4. All Features Explained (Easy Guide + Tech Details)

### Feature 1: Live Posting Scanner (Text, URL, or PDF)
- **What it does for users:** Paste any job description, drop an offer/job PDF, or enter a job URL to immediately get a **Fraud Probability (%)**, risk badge (**Low / Medium / High Risk**), **XGBoost Log-Odds Curve**, and plain-English red flags.
- **Preset Benchmarks:** Includes one-click demo buttons (`LEGIT CORP`, `BAIT BASELINE`, `SCAM ALERT >>`) inside [InputHub.tsx](file:///d:/mini_p_final/jobshield/JobShield-AI/frontend/src/components/InputHub.tsx) to test the pipeline instantly.
- **How it works under the hood:**
  - `RouterAgent` ([router_agent.py](file:///d:/mini_p_final/jobshield/JobShield-AI/agents/router_agent.py)) classifies input as `url`, `pdf`, `text`, or `follow_up`.
  - `LinkReaderAgent` ([link_reader_agent.py](file:///d:/mini_p_final/jobshield/JobShield-AI/agents/link_reader_agent.py)) fetches pages with Playwright/HTTPX, checks email domains (`Corporate` vs `Free` like Gmail/Yahoo), checks LinkedIn/social links, and runs WHOIS domain age lookup.
  - `PDFReaderAgent` ([pdf_reader_agent.py](file:///d:/mini_p_final/jobshield/JobShield-AI/agents/pdf_reader_agent.py)) reads text via `pdfplumber` → `pypdf` fallback → Gemini OCR fallback for scanned PDFs.
  - `AnalystAgent` ([analyst_agent.py](file:///d:/mini_p_final/jobshield/JobShield-AI/agents/analyst_agent.py)) combines deterministic regex/keyword scoring with Gemini (`gemini-3.1-flash-lite`) or Groq (`openai/gpt-oss-120b`) structured JSON extraction to populate the 28 ML fields.

---

### Feature 2: Interactive Multi-Step Form-Walker Agent (**Deep Form-Walk Check**)
- **What it does for users:** Instead of stopping at a job's landing page, the agent opens the application form in a safe, isolated headless browser and steps through up to **4 form pages** to catch fees or credential traps hidden on later pages.
- **Key User Controls & Visuals:**
  - **Deep Form-Walk Check Toggle** in the **URL** tab (on by default for non-ATS sites; can be turned off anytime).
  - **ATS Read-Only Auto-Protection:** Automatically disables interactive walking and displays a read-only notice for established Applicant Tracking Systems (`greenhouse.io`, `lever.co`, `myworkdayjobs.com`, `workday.com`, `ashbyhq.com`, `smartrecruiters.com`).
  - **Live Progress Stream:** Streams real-time stage updates (`Connecting to application website` → `Inspecting Page 1` → `Checking form fields` → `Navigating to next step` → `Inspecting hidden application requirements` → `Generating final risk assessment`) via `POST /api/analyze/stream` (NDJSON) so the UI never fakes progress.
  - **Application Form Investigation Timeline** ([FormWalkTimeline.tsx](file:///d:/mini_p_final/jobshield/JobShield-AI/frontend/src/components/FormWalkTimeline.tsx)):
    - **Green:** Inspected page with no traps or sensitive data issues.
    - **Yellow:** Privacy/security warning (e.g., premature Aadhaar or PAN request).
    - **Red:** Critical payment trap or credential theft trigger (e.g., ₹499 certificate fee, UPI/QR demand, OTP, password, bank/card input).
    - **Gray:** Gated or uninspected step (CAPTCHA, login wall, blocked SSRF).
  - **Screenshot Evidence Viewer:** Automatically captures a compressed JPEG screenshot of the exact page where a trap appeared and attaches it inside an expandable evidence card on that step.
- **How it works safely under the hood ([form_walker_agent.py](file:///d:/mini_p_final/jobshield/JobShield-AI/agents/form_walker_agent.py), [url_security.py](file:///d:/mini_p_final/jobshield/JobShield-AI/agents/url_security.py)):**
  - **Isolated Session:** Fresh Chromium context per scan with zero cookies/auth, `accept_downloads=False`, and images/videos/fonts/ad-trackers blocked.
  - **Strict SSRF Defense:** Validates scheme (`http`/`https` only), hostnames, IP literals, DNS records, NAT64 `64:ff9b::/96` embedded IPv4s, and every HTTP `3xx` redirect hop via `route.fetch(max_redirects=0)` before Chromium ever connects. Blocks `localhost`, private LANs, link-local, and `169.254.169.254` metadata endpoints.
  - **Synthetic Sandbox Persona:** Uses fixed fake details (`TEST_PERSONA`: `Test Applicant`, `sandbox.check@example.com`, `9000000000`, `Bengaluru, Karnataka`, `ABC Institute of Technology`) only for basic fields. **Never** uploads files, accepts legal/consent checkboxes, invents Aadhaar/PAN/eligibility answers, or clicks `Submit Application` / `Pay Now`.
  - **Immediate Stop Triggers:** Halts instantly on mandatory fees, certificate/training fees, security deposits, UPI/QR demands, payment gateway redirects, OTPs, passwords, or bank/card credentials, passing verified evidence to `AnalystAgent` and `predict_job()`.

---

### Feature 3: Free-to-Paid Bait-and-Switch Drift Tracker
- **What it does for users:** After saving any job posting as a baseline, if a recruiter later messages you on WhatsApp, Email, Telegram, or SMS asking for money or personal documents, paste that follow-up message into [BaitAndSwitchTracker.tsx](file:///d:/mini_p_final/jobshield/JobShield-AI/frontend/src/components/BaitAndSwitchTracker.tsx). JobShield shows:
  - Baseline probability vs. new follow-up probability (`+XX.X% DRIFT`)
  - Drift severity (`None`, `Low`, `Moderate`, `Critical`)
  - Visual 4-stage Escalation Window (`Baseline → Channel → Fee Trigger → Verdict`)
  - Field-by-field diff table showing exactly what changed (e.g., `payment_required` flipped `0 → 1`, `registration_fee` jumped `0 → 1999`)
  - **Flag** button to record a scam report to the listing's audit log.
- **How it works under the hood ([drift_agent.py](file:///d:/mini_p_final/jobshield/JobShield-AI/agents/drift_agent.py)):**
  - Runs `AnalystAgent` on both the follow-up alone and combined `(baseline + follow-up)` text, escalates risk signals (`payment_required`, `registration_fee`, `phishing_language_score`, `urgency_score`, informal channel penalties for WhatsApp/Telegram), re-runs `predict_job()`, and computes `DriftReport`.

---

### Feature 4: Forensic Offer & Screenshot Analyzer
- **What it does for users:** Upload suspicious `.png`, `.jpg`, `.jpeg`, `.webp` screenshots (e.g., WhatsApp payment instructions or UPI QR prompts) or offer letter `.pdf` files in [ForensicScanner.tsx](file:///d:/mini_p_final/jobshield/JobShield-AI/frontend/src/components/ForensicScanner.tsx). Optionally compare the document against a saved baseline listing to trigger drift detection!
- **Outputs:**
  - Forensic Verdict (`Clean`, `Suspicious`, `High-Risk Fraud`)
  - Categorized flags: **Visual Flags** (fake ISO/MSME/Govt badges, no-interview spot offers), **PII Traps** (Aadhaar, PAN, bank/IFSC, OTP, passport), and **Payment Traps** (fees, deposits, UPI/QR)
  - Extracted OCR text + full XGBoost risk gauge.
- **How it works under the hood ([forensic_agent.py](file:///d:/mini_p_final/jobshield/JobShield-AI/agents/forensic_agent.py)):**
  - Uses Gemini Multimodal vision API (with `PDFReaderAgent` + deterministic regex fallback if offline/no key), enforces payment/PII/visual flags into the 28-field vector, scores via `predict_job()`, and optionally runs `DriftAgent.finalize_report`.

---

### Feature 5: Batch Placement Drive CSV / Excel Scanner
- **What it does for users:** Campus placement cells or students can upload `.csv` or `.xlsx` files containing up to **1,000 job/internship postings** in [BatchScanner.tsx](file:///d:/mini_p_final/jobshield/JobShield-AI/frontend/src/components/BatchScanner.tsx) and score all of them in milliseconds.
- **Key capabilities:**
  - Auto-detects **Raw Posting** spreadsheets (`title`, `company`, `description`, `stipend`, `registration_fee`, `contact_email`, `apply_link`) vs **Structured 28-Field** spreadsheets.
  - Optional toggle for LLM enrichment on raw rows (or keep unchecked for instant deterministic + XGBoost speed).
  - Filter by risk category (`High Risk`, `Medium Risk`, `Low Risk`), search keywords, sort by probability, and **Export Flagged CSV**.
  - Provides a downloadable template via `/api/templates/batch-sample.csv`.
- **How it works under the hood ([batch_scanner.py](file:///d:/mini_p_final/jobshield/JobShield-AI/agents/batch_scanner.py)):**
  - Parses CSV/Excel with `pandas` & `openpyxl`, maps all rows into valid feature dicts, and executes a single vectorized `predict_job(records_list)` call.

---

### Feature 6: Chrome Extension (Authenticated Live DOM Scanner)
- **What it does for users:** Many portals (LinkedIn, Internshala, Indeed, private Google Forms) require you to be logged in. Server-side scrapers cannot access your private session—so the Chrome Extension runs directly inside your browser Side Panel!
- **How it works under the hood ([chrome-extension/](file:///d:/mini_p_final/jobshield/JobShield-AI/chrome-extension/manifest.json)):**
  - Built on **Chrome Manifest V3** (`background.js`, `content.js`, `sidepanel.html`, `sidepanel.js`, `sidepanel.css`).
  - Clicking **Scan Current Page** injects `content.js` to strip nav/footer/scripts, extract visible page text and `mailto:`/regex emails, and `POST`s them to `/api/analyze` (`source_method = "chrome_dom"`).
  - Clicking **Track Free Internship** saves the baseline to the backend (`save_baseline: true`) and stores the listing ID locally in `chrome.storage.local`.

---

### Feature 7: Saved History & Audit Log Drawer
- **What it does for users:** Click **History** in the top bar (or bottom mobile nav) to reopen any previously scanned listing, reload its features/indicators/form-walk trace, track new follow-up messages against it, or delete old entries ([HistoryDrawer.tsx](file:///d:/mini_p_final/jobshield/JobShield-AI/frontend/src/components/HistoryDrawer.tsx)).

---

## 5. How the Machine Learning Engine Works

The ML engine ([ml/predict.py](file:///d:/mini_p_final/jobshield/JobShield-AI/ml/predict.py), [ml/feature_engineering.py](file:///d:/mini_p_final/jobshield/JobShield-AI/ml/feature_engineering.py)) is completely independent of any LLM and always produces reproducible statistical scores:

1. **28 Raw Inputs (`ExtractedPostingFeatures`):**
   - **14 Numeric:** `company_age`, `domain_age_months`, `stipend`, `registration_fee`, `job_description_length`, `grammatical_errors`, `vague_description_score`, `urgency_score`, `keyword_spam_score`, `recruiter_experience_years`, `recruiter_response_time_hours`, `emotional_manipulation_score`, `phishing_language_score`, `trust_signal_score`.
   - **7 Binary (`0`/`1`):** `linkedin_presence`, `website_available`, `verification_status`, `payment_required`, `fake_certificate_offer`, `suspicious_email_domain`, `social_media_presence`.
   - **7 Categorical:** `internship_title`, `employment_type`, `work_mode`, `industry`, `location`, `company_size`, `recruiter_email_type`.
2. **13 Derived Features (`JobShieldFeatures`):**
   - `missing_company_age`, `missing_stipend`, `missing_trust_signal`, `missing_company_info_count`, `has_registration_fee`, `log_registration_fee`, `log_stipend`, `domain_age_years`, `new_domain`, `short_description`, `red_flag_count`, `text_risk_mean`, `text_risk_max`.
3. **Training & Selected Model Performance ([model_metadata.json](file:///d:/mini_p_final/jobshield/JobShield-AI/trained_models/model_metadata.json), [evaluation_metrics.json](file:///d:/mini_p_final/jobshield/JobShield-AI/trained_models/evaluation_metrics.json)):**
   - Trained on `emscad.csv` (1,000,000 rows; 300k train, 100k validation, 200k test; 22.196% fraudulent postings).
   - Benchmarked LogisticRegression, LinearSVM, RandomForest, XGBoost, and LightGBM; selected **XGBoost (`v1.0`)**.
   - **Test Set Metrics** (at validation-tuned threshold `0.6994`):
     - **Accuracy:** `91.72%` | **Precision:** `80.39%` | **Recall:** `82.92%` | **F1:** `0.8163`
     - **ROC-AUC:** `0.9687` | **PR-AUC:** `0.9088`
     - **Temporal Robustness ROC-AUC:** `0.9688`
4. **Risk Category Mapping:**
   - `fraud_probability >= 0.6994` → **High Risk** (`Fraudulent`)
   - `fraud_probability >= 0.3497` (`threshold / 2`) → **Medium Risk** (`Legitimate`, caution advised)
   - `< 0.3497` → **Low Risk** (`Legitimate`)
5. **Explainability ([ml/explainability.py](file:///d:/mini_p_final/jobshield/JobShield-AI/ml/explainability.py)):**
   - Computes per-prediction native XGBoost log-odds feature contributions (`pred_contribs=True`) for the top 5 drivers (`model_indicators`), alongside deterministic `input_signals`.

---

## 6. Backend API Endpoints & Database Tables

### API Endpoints ([api/main.py](file:///d:/mini_p_final/jobshield/JobShield-AI/api/main.py))

| Method & Path | Purpose |
| :--- | :--- |
| `GET /api/health` | Returns API status, ML model metadata, DB backend (`postgresql` or `sqlite`), and LLM/Tavily provider config status |
| `POST /api/analyze` | Analyzes URL (`deep_form_walk: true/false`) or raw text; returns `AnalysisResponse` + `form_walk` |
| `POST /api/analyze/stream` | Streams real-time NDJSON Form-Walker progress events followed by final `AnalysisResponse` |
| `POST /api/analyze/pdf` | Parses uploaded `.pdf` job/offer file (`<= 15 MB`) and runs ML scoring |
| `POST /api/analyze/structured` | Directly scores a structured 28-field JSON posting via `predict_job()` |
| `POST /api/follow-up` (or `/api/followup`) | Evaluates a follow-up recruiter message against a saved `listing_id` baseline |
| `POST /api/analyze-forensic` | Multimodal + rule-based inspection of `.png`, `.jpg`, `.jpeg`, `.webp`, `.pdf` files |
| `POST /api/analyze-batch` | Vectorized batch risk scoring for `.csv` / `.xlsx` / `.xls` placement sheets |
| `GET /api/templates/batch-sample.csv` | Downloads a sample CSV compatible with the Batch Scanner |
| `GET /api/listings` / `GET /api/listings/{id}` / `DELETE /api/listings/{id}` | Lists, inspects, or deletes saved baseline listings |
| `POST /api/reports` | Saves a user fraud flag/report against a listing |

### Database Tables ([supabase_schema.sql](file:///d:/mini_p_final/jobshield/JobShield-AI/supabase_schema.sql), [database.py](file:///d:/mini_p_final/jobshield/JobShield-AI/api/database.py))
- **`listings`**: Master record for each saved posting (`title`, `company_name`, `source_type`, `source_url`, `raw_text`, `extracted_features`, `ml_result`, `fraud_probability`, `risk_category`, `prediction`, `agent_trace`).
- **`snapshots`**: Baseline and follow-up historical snapshots linked to `listings`.
- **`follow_ups`**: Stores Free-to-Paid drift checks (`prob_delta`, `bait_and_switch_detected`, `drift_severity`, `changed_fields`, `drift_reasons`).
- **`reports`**: User-flagged scam audit reports and evidence JSON.

---

## 7. Repository Structure

```text
jobshield/
├── README.md
├── render.yaml                         # Render deployment blueprint
├── JobShield_AI_Complete_Pipeline.ipynb# Model training & evaluation notebook
└── JobShield-AI/
    ├── agents/
    │   ├── schemas.py                  # Pydantic v2 contracts (28 ML fields, FormWalk, Drift, Forensic, Batch)
    │   ├── router_agent.py             # Input classifier (url | pdf | text | follow_up)
    │   ├── url_security.py             # SSRF validator (incl. NAT64) + ATS domain protection
    │   ├── link_reader_agent.py        # Playwright / HTTPX / Tavily / WHOIS extractor
    │   ├── form_walker_agent.py        # Bounded 4-step Playwright form investigator + screenshot capture
    │   ├── pdf_reader_agent.py         # pdfplumber / pypdf / Gemini OCR reader
    │   ├── analyst_agent.py            # Deterministic rules + Gemini/Groq feature mapper
    │   ├── drift_agent.py              # Free-to-Paid bait-and-switch diff engine
    │   ├── forensic_agent.py           # Multimodal offer letter & screenshot inspector
    │   ├── batch_scanner.py            # Vectorized CSV/Excel scanner
    │   └── orchestrator.py             # Master multi-agent pipeline coordinator
    ├── api/
    │   ├── main.py                     # FastAPI app & all REST/streaming routes
    │   └── database.py                 # PostgreSQL (Supabase) + automatic SQLite fallback
    ├── ml/
    │   ├── feature_engineering.py      # 28 raw -> 41 engineered features transformer
    │   ├── evaluate.py                 # Precision-recall threshold tuning & metrics
    │   ├── explainability.py           # Native log-odds contributions + input rule signals
    │   └── predict.py                  # Singleton inference entry point predict_job()
    ├── trained_models/                 # Serialized XGBoost joblib model + JSON metadata/metrics
    ├── frontend/
    │   └── src/
    │       ├── App.tsx                 # Main workspace shell (Live, Forensic, Batch, History)
    │       ├── api/client.ts           # Typed REST & NDJSON stream client
    │       ├── types/jobshield.ts      # TypeScript interfaces matching backend schemas
    │       ├── components/
    │       │   ├── InputHub.tsx        # Text/URL/PDF intake + Deep Form-Walk toggle & live progress
    │       │   ├── FormWalkTimeline.tsx# Step-by-step trace timeline & screenshot evidence viewer
    │       │   ├── RiskGauge.tsx       # Probability gauge, ML verdict & agent sector timings
    │       │   ├── IndicatorsPanel.tsx # Log-odds curve & 28-field inspector
    │       │   ├── BaitAndSwitchTracker.tsx # Follow-up drift tracker & scam reporter
    │       │   ├── ForensicScanner.tsx # Screenshot/PDF forensic workspace
    │       │   ├── BatchScanner.tsx    # Bulk CSV/Excel scanner & exporter
    │       │   └── HistoryDrawer.tsx   # Saved baselines drawer
    │       └── styles/                 # Swiss Motorsport Telemetry theme & component CSS
    ├── chrome-extension/               # Manifest V3 live DOM scanner Side Panel
    ├── tests/
    │   ├── test_form_walker.py         # 12 mock-form Playwright scenarios + SSRF + streaming API tests
    │   └── test_new_features.py        # Forensic, Batch CSV, and Chrome Extension tests
    ├── requirements.txt
    ├── supabase_schema.sql
    ├── Dockerfile / Procfile / DEPLOYMENT.md
    └── .env.example
```

---

## 8. Quick Setup, Running & Testing

### 1. Configure Environment Variables
Copy `.env.example` to `.env` inside `JobShield-AI/`:
- Optional AI enrichment keys: `GEMINI_API_KEY`, `GROQ_API_KEY`, `TAVILY_API_KEY` *(the app still works deterministically without any API keys using local rules + the pre-trained XGBoost model)*.
- Optional database: `DATABASE_URL` / `SUPABASE_URL` / `SUPABASE_KEY` *(automatically falls back to local `jobshield_local.db` SQLite if unset)*.

### 2. Install Dependencies & Run Backend
```powershell
cd D:\mini_p_final\jobshield\JobShield-AI
pip install -r requirements.txt
python -m playwright install chromium
uvicorn api.main:app --host 127.0.0.1 --port 8000 --reload
```

### 3. Run Frontend Dashboard
```powershell
cd D:\mini_p_final\jobshield\JobShield-AI\frontend
npm install
npm run dev
```
Visit **`http://localhost:5173`**.

### 4. Load Chrome Extension (Optional)
1. Open `chrome://extensions` in Chrome and enable **Developer mode**.
2. Click **Load unpacked** and select `D:\mini_p_final\jobshield\JobShield-AI\chrome-extension`.
3. Open the Side Panel on any job page and verify the Backend API URL is set to `http://localhost:8000`.

### 5. Run Automated Tests & Frontend Build
```powershell
cd D:\mini_p_final\jobshield\JobShield-AI
pytest -v
cd frontend
npm run build
```
*(Verified passing: 17/17 pytest cases across `test_form_walker.py` and `test_new_features.py`, plus zero-error `tsc -b && vite build`.)*
