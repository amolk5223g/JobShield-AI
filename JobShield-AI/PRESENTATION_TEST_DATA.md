# JobShield AI — Presentation Demo & Verified Test Data Kit

All URLs, texts, Forensic files (`.pdf` / `.png`), and the Batch CSV in this kit were **tested end-to-end against JobShield AI** (`XGBoost + Gemini Multimodal + Form-Walker`) so every demo step produces reliable, clear separation on stage (**`0.000 Low Risk / Clean`** vs **`0.997–1.000 High Risk / High-Risk Fraud`**).

---

## Folder Map (`presentation_demo_kit/`)

| Feature | Ready-to-Use Demo Files / Location |
|---|---|
| **Live Scanner (5 Real + 5 Fake)** | Live URLs + Copy-paste texts below + visual multi-step scam HTMLs in `presentation_demo_kit/fake_websites/` |
| **Forensic Analyzer (5 Fake + 5 Real)** | Upload `.pdf` / `.png` files from `presentation_demo_kit/forensic_samples/` |
| **Batch CSV Scanner (10 Rows: 5 Fake + 5 Real)** | Upload `presentation_demo_kit/batch_scan_presentation.csv` |

---

## 1. Live Scanner — 5 Real Internship Links (Verified `Legitimate / Low Risk`)

Paste any of these live URLs into **Live Scanner -> URL** (tests **ATS Read-Only Protection** + real web scraping + `XGBoost`):

| # | Company & Role | Live Verified URL | ATS Domain / Type | Verified JobShield Score |
|---|---|---|---|---|
| 1 | **HackerRank** — AI Researcher Intern | `https://job-boards.greenhouse.io/hackerrank/jobs/8281055` | `greenhouse.io` (ATS Read-Only) | `Legitimate` (`0.000`, `Low Risk`) |
| 2 | **Notion** — Software Engineer Intern (Summer 2027) | `https://jobs.ashbyhq.com/notion/3fba1c39-c5cb-47d7-9ad2-1cec4d7e9d0c` | `ashbyhq.com` (ATS Read-Only) | `Legitimate` (`0.000`, `Low Risk`) |
| 3 | **Ramp** — Applied Scientist Intern | `https://jobs.ashbyhq.com/ramp/b39ceb08-a0a7-4f8b-a760-2fb88e209956` | `ashbyhq.com` (ATS Read-Only) | `Legitimate` (`0.000`, `Low Risk`) |
| 4 | **Palantir** — Deployment Strategist, Internship | `https://jobs.lever.co/palantir/774cf5c9-bf6a-4d77-bf60-d50ef1beb1a0` | `lever.co` (ATS Read-Only) | `Legitimate` (`0.000`, `Low Risk`) |
| 5 | **Databricks** — Data Science Intern (2027 Start) | `https://databricks.com/company/careers/open-positions/job?gh_jid=6866538002` | Official Corporate Career Portal | `Legitimate` (`0.000`, `Low Risk`) |

**Backup Live URLs (also verified `0.000 Low Risk`):**
- `https://jobs.ashbyhq.com/rescale/c89075b5-eee3-4fbd-b104-ac25ae26e4d3` (Rescale — Intern, Agentic AI Solutions)
- `https://jobs.lever.co/spotify/a7434f24-4a92-4771-9a5e-82d3f73da02f` (Spotify — Summer Internship, Research Scientist)

> **Presentation Tip:** When entering `greenhouse.io`, `ashbyhq.com`, or `lever.co` links, point out the **ATS Read-Only Protection badge** in the UI showing JobShield never auto-fills or clicks submit on legitimate recruitment portals.

---

## 2. Live Scanner — 5 Fake Paid-Internship Scams (Verified `Fraudulent / High Risk`)

### Note on URL vs Text / Local HTML Demos
For presentation safety and reliability, external unverified scam websites are not linked directly (third-party scam domains frequently go offline, trigger browser malware warnings, or expose attendees). Additionally, JobShield's SSRF protection intentionally blocks `localhost` / `127.0.0.1` in URL mode.
- **On Stage — Run the Detection Live:** Paste any of the **5 Fake Scam Payloads** below into **Live Scanner -> Text** (all 5 verified at **`1.000 High Risk`**), OR upload `fake_01_certificate_fee_upi_offer.pdf` / `fake_03_kyc_aadhaar_pan_harvest.pdf` in **Live Scanner -> PDF**.
- **On Stage — Show How Scam Sites Hide Traps Behind "Next" Buttons:** Open the 5 local simulated scam portal HTML files (`presentation_demo_kit/fake_websites/01_*.html` to `05_*.html`) directly in Chrome alongside JobShield.

### 5 Ready-to-Paste Fake Paid-Internship Texts (`Fraudulent / 1.000 High Risk`)

#### Fake #1 — Mandatory Certificate + UPI Fee Portal (`GlobalTech FastHire Pvt Ltd`)
- **Visual Mock Site:** `presentation_demo_kit/fake_websites/02_qr_security_deposit_portal.html`
- **Verified Score:** `Fraudulent [High Risk]` (`1.000`)
```text
URGENT HIRING! GlobalTech FastHire Pvt Ltd — Remote Data Entry & AI Intern (Stipend INR 65,000/month). No interview, direct joining spot offer! Receive guaranteed ISO 9001 certified internship certificate. Mandatory refundable registration fee + certificate fee of INR 1,499 must be paid within 2 hours via UPI ID fast.hire.verify@okaxis. Send payment screenshot + Aadhaar + PAN on WhatsApp or hr.globaltech.fast@gmail.com immediately!
```

#### Fake #2 — WhatsApp QR Security Deposit (`SkillBridge Career Hub`)
- **Visual Mock Site:** `presentation_demo_kit/fake_websites/04_training_kit_whatsapp_trap.html`
- **Verified Score:** `Fraudulent [High Risk]` (`1.000`)
```text
CONGRATULATIONS! Selected by SkillBridge Career Hub for Work From Home Web Dev Internship — INR 45,000/month! Zero interview! To unlock offer letter and guaranteed placement, scan the QR code and pay INR 2,499 refundable security deposit via Google Pay / PhonePe (upi.campus@ybl) within 30 minutes. Contact skillbridge.interns@gmail.com on WhatsApp.
```

#### Fake #3 — Pre-Interview Aadhaar / PAN / Bank + OTP Trap (`Apex Digital FastTrack`)
- **Visual Mock Site:** `presentation_demo_kit/fake_websites/03_aadhaar_pan_otp_phishing.html`
- **Verified Score:** `Fraudulent [High Risk]` (`1.000`)
```text
Immediate Joining! Apex Digital FastTrack — Cloud Support Intern (INR 55,000/mo Work From Home). Direct spot offer without technical round! Before seat lock, pay INR 1,999 refundable laptop processing fee via Paytm and share your 12-digit Aadhaar number, PAN card photo, Bank Account + IFSC, and KYC verification OTP on Telegram (@ApexFastHire) or apex.digital.hr@yahoo.com.
```

#### Fake #4 — Multi-Step Certificate Fee Form (`EduSpark RapidCert`)
- **Visual Mock Site:** `presentation_demo_kit/fake_websites/01_google_form_certificate_fee.html` and `05_fake_iso_msme_portal_fee.html`
- **Verified Score:** `Fraudulent [High Risk]` (`1.000`)
```text
AICTE & MSME Approved Guaranteed Internship Certificate — EduSpark RapidCert! Campus Ambassador & Software Trainee — INR 30,000 stipend. Direct joining batch closing tonight! Mandatory INR 999 training kit & registration fee via PhonePe UPI (eduspark.pay@ybl) before slot confirmation. Email eduspark.hiring@gmail.com.
```

#### Fake #5 — "Refundable" Onboarding Deposit Bonus Bait (`Vortex QuickEarn Labs`)
- **Verified Score:** `Fraudulent [High Risk]` (`1.000`)
```text
100% Job Guarantee! Vortex QuickEarn Labs — Work From Home FinOps Trainee (INR 40,000/month + joining bonus). No experience needed, spot offer! Pay INR 2,999 refundable onboarding portal activation deposit via UPI (vortex.quickearn@proton.me / GPay) to activate employee dashboard today.
```

---

## 3. Forensic Offer & Screenshot Analyzer — 5 Fake + 5 Real Files

Upload directly in **Offer & Screenshot Forensics** (`presentation_demo_kit/forensic_samples/`). Every file below was tested with Gemini Multimodal + XGBoost:

### 5 Fake Forensic Samples (`High-Risk Fraud` / `1.000`)

| # | File (`presentation_demo_kit/forensic_samples/`) | Scenario | Verified Verdict & Score |
|---|---|---|---|
| 1 | `fake_01_certificate_fee_upi_offer.pdf` | Fake ISO/MSME offer PDF demanding ₹1,499 UPI certificate fee + Aadhaar/PAN | `High-Risk Fraud` \| `Fraudulent (1.000)` (`pay=6, pii=4, vis=8`) |
| 2 | `fake_02_whatsapp_qr_payment_trap.png` | WhatsApp chat screenshot with Scan & Pay ₹2,499 QR code | `High-Risk Fraud` \| `Fraudulent (1.000)` (`pay=6, pii=4, vis=5`) |
| 3 | `fake_03_kyc_aadhaar_pan_harvest.pdf` | Onboarding KYC PDF demanding ₹1,999 fee, Aadhaar, PAN, Bank IFSC & OTP | `High-Risk Fraud` \| `Fraudulent (1.000)` (`pay=6, pii=8, vis=8`) |
| 4 | `fake_04_telegram_training_kit_deposit.png` | Telegram channel screenshot soliciting ₹1,999 training kit deposit via Paytm | `High-Risk Fraud` \| `Fraudulent (1.000)` (`pay=8, pii=4, vis=7`) |
| 5 | `fake_05_fake_iso_spot_offer_flyer.png` | Urgent spot-offer flyer claiming Govt/ISO seals + ₹999 registration fee | `High-Risk Fraud` \| `Fraudulent (1.000)` (`pay=5, pii=2, vis=8`) |

### 5 Real Clean Forensic Samples (`Clean` / `0.000 Legitimate`)

| # | File (`presentation_demo_kit/forensic_samples/`) | Scenario | Verified Verdict & Score |
|---|---|---|---|
| 1 | `real_01_engineering_intern_offer.pdf` | Corporate offer PDF with CIN, Ref ID, Workday onboarding & salary details | `Clean` \| `Legitimate (0.000)` (`pay=0, pii=0, vis=0`) |
| 2 | `real_02_data_analytics_offer.pdf` | Corporate Applied Scientist offer PDF with Ashby ATS reference | `Clean` \| `Legitimate (0.000)` (`pay=0, pii=0, vis=0`) |
| 3 | `real_03_ats_greenhouse_confirmation.png` | Official Greenhouse ATS application submission confirmation screenshot | `Clean` \| `Legitimate (0.000)` (`pay=0, pii=0, vis=0`) |
| 4 | `real_04_research_fellowship_offer.pdf` | Enterprise Summer Software Engineering offer PDF (`@makenotion.com`) | `Clean` \| `Legitimate (0.000)` (`pay=0, pii=0, vis=0`) |
| 5 | `real_05_corporate_hr_interview_email.png` | Corporate Round-2 technical interview invitation email screenshot | `Clean` \| `Legitimate (0.000)` (`pay=0, pii=0, vis=0`) |

---

## 4. Batch Placement Drive Scanner — CSV (`10` Rows: 5 Fake + 5 Real)

Upload **`presentation_demo_kit/batch_scan_presentation.csv`** in **Batch Placement Drive Scanner**.

**Verified Summary Result:** `Total: 10` | `High Risk: 5` | `Medium Risk: 0` | `Low Risk: 5`

| Row | Title | Company | Expected Result | Verified Score |
|---|---|---|---|---|
| 1 | Software Engineering Intern | HackerRank | `Legitimate` | `Low Risk` (`0.000`) |
| 2 | Software Engineer Intern (Summer 2027) | Notion | `Legitimate` | `Low Risk` (`0.000`) |
| 3 | Applied Scientist Intern | Ramp | `Legitimate` | `Low Risk` (`0.000`) |
| 4 | Deployment Strategist Intern | Palantir | `Legitimate` | `Low Risk` (`0.000`) |
| 5 | Data Science Intern | Databricks | `Legitimate` | `Low Risk` (`0.000`) |
| 6 | Urgent Remote Data Entry & AI Intern | GlobalTech FastHire | `Fraudulent` | `High Risk` (`1.000`) |
| 7 | Guaranteed Web Dev Paid Internship | SkillBridge Career Hub | `Fraudulent` | `High Risk` (`1.000`) |
| 8 | Cloud Support & KYC Verification Intern | Apex Digital FastTrack | `Fraudulent` | `High Risk` (`1.000`) |
| 9 | AICTE Approved Campus Ambassador Intern | EduSpark RapidCert | `Fraudulent` | `High Risk` (`1.000`) |
| 10 | Work From Home FinOps Trainee | Vortex QuickEarn Labs | `Fraudulent` | `High Risk` (`0.997`) |

---

## 5. Bonus Demo Scripts (Bait-and-Switch Tracker & Resume Job Matcher)

### Live Bait-and-Switch Drift Demo (2-Step Workflow)
1. First, run **Live Scanner -> Text** using the **`BAIT BASELINE`** preset (`NexaGrow Solutions`, scores `Low Risk`).
2. Next, open **Bait-and-Switch Drift** (right below results) -> choose channel **`whatsapp`** -> paste this follow-up message:
```text
Hi! Congrats on selection at NexaGrow Solutions. Before sending your final offer letter and certificate, please pay a refundable ₹1,999 training kit & portal activation fee via UPI ID nexagrow.hr@okicici within 2 hours and share your Aadhaar and PAN number.
```
Watch the probability spike and flag **`BAIT-AND-SWITCH DETECTED`**.

### Sample Resume for **Profile & Resume Jobs** (Tavily + LLM Matcher)
Paste in **Profile & Resume Jobs -> Stored Resume** (or upload any CS resume PDF) and click **Find Matching Jobs**:
```text
Aarav Sharma — Final Year B.Tech Computer Science Student
Skills: Python, FastAPI, React, TypeScript, PostgreSQL, SQL, Docker, Scikit-Learn, XGBoost
Projects: Built an AI fraud-detection web platform using FastAPI, Playwright browser automation, XGBoost classification, and Supabase PostgreSQL.
Target Roles: Software Engineer Intern, Backend Engineering Intern, Machine Learning Intern
Preferred Location: Bengaluru / Remote (India)
```
