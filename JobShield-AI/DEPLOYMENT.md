# JobShield AI — Production Deployment Guide (Render + Vercel / Netlify)

## Architecture Overview
- **Backend API (`JobShield-AI/`)**: FastAPI + XGBoost (`ml/`, `trained_models/`) + Multi-Agent Pipeline (`agents/`). Needs Python 3.11+ and `scikit-learn` / `xgboost` (`render.yaml` / `Dockerfile`).
- **Database**: Supabase PostgreSQL (`supabase_schema.sql`), with automatic SQLite fallback if `DATABASE_URL` is unset.
- **Frontend (`JobShield-AI/frontend/`)**: React + TypeScript + Vite static SPA for **Vercel** or **Netlify**.

---

## Step 1: Deploy Backend on Render
1. Push this repository to GitHub (`.env` is gitignored via `.gitignore`).
2. In Render, click **New + -> Blueprint** and connect your GitHub repo — Render automatically reads `render.yaml` (`rootDir: JobShield-AI`, `startCommand: uvicorn api.main:app --host 0.0.0.0 --port $PORT`).
   - Alternatively, deploy as a **Web Service** using `JobShield-AI/Dockerfile` or `JobShield-AI/Procfile`.
3. Add the secret environment variables in Render Dashboard (from `JobShield-AI/.env.example`):
   - `GEMINI_API_KEY`
   - `GROQ_API_KEY`
   - `TAVILY_API_KEY`
   - `DATABASE_URL` (your Supabase PostgreSQL connection string)
   - `SUPABASE_URL`, `SUPABASE_KEY`
   - `CORS_ORIGINS` (your deployed Vercel/Netlify URL, e.g. `https://jobshield-ai.vercel.app`)
4. Verify `/api/health` returns `{"status": "ok", ...}`.

---

## Step 2A: Deploy Frontend on Vercel
1. In Vercel, import the same GitHub repository.
2. Set **Root Directory** to `JobShield-AI/frontend` (Vercel reads `frontend/vercel.json`).
3. Add Environment Variable:
   - `VITE_API_BASE` = `https://your-render-service.onrender.com` (no trailing slash)
4. Deploy!

---

## Step 2B: Deploy Frontend on Netlify
1. In Netlify, click **Add new site -> Import an existing project**.
2. Set **Base directory** to `JobShield-AI/frontend`, **Build command** to `npm run build`, and **Publish directory** to `dist` (configured in `frontend/netlify.toml` and `frontend/public/_redirects`).
3. Add Environment Variable:
   - `VITE_API_BASE` = `https://your-render-service.onrender.com`
4. Deploy!

---

## Step 3: Chrome Extension (`JobShield-AI/chrome-extension/`)
1. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `JobShield-AI/chrome-extension/`.
2. Set **Backend API URL** in the Side Panel to `http://localhost:8000` (local) or `https://your-render-service.onrender.com` (production).
