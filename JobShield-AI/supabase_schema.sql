-- JobShield AI — PostgreSQL / Supabase Schema
-- Stores users, resumes, job recommendations, job/internship baselines, temporal snapshots, Free-to-Paid drift follow-ups, and user reports.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    headline TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL DEFAULT '',
    target_roles JSONB NOT NULL DEFAULT '[]'::jsonb,
    skills JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);

CREATE TABLE IF NOT EXISTS listings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    company_name TEXT,
    source_type TEXT NOT NULL CHECK (source_type IN ('url', 'pdf', 'text', 'structured')),
    source_url TEXT,
    raw_text TEXT,
    extracted_features JSONB NOT NULL DEFAULT '{}'::jsonb,
    ml_result JSONB NOT NULL DEFAULT '{}'::jsonb,
    fraud_probability DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    risk_category TEXT NOT NULL DEFAULT 'Low Risk',
    prediction TEXT NOT NULL DEFAULT 'Legitimate',
    agent_trace JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE listings ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES users(id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_listings_created_at ON listings (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_listings_risk_category ON listings (risk_category);
CREATE INDEX IF NOT EXISTS idx_listings_user_id ON listings (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS resumes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    filename TEXT NOT NULL DEFAULT 'resume.txt',
    raw_text TEXT NOT NULL,
    parsed_profile JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_resumes_user_id ON resumes (user_id);

CREATE TABLE IF NOT EXISTS job_recommendations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    resume_id UUID REFERENCES resumes(id) ON DELETE SET NULL,
    search_query TEXT NOT NULL DEFAULT '',
    jobs JSONB NOT NULL DEFAULT '[]'::jsonb,
    provider TEXT NOT NULL DEFAULT 'tavily',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_job_recs_user_id ON job_recommendations (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS snapshots (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    listing_id UUID NOT NULL REFERENCES listings(id) ON DELETE CASCADE,
    snapshot_type TEXT NOT NULL CHECK (snapshot_type IN ('baseline', 'follow_up')),
    raw_text TEXT,
    extracted_features JSONB NOT NULL DEFAULT '{}'::jsonb,
    ml_result JSONB NOT NULL DEFAULT '{}'::jsonb,
    fraud_probability DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    risk_category TEXT NOT NULL DEFAULT 'Low Risk',
    prediction TEXT NOT NULL DEFAULT 'Legitimate',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_snapshots_listing_id ON snapshots (listing_id, created_at DESC);

CREATE TABLE IF NOT EXISTS follow_ups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    listing_id UUID NOT NULL REFERENCES listings(id) ON DELETE CASCADE,
    baseline_snapshot_id UUID REFERENCES snapshots(id) ON DELETE SET NULL,
    followup_snapshot_id UUID REFERENCES snapshots(id) ON DELETE SET NULL,
    channel TEXT NOT NULL DEFAULT 'message',
    follow_up_text TEXT NOT NULL,
    baseline_fraud_prob DOUBLE PRECISION NOT NULL,
    new_fraud_prob DOUBLE PRECISION NOT NULL,
    prob_delta DOUBLE PRECISION NOT NULL,
    bait_and_switch_detected BOOLEAN NOT NULL DEFAULT FALSE,
    drift_severity TEXT NOT NULL DEFAULT 'None' CHECK (drift_severity IN ('None', 'Low', 'Moderate', 'Critical')),
    changed_fields JSONB NOT NULL DEFAULT '[]'::jsonb,
    drift_reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
    summary TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_follow_ups_listing_id ON follow_ups (listing_id, created_at DESC);

CREATE TABLE IF NOT EXISTS reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    listing_id UUID NOT NULL REFERENCES listings(id) ON DELETE CASCADE,
    report_type TEXT NOT NULL DEFAULT 'user_flag',
    reporter_note TEXT NOT NULL,
    evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_reports_listing_id ON reports (listing_id, created_at DESC);
