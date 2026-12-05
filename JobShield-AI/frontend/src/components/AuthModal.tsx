import React, { useState } from "react";
import { Lock, LogIn, Mail, User, UserPlus, X } from "lucide-react";
import { apiClient, setAuthToken } from "../api/client";
import type { UserProfile } from "../types/jobshield";

interface AuthModalProps {
  open: boolean;
  initialMode?: "login" | "register";
  onClose: () => void;
  onAuthenticated: (user: UserProfile) => void;
}

export const AuthModal: React.FC<AuthModalProps> = ({
  open,
  initialMode = "login",
  onClose,
  onAuthenticated,
}) => {
  const [mode, setMode] = useState<"login" | "register">(initialMode);
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res =
        mode === "register"
          ? await apiClient.register({
              full_name: fullName.trim(),
              email: email.trim(),
              password,
            })
          : await apiClient.login({
              email: email.trim(),
              password,
            });
      setAuthToken(res.access_token);
      onAuthenticated(res.user);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="drawer-backdrop auth-backdrop" onClick={onClose}>
      <div className="auth-modal card" onClick={(e) => e.stopPropagation()}>
        <div className="card-header" style={{ marginBottom: 10 }}>
          <div>
            <h2 className="card-title">
              {mode === "login" ? (
                <LogIn size={18} color="#ff4d00" />
              ) : (
                <UserPlus size={18} color="#ff4d00" />
              )}
              {mode === "login" ? "Sign In to JobShield AI" : "Create JobShield Account"}
            </h2>
            <p className="card-subtitle">
              Keep your own private scan history, stored resume, and personalized job recommendations.
            </p>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose} aria-label="Close auth modal">
            <X size={14} />
          </button>
        </div>

        <div className="seg-tabs" style={{ gridTemplateColumns: "1fr 1fr" }} role="tablist">
          <button
            type="button"
            className={`seg-tab ${mode === "login" ? "active" : ""}`}
            onClick={() => {
              setMode("login");
              setError(null);
            }}
          >
            <LogIn size={14} /> Sign In
          </button>
          <button
            type="button"
            className={`seg-tab ${mode === "register" ? "active" : ""}`}
            onClick={() => {
              setMode("register");
              setError(null);
            }}
          >
            <UserPlus size={14} /> Register
          </button>
        </div>

        {error && <div className="alert-error">{error}</div>}

        <form onSubmit={handleSubmit}>
          {mode === "register" && (
            <div style={{ marginBottom: 12 }}>
              <label className="label">Full Name</label>
              <div className="auth-input-wrap">
                <User size={15} className="auth-input-icon" />
                <input
                  className="input auth-input-pad"
                  required
                  minLength={2}
                  placeholder="e.g. Amol Kulkarni"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                />
              </div>
            </div>
          )}

          <div style={{ marginBottom: 12 }}>
            <label className="label">Email Address</label>
            <div className="auth-input-wrap">
              <Mail size={15} className="auth-input-icon" />
              <input
                className="input auth-input-pad"
                type="email"
                required
                placeholder="you@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </div>
          </div>

          <div style={{ marginBottom: 16 }}>
            <label className="label">Password</label>
            <div className="auth-input-wrap">
              <Lock size={15} className="auth-input-icon" />
              <input
                className="input auth-input-pad"
                type="password"
                required
                minLength={mode === "register" ? 6 : 1}
                placeholder={mode === "register" ? "At least 6 characters" : "Enter your password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
          </div>

          <button
            type="submit"
            className="btn btn-black"
            style={{ width: "100%" }}
            disabled={loading}
          >
            {loading
              ? mode === "login"
                ? "Signing In..."
                : "Creating Account..."
              : mode === "login"
              ? "Sign In >>"
              : "Create Account & Continue >>"}
          </button>
        </form>
      </div>
    </div>
  );
};
