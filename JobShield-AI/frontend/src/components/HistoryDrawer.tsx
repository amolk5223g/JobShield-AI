import React from "react";
import { History, ShieldAlert, Trash2, X } from "lucide-react";
import type { ListingSummary } from "../types/jobshield";

interface HistoryDrawerProps {
  open: boolean;
  items: ListingSummary[];
  userEmail?: string | null;
  onOpenAuth?: () => void;
  onClose: () => void;
  onSelect: (listingId: string) => void;
  onDelete: (listingId: string) => void;
}

export const HistoryDrawer: React.FC<HistoryDrawerProps> = ({
  open,
  items,
  userEmail,
  onOpenAuth,
  onClose,
  onSelect,
  onDelete,
}) => {
  if (!open) return null;

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside className="drawer-panel" onClick={(e) => e.stopPropagation()}>
        <div className="card-header" style={{ marginBottom: 4 }}>
          <h2 className="card-title">
            <History size={18} color="#ff4d00" />
            Saved Baselines ({items.length})
          </h2>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            <X size={14} /> Close
          </button>
        </div>

        <p className="card-subtitle">
          {userEmail ? (
            <>
              Private history for <strong className="mono">{userEmail}</strong>. Click any posting to reload its baseline.
            </>
          ) : (
            <>
              Guest session.{" "}
              {onOpenAuth && (
                <button
                  type="button"
                  style={{
                    background: "none",
                    border: "none",
                    padding: 0,
                    color: "var(--racing-orange)",
                    fontWeight: 700,
                    cursor: "pointer",
                    textDecoration: "underline",
                  }}
                  onClick={() => {
                    onClose();
                    onOpenAuth();
                  }}
                >
                  Sign in
                </button>
              )}{" "}
              to keep your own separate history.
            </>
          )}
        </p>

        {items.length === 0 ? (
          <div style={{ padding: "32px 0", textAlign: "center", color: "var(--text-muted)" }}>
            No analyzed listings saved yet.
          </div>
        ) : (
          items.map((item) => {
            const badgeCls =
              item.risk_category === "High Risk"
                ? "badge-high"
                : item.risk_category === "Medium Risk"
                ? "badge-med"
                : item.risk_category === "Low Risk"
                ? "badge-low"
                : "badge-neutral";
            return (
              <div
                key={item.id}
                className="history-card"
                onClick={() => {
                  onSelect(item.id);
                  onClose();
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                  <strong style={{ fontSize: 13.5 }}>{item.title}</strong>
                  <button
                    type="button"
                    className="btn btn-sm"
                    style={{ padding: "3px 6px" }}
                    onClick={(e) => {
                      e.stopPropagation();
                      onDelete(item.id);
                    }}
                    title="Delete listing"
                  >
                    <Trash2 size={12} />
                  </button>
                </div>
                <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
                  {item.company_name || "Unknown company"} · {item.source_type}
                </div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 8 }}>
                  <span className={`badge ${badgeCls}`}>
                    {item.risk_category} ({(item.fraud_probability * 100).toFixed(1)}%)
                  </span>
                  {item.follow_up_count > 0 && (
                    <span className="badge badge-neutral">
                      {item.follow_up_count} follow-up{item.follow_up_count > 1 ? "s" : ""}
                    </span>
                  )}
                  {item.bait_and_switch_flagged && (
                    <span className="badge badge-high">
                      <ShieldAlert size={11} /> Bait-and-Switch
                    </span>
                  )}
                </div>
              </div>
            );
          })
        )}
      </aside>
    </div>
  );
};
