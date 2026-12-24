import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Clock,
  Database,
  Shield,
  ShieldAlert,
  Activity as ActivityIcon,
  RefreshCw,
} from "lucide-react";

import { getThreats } from "../services/threatService";
import type { Threat } from "../types/threat";


// ============================================================
// ACTIVITY ITEM
// ============================================================

interface ActivityItem {
  id: string;
  threatId: number;
  type: "threat" | "ioc" | "risk" | "recommendation";
  title: string;
  description: string;
  timestamp: string;
  severity: string;
}


// ============================================================
// HELPERS
// ============================================================

function formatDetectionTime(threat: Threat): string {
  const detectionTimestamp = threat.detected_at || threat.timestamp;

  if (!detectionTimestamp) {
    return "Unknown time";
  }

  const date = new Date(detectionTimestamp);

  if (Number.isNaN(date.getTime())) {
    return "Unknown time";
  }

  return date.toLocaleString("en-IN", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  });
}


// ============================================================
// ACTIVITY PAGE
// ============================================================

export default function Activity() {
  const [threats, setThreats] = useState<Threat[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);


  // ==========================================================
  // LOAD THREATS
  // ==========================================================

  const loadThreats = useCallback(async () => {
    try {
      const data = await getThreats();

      setThreats(data);
    } catch (error) {
      console.error(
        "ACTIVITY | Failed to load threats:",
        error
      );
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);


  // ==========================================================
  // INITIAL LOAD
  // ==========================================================

  useEffect(() => {
    loadThreats();
  }, [loadThreats]);


  // ==========================================================
  // AUTO REFRESH
  // ==========================================================

  useEffect(() => {
    const interval = setInterval(() => {
      loadThreats();
    }, 5000);

    return () => {
      clearInterval(interval);
    };
  }, [loadThreats]);


  // ==========================================================
  // MANUAL REFRESH
  // ==========================================================

  const handleRefresh = async () => {
    setRefreshing(true);

    await loadThreats();
  };


  // ==========================================================
  // BUILD ACTIVITY TIMELINE
  // ==========================================================

  const activities: ActivityItem[] = threats.flatMap(
    (threat) => {
      const detectionTime = formatDetectionTime(threat);

      return [
        {
          id: `${threat.id}-threat`,
          threatId: threat.id,
          type: "threat",
          title: "Threat Detected",
          description:
            `${threat.attack} detected from ${threat.source_ip}`,
          timestamp: detectionTime,
          severity: threat.severity,
        },

        {
          id: `${threat.id}-ioc`,
          threatId: threat.id,
          type: "ioc",
          title: "IOC Intelligence",
          description:
            threat.intelligence_source === "NOT_CHECKED"
              ? "IP reputation not checked"
              : threat.malicious_ip
              ? `Malicious IP identified. Source: ${
                  threat.intelligence_source || "Unknown"
                }`
              : "IP reputation check completed",
          timestamp: detectionTime,
          severity: threat.severity,
        },

        {
          id: `${threat.id}-risk`,
          threatId: threat.id,
          type: "risk",
          title: "Risk Assessment",
          description:
            `Threat score calculated: ${threat.score}`,
          timestamp: detectionTime,
          severity: threat.severity,
        },

        {
          id: `${threat.id}-recommendation`,
          threatId: threat.id,
          type: "recommendation",
          title: "Recommendation Generated",
          description:
            threat.recommendation,
          timestamp: detectionTime,
          severity: threat.severity,
        },
      ];
    }
  );


  // ==========================================================
  // SUMMARY
  // ==========================================================

  const totalThreats = threats.length;

  const criticalThreats = threats.filter(
    (threat) =>
      threat.severity?.toUpperCase() === "CRITICAL"
  ).length;

  const highThreats = threats.filter(
    (threat) =>
      threat.severity?.toUpperCase() === "HIGH"
  ).length;

  const mlAttacks = threats.filter(
    (threat) =>
      threat.ml_prediction?.toUpperCase() === "ATTACK"
  ).length;


  // ==========================================================
  // LOADING
  // ==========================================================

  if (loading) {
    return (
      <div className="activity-page">
        <div className="activity-loading">
          Loading security activity...
        </div>
      </div>
    );
  }


  // ==========================================================
  // UI
  // ==========================================================

  return (
    <div className="activity-page">

      {/* ======================================================
          HEADER
      ====================================================== */}

      <div className="activity-header">

        <div>
          <h1>Security Activity</h1>

          <p>
            Real-time Sentinel threat detection activity
          </p>
        </div>


        <button
          className="refresh-button"
          onClick={handleRefresh}
          disabled={refreshing}
        >
          <RefreshCw
            size={16}
            className={
              refreshing
                ? "refresh-icon spinning"
                : "refresh-icon"
            }
          />

          {refreshing
            ? "Refreshing..."
            : "Refresh"}
        </button>

      </div>


      {/* ======================================================
          SUMMARY CARDS
      ====================================================== */}

      <div className="activity-summary">

        <div className="summary-card">

          <ActivityIcon size={20} />

          <div>
            <span>Total Threats</span>
            <strong>{totalThreats}</strong>
          </div>

        </div>


        <div className="summary-card">

          <ShieldAlert size={20} />

          <div>
            <span>Critical</span>
            <strong>{criticalThreats}</strong>
          </div>

        </div>


        <div className="summary-card">

          <AlertTriangle size={20} />

          <div>
            <span>High</span>
            <strong>{highThreats}</strong>
          </div>

        </div>


        <div className="summary-card">

          <Shield size={20} />

          <div>
            <span>ML Attacks</span>
            <strong>{mlAttacks}</strong>
          </div>

        </div>

      </div>


      {/* ======================================================
          TIMELINE
      ====================================================== */}

      <div className="activity-container">

        <div className="activity-container-header">

          <div>
            <h2>Detection Timeline</h2>

            <p>
              Activity is automatically refreshed every 5 seconds
            </p>
          </div>

          <Clock size={20} />

        </div>


        {activities.length === 0 ? (

          <div className="activity-empty">

            <Database size={32} />

            <h3>No security activity yet</h3>

            <p>
              Threat detections will appear here when
              Sentinel processes security events.
            </p>

          </div>

        ) : (

          <div className="activity-timeline">

            {activities.map((activity) => (

              <div
                key={activity.id}
                className={`activity-item severity-${activity.severity?.toLowerCase()}`}
              >

                <div className="activity-icon">

                  {activity.type === "threat" && (
                    <ShieldAlert size={18} />
                  )}

                  {activity.type === "ioc" && (
                    <Database size={18} />
                  )}

                  {activity.type === "risk" && (
                    <AlertTriangle size={18} />
                  )}

                  {activity.type === "recommendation" && (
                    <Shield size={18} />
                  )}

                </div>


                <div className="activity-content">

                  <div className="activity-title-row">

                    <h3>
                      {activity.title}
                    </h3>

                    <span className="activity-time">
                      {activity.timestamp}
                    </span>

                  </div>


                  <p>
                    {activity.description}
                  </p>

                  <span className="activity-threat-id">
                    Threat ID: #{activity.threatId}
                  </span>

                </div>

              </div>

            ))}

          </div>

        )}

      </div>

    </div>
  );
}
