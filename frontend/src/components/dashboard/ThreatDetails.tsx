import {
  X,
  ShieldAlert,
  Globe,
  Server,
  Database,
  AlertTriangle,
  Brain,
  GitBranch,
  Lock,
  ChevronDown,
  ChevronUp,
} from "lucide-react";

import { useState } from "react";

import type { Threat } from "../../types/threat";

interface ThreatDetailsProps {
  threat: Threat;
  onClose: () => void;
}

function ThreatDetails({ threat, onClose }: ThreatDetailsProps) {
  const [showAnalystView, setShowAnalystView] = useState(false);

  const confidence =
    threat.confidence <= 1
      ? Math.round(threat.confidence * 100)
      : Math.round(threat.confidence);

  const mlConfidence =
    threat.ml_confidence !== undefined && threat.ml_confidence !== null
      ? threat.ml_confidence <= 1
        ? Math.round(threat.ml_confidence * 100)
        : Math.round(threat.ml_confidence)
      : null;

  const mlProbability =
    threat.ml_attack_probability !== undefined &&
    threat.ml_attack_probability !== null
      ? Math.round(threat.ml_attack_probability * 100)
      : null;

  return (
    <div className="threat-drawer-overlay">

      <div className="threat-drawer">

        {/* HEADER */}
        <div className="drawer-header">

          <div>
            <h2>Threat Details</h2>

            <p>
              Complete Sentinel AI security analysis
            </p>
          </div>

          <button
            className="drawer-close"
            onClick={onClose}
            aria-label="Close threat details"
          >
            <X size={22} />
          </button>

        </div>


        {/* THREAT OVERVIEW */}
        <div className="drawer-section threat-overview-section">

          <div className="threat-overview">

            <ShieldAlert size={38} />

            <div>

              <span
                className={`severity-badge ${threat.severity?.toLowerCase()}`}
              >
                {threat.severity}
              </span>

              <h3>
                {threat.attack || "Unknown Attack"}
              </h3>

            </div>

          </div>

        </div>


        {/* FINAL ASSESSMENT */}
        <div className="drawer-section">

          <div className="section-title">
            <AlertTriangle size={18} />
            Final Threat Assessment
          </div>

          <div className="assessment-grid">

            <div className="assessment-card">

              <span>
                Final Threat Score
              </span>

              <strong>
                {threat.score}
              </strong>

            </div>


            <div className="assessment-card">

              <span>
                {import.meta.env.VITE_SYNTHETIC_DEMO === "true" ? "Rule heuristic" : "Final Confidence"}
              </span>

              <strong>
                {confidence}%
              </strong>

            </div>


            <div className="assessment-card">

              <span>
                Severity
              </span>

              <strong>
                {threat.severity}
              </strong>

            </div>


            <div className="assessment-card">

              <span>
                Attack Classification
              </span>

              <strong>
                {threat.attack || "Unknown"}
              </strong>

            </div>

          </div>

        </div>


        {/* SOURCE INFORMATION */}
        <div className="drawer-section">

          <div className="section-title">
            <Globe size={18} />
            Source Information
          </div>

          <div className="detail-grid">

            <div className="detail-item">
              <span>Source IP</span>

              <strong>
                {threat.source_ip}
              </strong>
            </div>


            <div className="detail-item">
              <span>Destination IP</span>

              <strong>
                {threat.destination_ip || "Unknown"}
              </strong>
            </div>


            <div className="detail-item">
              <span>Country</span>

              <strong>
                {threat.ioc_country ||
                  threat.country ||
                  "Unknown"}
              </strong>
            </div>


            <div className="detail-item">
              <span>ISP</span>

              <strong>
                {threat.isp || "Unknown"}
              </strong>
            </div>

          </div>

        </div>


        {/* EVENT INFORMATION */}
        <div className="drawer-section">

          <div className="section-title">
            <Server size={18} />
            Event Information
          </div>

          <div className="detail-grid">

            <div className="detail-item">
              <span>Username</span>

              <strong>
                {threat.username || "Unknown"}
              </strong>
            </div>


            <div className="detail-item">
              <span>Device</span>

              <strong>
                {threat.device || "Unknown"}
              </strong>
            </div>


            <div className="detail-item">
              <span>Failed Attempts</span>

              <strong>
                {threat.failed_attempts ?? 0}
              </strong>
            </div>


            <div className="detail-item">
              <span>Event</span>

              <strong>
                {threat.event || "Unknown"}
              </strong>
            </div>

          </div>

        </div>


        {/* ================================================= */}
        {/* ANALYST VIEW */}
        {/* ================================================= */}

        <div className="analyst-view-container">

          <button
            className="analyst-view-toggle"
            onClick={() =>
              setShowAnalystView(!showAnalystView)
            }
          >

            <div className="analyst-view-title">

              <Lock size={18} />

              <div>

                <strong>
                  Analyst View
                </strong>

                <span>
                  Detection intelligence & risk fusion
                </span>

              </div>

            </div>


            {showAnalystView ? (
              <ChevronUp size={20} />
            ) : (
              <ChevronDown size={20} />
            )}

          </button>


          {showAnalystView && (

            <div className="analyst-view-content">


              {/* RULE BASED */}
              <div className="analyst-section">

                <div className="analyst-section-header">

                  <AlertTriangle size={18} />

                  <div>

                    <strong>
                      Rule-Based Analysis
                    </strong>

                    <span>
                      Threat scoring engine
                    </span>

                  </div>

                </div>


                {threat.score_breakdown && (

                  <div className="score-breakdown">

                    {Object.entries(
                      threat.score_breakdown
                    ).map(([key, value]) => (

                      <div
                        className="score-row"
                        key={key}
                      >

                        <span>
                          {key.replaceAll("_", " ")}
                        </span>

                        <strong>
                          +{value}
                        </strong>

                      </div>

                    ))}

                  </div>

                )}

              </div>


              {/* IOC */}
              <div className="analyst-section">

                <div className="analyst-section-header">

                  <Database size={18} />

                  <div>

                    <strong>
                      IOC Analysis
                    </strong>

                    <span>
                      IP reputation intelligence
                    </span>

                  </div>

                </div>


                <div className="analyst-grid">

                  <div className="analyst-metric">

                    <span>
                      Malicious IP
                    </span>

                    <strong
                      className={
                        threat.malicious_ip
                          ? "malicious-yes"
                          : "malicious-no"
                      }
                    >
                      {threat.intelligence_source === "NOT_CHECKED" ? "N/A" : threat.malicious_ip
                        ? "YES"
                        : "NO"}
                    </strong>

                  </div>


                  <div className="analyst-metric">

                    <span>
                      Abuse Score
                    </span>

                    <strong>
                      {threat.intelligence_source === "NOT_CHECKED" ? "N/A" : threat.abuse_score ?? "N/A"}
                    </strong>

                  </div>


                  <div className="analyst-metric">

                    <span>
                      Intelligence Source
                    </span>

                    <strong>
                      {threat.intelligence_source ||
                        "Unknown"}
                    </strong>

                  </div>


                  <div className="analyst-metric">

                    <span>
                      IOC Country
                    </span>

                    <strong>
                      {threat.ioc_country ||
                        "Unknown"}
                    </strong>

                  </div>

                </div>

              </div>


              {/* ML */}
              <div className="analyst-section">

                <div className="analyst-section-header">

                  <Brain size={18} />

                  <div>

                    <strong>
                      Machine Learning Analysis
                    </strong>

                    <span>
                      Random Forest network-flow classifier
                    </span>

                  </div>

                </div>


                <div className="assessment-grid">

                  <div className="assessment-card">

                    <span>
                      ML Prediction
                    </span>

                    <strong
                      className={
                        threat.ml_prediction === "ATTACK"
                          ? "ml-attack"
                          : "ml-benign"
                      }
                    >
                      {threat.ml_prediction ||
                        "UNAVAILABLE"}
                    </strong>

                  </div>


                  <div className="assessment-card">

                    <span>
                      Attack Probability
                    </span>

                    <strong>
                      {mlProbability !== null
                        ? `${mlProbability}%`
                        : "N/A"}
                    </strong>

                  </div>


                  <div className="assessment-card">

                    <span>
                      ML Confidence
                    </span>

                    <strong>
                      {mlConfidence !== null
                        ? `${mlConfidence}%`
                        : "N/A"}
                    </strong>

                  </div>


                  <div className="assessment-card">

                    <span>
                      Model Version
                    </span>

                    <strong>
                      {threat.ml_model_version ||
                        "N/A"}
                    </strong>

                  </div>

                </div>


                <div className="ml-source">

                  ML Result Source:

                  <strong>
                    {threat.ml_result_source ||
                      "Unavailable"}
                  </strong>

                </div>

              </div>


              {/* RISK FUSION */}
              <div className="analyst-section">

                <div className="analyst-section-header">

                  <GitBranch size={18} />

                  <div>

                    <strong>
                      Risk Fusion
                    </strong>

                    <span>
                      Sentinel risk decision pipeline
                    </span>

                  </div>

                </div>


                <div className="fusion-flow">

                  <div className="fusion-step">
                    RULES
                  </div>

                  <span>→</span>

                  <div className="fusion-step">
                    IOC
                  </div>

                  <span>→</span>

                  <div className="fusion-step">
                    ML
                  </div>

                  <span>→</span>

                  <div className="fusion-step final">
                    FINAL
                  </div>

                </div>


                <div className="fusion-result">

                  <span>
                    Final Decision
                  </span>

                  <strong>
                    {threat.severity}
                  </strong>

                </div>

              </div>


            </div>

          )}

        </div>


        {/* RECOMMENDATION */}
        <div className="drawer-section recommendation-section">

          <div className="section-title">

            <ShieldAlert size={18} />

            AI Recommendation

          </div>


          <div className="recommendation-box">

            {threat.recommendation ||
              "No recommendation available."}

          </div>

        </div>

      </div>

    </div>
  );
}

export default ThreatDetails;
