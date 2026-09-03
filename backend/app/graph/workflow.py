"""
Sentinel AI - LangGraph Workflow

This file defines the order in which Sentinel's
security-analysis nodes execute.

Current workflow:

    START
      ↓
    Supervisor
      ↓
    Threat
      ↓
    IOC
      ↓
    ML Detection
      ↓
    Risk
      ↓
    Recommendation
      ↓
    END

The ML node provides additional evidence to the
Risk stage. It does NOT independently decide the
final severity.
"""

# ============================================================
# IMPORT LANGGRAPH
# ============================================================

from langgraph.graph import (
    StateGraph,
    START,
    END,
)


# ============================================================
# IMPORT SHARED STATE
# ============================================================

from app.graph.state import GraphState


# ============================================================
# IMPORT GRAPH NODES
# ============================================================

from app.graph.nodes import (
    supervisor_node,
    threat_node,
    ioc_node,
    risk_node,
    recommendation_node,
)


# ============================================================
# IMPORT ML NODE
# ============================================================

from app.graph.ml_node import (
    ml_detection_node,
)


# ============================================================
# CREATE GRAPH BUILDER
# ============================================================

builder = StateGraph(
    GraphState
)


# ============================================================
# ADD SUPERVISOR NODE
# ============================================================

builder.add_node(
    "Supervisor",
    supervisor_node
)


# ============================================================
# ADD THREAT NODE
# ============================================================

builder.add_node(
    "Threat",
    threat_node
)


# ============================================================
# ADD IOC NODE
# ============================================================

builder.add_node(
    "IOC",
    ioc_node
)


# ============================================================
# ADD ML DETECTION NODE
# ============================================================

builder.add_node(
    "ML Detection",
    ml_detection_node
)


# ============================================================
# ADD RISK NODE
# ============================================================

builder.add_node(
    "Risk",
    risk_node
)


# ============================================================
# ADD RECOMMENDATION NODE
# ============================================================

builder.add_node(
    "Recommendation",
    recommendation_node
)


# ============================================================
# DEFINE WORKFLOW
# ============================================================

# ------------------------------------------------------------
# Workflow starts with Supervisor.
# ------------------------------------------------------------

builder.add_edge(
    START,
    "Supervisor"
)


# ------------------------------------------------------------
# Supervisor delegates to Threat analysis.
# ------------------------------------------------------------

builder.add_edge(
    "Supervisor",
    "Threat"
)


# ------------------------------------------------------------
# Threat analysis is followed by IOC intelligence.
# ------------------------------------------------------------

builder.add_edge(
    "Threat",
    "IOC"
)


# ------------------------------------------------------------
# IOC analysis is followed by ML detection.
#
# The ML node will:
#
#     - run if network_flow exists
#     - skip if network_flow is unavailable
#
# ------------------------------------------------------------

builder.add_edge(
    "IOC",
    "ML Detection"
)


# ------------------------------------------------------------
# ML result is passed forward to Risk.
#
# Risk will eventually combine:
#
#     Threat score
#     IOC intelligence
#     ML evidence
#
# ------------------------------------------------------------

builder.add_edge(
    "ML Detection",
    "Risk"
)


# ------------------------------------------------------------
# Risk classification is followed by recommendation.
# ------------------------------------------------------------

builder.add_edge(
    "Risk",
    "Recommendation"
)


# ------------------------------------------------------------
# Recommendation is the final node.
# ------------------------------------------------------------

builder.add_edge(
    "Recommendation",
    END
)


# ============================================================
# COMPILE GRAPH
# ============================================================

graph = builder.compile()