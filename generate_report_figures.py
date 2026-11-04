"""Script to generate publication-quality figures for the LogD.Tech Project Technical Report."""
import os
import matplotlib.pyplot as plt
import matplotlib.patches as patches
import numpy as np

ASSETS_DIR = os.path.join(os.path.dirname(__file__), "report_assets")
os.makedirs(ASSETS_DIR, exist_ok=True)

# Set global matplotlib parameters for clean professional styling
plt.rcParams['font.sans-serif'] = 'DejaVu Sans'
plt.rcParams['axes.edgecolor'] = '#CBD5E1'
plt.rcParams['axes.linewidth'] = 0.8


def generate_fig1_workflow():
    """Figure 1: End-to-End Investigation Pipeline Workflow Diagram."""
    fig, ax = plt.subplots(figsize=(8.0, 2.8), dpi=220)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 35)
    ax.axis('off')

    stages = [
        ("01 / INGEST", "Auto-Detector\nMulti-Source Parser\n(Linux, Web, Win, UFW)", "#1E293B", "#38BDF8"),
        ("02 / NORMALIZE", "Common Event Model\nISO 8601 UTC Sync\nInput Sanitization", "#1E293B", "#38BDF8"),
        ("03 / DETECT", "Hybrid Detection\n6 MITRE Rules +\nIsolation Forest ML", "#1E293B", "#F59E0B"),
        ("04 / CORRELATE", "Entity Graph\nTemporal Windows\nIncident Clusters", "#1E293B", "#F59E0B"),
        ("05 / INVESTIGATE", "AI Copilot\nFact vs Hypothesis\n[event_id] Citations", "#1E293B", "#10B981"),
        ("06 / VERIFY", "Citation Audit\nDB Ground Truth\nZero Hallucination", "#1E293B", "#10B981")
    ]

    box_w = 14
    box_h = 24
    start_x = 2
    spacing = 16.2

    for i, (title, desc, bg, border) in enumerate(stages):
        x = start_x + i * spacing
        rect = patches.FancyBboxPatch(
            (x, 5), box_w, box_h,
            boxstyle="round,pad=0.6,rounding_size=1.2",
            facecolor="#F8FAFC",
            edgecolor=border,
            linewidth=1.6
        )
        ax.add_patch(rect)
        
        # Header banner inside box
        header_rect = patches.FancyBboxPatch(
            (x, 22), box_w, 7,
            boxstyle="round,pad=0.2,rounding_size=0.8",
            facecolor=border,
            edgecolor="none"
        )
        ax.add_patch(header_rect)
        ax.text(x + box_w / 2, 25.5, title, ha='center', va='center', fontsize=7.5, fontweight='bold', color="#FFFFFF")
        
        # Body text
        ax.text(x + box_w / 2, 13.5, desc, ha='center', va='center', fontsize=6.8, color="#334155", linespacing=1.35)

        # Draw connector arrow (except last)
        if i < len(stages) - 1:
            ax.annotate(
                '', xy=(x + box_w + 2.0, 17), xytext=(x + box_w + 0.2, 17),
                arrowprops=dict(arrowstyle="-|>", color="#64748B", lw=1.5, mutation_scale=10)
            )

    plt.tight_layout()
    output_path = os.path.join(ASSETS_DIR, "fig1_workflow.png")
    fig.savefig(output_path, bbox_inches='tight', dpi=220)
    plt.close(fig)
    print(f"Generated: {output_path}")


def generate_fig2_architecture():
    """Figure 2: Modular Monolith System Architecture Diagram."""
    fig, ax = plt.subplots(figsize=(8.0, 3.8), dpi=220)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 52)
    ax.axis('off')

    # Layer 1: Presentation (Streamlit)
    l1 = patches.FancyBboxPatch((4, 38), 92, 11, boxstyle="round,pad=0.5,rounding_size=1.0", facecolor="#EFF6FF", edgecolor="#3B82F6", lw=1.5)
    ax.add_patch(l1)
    ax.text(6, 46.5, "PRESENTATION & ANALYST LAYER (Streamlit & Plotly Engine)", fontsize=8, fontweight='bold', color="#1E3A8A")
    ax.text(50, 42, "Dashboard Homepage  •  SOC Operations  •  Event Explorer  •  Threat Alerts  •  Incidents Center  •  Plotly Timeline  •  AI Co-Pilot", fontsize=7.2, color="#1E40AF", ha='center')

    # Arrow Down
    ax.annotate('', xy=(50, 34.5), xytext=(50, 37.8), arrowprops=dict(arrowstyle="<|-|>", color="#64748B", lw=1.4))

    # Layer 2: Service & Pipeline Core
    l2 = patches.FancyBboxPatch((4, 16), 92, 18, boxstyle="round,pad=0.5,rounding_size=1.0", facecolor="#F8FAFC", edgecolor="#64748B", lw=1.5)
    ax.add_patch(l2)
    ax.text(6, 30.5, "SERVICE & PIPELINE CORE (Python 3.11+ Modular Monolith)", fontsize=8, fontweight='bold', color="#0F172A")
    
    # Modules inside Core
    mods = [
        (6, 18.5, 20, 9.5, "Auto-Ingestion & Parsers\n(LogFormatDetector, Syslog, Web, UFW, WinSec)", "#38BDF8"),
        (28, 18.5, 20, 9.5, "CEM Normalization\n(Pydantic v2 Contracts, Sanitizers, UTC Harmonization)", "#6366F1"),
        (50, 18.5, 20, 9.5, "Hybrid Threat Engine\n(6 MITRE ATT&CK Rules + Isolation Forest Anomaly)", "#F59E0B"),
        (72, 18.5, 20, 9.5, "Correlation & AI Forensics\n(Entity Graph, Temporal Windows, Citation Validator)", "#10B981")
    ]
    for mx, my, mw, mh, mtxt, mcol in mods:
        mrect = patches.FancyBboxPatch((mx, my), mw, mh, boxstyle="round,pad=0.3,rounding_size=0.6", facecolor="#FFFFFF", edgecolor=mcol, lw=1.2)
        ax.add_patch(mrect)
        ax.text(mx + mw/2, my + mh/2, mtxt, ha='center', va='center', fontsize=6.2, color="#334155", linespacing=1.2)

    # Arrow Down
    ax.annotate('', xy=(50, 12.5), xytext=(50, 15.8), arrowprops=dict(arrowstyle="<|-|>", color="#64748B", lw=1.4))

    # Layer 3: Persistence Layer
    l3 = patches.FancyBboxPatch((4, 2), 92, 10, boxstyle="round,pad=0.5,rounding_size=1.0", facecolor="#F0FDF4", edgecolor="#10B981", lw=1.5)
    ax.add_patch(l3)
    ax.text(6, 8.5, "PERSISTENCE & REPOSITORY LAYER (SQLAlchemy 2.0 Dual-Engine)", fontsize=8, fontweight='bold', color="#065F46")
    ax.text(50, 5, "PostgreSQL (Enterprise Production Relational Store)   < Fallback >   SQLite (Zero-Dependency Local Engine)", fontsize=7.2, color="#047857", ha='center')

    plt.tight_layout()
    output_path = os.path.join(ASSETS_DIR, "fig2_architecture.png")
    fig.savefig(output_path, bbox_inches='tight', dpi=220)
    plt.close(fig)
    print(f"Generated: {output_path}")


def generate_fig3_hybrid_detection_tree():
    """Figure 3: Hybrid Threat Detection & Isolation Forest Anomaly Detection Schematic."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.0, 3.4), dpi=220, gridspec_kw={'width_ratios': [1.1, 1.0]})

    # Left: Rule Matrix
    ax1.set_xlim(0, 10)
    ax1.set_ylim(0, 10)
    ax1.axis('off')
    ax1.set_title("Deterministic Rules (MITRE ATT&CK Mapping)", fontsize=8.5, fontweight='bold', color="#1E293B", pad=8)

    rules = [
        ("DET-001", "Multiple Failed Logins", "T1110 (Brute Force)", "#EF4444"),
        ("DET-002", "Success Post Failures", "T1110.001 (Password Guessing)", "#F59E0B"),
        ("DET-003", "Privileged Sudo Execution", "T1548 (Abuse Elevation)", "#F59E0B"),
        ("DET-004", "Post-Auth User Creation", "T1136 (Persistence)", "#EF4444"),
        ("DET-005", "Suspicious Outbound Flow", "T1071 (C2 Communication)", "#3B82F6"),
        ("DET-006", "Multi-Stage Attack Chain", "Initial Access → PrivEsc → Persist", "#8B5CF6")
    ]

    for idx, (rid, name, mitre, col) in enumerate(rules):
        y = 8.5 - idx * 1.5
        rbox = patches.FancyBboxPatch((0.2, y - 0.5), 9.6, 1.25, boxstyle="round,pad=0.2,rounding_size=0.4", facecolor="#F8FAFC", edgecolor=col, lw=1.1)
        ax1.add_patch(rbox)
        ax1.text(0.6, y + 0.1, rid, fontsize=7, fontweight='bold', color=col)
        ax1.text(2.4, y + 0.1, name, fontsize=6.8, fontweight='bold', color="#1E293B")
        ax1.text(2.4, y - 0.25, f"MITRE: {mitre}", fontsize=6.0, color="#64748B")

    # Right: Isolation Forest Decision Tree Schematic
    ax2.set_title("Unsupervised ML (Isolation Forest Tree Isolation)", fontsize=8.5, fontweight='bold', color="#1E293B", pad=8)
    ax2.set_xlim(0, 10)
    ax2.set_ylim(0, 10)
    ax2.axis('off')

    # Draw binary isolation tree
    # Level 0 (Root)
    ax2.add_patch(patches.FancyBboxPatch((3.8, 8.2), 2.4, 1.1, boxstyle="round,pad=0.1,rounding_size=0.3", facecolor="#EFF6FF", edgecolor="#3B82F6", lw=1.2))
    ax2.text(5.0, 8.75, "Split: Req Rate > 45", fontsize=6.2, ha='center', color="#1E3A8A")

    # Lines to L1
    ax2.plot([4.2, 2.5], [8.2, 6.7], color="#94A3B8", lw=1.2)
    ax2.plot([5.8, 7.5], [8.2, 6.7], color="#94A3B8", lw=1.2)

    # Level 1
    # Left L1
    ax2.add_patch(patches.FancyBboxPatch((1.3, 5.6), 2.4, 1.1, boxstyle="round,pad=0.1,rounding_size=0.3", facecolor="#F8FAFC", edgecolor="#64748B", lw=1.0))
    ax2.text(2.5, 6.15, "Fail Ratio > 0.8", fontsize=6.0, ha='center', color="#334155")

    # Right L1 (Isolated Anomaly - Low depth!)
    ax2.add_patch(patches.FancyBboxPatch((6.3, 5.6), 2.4, 1.1, boxstyle="round,pad=0.1,rounding_size=0.3", facecolor="#FEE2E2", edgecolor="#EF4444", lw=1.4))
    ax2.text(7.5, 6.35, "OUTLIER ANOMALY", fontsize=6.0, fontweight='bold', ha='center', color="#B91C1C")
    ax2.text(7.5, 5.85, "Path Length h=1 (Rapid)", fontsize=5.5, ha='center', color="#7F1D1D")

    # Lines to L2
    ax2.plot([2.0, 1.2], [5.6, 4.2], color="#94A3B8", lw=1.0)
    ax2.plot([3.0, 3.8], [5.6, 4.2], color="#94A3B8", lw=1.0)

    # Level 2 (Normal clusters)
    ax2.add_patch(patches.FancyBboxPatch((0.2, 3.1), 2.0, 1.0, boxstyle="round,pad=0.1,rounding_size=0.3", facecolor="#ECFDF5", edgecolor="#10B981", lw=1.0))
    ax2.text(1.2, 3.6, "Normal Clust A\n(h=4)", fontsize=5.5, ha='center', color="#065F46")

    ax2.add_patch(patches.FancyBboxPatch((2.8, 3.1), 2.0, 1.0, boxstyle="round,pad=0.1,rounding_size=0.3", facecolor="#ECFDF5", edgecolor="#10B981", lw=1.0))
    ax2.text(3.8, 3.6, "Normal Clust B\n(h=5)", fontsize=5.5, ha='center', color="#065F46")

    # Legend / Annotation below
    ax2.add_patch(patches.Rectangle((0.5, 0.5), 9.0, 1.8, facecolor="#F1F5F9", edgecolor="#CBD5E1", lw=0.8))
    ax2.text(5.0, 1.6, "Isolation Principle: Anomalies have short average path length E(h(x))", fontsize=5.8, fontweight='bold', ha='center', color="#0F172A")
    ax2.text(5.0, 0.9, "Threshold: N ≥ 20 events; Outputs anomaly score + top contributing features", fontsize=5.4, ha='center', color="#475569")

    plt.tight_layout()
    output_path = os.path.join(ASSETS_DIR, "fig3_hybrid_detection.png")
    fig.savefig(output_path, bbox_inches='tight', dpi=220)
    plt.close(fig)
    print(f"Generated: {output_path}")


def generate_fig4_benchmark_results():
    """Figure 4: Academic Benchmark Performance & Confusion Matrix."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.0, 3.0), dpi=220, gridspec_kw={'width_ratios': [1.0, 1.2]})

    # Left: Confusion Matrix Heatmap
    cm = np.array([[1, 0], [0, 9]])  # 1 True Neg (benign), 0 FP, 0 FN, 9 TP (attacks)
    im = ax1.imshow(cm, cmap='Blues', vmin=0, vmax=10)
    ax1.set_title("Detection Confusion Matrix", fontsize=8.5, fontweight='bold', color="#1E293B", pad=8)
    ax1.set_xticks([0, 1])
    ax1.set_yticks([0, 1])
    ax1.set_xticklabels(["Pred Benign", "Pred Attack"], fontsize=7, color="#334155")
    ax1.set_yticklabels(["True Benign", "True Attack"], fontsize=7, color="#334155")

    # Annotate matrix values
    for i in range(2):
        for j in range(2):
            val = cm[i, j]
            label = f"{val}\n(TN)" if (i==0 and j==0) else f"{val}\n(FP)" if (i==0 and j==1) else f"{val}\n(FN)" if (i==1 and j==0) else f"{val}\n(TP)"
            text_color = "white" if val > 4 else "black"
            ax1.text(j, i, label, ha="center", va="center", color=text_color, fontsize=8, fontweight='bold')

    # Right: Benchmark Metrics Bar Chart
    metrics = ["Precision", "Recall", "F1-Score", "Accuracy", "AI Grounding"]
    scores = [100.0, 100.0, 100.0, 100.0, 100.0]
    colors_list = ["#3B82F6", "#6366F1", "#8B5CF6", "#06B6D4", "#10B981"]

    bars = ax2.barh(metrics, scores, color=colors_list, height=0.55, edgecolor="#CBD5E1", linewidth=0.6)
    ax2.set_xlim(0, 118)
    ax2.set_title("Quantitative Performance Metrics (%)", fontsize=8.5, fontweight='bold', color="#1E293B", pad=8)
    ax2.set_xlabel("Fidelity Score (%)", fontsize=7.2, color="#475569")
    ax2.tick_params(axis='both', which='major', labelsize=7)
    ax2.grid(axis='x', linestyle='--', alpha=0.5, color="#CBD5E1")

    for bar in bars:
        w = bar.get_width()
        ax2.text(w + 2.0, bar.get_y() + bar.get_height()/2, f"{w:.1f}%", va='center', ha='left', fontsize=7.0, fontweight='bold', color="#1E293B")

    plt.tight_layout()
    output_path = os.path.join(ASSETS_DIR, "fig4_benchmark_results.png")
    fig.savefig(output_path, bbox_inches='tight', dpi=220)
    plt.close(fig)
    print(f"Generated: {output_path}")


def generate_fig5_zero_hallucination_flow():
    """Figure 5: Zero-Hallucination AI Grounding & Database Citation Verification Flow."""
    fig, ax = plt.subplots(figsize=(8.0, 2.5), dpi=220)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 28)
    ax.axis('off')

    nodes = [
        ("1. Evidence Window", "Pivotal constituent\nevents (≤ 30 records)\nwith raw UUIDs", "#1E293B", "#38BDF8"),
        ("2. Grounded Prompt", "Mandates citation tag\n[event_id: <uuid>]\nSeparates Fact/Hypo", "#1E293B", "#6366F1"),
        ("3. LLM Generation", "Offline Mock Engine /\nGoogle Gemini /\nOpenAI GPT-4o-mini", "#1E293B", "#8B5CF6"),
        ("4. Citation Filter", "Regex UUID Extractor\nCross-checks UUIDs\nagainst DB rows", "#1E293B", "#F59E0B"),
        ("5. Verified Brief", "100% Evidence Grounded\nHallucinations penalized\nForensically Audited", "#1E293B", "#10B981")
    ]

    box_w = 15.5
    box_h = 20
    start_x = 3
    spacing = 19.5

    for i, (title, desc, bg, border) in enumerate(nodes):
        x = start_x + i * spacing
        rect = patches.FancyBboxPatch(
            (x, 4), box_w, box_h,
            boxstyle="round,pad=0.5,rounding_size=1.0",
            facecolor="#F8FAFC",
            edgecolor=border,
            linewidth=1.5
        )
        ax.add_patch(rect)
        
        # Header banner
        header_rect = patches.FancyBboxPatch(
            (x, 18), box_w, 6,
            boxstyle="round,pad=0.2,rounding_size=0.6",
            facecolor=border,
            edgecolor="none"
        )
        ax.add_patch(header_rect)
        ax.text(x + box_w / 2, 21, title, ha='center', va='center', fontsize=7.2, fontweight='bold', color="#FFFFFF")
        
        # Body text
        ax.text(x + box_w / 2, 11, desc, ha='center', va='center', fontsize=6.5, color="#334155", linespacing=1.3)

        # Arrow connector
        if i < len(nodes) - 1:
            ax.annotate(
                '', xy=(x + box_w + 3.0, 14), xytext=(x + box_w + 0.3, 14),
                arrowprops=dict(arrowstyle="-|>", color="#64748B", lw=1.5, mutation_scale=10)
            )

    plt.tight_layout()
    output_path = os.path.join(ASSETS_DIR, "fig5_citation_grounding.png")
    fig.savefig(output_path, bbox_inches='tight', dpi=220)
    plt.close(fig)
    print(f"Generated: {output_path}")


if __name__ == "__main__":
    generate_fig1_workflow()
    generate_fig2_architecture()
    generate_fig3_hybrid_detection_tree()
    generate_fig4_benchmark_results()
    generate_fig5_zero_hallucination_flow()
    print("All 5 report figures generated successfully.")
