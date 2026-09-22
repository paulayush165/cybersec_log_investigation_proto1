# AI Cybersecurity Log Investigation Platform (Prototype 1)

<!--
  MCA Minor Project: AI Cybersecurity Log Investigation Platform
  Team: Ayush Paul (CSM25006), Rishutosh Singh (CSM25057)
-->

An intelligent, evidence-grounded security analysis system designed to ingest, normalize, detect, correlate, and reconstruct cybersecurity incidents from heterogeneous log sources with zero LLM hallucination and 100% citation grounding.

---

## 🚀 Key Features

1. **Multi-Source Log Ingestion & Normalization**:
   - Ingests **Linux Auth Logs** (`auth.log` / `secure`), **Apache/Nginx Web Access Logs**, **Network Firewall Logs** (UFW/iptables), and **Windows Security Event Datasets** (EventIDs 4624, 4625, 4720, 4672).
   - Normalizes disparate schemas into a typed **Common Event Model (CEM)** stored in PostgreSQL / SQLite.

2. **Explainable Deterministic Threat Detection**:
   - `DET-001`: Multiple Failed Authentication Attempts (T1110 Brute Force).
   - `DET-002`: Successful Authentication Following Repeated Failures (T1110.001 Password Guessing).
   - `DET-003`: Suspicious Privileged Command Execution (T1548 Sudo / Elevation).
   - `DET-004`: Unauthorized Account Creation Post-Auth (T1136 Persistence).
   - `DET-005`: Suspicious Outbound Network Activity (T1071 C2 Communication).
   - `DET-006`: Multi-Stage Kill Chain Sequence (Initial Access $\to$ Privilege Escalation $\to$ Persistence).

3. **Machine Learning Anomaly Detection**:
   - Conditional **Isolation Forest** ($N \ge 20$) with explainable top-feature deviation attributions.

4. **Multi-Entity Temporal Event Correlation**:
   - Groups related alerts and events by IP, Username, Host, and sliding time windows into consolidated **Incidents**.

5. **Evidence-Grounded AI Investigation Co-Pilot**:
   - Generates structured, citation-backed incident reports (`[event_id: <uuid>]`).
   - Strict separation of *Observed Facts* vs. *Inferred Hypotheses*.
   - **Zero-Hallucination Verification Filter**: Automatically audits and verifies all cited event IDs against database ground truth.
   - **Dual-Mode AI Provider**: Includes a **Mock Offline Provider** for guaranteed, zero-internet university viva/defense presentations, alongside live Google Gemini and OpenAI integrations.

6. **Interactive Streamlit + Plotly Dashboard**:
   - 9 integrated views: Overview, Upload & Ingest, Event Explorer, Threat Detections, Incidents Center, Chronological Timeline Visualizer, Forensic Evidence Explorer, AI Investigation Co-Pilot, and Academic Evaluation Benchmark.

---

## 🛠️ Technology Stack

- **Backend & Logic**: Python 3.11+, Pydantic v2, SQLAlchemy 2.0
- **Database**: PostgreSQL (with SQLite in-memory / local fallback)
- **Data Analysis & ML**: Pandas, scikit-learn
- **Frontend & Visualization**: Streamlit, Plotly
- **AI Integration**: Decoupled Provider Interface (Mock Offline / Google Gemini / OpenAI)
- **Testing**: pytest, pytest-cov

---

## 📦 Setup & Running Locally

### 1. Prerequisites
- Python 3.10+
- (Optional) PostgreSQL running on `localhost:5432` (defaults to local SQLite database if Postgres is not running)

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Environment Configuration
Copy `.env.example` to `.env`:
```bash
cp .env.example .env
```
*(By default, `AI_PROVIDER=offline_mock` allows 100% offline demonstration without API keys).*

### 4. Run Automated Tests
```bash
python -m pytest -v --cov=backend
```

### 5. Launch the Web Application
```bash
streamlit run app.py
```
Open your browser at `http://localhost:8501`.

---

## 🧪 Academic Evaluation Benchmark

To run the live benchmark evaluation against labeled attack datasets:
1. Open the dashboard at `http://localhost:8501`.
2. Navigate to the **Academic Evaluation** tab on the sidebar.
3. Click **Run Live Academic Evaluation Benchmark** to generate:
   - Precision, Recall, F1 Score
   - Confusion Matrix
   - AI Grounding Citation Fidelity Score (100% Grounded)
   - Pipeline Throughput & Processing Latency

---

## 👥 Project Team
- **Ayush Paul** (CSM25006)
- **Rishutosh Singh** (CSM25057)

*MCA Minor Project — AI Cybersecurity Log Investigation Platform (Prototype 1)*
