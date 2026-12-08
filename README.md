# LogD.Tech — AI Cybersecurity Log Investigation Platform

<!--
  Team: Ayush Paul (CSM25006), Rishutosh Singh (CSM25057)
-->

An intelligent, evidence-grounded security log intelligence platform designed to automatically ingest, normalize, detect, correlate, and reconstruct cybersecurity incidents from heterogeneous log sources with zero LLM hallucination and 100% citation grounding.

---

## 🚀 Key Features

1. **Automated Multi-Source Log Ingestion & CEM Normalization**:
   - **Auto-Format Detection (`LogFormatDetector`)**: Automatically classifies uploaded log files across **Linux Auth Logs** (`auth.log` / `secure`), **Apache/Nginx Web Access Logs**, **Network Firewall Logs** (UFW/iptables), and **Windows Security Event Datasets** (EventIDs 4624, 4625, 4720, 4672) without manual environment selection.
   - Normalizes disparate schemas into a strongly typed **Common Event Model (CEM)** (`NormalizedEvent`) stored in PostgreSQL or SQLite.

2. **Explainable Deterministic Threat Detection**:
   - `DET-001`: Multiple Failed Authentication Attempts (`T1110` Brute Force).
   - `DET-002`: Successful Authentication Following Repeated Failures (`T1110.001` Password Guessing).
   - `DET-003`: Suspicious Privileged Command Execution (`T1548` Sudo / Elevation).
   - `DET-004`: Unauthorized Account Creation Post-Auth (`T1136` Persistence).
   - `DET-005`: Suspicious Outbound Network Activity (`T1071` C2 Communication).
   - `DET-006`: Multi-Stage Kill Chain Sequence (Initial Access → Privilege Escalation → Persistence).

3. **Machine Learning Anomaly Detection**:
   - Conditional **Isolation Forest** ($N \ge 20$ events) with explainable top-feature deviation attributions.

4. **Multi-Entity Temporal Event Correlation**:
   - Groups related alerts and events by IP, Username, Host, and sliding time windows into consolidated **Incidents**.

5. **Evidence-Grounded AI Investigation Co-Pilot**:
   - Generates structured, citation-backed incident reports (`[event_id: <uuid>]`).
   - Strict separation of *Observed Facts* vs. *Inferred Hypotheses*.
   - **Zero-Hallucination Verification Filter**: Audits and verifies all cited event IDs against database ground truth.
   - **Dual-Mode AI Provider**: Includes a deterministic **Offline Mode** (`offline_mock`) requiring zero internet/API keys, alongside live **Google Gemini** and **OpenAI** integrations.

6. **Interactive Streamlit + Plotly Dashboard (10 Views)**:
   - `Dashboard`, `SOC Telemetry`, `Log Ingestion`, `Event Explorer`, `Threat Detections`, `Incident Center`, `Timeline Visualizer`, `Forensic Evidence`, `AI Co-Pilot`, and `Benchmark Scorecard`.

---

## 🛠️ Technology Stack

- **Backend & Logic**: Python 3.11+, Pydantic v2, pydantic-settings, SQLAlchemy 2.0
- **Database**: PostgreSQL (with SQLite local fallback `cybersec_investigation.db`)
- **Data Analysis & ML**: Pandas, scikit-learn
- **Frontend & Visualization**: Streamlit, Plotly
- **AI Integration**: Decoupled Provider Interface (`offline_mock` / `gemini` / `openai`)
- **Testing**: pytest, pytest-cov

---

## 📦 Setup & Running Locally

### 1. Prerequisites
- **Python 3.10+** (verified on Python 3.11.3)
- *(Optional)* **PostgreSQL** running on `localhost:5432` (defaults to local SQLite `cybersec_investigation.db` if no `.env` PostgreSQL URL is configured)

### 2. Environment & Dependencies

Dependencies can either be used in a dedicated virtual environment *(recommended)* or invoked directly via `python -m` if installed globally/per-user.

#### Option A — Virtual Environment *(Recommended so `streamlit run app.py` works directly)*
**Windows (PowerShell):**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**macOS / Linux:**
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

#### Option B — Current Global / Windows Store Python *(No `venv` active)*
If packages were installed directly into your system/user Python without a virtual environment, Windows may not have Python's `Scripts` folder in `PATH`, causing `streamlit run app.py` to fail with *"streamlit is not recognized"*. Use **`python -m`** instead:
```powershell
pip install -r requirements.txt
python -m streamlit run app.py
```

### 3. Configuration (`.env`)
- Without a `.env` file, `backend/config.py` defaults to **SQLite** (`sqlite:///./cybersec_investigation.db`) and **`AI_PROVIDER=offline_mock`** (runs out of the box with zero external services).
- To customize settings or connect **PostgreSQL** / live LLM keys, copy `.env.example` to `.env`:
  ```powershell
  Copy-Item .env.example .env
  ```
  > **Note:** `.env.example` sets `DATABASE_URL` to PostgreSQL by default. If PostgreSQL is not running locally, uncomment the SQLite fallback line inside `.env`.

### 4. Run Automated Tests
```powershell
python -m pytest -v --cov=backend
```
*(Or `pytest -v --cov=backend` inside an activated virtual environment.)*

### 5. Launch the Web Application
- Inside an activated `venv` (or when `Scripts` is on `PATH`):
  ```powershell
  streamlit run app.py
  ```
- Otherwise (works in all Python setups):
  ```powershell
  python -m streamlit run app.py
  ```
Open your browser at `http://localhost:8501`.

---

## 🧪 System Benchmark Scorecard

To run the live benchmark evaluation against the bundled labeled attack dataset:
1. Open the dashboard at `http://localhost:8501`.
2. Navigate to **⚡ Benchmark Scorecard** in the sidebar.
3. Click **🚀 Run System Benchmark Suite** to generate:
   - Precision, Recall, F1-Score, and Accuracy
   - Confusion Matrix
   - AI Grounding Fidelity Score & Hallucinated Citation Count
   - Pipeline Detection & Correlation Latency / Throughput

---

## 👥 Project Team
- **Ayush Paul** (CSM25006)
- **Rishutosh Singh** (CSM25057)
