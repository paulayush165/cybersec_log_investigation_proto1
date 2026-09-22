# Tasks: AI Cybersecurity Log Investigation Platform (Minor Prototype 1)

**Input**: Design documents from `specs/001-log-investigation-minor/` (`spec.md`, `plan.md`, `data-model.md`)  
**Status**: Ready for execution  
**Execution Strategy**: Vertical-Slice MVP First $\to$ Multi-Parser/Rule Expansion $\to$ ML Anomaly $\to$ AI Co-Pilot $\to$ Academic Evaluation $\to$ UI Polish.

---

## Phase 1: Setup & Foundational Data Contracts

**Purpose**: Project initialization, environment management, and core Pydantic/SQLAlchemy data contracts.

- [x] **T001**: Create project scaffold, directory structure (`backend/`, `frontend/`, `tests/`, `backend/sample_data/`), and `.gitignore`.
- [x] **T002**: Create `requirements.txt` with justified dependencies and `.env.example`.
- [x] **T003**: Implement `backend/config.py` using Pydantic Settings for environment configuration and defaults.
- [x] **T004**: Implement Common Event Model (CEM) schemas (`NormalizedEvent`, `SeverityLevel`, `SourceType`, `EventType`, `EventAction`) in `backend/models/events.py`.
- [x] **T005**: [P] Implement Detection schemas (`DetectionAlert`) in `backend/models/detections.py` and Incident schemas (`Incident`, `InvolvedEntity`, `AIInvestigationSummary`) in `backend/models/incidents.py`.
- [x] **T006**: Implement SQLAlchemy ORM models and association tables in `backend/database/models.py`.
- [x] **T007**: Implement database connection engine, session factory, and table creation helper in `backend/database/connection.py`.
- [x] **T008**: Implement `EventRepository`, `DetectionRepository`, and `IncidentRepository` in `backend/database/repositories.py` and test with SQLite in-memory fixtures in `tests/test_repositories.py`.

**Checkpoint**: Core data models and database layer ready and verified via unit tests.

---

## Phase 2: Vertical Slice MVP (End-to-End Foundation) 🎯

**Purpose**: Build a functional, end-to-end pipeline: Sample Log $\to$ Parser $\to$ Normalizer $\to$ Database $\to$ Detection $\to$ Incident $\to$ Streamlit UI.

- [x] **T009**: [US1] Implement `BaseLogParser` abstract interface in `backend/parsers/base.py` and sanitization utilities (IP/string sanitizers, syslog year resolver) in `backend/normalization/sanitizers.py`.
- [x] **T010**: [US1] Implement Linux Auth log parser in `backend/parsers/linux_auth.py` and unit tests in `tests/test_parsers.py`.
- [x] **T011**: [US1] Implement CEM Event Normalizer service in `backend/normalization/normalizer.py` and unit tests in `tests/test_normalizer.py`.
- [x] **T012**: [US2] Implement core deterministic detection rules (`DET-001`: Multiple Failed Logins, `DET-002`: Successful Login Post-Failures) in `backend/detection/rules.py` and unit tests in `tests/test_detection_rules.py`.
- [x] **T013**: [US3] Implement sliding-window correlation engine & incident builder in `backend/correlation/engine.py` and `backend/incidents/service.py` with tests in `tests/test_correlation.py`.
- [x] **T014**: Create synthetic attack sample dataset `backend/sample_data/linux_auth_attack.log` representing brute-force $\to$ successful login.
- [x] **T015**: [US6] Implement Streamlit core application in `app.py`, `frontend/components.py`, `frontend/styles.css`, and core views (`views/upload.py`, `views/explorer.py`, `views/detections.py`, `views/incidents.py`).
- [x] **T016**: **MVP Validation Gate**: Ingest `linux_auth_attack.log` via UI, verify events in database, check `DET-001`/`DET-002` triggers, inspect generated Incident on Streamlit dashboard.

**Checkpoint**: Working, testable end-to-end vertical slice completed.

---

## Phase 3: Multi-Source Parsers & Full Detection Rule Set

**Purpose**: Expand ingestion to all 4 supported log formats and implement the complete set of 6 explainable detection scenarios.

- [x] **T017**: [P] [US1] Implement Apache/Nginx Web Access log parser in `backend/parsers/apache_web.py`, add `backend/sample_data/apache_access_scan.log`, and add tests in `tests/test_parsers.py`.
- [x] **T018**: [P] [US1] Implement Network Firewall log parser in `backend/parsers/firewall.py`, add `backend/sample_data/firewall_outbound.log`, and add tests in `tests/test_parsers.py`.
- [x] **T019**: [P] [US1] Implement Windows Security Event dataset parser in `backend/parsers/windows_sec.py`, add `backend/sample_data/windows_security_sample.json`, and add tests in `tests/test_parsers.py`.
- [x] **T020**: [US2] Implement remaining deterministic rules in `backend/detection/rules.py`:
  - `DET-003`: Suspicious Privileged Command Execution
  - `DET-004`: Unauthorized Account Creation Post-Auth
  - `DET-005`: Suspicious Outbound Network Flow
  - `DET-006`: Multi-Stage Kill Chain Sequence
  and write comprehensive tests in `tests/test_detection_rules.py`.
- [x] **T021**: [US2] Implement `DetectionEngine` orchestrator in `backend/detection/engine.py` to evaluate rule batches and attach MITRE ATT&CK taxonomy tags.

**Checkpoint**: Multi-format log ingestion and 6 MITRE-mapped detection rules fully functional and tested.

---

## Phase 4: ML Anomaly Detection & Correlation Enhancements

**Purpose**: Implement explainable Isolation Forest anomaly detection and multi-entity graph correlation.

- [x] **T022**: [US2] Implement feature extraction and conditional Isolation Forest anomaly detector ($N \ge 20$) with explainable top-feature contributions in `backend/detection/ml_anomaly.py` and tests in `tests/test_ml_anomaly.py`.
- [x] **T023**: [US3] Enhance correlation engine with multi-entity linking (`source_ip`, `destination_ip`, `username`, `host`), configurable sliding windows, and confidence scoring in `backend/correlation/engine.py`.
- [x] **T024**: [US4] Implement pivotal evidence window selector (prioritizing alerts + chronological boundaries, max 30 events) in `backend/incidents/evidence.py` with tests in `tests/test_evidence_sampling.py`.

**Checkpoint**: Statistical ML anomaly detection active and correlation engine accurately clusters multi-stage attack scenarios.

---

## Phase 5: Grounded AI Investigation Co-Pilot

**Purpose**: Implement the AI investigation agent with dual-mode support, prompt injection defense, and zero-hallucination verification.

- [x] **T025**: [US5] Implement `LLMProvider` abstract interface, `MockOfflineProvider` (deterministic, zero-internet viva mode), `GeminiProvider`, and `OpenAIProvider` in `backend/ai/providers.py`.
- [x] **T026**: [US5] Implement grounded prompt templates with `<evidence>` XML boundary tags and strict JSON response schemas in `backend/ai/prompts.py`.
- [x] **T027**: [US5] Implement Zero-Hallucination verification filter in `backend/ai/validator.py` and test in `tests/test_ai_grounding.py`.
- [x] **T028**: [US5] Implement `AIInvestigationService` in `backend/ai/service.py` integrating provider dispatch, evidence sampling, prompt assembly, and post-validation.

**Checkpoint**: AI Co-Pilot generates structured, citation-grounded incident summaries and handles offline viva defense gracefully.

---

## Phase 6: Academic Evaluation Suite & Benchmark Engine

**Purpose**: Build quantitative evaluation tools for MCA academic defense.

- [x] **T029**: [US6] Implement Academic Benchmark Evaluator in `backend/evaluation/benchmark.py` computing Precision, Recall, F1, Grounding Citation Ratio, and Latency with tests in `tests/test_evaluation.py`.
- [x] **T030**: [US6] Create benchmark labeled ground-truth dataset in `backend/sample_data/` and test harness in `tests/test_benchmark_dataset.py`.

**Checkpoint**: Academic evaluation metrics automatically generated and verified.

---

## Phase 7: Complete Streamlit Dashboard & UI Polish

**Purpose**: Build all 9 interactive Streamlit views with Plotly charts and modern cybersecurity dark mode styling.

- [x] **T031**: [US4] Implement interactive Plotly chronological timeline visualizer in `frontend/views/timeline.py`.
- [x] **T032**: [US4] Implement Forensic Evidence Explorer with raw log inspector in `frontend/views/evidence.py`.
- [x] **T033**: [US5] Implement AI Investigation Co-Pilot view with summary cards, hypothesis badges, and interactive Q&A in `frontend/views/ai_copilot.py`.
- [x] **T034**: [US6] Implement System Overview KPI dashboard in `frontend/views/overview.py`.
- [x] **T035**: [US6] Implement Academic Evaluation & Benchmark scorecard view in `frontend/views/evaluation.py`.
- [x] **T036**: [US6] Polish UI styling, badges, cards, and animations in `frontend/styles.css` and `frontend/components.py`.

**Checkpoint**: All 9 dashboard views fully functional, interactive, and visually polished.

---

## Phase 8: Full Verification, Documentation & Walkthrough

**Purpose**: Complete automated test suite execution and final system verification.

- [x] **T037**: Execute complete test suite with coverage reporting (`pytest tests/ -v --cov=backend`).
- [x] **T038**: Perform full end-to-end manual walkthrough, update `README.md`, and generate `walkthrough.md`.

---

## Dependencies & Execution Order

```
[Phase 1: Setup & Data Contracts] (T001-T008)
                  |
                  v
[Phase 2: Vertical Slice MVP] (T009-T016)  <-- Checkpoint: End-to-End Working MVP
                  |
                  v
[Phase 3: Multi-Format Parsers & Rule Set] (T017-T021)
                  |
                  v
[Phase 4: ML Anomaly & Correlation] (T022-T024)
                  |
                  v
[Phase 5: Grounded AI Co-Pilot] (T025-T028)
                  |
                  v
[Phase 6: Academic Evaluation Suite] (T029-T030)
                  |
                  v
[Phase 7: Complete Streamlit Dashboard] (T031-T036)
                  |
                  v
[Phase 8: Final Verification & Walkthrough] (T037-T038)
```
