# Technical Implementation Plan: AI Cybersecurity Log Investigation Platform (Minor Prototype 1)

**Feature Branch**: `001-log-investigation-minor`  
**Date**: 2026-09-22  
**Spec Reference**: [specs/001-log-investigation-minor/spec.md](file:///c:/AYUSH/PROJECTS/Minor/prototype1/specs/001-log-investigation-minor/spec.md)  
**Data Model**: [specs/001-log-investigation-minor/data-model.md](file:///c:/AYUSH/PROJECTS/Minor/prototype1/specs/001-log-investigation-minor/data-model.md)  
**Authors**: Ayush Paul (CSM25006), Rishutosh Singh (CSM25057)

---

## 1. Summary & Architecture Approach

The platform is designed as a **modular monolith** in Python, prioritizing clean domain boundaries, strict input sanitization, auditable threat detections, and hallucination-free AI co-pilot capabilities.

```
+------------------------------------------------------------------------------------------------+
|                                     STREAMLIT FRONTEND                                         |
|  [Overview] [Upload] [Explorer] [Detections] [Incidents] [Timeline] [Evidence] [AI] [Stats]    |
+------------------------------------------------------------------------------------------------+
                                                |
                                    (Domain Services Layer)
                                                v
+------------------------------------------------------------------------------------------------+
|  1. Ingestion & Sanitization  -->  2. Normalization (CEM)  -->  3. Detection (Rules + ML)      |
|  4. Entity Correlation Engine -->  5. Incident Builder     -->  6. Evidence Sampler & Audit    |
|  7. Grounded AI Co-Pilot      -->  8. Academic Benchmark Evaluation Engine                     |
+------------------------------------------------------------------------------------------------+
                                                |
                                       (Repository Pattern)
                                                v
+------------------------------------------------------------------------------------------------+
|                                   POSTGRESQL DATABASE                                          |
|        [events]               [detections]               [incidents]        [incident_events]  |
+------------------------------------------------------------------------------------------------+
```

---

## 2. Dependency Selection & Explicit Technical Justifications

Every library in the project stack is selected to serve a specific, non-redundant purpose:

| Package | Version | Technical Justification | Simpler Alternative Rejected Because |
|---|---|---|---|
| `pydantic` | `^2.6.0` | Provides strict data validation, runtime type safety for the Common Event Model (CEM), and JSON schema generation for LLM structured outputs. | Raw Python dictionaries lack validation and cause runtime schema errors during ingestion. |
| `sqlalchemy` | `^2.0.28` | Implements database ORM, connection pooling, and abstraction layer via Repository Pattern, isolating SQL from business logic. | Direct raw SQL strings are error-prone, hard to test with fixtures, and create vendor lock-in. |
| `psycopg2-binary` | `^2.9.9` | High-performance, mature PostgreSQL driver for Python. | Async drivers (e.g. asyncpg) add concurrency complexity unnecessary for Streamlit sync execution. |
| `pandas` | `^2.2.1` | Vectorized feature extraction for ML anomaly detection, event filtering, aggregations, and tabular display. | Custom Python loops are order-of-magnitude slower and verbose for statistical calculations. |
| `scikit-learn` | `^1.4.1` | Lightweight, robust implementation of Isolation Forest and statistical evaluation metrics (Precision, Recall, F1, confusion matrix). | PyTorch/TensorFlow are excessively heavy and over-engineered for tabular log anomaly baselining. |
| `streamlit` | `^1.32.0` | Rapid, full-featured interactive web application framework for Python; eliminates the overhead of managing a separate React/Node build system. | Flask/Django + React adds multi-tier build complexity inappropriate for a 2-month Minor project. |
| `plotly` | `^5.20.0` | Interactive charting engine for chronological incident timelines, anomaly distribution scatter plots, and event velocity graphs. | Matplotlib generates static images without interactive zoom, pan, hover tooltips, or node clicks. |
| `google-genai` | `^0.1.1` | Official SDK for Google Gemini models (used in Live AI Investigation mode). | Raw HTTP requests lack managed retries, typing, and token management. |
| `openai` | `^1.14.0` | Official client for OpenAI GPT models (secondary live provider option). | Required for LLM provider neutrality. |
| `python-dotenv` | `^1.0.1` | Automatically loads configuration and secrets from local `.env` file without committing credentials. | Hardcoded configs violate Security-First principle; raw OS environment vars are harder to set up locally. |
| `pytest` | `^8.1.0` | Modern, fixture-based test runner for unit, integration, and contract tests. | Built-in `unittest` requires verbose boilerplate classes and lacks flexible parametrization. |
| `pytest-cov` | `^4.1.0` | Measures test coverage across the backend domain pipeline. | Essential for quality gates and academic defense verification. |

---

## 3. Major Module Specifications

### Module 1: Ingestion & Parsing (`backend/parsers/`)
- **Responsibility**: Ingest raw log files, validate file constraints (size $\le 50$MB, mime type), prevent path traversal, and parse lines into semi-structured token dicts.
- **Inputs**: File path or raw text stream, declared format type (`linux_auth`, `apache_web`, `firewall_network`, `windows_security`).
- **Outputs**: Sequence of sanitized raw token dictionaries or quarantined error records.
- **Dependencies**: Standard library (`re`, `os`, `pathlib`, `logging`).
- **Interfaces**:
  ```python
  class BaseLogParser(ABC):
      @abstractmethod
      def parse_line(self, line: str, line_number: int) -> Optional[Dict[str, Any]]: ...
      @abstractmethod
      def parse_stream(self, stream: TextIO) -> Iterator[Dict[str, Any]]: ...
  ```
- **Test Strategy**: Unit tests with authentic and synthetic log samples for each of the 4 formats; adversarial test cases (malformed lines, XSS strings, prompt injection tokens, huge lines).

---

### Module 2: Normalization Engine (`backend/normalization/`)
- **Responsibility**: Convert parsed token dictionaries into strictly typed `NormalizedEvent` (CEM) records; resolve missing years in syslog timestamps; extract and sanitize IP addresses, ports, usernames, and actions.
- **Inputs**: Parsed token dictionaries, parser metadata.
- **Outputs**: `NormalizedEvent` Pydantic models.
- **Dependencies**: `backend/models/events.py`, `pydantic`.
- **Interfaces**:
  ```python
  class EventNormalizer:
      def normalize(self, raw_token_dict: Dict[str, Any], source_type: SourceType) -> NormalizedEvent: ...
  ```
- **Test Strategy**: Parametrized tests asserting correct field mapping across all 4 formats; edge cases testing timestamp rollover at Dec 31 / Jan 1 and invalid IP address handling.

---

### Module 3: Detection Engine (`backend/detection/`)
- **Responsibility**: Evaluate normalized event streams against 6 explainable deterministic rules and an optional Isolation Forest ML anomaly detector; attach MITRE ATT&CK tags and explainable trigger reasons.
- **Inputs**: List of `NormalizedEvent` objects.
- **Outputs**: List of `DetectionAlert` objects.
- **Dependencies**: `backend/models/detections.py`, `scikit-learn`, `pandas`.
- **Interfaces**:
  ```python
  class BaseDetectionRule(ABC):
      rule_id: str
      rule_name: str
      severity: SeverityLevel
      @abstractmethod
      def evaluate(self, events: List[NormalizedEvent]) -> List[DetectionAlert]: ...

  class AnomalyDetector:
      def fit_predict(self, events: List[NormalizedEvent]) -> List[DetectionAlert]: ...
  ```
- **Test Strategy**: Rule-specific unit tests verifying trigger conditions (e.g. 4 failures do not trigger DET-001, 5 failures trigger DET-001); test Isolation Forest conditional bypass when events $< 20$.

---

### Module 4: Correlation & Incident Engine (`backend/correlation/` & `backend/incidents/`)
- **Responsibility**: Group related alerts and events sharing entities (`source_ip`, `destination_ip`, `username`, `host`) within sliding temporal windows into unified `Incident` records; build chronological event timelines and extract pivotal evidence windows (max 30 events).
- **Inputs**: List of `NormalizedEvent` and `DetectionAlert` objects, correlation window config.
- **Outputs**: List of `Incident` objects with populated entity lists, chronological timeline order, and linked event IDs.
- **Dependencies**: `backend/models/incidents.py`, `pandas`.
- **Interfaces**:
  ```python
  class CorrelationEngine:
      def correlate(self, events: List[NormalizedEvent], alerts: List[DetectionAlert], window_minutes: int = 15) -> List[Incident]: ...

  class EvidenceService:
      def get_pivotal_evidence(self, incident: Incident, events: List[NormalizedEvent], max_events: int = 30) -> List[NormalizedEvent]: ...
  ```
- **Test Strategy**: Multi-event scenario tests verifying that multi-stage attack chains collapse into single incidents while unlinked events remain separate.

---

### Module 5: Grounded AI Investigation Co-Pilot (`backend/ai/`)
- **Responsibility**: Generate structured, evidence-grounded incident summaries and answer analyst questions; enforce `<evidence>` XML boundaries, dual-mode operation (Live vs. Offline/Viva Mock), and zero-hallucination post-validation.
- **Inputs**: `Incident` metadata, pivotal `NormalizedEvent` evidence list, optional analyst natural-language question.
- **Outputs**: `AIInvestigationSummary` Pydantic object or structured Q&A response with cited `event_id` references.
- **Dependencies**: `backend/models/incidents.py`, `google-genai` / `openai` / mock provider, `pydantic`.
- **Interfaces**:
  ```python
  class LLMProvider(ABC):
      @abstractmethod
      def generate_investigation(self, prompt: str) -> str: ...
      @abstractmethod
      def ask_question(self, prompt: str) -> str: ...

  class AIInvestigationService:
      def __init__(self, provider: LLMProvider): ...
      def investigate_incident(self, incident: Incident, evidence: List[NormalizedEvent]) -> AIInvestigationSummary: ...
      def verify_grounding(self, summary: AIInvestigationSummary, valid_event_ids: Set[UUID]) -> AIInvestigationSummary: ...
  ```
- **Test Strategy**: Unit tests using `MockOfflineProvider` verifying schema compliance; tests asserting that fabricated/invalid event IDs are automatically stripped and flagged.

---

### Module 6: Database & Persistence Layer (`backend/database/`)
- **Responsibility**: Manage database connections, table creation, and atomic CRUD operations via SQLAlchemy models and the Repository Pattern.
- **Inputs**: Domain models (`NormalizedEvent`, `DetectionAlert`, `Incident`).
- **Outputs**: Persisted database records, queried domain models.
- **Dependencies**: `sqlalchemy`, `psycopg2-binary`, `backend/database/models.py`.
- **Interfaces**:
  ```python
  class EventRepository:
      def save_batch(self, events: List[NormalizedEvent]) -> int: ...
      def get_by_id(self, event_id: UUID) -> Optional[NormalizedEvent]: ...
      def filter_events(self, filters: Dict[str, Any]) -> List[NormalizedEvent]: ...

  class IncidentRepository:
      def save(self, incident: Incident) -> UUID: ...
      def get_all(self) -> List[Incident]: ...
      def get_by_id(self, incident_id: UUID) -> Optional[Incident]: ...
  ```
- **Test Strategy**: Integration tests executing against local PostgreSQL (with SQLite in-memory fallback for isolated unit testing).

---

### Module 7: Academic Evaluation Suite (`backend/evaluation/`)
- **Responsibility**: Compute benchmark performance metrics (Precision, Recall, F1, False Positive Rate, Timeline Fidelity, AI Grounding Citation Ratio).
- **Inputs**: Labeled ground-truth incident dataset, system detection/incident outputs.
- **Outputs**: Evaluation scorecard dictionary, confusion matrix data.
- **Dependencies**: `scikit-learn`, `pandas`.
- **Interfaces**:
  ```python
  class BenchmarkEvaluator:
      def evaluate_detections(self, y_true: List[int], y_pred: List[int]) -> Dict[str, float]: ...
      def evaluate_ai_grounding(self, summary: AIInvestigationSummary, valid_event_ids: Set[UUID]) -> Dict[str, float]: ...
  ```
- **Test Strategy**: Automated tests asserting accurate computation of metrics on synthetic evaluation runs.

---

### Module 8: Frontend Dashboard (`frontend/`)
- **Responsibility**: Interactive web UI delivering the 9 specified views via modular Streamlit components and Plotly charts.
- **Inputs**: User uploads, filter selections, incident selections, Q&A inputs.
- **Outputs**: Interactive tables, Plotly timelines, alert cards, AI briefing markdown, evaluation graphs.
- **Dependencies**: `streamlit`, `plotly`, `pandas`, backend domain services.
- **Views**:
  1. `views/overview.py`: System KPIs, severity breakdown, top entities.
  2. `views/upload.py`: Safe file upload, format selector, ingestion trigger.
  3. `views/explorer.py`: CEM event table with pagination and filters.
  4. `views/detections.py`: Triggered rule alerts and ML anomaly breakdown.
  5. `views/incidents.py`: Incident triage table and management.
  6. `views/timeline.py`: Chronological Plotly milestone graph.
  7. `views/evidence.py`: Forensic evidence table with raw log inspector.
  8. `views/ai_copilot.py`: AI incident summary and conversational Q&A.
  9. `views/evaluation.py`: Academic evaluation scorecard & metrics.
- **Test Strategy**: Verification of Streamlit session state initialization and UI rendering functions.

---

## 4. Concrete Project Directory Structure

```text
prototype1/
├── .env.example
├── requirements.txt
├── README.md
├── CONSTITUTION.md
├── app.py                          # Streamlit application entry point
├── backend/
│   ├── __init__.py
│   ├── config.py                   # Environment settings (Pydantic Settings)
│   ├── models/
│   │   ├── __init__.py
│   │   ├── events.py               # CEM Pydantic models
│   │   ├── detections.py           # Detection alert models
│   │   └── incidents.py            # Incident & AI summary models
│   ├── database/
│   │   ├── __init__.py
│   │   ├── connection.py           # Engine & sessionmaker
│   │   ├── models.py               # SQLAlchemy ORM models
│   │   └── repositories.py         # Event, Detection, Incident Repositories
│   ├── parsers/
│   │   ├── __init__.py
│   │   ├── base.py                 # BaseLogParser abstract class
│   │   ├── linux_auth.py           # Linux auth.log parser
│   │   ├── apache_web.py           # Apache combined access log parser
│   │   ├── firewall.py             # UFW/iptables firewall parser
│   │   └── windows_sec.py          # Windows Security event parser
│   ├── normalization/
│   │   ├── __init__.py
│   │   ├── normalizer.py           # CEM normalization service
│   │   └── sanitizers.py           # String/IP sanitization & timestamp resolver
│   ├── detection/
│   │   ├── __init__.py
│   │   ├── rules.py                # Deterministic rules (DET-001 to DET-006)
│   │   ├── ml_anomaly.py           # Conditional Isolation Forest detector
│   │   └── engine.py               # Detection execution orchestrator
│   ├── correlation/
│   │   ├── __init__.py
│   │   └── engine.py               # Sliding window entity correlation
│   ├── incidents/
│   │   ├── __init__.py
│   │   ├── service.py              # Incident creation & lifecycle
│   │   └── evidence.py             # Pivotal evidence window selector
│   ├── ai/
│   │   ├── __init__.py
│   │   ├── providers.py            # LLMProvider, GeminiProvider, OpenAIProvider, MockOfflineProvider
│   │   ├── prompts.py              # Structured evidence prompt templates
│   │   ├── service.py              # AI co-pilot investigation service
│   │   └── validator.py            # Grounding verification filter
│   ├── evaluation/
│   │   ├── __init__.py
│   │   └── benchmark.py            # Precision, Recall, F1, Grounding Evaluator
│   └── sample_data/
│       ├── linux_auth_attack.log
│       ├── apache_access_scan.log
│       ├── firewall_outbound.log
│       └── windows_security_sample.json
├── frontend/
│   ├── __init__.py
│   ├── components.py               # Reusable UI widgets (cards, badges)
│   ├── styles.css                  # Modern cybersecurity dark mode styles
│   └── views/
│       ├── __init__.py
│       ├── overview.py
│       ├── upload.py
│       ├── explorer.py
│       ├── detections.py
│       ├── incidents.py
│       ├── timeline.py
│       ├── evidence.py
│       ├── ai_copilot.py
│       └── evaluation.py
└── tests/
    ├── __init__.py
    ├── conftest.py                 # Pytest fixtures and mock DB
    ├── test_parsers.py             # Unit tests for all 4 parsers
    ├── test_normalizer.py          # CEM normalization tests
    ├── test_detection_rules.py     # Deterministic rule tests
    ├── test_ml_anomaly.py          # Isolation forest tests
    ├── test_correlation.py         # Correlation & incident tests
    ├── test_evidence_sampling.py   # Pivotal window tests
    ├── test_ai_grounding.py        # Hallucination filter & mock AI tests
    └── test_evaluation.py          # Academic metrics tests
```

---

## 5. Verification & Quality Gates

### Automated Test Gates
1. **Parser Gate**: `pytest tests/test_parsers.py` (Asserts 100% parse accuracy on standard logs; verifies graceful quarantine on malformed logs).
2. **Detection & Correlation Gate**: `pytest tests/test_detection_rules.py tests/test_correlation.py` (Asserts all 6 rules trigger on expected attack patterns; verifies single incident aggregation).
3. **AI Grounding Gate**: `pytest tests/test_ai_grounding.py` (Asserts zero hallucinated event IDs and strict fallback on insufficient evidence).
4. **Coverage Gate**: `pytest --cov=backend tests/` (Target $\ge 85\%$ backend coverage).

### Manual Verification
- Ingest sample attack datasets through Streamlit UI.
- Verify interactive Plotly timeline rendering.
- Trigger AI investigation in both Live API mode and Offline Mock mode.
- Inspect academic evaluation metrics tab.
