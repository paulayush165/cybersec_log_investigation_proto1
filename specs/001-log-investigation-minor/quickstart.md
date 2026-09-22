# Quickstart Guide: AI Cybersecurity Log Investigation Platform

## 1. Prerequisites
- Python 3.10 or higher
- PostgreSQL (or local SQLite fallback configured in `.env`)
- Git

---

## 2. Environment Setup

1. **Clone & Navigate**:
   ```bash
   cd c:/AYUSH/PROJECTS/Minor/prototype1
   ```

2. **Create & Activate Virtual Environment**:
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

3. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure Environment Variables**:
   Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
   Configure the database URL and AI provider keys:
   ```env
   DATABASE_URL=postgresql://postgres:postgres@localhost:5432/cybersec_investigation
   # Optional fallback for local dev if Postgres is not running:
   # DATABASE_URL=sqlite:///./cybersec_investigation.db

   # AI Provider Selection: 'offline_mock' | 'gemini' | 'openai'
   AI_PROVIDER=offline_mock
   GEMINI_API_KEY=your_gemini_api_key_here
   OPENAI_API_KEY=your_openai_api_key_here
   ```

---

## 3. Running Automated Tests
```bash
pytest tests/ -v --cov=backend
```

---

## 4. Launching the Web Dashboard
```bash
streamlit run app.py
```
Open your browser at `http://localhost:8501`.
