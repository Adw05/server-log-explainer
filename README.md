# Server Log Error Explainer & Alert Summarizer

Applied AI Engineering Capstone — Group 2 (Survey Corps)

A lean Python + Streamlit application that ingests 1,000+ line server logs, deterministically redacts PII and secrets, deduplicates repetitive entries into unique clusters, and grounds an AI agent on local Markdown troubleshooting runbooks to explain root causes and recommend cited fixes.

## Architecture

- `models.py`: Pydantic v2 schemas for redaction metrics, log clusters, runbook citations, and structured `IncidentReport` outputs.
- `parser.py`: Deterministic PII/secret redactor (`redact_pii`), prompt-injection detector (`detect_prompt_injection`), and regex log clusterer (`parse_and_cluster_logs`).
- `agent.py`: Local RAG runbook retriever (`load_runbooks`, `search_runbooks`), custom tool wrappers, Gemini (`google-genai`, `gemini-2.5-flash`) & Azure AI Foundry (`LLM_PROVIDER=gemini|azure`) structured-output client, and offline deterministic baseline fallback.
- `runbooks/`: Grounded troubleshooting runbooks with numbered section IDs (`[RB-APACHE-*]`, `[RB-LINUX-*]`, `[RB-OPENSSH-*]`).
- `app.py`: Streamlit dashboard with sample Loghub selection, file upload, raw paste, compression/redaction metrics, severity-coded cards, and JSON/Markdown report export.

## Local Setup

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

Set `GEMINI_API_KEY` (or Azure credentials when `LLM_PROVIDER=azure`) inside `.env`.

## Run Tests & App

```bash
pytest -v
streamlit run app.py
```

## Docker

```bash
docker build -t server-log-explainer .
docker run -p 8501:8501 --env-file .env server-log-explainer
```
