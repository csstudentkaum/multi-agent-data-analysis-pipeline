# Agentic Analytics Engine

**Secure Multi-Agent Data Analytics Platform**

A local Streamlit application that takes signed-in users from CSV and Excel uploads to profiled, checked, and verified analytics through a LangGraph workflow of specialized agents.

[![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.32%2B-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io/)
[![LangGraph](https://img.shields.io/badge/LangGraph-0.2%2B-1C3C3C)](https://langchain-ai.github.io/langgraph/)
[![Pandas](https://img.shields.io/badge/Pandas-2.2%2B-150458?logo=pandas&logoColor=white)](https://pandas.pydata.org/)
[![Plotly](https://img.shields.io/badge/Plotly-5.18%2B-3F4F75?logo=plotly&logoColor=white)](https://plotly.com/)
[![Pydantic](https://img.shields.io/badge/Pydantic-2.6%2B-E92063?logo=pydantic&logoColor=white)](https://docs.pydantic.dev/)

**[Demo](#demo)** · [Overview](#overview) · [Features](#key-features) · [Architecture](#system-architecture) · [Getting started](#getting-started)

This repository is an original implementation. Architectural inspiration came from [Ananyaa-Tanwar/multi-agent-data-pipeline](https://github.com/Ananyaa-Tanwar/multi-agent-data-pipeline). No source from that project was copied.

This system is a local, security-conscious application. It is not declared production-ready or compliant with a regulatory framework.

---

## Demo

> **Placeholder.** No public demo URL is published for this repository. Replace this note with the hosted demo or video URL when one is available.

Local UI captures already in the repository are shown in [Application Screenshots](#application-screenshots).

A local walkthrough of the application covers:

- Sign-in and role-aware navigation
- Upload of sample CSV and Excel files with a table preview
- A completed analysis run with external AI left off
- Quality, schema comparison, relationship suggestions, KPIs, and Plotly charts
- Local insights checked against calculated metrics
- Downloads, viewer access to a shared report, and administration

To run the same path locally, follow [Getting Started](#getting-started), sign in, upload files from `sample_data/`, and start the workflow.

---

## Overview

Business users often receive several spreadsheets and need a repeatable path from raw files to numbers they can defend. Notebooks tend to mix cleaning, charts, and narrative claims in one place. This application keeps those steps separate.

After sign-in, an analyst uploads tabular files into a private workspace. A LangGraph pipeline then profiles the data, recommends cleaning, checks quality, compares schemas, suggests relationships, computes statistics and KPIs, writes findings, and verifies numeric claims against the calculations. Deterministic work stays in Python. Optional language-model interpretation runs only after explicit approval, and only on verified aggregates.

The result is an interactive dashboard plus downloadable reports and cleaned tables, with access limited by role and ownership.

---

## Key Features

| Area | What the application does |
| --- | --- |
| Dataset ingestion | Accepts CSV and `.xlsx` files, multiple files per workspace, with type, content, and size checks |
| Profiling and cleaning | Profiles columns and recommends name, whitespace, duplicate, and missing-value actions. Destructive cleaning runs only after approval. Original uploads stay unchanged |
| Data quality validation | Deterministic checks for empty tables, missing values, duplicates, mixed types, inconsistent capitalization, and extreme numeric values |
| Schema drift detection | Compares column names and inferred types across datasets in the current run and reports missing columns, extra columns, and type mismatches |
| Relationship detection | Scores shared keys by uniqueness, overlap, cardinality, and confidence. Joins are suggested, not executed |
| Exploratory analysis and KPIs | Computes descriptive statistics, category counts, correlations, trends, anomalies, and KPIs from pandas |
| Interactive visualizations | Renders Plotly histograms, box plots, bar charts, scatter plots, and a correlation heatmap |
| Insights | Produces a local summary from calculated results. Optional OpenAI interpretation is available after approval |
| Insight verification | Rejects numeric claims that do not match computed metrics and flags causal language |
| Downloads | Serves a Markdown report, quality JSON, chart JSON, and cleaned CSV files to the owner or an authorized viewer |
| Access control | Local login, sessions, lockout, and roles for Administrator, Analyst, and Viewer |

A single-file run skips schema comparison and relationship detection. An empty dataset fails validation and blocks later analysis stages. Missing AI credentials do not block the deterministic path.

---

## System Architecture

The browser talks to a Streamlit process. Authentication, authorization, and workspace isolation sit in front of the LangGraph workflow. Agents share typed pipeline state. Calculated numbers come from pandas. Verification checks written findings against those numbers before the report is assembled.

```mermaid
flowchart TD
    A[Sign in] --> B[Upload CSV or XLSX]
    B --> C[Ingestion: profile and validate]
    C -->|empty or unusable| R[Report]
    C --> D[Cleaning: recommend and apply approved steps]
    D --> E[Quality checks]
    E -->|validation failed| R
    E --> F[Schema comparison]
    F --> G[Relationship detection]
    G --> H[Analytics: statistics, KPIs, charts]
    H --> I[Insights: local summary or approved external AI]
    I --> J[Verification of numeric claims]
    J --> R
    R --> K[Authorized downloads]
```

| Agent | Responsibility |
| --- | --- |
| Ingestion | Reads validated tables, profiles columns, and flags empty datasets |
| Cleaning | Recommends transformations and applies non-destructive steps by default. Duplicate removal and missing-value fills require approval |
| Quality | Runs deterministic checks and records issues with severity |
| Schema | Compares datasets pairwise when more than one file is in the run |
| Relationships | Proposes candidate keys and marks ambiguous pairs for analyst review |
| Analytics | Computes statistics, KPIs, and Plotly charts |
| Insights | Interprets verified results. Uses a local summary when external AI is off or unavailable |
| Verification | Accepts or rejects numeric claims against calculated metrics |
| Report | Assembles the downloadable analytical report |

Routing rules:

- One dataset skips schema comparison and relationship detection.
- Failed validation blocks analytics and later stages.
- Ambiguous relationships wait for analyst review and are never joined automatically.
- Each stage allows at most two attempts, then the run closes.
- External AI stays off unless the analyst opts in, a key is present, and any sensitive-column condition is approved.

Confidential tables stay in process memory for the signed-in workspace. Temporary run folders under `var/workspaces/` are removed after each execution. The local SQLite store holds users, sessions, shares, configuration, and audit metadata.

---

## Tech Stack

| Layer | Technology |
| --- | --- |
| Language | Python |
| Interface | Streamlit |
| Orchestration | LangGraph, with shared typed state |
| Data and charts | pandas, NumPy, Plotly, openpyxl |
| Models and validation | Pydantic |
| Optional insights | OpenAI API |
| Configuration | python-dotenv and environment variables |
| Local identity | SQLite, bcrypt |
| Tests | Pytest |

No separate database server, message bus, or identity service is required for local use.

---

## Application Screenshots

| Sign-in | Analyst home |
| --- | --- |
| ![Sign-in screen](docs/screenshots/01-login.png) | ![Analyst home](docs/screenshots/02-analyst-home.png) |
| Local sign-in. Processing stays in the application unless an analyst later approves an external AI provider. | Analyst workspace with upload, configuration, quality, relationships, analytics, insights, and downloads. |

| Upload preview | Analytics dashboard |
| --- | --- |
| ![Upload preview](docs/screenshots/03-upload-preview.png) | ![Analytics dashboard](docs/screenshots/08-analytics.png) |
| CSV and Excel uploads with row and column previews. | KPI cards and numeric statistics computed from the selected dataset. |

| Revenue chart | Insights |
| --- | --- |
| ![Revenue distribution chart](docs/screenshots/08b-revenue-chart.png) | ![AI Insights](docs/screenshots/09-ai.png) |
| Correlations and a Plotly distribution of revenue. | Local insights with findings checked against calculated metrics. |

| Viewer home | Shared analytics |
| --- | --- |
| ![Viewer home](docs/screenshots/11-viewer-home.png) | ![Viewer analytics dashboard](docs/screenshots/11-viewer-Analytics.png) |
| Viewer accounts can open shared reports. They cannot upload files or run the workflow. | A shared dashboard opened by a viewer after an analyst share. |

---

## Getting Started

### Prerequisites

- Python 3 and `pip`. The repository does not declare a minimum version. Local runs used Python 3.12.
- The Python `venv` module

### Clone

```bash
git clone https://github.com/csstudentkaum/multi-agent-data-analysis-pipeline.git
cd multi-agent-data-analysis-pipeline
```

### Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

On Windows, activate the environment with `.venv\Scripts\activate`.

### Environment

Copy `.env.example` to `.env` and replace the placeholder values. Never commit `.env`.

| Variable | Purpose |
| --- | --- |
| `OPENAI_API_KEY` | Optional. Leave blank to keep insights local |
| `OPENAI_MODEL` | Model name used only when external AI is approved |
| `AAE_ADMIN_PASSWORD` | Bootstrap password for the local administrator account |
| `AAE_ANALYST_PASSWORD` | Bootstrap password for the local analyst account |
| `AAE_VIEWER_PASSWORD` | Bootstrap password for the local viewer account |
| `AAE_DATA_DIR` | Local runtime directory, default `./var` |
| `AAE_MAX_UPLOAD_MB`, `AAE_MAX_ROWS`, `AAE_MAX_COLUMNS` | Upload and table limits |
| `AAE_SESSION_HOURS`, `AAE_MAX_LOGIN_FAILURES`, `AAE_LOCKOUT_MINUTES` | Session and lockout settings |
| `AAE_AI_PROVIDER` | Approved provider name, default `openai` |

If the identity store is empty, the first start creates local accounts named `admin`, `analyst`, and `viewer`. Set the bootstrap password variables in `.env` before that first start. Each password must be at least 10 characters. If those variables are omitted, the application uses built-in local defaults. Change the passwords before any shared use. This README does not publish those defaults.

### Run

```bash
source .venv/bin/activate
streamlit run app.py
```

Open the local URL shown by Streamlit. Sign in as `analyst`, upload files from `sample_data/`, then run the analysis from Configuration.

Command-line workflow:

```bash
python workflow.py sample_data/orders.csv sample_data/customers.csv sample_data/products.xlsx --username analyst --password '<your-analyst-password>'
```

### Tests

```bash
pytest -q
```

The suite covers file validation, CSV and Excel ingestion, cleaning, quality, schema comparison, relationship detection, statistics, workflow routing, failure handling, masking, cleanup, prompt-injection handling, unauthorized external AI calls, login, lockout, role checks, and cross-user isolation.

---

## Security and Privacy

Controls implemented for local multi-user use:

- Login and logout with bcrypt password hashes
- Server-side sessions with expiry and revocation
- Temporary lockout after repeated failed sign-ins
- Role permissions enforced on the server for upload, run, download, share, and administration
- Ownership checks on datasets, results, and downloads
- Per-user workspaces, with cleanup that does not delete another user's files
- CSV and Excel allow-listing, content checks, size limits, path sanitizing, and macro rejection
- Sensitive-column detection and masking before optional AI use
- Instruction-like text in uploaded cells treated as data
- External AI disabled unless the analyst opts in
- Audit events that record stage metadata without raw cell values

Masking reduces exposure. It is not anonymization.

Uploaded values remain in the application process for the signed-in workspace and are cleared on sign-out, except for reports that were explicitly shared with a viewer. The identity database stores usernames, password hashes, sessions, shares, configuration, and audit metadata.

Deployment-dependent measures, and measures this project does not provide:

- TLS, host hardening, and network exposure controls
- Enterprise single sign-on, MFA, and a managed identity provider. An identity-provider interface is prepared; Entra ID is not connected
- Central secret storage, monitoring, and organization retention policy
- Multi-host session sharing. The current store is process-local plus a local SQLite file
- Dependency vulnerability scanning, penetration testing, and regulatory compliance assessment

See [docs/security-assessment.md](docs/security-assessment.md) for tested controls, remaining risks, and the work still required before corporate use.

---

## Project Structure

```text
.
├── app.py                 Streamlit interface
├── agents.py              Pipeline agents
├── workflow.py            LangGraph orchestration and CLI entry
├── data_processing.py     Profiling, cleaning, quality, schema, relationships, analytics
├── models.py              Typed pipeline, auth, and report models
├── auth.py                Local identity, sessions, shares, and audit
├── access.py              Authorization and per-user workspaces
├── security.py            File, privacy, logging, and injection controls
├── requirements.txt
├── .env.example
├── sample_data/           Local trial files
├── tests/
└── docs/
    ├── screenshots/
    └── security-assessment.md
```

---

## Future Improvements

- Connect the prepared identity-provider interface to Microsoft Entra ID or another approved IdP
- Persist sessions and workspaces in a managed store for multi-host deployment
- Execute approved joins after analyst review
- Add chart filters beyond the current numeric-column name filter
- Add an automated dependency vulnerability scan in CI

---

## Author

**Manar Alharbi**  
[github.com/ManarCSAlharbi](https://github.com/ManarCSAlharbi)
