# 🛡️ ThreatPath: Graph-Based Attack Path Analysis & Risk Prioritization Platform

[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![NetworkX](https://img.shields.io/badge/NetworkX-3.0+-blue?style=for-the-badge)](https://networkx.org)
[![React](https://img.shields.io/badge/React-18+-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://reactjs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.0+-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://typescriptlang.org)
[![Docker](https://img.shields.io/badge/Docker-Enabled-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://docker.com)

**ThreatPath** is a defensive cybersecurity platform that models enterprise network assets, vulnerabilities, and trust relationships as a **directed graph** to discover, visualize, and prioritize realistic attack paths leading to critical assets (e.g., customer databases, domain controllers, production APIs).

---

## 🎯 Core Product Philosophy

> **"DO NOT simply rank vulnerabilities by CVSS/severity."**

Traditional vulnerability management tools rank findings solely by CVSS base scores. A `CVSS 9.8` vulnerability on an isolated test workstation often gets prioritized over a `CVSS 7.5` vulnerability on an internet-facing web server that provides a direct lateral movement path to the enterprise SQL database.

**ThreatPath solves this by evaluating vulnerabilities in the context of your network topology:**

$$\text{Attacker Entry Point} \longrightarrow \text{Web Server} \longrightarrow \text{App Server} \longrightarrow \text{Admin Workstation} \longrightarrow \text{Database Server}$$

ThreatPath answers the most vital SOC question:
> **"What should the security team fix FIRST, and WHY?"**

---

## 🏗️ System Architecture

```
                                  +-------------------------------------------------+
                                  |            React 18 + TypeScript UI             |
                                  |     (React Flow, Recharts, Tailwind CSS)        |
                                  +------------------------+------------------------+
                                                           |
                                                HTTP / REST API (JWT)
                                                           |
                                  +------------------------v------------------------+
                                  |                FastAPI Backend                  |
                                  +------------+-----------------------+------------+
                                               |                       |
                                  +------------v------------+ +--------v------------+
                                  |   NetworkX Graph Engine | | ThreatPath Risk Model|
                                  | (BFS, DFS, Dijkstra)    | | (Contextual Scoring) |
                                  +------------+------------+ +--------+------------+
                                               |                       |
                                  +------------v-----------------------v------------+
                                  |          SQLAlchemy ORM (SQLite/PostgreSQL)     |
                                  +-------------------------------------------------+
```

---

## 🧮 ThreatPath Risk Scoring Model

ThreatPath calculates a contextual risk score normalized to **0–100** for every vulnerability and attack path using the following transparent formula:

$$\text{Risk Score} = \text{Min}\left(100, \text{Round}\left( (\text{Severity} \times 3.0 + \text{CVSS} \times 2.0) \times \text{Exploitability} \times \text{Criticality} \times \text{Exposure} \times \text{PathImpact} \right)\right)$$

### Factor Multipliers

| Factor | Description | Weights / Values |
| :--- | :--- | :--- |
| **Vulnerability Severity** | Base qualitative severity | Low: `2`, Medium: `5`, High: `8`, Critical: `10` |
| **Exploitability** | Likelihood of exploitation | Difficult: `0.3`, Moderate: `0.6`, Easy: `0.9` |
| **Asset Criticality** | Value of downstream targets | Low: `0.3`, Medium: `0.6`, High: `0.8`, Critical: `1.0` |
| **Exposure Factor** | Network accessibility | Internal: `0.4`, Restricted: `0.7`, Internet-facing: `1.0` |
| **Path Impact** | Downstream database reachability | Multi-hop path multiplier: `1.0` to `2.5` |

---

## 🚀 Key Features

1. **Interactive React Flow Attack Graph**: Visualizes enterprise nodes, network relationships, trust boundaries, and highlighted multi-stage paths.
2. **Contextual Risk Prioritization**: Ranks top vulnerabilities with automated **"Why is this High Risk?"** explainability cards.
3. **What-If Security Simulation Engine**: Tests defensive controls (patching, segmenting, MFA) on temporary graph instances before deployment to calculate **Risk Reduction Points** and **Remediation ROI**.
4. **MITRE ATT&CK Matrix Correlation**: Maps simulated attack paths to official ATT&CK tactics & techniques (Initial Access T1190, Credential Access T1078, Lateral Movement T1021).
5. **Executive Security Report Generator**: Generates printable PDF/JSON executive security posture summaries.
6. **Built-In Seeded Enterprise Dataset**: Includes 35+ assets across 6 departments, 60+ vulnerabilities, and 35+ trust relationships for immediate demo.

---

## 💻 Tech Stack

### Frontend
- **Framework**: React 18, Vite, TypeScript
- **Styling**: Tailwind CSS v4 (Dark Cyber UI Palette)
- **Graph Visualizer**: `@xyflow/react` (React Flow)
- **Charts**: Recharts
- **Icons**: Lucide React
- **API Client**: Axios with JWT Interceptors

### Backend
- **Framework**: Python 3.10, FastAPI, Pydantic v2
- **Graph Analysis**: NetworkX (BFS, DFS, Dijkstra Algorithms)
- **ORM & Database**: SQLAlchemy, SQLite / PostgreSQL
- **Security & Auth**: PyJWT, Passlib (Bcrypt), OAuth2 Password Bearer
- **Testing**: Pytest & FastAPI TestClient

---

## 🛠️ Quickstart & Local Setup

### Option 1: Docker Compose (Recommended)

Run the complete frontend, backend, and seeded database with a single command:

```bash
docker compose up --build
```

- **Frontend Console**: `http://localhost`
- **Backend Swagger API**: `http://localhost:8000/docs`

---

### Option 2: Manual Local Setup

#### 1. Backend Setup
```bash
cd backend
python -m venv venv
.\venv\Scripts\activate   # On Windows
# source venv/bin/activate # On Linux/macOS

pip install -r requirements.txt
python -m pytest           # Run automated tests
uvicorn app.main:app --reload --port 8000
```

#### 2. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Navigate to `http://localhost:5173`.

---

## 🔑 Demo Login Credentials

The platform includes pre-seeded authentication presets:

| Role | Username | Password | Privileges |
| :--- | :--- | :--- | :--- |
| **Security Analyst** | `sec_analyst` | `password123` | View graphs, prioritize risk, run What-If simulations |
| **Admin** | `admin_user` | `password123` | Full administrative control, asset/vuln management |
| **Viewer** | `viewer_user` | `password123` | Read-only executive view |

---

## 🧪 Test Suite

Run backend unit tests verifying graph algorithms, JWT authentication, risk scoring, and simulation calculations:

```bash
cd backend
.\venv\Scripts\python -m pytest
```

Expected Output:
```
tests/test_backend.py ...... [100%]
6 passed in 8.25s
```

---

## 💼 CV / Portfolio Description

> **ThreatPath — Graph-Based Attack Path Analysis & Risk Prioritization Platform**
> - Designed and engineered a defensive cybersecurity platform modeling enterprise network topologies as directed graphs using **Python, FastAPI, NetworkX, and React (React Flow)**.
> - Implemented BFS/DFS graph reachability and Dijkstra shortest-path algorithms to identify multi-hop attack vectors from internet-facing entry points to critical databases.
> - Developed a contextual risk engine prioritizing vulnerabilities based on downstream asset impact, exposure factors, and exploitability rather than CVSS alone.
> - Built a "What-If" security simulation engine enabling security teams to test remediation controls (patching, network segmentation, MFA) on transient graph states to calculate exact Risk Reduction Points and Remediation ROI.
