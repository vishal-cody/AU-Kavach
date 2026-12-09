# AU-Kavach

**External attack surface, vulnerability, and supply-chain intelligence for banking**

AUreka National Hackathon · Problem Statement 4 (UC4) · IIIT Gwalior

AU-Kavach helps a security analyst answer three questions: **What is exposed? Which banking service could be affected? What should we fix first?** It connects each finding to its source evidence, affected applications and services, and a remediation decision the analyst can approve.

[What the prototype covers](#problem-statement-coverage) · [Demo walkthrough](#demo-walkthrough) · [Run locally](#run-locally)

## Problem statement coverage

| PS4 requirement | What you can see in AU-Kavach |
| --- | --- |
| External exposure and asset attribution | Review an exposed UAT payments host. Its certificate matches the authorized domain, and the sample asset inventory has no ownership record. It stays a **Candidate** until an analyst acts. |
| API and technology visibility | Filter the REST, SOAP, and GraphQL inventory by documentation status. Review endpoint authentication, exposure, and available technology evidence. |
| Vulnerability applicability and prioritization | Inspect the **log4j** finding at **94/100 risk** and **96% evidence confidence** in the seeded scenario. Compare it with **lodash**, which the sample deployment VEX record marks **Not Affected**. |
| Third-party and software dependencies | Trace **QuickKYC**, a shared identity verification provider, to the Mobile Banking API and Customer Portal. Inspect evidence for observed and inferred relationships. |
| Change monitoring and analyst action | Import a sample software bill of materials (SBOM), inspect the resulting timeline event, and follow a finding through ticket draft, human approval, and audit history. |

## Demo walkthrough

1. **Review an exposed asset.** In **Overview**, click **Review UAT**, then open **uat-payments.demo-bank.example**. Show the **Candidate** status and certificate evidence.
2. **Explain the priority.** Open **Risk queue**, select the log4j finding, and show the factor breakdown. Close it and point to the suppressed lodash result.
3. **Trace the business impact.** Open **Exposure graph**, select **Business dependencies**, and click **QuickKYC**. In **AI Copilot**, select the question about QuickKYC and log4j-core to see an answer with citations.
4. **Record a change.** In **Supply chain**, click **Load sample SBOM**. Open **Change timeline** to show the import event. Re-importing the same snapshot returns the existing result.
5. **Approve the response.** Return to the log4j finding and click **Draft remediation ticket**. Review it, click **Approve ticket**, and open **Scope & audit** to see the recorded decision.

## Run locally

Use **Python 3.11+** and **Node.js 22+**. Run the backend and frontend in separate terminals from the project root. The first dependency install requires access to the Python and npm registries.

### Windows PowerShell

**Terminal 1 · Backend**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
Set-Location backend
..\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 · Frontend**

```powershell
Set-Location frontend
npm.cmd ci
npm.cmd run dev -- --host 127.0.0.1
```

### macOS and Linux

**Terminal 1 · Backend**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt
cd backend
../.venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 · Frontend**

```bash
cd frontend
npm ci
npm run dev -- --host 127.0.0.1
```

Open the [dashboard](http://127.0.0.1:5173) or the [API documentation](http://127.0.0.1:8000/docs). The backend seeds SQLite on first startup. Set the **AU_KAVACH_DB** environment variable to a fresh file path before starting the backend to reset the walkthrough without deleting your current data.

## How it works

- **Frontend:** React, TypeScript, Vite, Tailwind CSS, and React Flow.
- **Backend:** FastAPI and SQLite. Analyst decisions and their audit entries are written in the same transaction. Database triggers enforce append-only behavior for audit rows.
- **Risk engine:** Scores severity (25%), exploit signal (25%), exposure (20%), business criticality (15%), dependency blast radius (10%), and recency (5%). Missing factors lower the separate evidence-confidence score and redistribute their weight across available factors.
- **Copilot:** Retrieves stored evidence and graph relationships, cites the records, and abstains when the evidence cannot answer the question. The default walkthrough runs without model credentials. Optional OpenAI or Gemini configuration can reorder built-in citations.

## Prototype scope and pilot

The prototype uses fictional banking records and performs zero active probes. It processes CycloneDX and SPDX imports locally, matches versioned Package URLs against a local advisory catalog, and records local changes. A bank pilot would start with one business service and authorized read-only feeds, then measure attribution accuracy, vulnerability applicability, and time from new evidence to analyst review.

## Verification

- **Backend:** From **backend/**, run **python -m pytest -q** using the project’s Python interpreter.
- **Frontend:** From **frontend/**, run **npm run build**, or **npm.cmd run build** in PowerShell.
