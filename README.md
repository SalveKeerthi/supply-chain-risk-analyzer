# 🛡️ SupplyGuard — Software Supply-Chain Security & Dependency Risk Analyzer

SupplyGuard scans project manifests and lockfiles, rebuilds the **full dependency graph** (direct and transitive),
checks every package against the **OSV vulnerability database**, and produces a **CycloneDX SBOM** for every scan.
It is built with **FastAPI**, **React** and **MongoDB**.

> **Project status:** Phases 1–3 of 8 are complete (core scanning pipeline). Risk scoring, upgrade paths, scan
> comparison, AI remediation and reporting are on the [roadmap](#roadmap).

| Landing page | Scan dashboard |
|---|---|
| ![Landing page](docs/screenshots/landing.png) | ![Dashboard](docs/screenshots/dashboard.png) |

*Screenshots show sample data. Replace them with your own after running a scan.*

---

## Why this project

Modern software depends on hundreds of third-party packages, and most vulnerable ones arrive **transitively**, pulled
in by a parent you never chose. Tools such as `npm audit` and `pip-audit` report vulnerabilities per ecosystem; this
project keeps the whole graph so findings can be prioritized and explained in context.

**What is implemented today**

- Upload `package-lock.json` (v1, v2, v3) or `requirements.txt` (plain or `pip-compile` output)
- Every package normalized to a **Package URL (purl)**, so one engine serves several ecosystems
- Dependency graph with **depth**, parents and children, using Node's real module-resolution rules
- Batch vulnerability lookup against **OSV**, with pagination, retries and a local advisory cache
- Merging of duplicate advisories (GHSA / PYSEC / CVE) into one finding
- **CycloneDX 1.5 SBOM** export (components, dependency graph and vulnerabilities), validated against the official schema
- JWT authentication, per-user projects and scan history
- React dashboard: landing page, severity breakdown, searchable findings table, interactive dependency tree

**What makes it different (target features, see roadmap)**

- Dependency-aware risk score using CVSS, depth, CISA KEV, EPSS and fix availability, with a transparent breakdown
- Minimal upgrade path, including which **direct parent** to upgrade for a transitive vulnerability
- Fix-impact simulator
- Scan history comparison and CI/CD gating on *newly introduced* vulnerabilities
- Retrieval-grounded AI explanations, generated only from verified advisory data

---

## Architecture

```mermaid
flowchart LR
    U[User] --> F[React dashboard]
    F -->|REST + JWT| B[FastAPI backend]
    B --> P[Parsers: npm / PyPI]
    P --> G[Graph + depth + purl]
    G --> M[(MongoDB)]
    B -->|background task| S[Scanner]
    S -->|querybatch + vulns| O[OSV API]
    S --> M
    B --> X[CycloneDX SBOM generator]
    M --> X
```

**Scan flow**

1. The user uploads a lockfile. The backend parses it, builds the graph and stores the packages (`status: scanning`).
2. A background task sends all purls to OSV in batches, downloads new or updated advisories (cached in MongoDB), merges duplicates and stores findings.
3. The scan becomes `completed` (or `failed` with a message and a retry option). The UI polls and then shows the results.

### Data model (MongoDB)

| Collection | Contents |
|---|---|
| `users` | name, email (unique), bcrypt password hash |
| `projects` | name, description, owner |
| `scans` | one per upload: file, ecosystem, status, stats, summary, notes |
| `dependencies` | one per package per scan: purl, version, depth, is_direct, parents, children |
| `findings` | one per vulnerability per package: severity, aliases/CVEs, fixed versions |
| `advisories` | cached raw OSV records (also the evidence store for the future AI module) |

---

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python 3.10+, FastAPI, PyMongo (async), PyJWT, bcrypt, httpx |
| Frontend | React 18, Vite, lucide-react |
| Database | MongoDB |
| Data sources | OSV API (`querybatch`, `vulns`) |
| Standards | Package URL (purl), CycloneDX 1.5 |

---

## Project structure

```
supply-chain-analyzer/
├── README.md
├── backend/
│   ├── requirements.txt
│   ├── .env.example
│   ├── samples/                  # demo lockfiles with known-vulnerable packages
│   ├── tests/                    # parser, OSV client, advisory and SBOM tests
│   └── app/
│       ├── main.py               # app entry, CORS, routers
│       ├── config.py             # settings from .env
│       ├── database.py           # MongoDB connection + indexes
│       ├── security.py           # password hashing, JWT
│       ├── deps.py               # current-user dependency
│       ├── schemas.py            # request/response models
│       ├── routers/              # auth.py, projects.py, scans.py
│       └── services/
│           ├── purl.py           # Package URL generation
│           ├── graph.py          # parents + depth (BFS)
│           ├── tree.py           # nested tree for the UI
│           ├── osv.py            # OSV client (batching, pagination, retries)
│           ├── advisory.py       # dedupe + finding builder
│           ├── scanner.py        # background scan job
│           ├── sbom.py           # CycloneDX generator
│           └── parsers/          # npm.py, pypi.py
└── frontend/
    ├── package.json
    ├── .env.example
    └── src/
        ├── App.jsx  api.js  brand.js  index.css
        ├── pages/        # Landing, Auth, Projects, ProjectPage, ScanView
        └── components/   # Logo, Badges, SeverityDonut, DependencyTree, Modal
```

---

## Getting started

### Prerequisites

- Python 3.10 or newer
- Node.js 18 or newer
- MongoDB (local Community Server on `localhost:27017`, or a free MongoDB Atlas cluster)
- Internet access (the scanner calls `api.osv.dev`)

### 1. Backend

```bash
cd backend
python -m venv venv

# Windows
venv\Scripts\activate
# Linux / macOS
source venv/bin/activate

pip install -r requirements.txt
cp .env.example .env        # Windows: copy .env.example .env
```

Edit `.env` and set a long random `JWT_SECRET`. Then start the API:

```bash
uvicorn app.main:app --reload
```

Interactive API docs: <http://localhost:8000/docs>

### 2. Frontend

```bash
cd frontend
cp .env.example .env        # Windows: copy .env.example .env
npm install
npm run dev
```

Open <http://localhost:5173>.

### 3. Try it

1. Register an account and create a project.
2. Upload `backend/samples/package-lock.json` or `backend/samples/requirements.txt`.
3. Review the findings, explore the dependency tree, and download the CycloneDX SBOM.

### Environment variables

**`backend/.env`**

| Variable | Default | Description |
|---|---|---|
| `MONGO_URI` | `mongodb://localhost:27017` | MongoDB connection string |
| `DB_NAME` | `supply_chain_analyzer` | Database name |
| `JWT_SECRET` | `change-me` | Secret used to sign tokens. **Change it.** |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `60` | Token lifetime |

**`frontend/.env`**

| Variable | Default | Description |
|---|---|---|
| `VITE_API_URL` | `http://localhost:8000` | Backend base URL |

---

## API overview

All endpoints except register/login require `Authorization: Bearer <token>`.

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/auth/register` | Create an account |
| POST | `/api/auth/login` | Get a JWT (form fields `username` = email, `password`) |
| GET | `/api/auth/me` | Current user |
| GET / POST | `/api/projects` | List / create projects |
| GET / PATCH / DELETE | `/api/projects/{id}` | Read / update / delete a project (and its scans) |
| POST | `/api/projects/{id}/scans` | Upload a lockfile and start a scan |
| GET | `/api/projects/{id}/scans` | Scan history of a project |
| GET | `/api/scans/{id}` | Scan status, stats and severity summary |
| POST | `/api/scans/{id}/rescan` | Re-run vulnerability detection |
| GET | `/api/scans/{id}/dependencies` | Flat package list (`direct_only`, `search`, `limit`, `skip`) |
| GET | `/api/scans/{id}/tree` | Nested dependency tree |
| GET | `/api/scans/{id}/findings` | Vulnerability findings (`severity` filter) |
| GET | `/api/scans/{id}/sbom` | CycloneDX 1.5 SBOM (JSON download) |
| DELETE | `/api/scans/{id}` | Delete a scan |

---

## Testing

From the `backend` folder (no database or network needed):

```bash
python -m tests.test_parsers
python -m tests.test_phase3
```

These cover the lockfile parsers and dependency resolution, the OSV client (using mocked responses),
advisory deduplication and SBOM generation. If `cyclonedx-python-lib[json-validation]` is installed, the SBOM
is also validated against the official CycloneDX 1.5 schema.

---

## Roadmap

- [x] **Phase 1** — Foundation: FastAPI, MongoDB, JWT authentication, project management
- [x] **Phase 2** — Dependency parsing: npm and PyPI parsers, purl normalization, dependency graph with depth
- [x] **Phase 3** — Vulnerability detection with OSV, CycloneDX SBOM export, React dashboard
- [ ] **Phase 4** — Risk assessment: CVSS parsing, depth weighting, CISA KEV and EPSS enrichment, transparent score breakdown
- [ ] **Phase 5** — Upgrade path: safe fixed version, direct-parent upgrade for transitive findings, fix-impact simulator
- [ ] **Phase 6** — Scan history comparison (new / fixed / unchanged) and CI/CD gating
- [ ] **Phase 7** — Retrieval-grounded AI remediation that cites stored advisory data
- [ ] **Phase 8** — Reporting: charts, dependency graph view, PDF/JSON report export

---

## Known limitations

- Supported inputs today: `package-lock.json` and `requirements.txt` only (Poetry, Pipfile, yarn and SBOM import are planned).
- A plain `requirements.txt` has no hierarchy, so all packages are treated as direct. For Python transitive analysis,
  use `pip-compile` output (the `# via` comments are parsed to rebuild the graph).
- npm lockfile v1 has no root manifest, so direct dependencies are inferred.
- Packages not pinned with `==` cannot be matched to exact vulnerabilities and are flagged as unpinned.
- Until Phase 4, severity is the label supplied by the advisory (some advisories have none and show as *Unknown*).
- Vulnerability data comes from OSV and reflects its state at scan time.

---

## Security notes

- Passwords are hashed with bcrypt; sessions use signed, expiring JWTs.
- Every project and scan is bound to its owner and all queries check ownership.
- Never commit `.env` files. Use a strong `JWT_SECRET` outside local development.
- Uploads are limited to 10 MB and parsed as data only; nothing from an uploaded file is executed.

---

## Acknowledgements

Vulnerability data from [OSV.dev](https://osv.dev). SBOM format by [CycloneDX](https://cyclonedx.org).
Package identifiers follow the [Package URL specification](https://github.com/package-url/purl-spec).

## License

Add a license of your choice (for example MIT) before publishing.
