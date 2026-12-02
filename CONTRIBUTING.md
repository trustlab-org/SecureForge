# Contributing to SecureForge

Thanks for your interest in contributing. This guide covers local setup, the workflow for changes, and the rules for attack modules.

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE) and that you will follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ground Rules

- **Only test against systems you own or are authorized to test.** Use local lab VMs or containers. PRs whose testing involved third-party targets will be closed.
- Security vulnerabilities in SecureForge go through [SECURITY.md](SECURITY.md), not public issues.
- For anything larger than a small fix, open an issue first so the approach can be agreed before you write the code.

## Project Layout

| Path | What it is |
| --- | --- |
| `bas_engine/` | FastAPI backend, Celery worker, attack modules, detection/scoring |
| `bas_engine/attack_modules/` | Attack modules and the module registry |
| `bas_engine/alembic/` | Database migrations |
| `secureforge-frontend/` | Next.js dashboard |
| `kubernetes/` | Kubernetes manifests |
| `tests/`, `bas_engine/tests/` | Pytest suites |

## Local Setup

### Full stack (Docker)

Follow the Quick Start and Environment Variable Setup sections of the [README](Readme.md):

```bash
cp .env.example .env  
docker compose up -d --build
```

Dashboard: `http://localhost:3001` · API docs: `http://localhost:8000/docs`

### Backend only

Requires Python 3.10+ and a reachable PostgreSQL. The engine exits on startup if `DATABASE_URL` is not set.

```bash
python -m venv .venv
source .venv/bin/activate         
pip install -r bas_engine/requirements.txt


docker run -d --name sf-postgres -p 5432:5432 \
  -e POSTGRES_USER=secureforge -e POSTGRES_PASSWORD=secureforge -e POSTGRES_DB=secureforge \
  postgres:15-alpine

export DATABASE_URL=postgresql+asyncpg://secureforge:secureforge@localhost:5432/secureforge
uvicorn bas_engine.main:app --reload   
```

### Frontend only

Requires Node.js 18+.

```bash
cd secureforge-frontend
npm ci
npm run dev
```

The dashboard needs the same variables as the `dashboard` service in `docker-compose.yml` (`INTERNAL_API_URL`, `API_KEY`, `NEXTAUTH_URL`, `NEXTAUTH_SECRET`).

## Running Tests

Run from the repository root with `DATABASE_URL` pointing at a test database:

```bash
pip install -r bas_engine/requirements-dev.txt
ruff check .
pytest
```

Some tests create tables and write rows, so do not point them at a database you care about.

For frontend changes, make sure the production build passes:

```bash
cd secureforge-frontend
npx tsc --noEmit
npm run build
```

## Making a Change

1. Fork the repository and create a branch from `main`, e.g. `feat/ldap-recon-module` or `fix/replay-timeline-order`.
2. Keep the PR focused on one change. Unrelated refactors belong in separate PRs.
3. Add or update tests for behavior you change.
4. If you change a SQLAlchemy model, include an Alembic migration:
   ```bash
   cd bas_engine
   alembic revision --autogenerate -m "short description"
   ```
   Review the generated file before committing; autogenerate is not always right.
5. Update the README if you change setup steps, environment variables, API routes, or module behavior.
6. Open a PR against `main` and fill in the template. Link the issue it closes (`Fixes #123`).

### Commit messages

We use [Conventional Commits](https://www.conventionalcommits.org/):

```
feat(modules): add LDAP enumeration module
fix(replay): order timeline events by timestamp
docs: clarify LAB_TARGETS usage
```

Common types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `ci`. Use the area you touched as the scope (`api`, `modules`, `telemetry`, `frontend`, `k8s`, ...).

## Adding an Attack Module

Attack modules are the most common contribution, and the most sensitive one, since they generate real traffic against real hosts.

1. Create `bas_engine/attack_modules/<your_module>.py` with a class that extends `BaseAttackModule` (`attack_modules/base.py`):

   ```python
   from typing import List
   from bas_engine.attack_modules.base import BaseAttackModule
   from bas_engine.models.simulation import Finding, Severity


   class ExampleModule(BaseAttackModule):
       MODULE_NAME = "example_module"          
       DESCRIPTION = "One line on what this simulates"
       MITRE_TACTIC = "Discovery"
       MITRE_IDS = ["T1046"]

       async def execute(self) -> List[Finding]:
           resolved = await self.resolve_target()
           await self.emit_event("INFO", f"Probing {resolved.original}")
           return [
               self.finding(
                   title="...",
                   description="...",
                   severity=Severity.MEDIUM,
                   mitre_id="T1046",
                   evidence="...",
                   remediation="...",
                   mode="safe",
               )
           ]
   ```

   `run()` in the base class handles timing, telemetry, and exceptions. Implement `execute()` only.

2. Register the class in `attack_modules/registry.py` by adding it to `MODULE_REGISTRY`. Modules that are not registered cannot be requested through the API.

3. Follow these rules:
   - **Safe by default.** A module's default behavior must be non-destructive. Anything that modifies, deletes, or encrypts data on the target belongs in a separate `_red` variant or behind an explicit option, and must be labelled `mode="red"`.
   - **Stay on target.** Only contact the target the user supplied. No calls to third-party services, telemetry endpoints, or hosts discovered outside the requested scope unless the user opts in.
   - **Be rate-limited.** Add delays between requests and respect timeouts. A module should not knock over a lab VM.
   - **Map to MITRE ATT&CK.** Set `MITRE_TACTIC`/`MITRE_IDS` and give each finding a `mitre_id` so it shows up correctly in the heatmap and SOC scoring.
   - **No new heavy dependencies** without discussing them in an issue first. Wordlists and payload files go under `attack_modules/wordlists/` and should be reasonably small.

4. In the PR description, describe the lab you tested against and what showed up in your SIEM.

Changes under `attack_modules/` always need review from a maintainer before merging.

## Reporting Bugs and Requesting Features

Open an issue and include:

- **Bugs:** what you did, what you expected, what happened, the commit hash, and relevant logs (`docker compose logs bas-engine`). Remove secrets and real target addresses first.
- **Features or new modules:** the problem it solves and, for modules, the MITRE technique(s) it would cover.
