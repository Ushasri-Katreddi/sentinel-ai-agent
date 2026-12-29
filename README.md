# sentinel-ai-agent
An autonomous AI-powered cybersecurity threat intelligence platform built with LangGraph, FastAPI, React, and Caspian SDK.

## Run the isolated development dashboard

For an existing demo volume, [back up and verify the restore](docs/PBI-005.md#before-reusing-a-pbi-004-volume) before starting the new API. Startup now runs Alembic. For a fresh installation with Docker Desktop running in Linux container mode, run these commands from the repository root.

```powershell
python -B docker/setup.py
docker compose up --build -d --wait --wait-timeout 150
python -B docker/smoke.py
```

Open [Sentinel on localhost](http://127.0.0.1:8088). This development profile uses synthetic events and local rules only. See [PBI-004](docs/PBI-004.md) for replica testing, API boundaries, optional Ollama and shutdown.

## Learn the stack

Follow a dashboard request through [NGINX](docs/learning/NGINX.md) and see where [Redis](docs/learning/Redis.md) fits. Use the [learning index](docs/learning/README.md) to add more topics.

## Sentinel AI 2.0 design

Start with the [audit](docs/PBI-001.md), [architecture baseline](docs/PBI-002.md) and [offline test guide](docs/PBI-003.md). Run the curated checks from the repository root with `backend\venv\Scripts\python.exe -I -B backend\tests\run_offline.py`. Legacy test scripts may contact live services when imported.

The following documents describe the target platform. The legacy API lacks authentication and can send real notifications during analysis. Keep it isolated from customer traffic and performance tests.

[Product scope](docs/PRODUCT.md) · [HLD](docs/architecture/HLD.md) · [LLD](docs/architecture/LLD.md) · [Threat model](docs/security/STRIDE.md) · [Performance plan](docs/performance/BASELINE.md) · [Feature tracker](docs/FEATURES.md) · [Decisions](docs/DESIGN_DECISIONS.md)
