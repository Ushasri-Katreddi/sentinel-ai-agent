# NGINX in Sentinel AI

[Learning index](README.md) · [Redis](Redis.md) · [Development setup](../PBI-004.md)

**Current status · PBI-004** — NGINX serves the compiled React application and forwards API requests to FastAPI. The recorded two-replica smoke test reached both instances. Throughput and failover remain unmeasured.

## Why is there no service called nginx?

The [frontend Dockerfile](../../frontend/Dockerfile) uses two build stages. Node builds the React files. The final image uses NGINX and copies in those files and [nginx.conf](../../frontend/nginx.conf). Compose calls the resulting service [web](../../compose.yaml#L45). That is why the Docker commands below address `web`.

## Follow one request

```text
Browser on the host                     Docker network
127.0.0.1:8088  ────────────────►  web:8080 (NGINX)
                                      ├─ /            → React index.html
                                      ├─ /analytics   → React index.html
                                      └─ /api/threats → api:8000/threats → PostgreSQL
```

1. Docker maps host loopback port 8088 to port 8080 inside the web container. The host port is configurable.
2. For a page such as `/analytics`, NGINX looks for a file and falls back to `index.html`. React Router then selects the page.
3. The Docker build sets `VITE_API_URL=/api`. The [React client](../../frontend/src/services/threatService.ts) requests `/api/threats` on the same browser origin.
4. The matching proxy location forwards the request. The trailing slash on `proxy_pass` replaces the matched `/api/` prefix with `/`. FastAPI receives `/threats`. Removing that slash would forward a different path in this configuration.

### Reverse proxy versus load balancing

A **reverse proxy** receives a browser request and forwards it to an internal server. That happens even with one API replica. **Load balancing** selects among multiple available upstream addresses.

```nginx
upstream sentinel_api {
    zone api_pool 64k;
    resolver 127.0.0.11 valid=5s ipv6=off;
    server api:8000 resolve;
}
```

Docker DNS resolves the service name `api`. NGINX shares upstream state across its workers and refreshes DNS results using a five-second validity setting. With multiple addresses, the default round-robin policy distributes requests. DNS discovery alone cannot determine whether a replica's database is healthy. See [NGINX upstream configuration](https://nginx.org/en/docs/http/ngx_http_upstream_module.html).

## Try it locally

From the repository root with the stack running, inspect the configuration and sample the API's [development instance header](../../backend/dev_api.py#L72).

```powershell
docker compose ps web api
docker compose exec -T web nginx -t
1..12 | ForEach-Object {
    $response = Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8088/api/health/live
    $response.Headers['X-Dev-Instance']
} | Group-Object | Select-Object Count, Name
```

One distinct name is expected with a single replica. To try two, the following commands change the local replica count and run the [smoke test](../../docker/smoke.py). Use only the isolated development project.

```powershell
docker compose up -d --wait --scale api=2
python -B docker/smoke.py --replicas 2
```

The smoke test checks for two different instance IDs over twelve readiness requests. It does not require an exact six-six split. To return to one replica, run `docker compose up -d --wait --scale api=1`.

## What can go wrong?

| Symptom | What to check |
|---|---|
| Dashboard loads but API returns 502 | NGINX can serve static files independently. Check API container status and upstream name resolution |
| Liveness succeeds but readiness returns 503 | The API process is running. Inspect PostgreSQL and Redis readiness |
| Upload returns 413 | The current request body limit is 64 KiB. Review future batch limits before changing it |
| Requests queue despite more API replicas | Measure database waits and processing time. More HTTP handlers cannot fix every bottleneck |

The [proxy settings](https://nginx.org/en/docs/http/ngx_http_proxy_module.html) disable trying a different upstream after a failed request and set a ten-second timeout between successive upstream reads. Production TLS, rate limits and durable retry semantics still need implementation. See the [performance plan](../performance/BASELINE.md) for the difference between a burst of 1,000 events and 1,000 events per second.

**Interview answer.** “NGINX serves our React dashboard and routes same-origin API calls to FastAPI. We verified that two replicas handled requests using their response headers. To measure detection latency, we still need to track each event from durable acceptance through scoring.”
