# Sentinel AI learning notes

One Markdown file per technology. These notes cover the development stack through PBI-005. The [feature tracker](../FEATURES.md) records delivery status and the [decision log](../DESIGN_DECISIONS.md) explains design choices.

| Topic | Question to start with | Try it |
|---|---|---|
| [Docker](Docker.md) | How do I tell whether Redis is running? | Start the existing container and check connectivity |
| [PostgreSQL](PostgreSQL.md) | Which database am I looking at? | Check the server, schema and migration status before rebuilding |
| [Redis](Redis.md) | If Redis is connected, why do repeated logins still need a counter? | Compare a Redis ping with API readiness |
| [NGINX](NGINX.md) | How does one browser address reach multiple FastAPI processes? | Inspect the responding replica ID |

## Trace one request

Open the [development setup guide](../PBI-004.md) first. In the running demo, a request to `/api/health/ready` passes through NGINX to one FastAPI replica. That replica checks PostgreSQL and pings Redis. A request to `/api/threats` follows the same proxy path but reads its rows from PostgreSQL. The distinction explains why a successful Redis ping says nothing about the dashboard's cache hit rate.

## Add another topic

Create a sibling file such as `PostgreSQL.md`, add it to the table above and copy this outline. Keep the examples synthetic.

```markdown
# Technology name

## What problem does it solve?
## Where does Sentinel use it today?
## Follow a request through the code
## Try it locally and interpret the result
## What happens if it fails?
## Planned work and trade-offs
## Explain it in an interview
## References
```
