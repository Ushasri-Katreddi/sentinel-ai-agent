# Docker Compose practice with Redis

Run commands individually in PowerShell from the folder containing [compose.yaml](../../compose.yaml). Outputs are shortened examples. See [Redis notes](Redis.md) for memory and eviction details.

**Your session** — All four containers were stopped. Starting the existing Redis container succeeded. Redis answered `PONG` and reported zero keys in database 0.

## Inspect and start

### List configured services

```powershell
docker compose config --services
```

```text
db
redis
api
web
```

Lists services enabled in the current configuration, including stopped ones.

### Check all containers

```powershell
docker compose ps -a
```

```text
NAME                    STATUS
sentinel-dev-api-1      Exited (255) 2 hours ago
sentinel-dev-db-1       Exited (255) 2 hours ago
sentinel-dev-redis-1    Exited (255) 2 hours ago
sentinel-dev-web-1      Exited (255) 2 hours ago
```

The flag `-a` includes stopped containers. Exit code 255 alone cannot explain why they stopped.

### Check Redis only

```powershell
docker compose ps -a redis
```

```text
sentinel-dev-redis-1   Exited (255) 2 hours ago
```

An exited row means an existing container can be started. No row means Compose found no container for this service in this project.

### Start an existing container

```powershell
docker compose start redis
```

```text
✔ Container sentinel-dev-redis-1  Started
```

Starts Redis alone. If PowerShell says it cannot find `doceker`, correct the spelling to `docker`.

### Create the service if missing

```powershell
docker compose up -d redis
```

```text
✔ Container sentinel-dev-redis-1  Started
```

Use this if no container exists. Compose can also recreate a changed service. The flag `-d` runs it in the background.

### Check running services

```powershell
docker compose ps redis api
```

```text
sentinel-dev-redis-1   Up 15 seconds (healthy)
```

Only Redis appears if the API is stopped. Healthy means the configured Redis ping check passed.

### Read recent logs

```powershell
docker compose logs --tail 30 redis
```

```text
redis-1  | ... Ready to accept connections tcp
```

Shows up to 30 recent log lines. Look for errors if Redis exits again.

## Talk to Redis

### Open the interactive client

```powershell
docker compose exec redis redis-cli
```

```text
127.0.0.1:6379>
```

Compose runs the client inside the container. At this prompt, type Redis commands directly. Use `exit` to return to PowerShell.

```text
127.0.0.1:6379> PING
PONG
127.0.0.1:6379> DBSIZE
(integer) 0
127.0.0.1:6379> exit
```

### Check connectivity from PowerShell

```powershell
docker compose exec redis redis-cli PING
```

```text
PONG
```

The server answered. If you see `service "redis" is not running`, check container status before retrying.

### Count keys

```powershell
docker compose exec redis redis-cli DBSIZE
```

```text
(integer) 0
```

The selected database has zero keys. Redis still uses RAM for its own structures and connections.

### Inspect memory

```powershell
docker compose exec redis redis-cli INFO memory
```

```text
# Memory
used_memory_human:1.01M
used_memory_rss_human:8.91M
maxmemory_human:64.00M
maxmemory_policy:allkeys-lru
```

This excerpt comes from the manual Sentinel session. Redis allocated 1.01 MiB and the OS reported 8.91 MiB resident. See the [calculation and interpretation](Redis.md#reading-our-redis-memory-snapshot).

### Filter memory fields in PowerShell

```powershell
docker compose exec redis redis-cli INFO memory | Select-String '^(used_memory_human|used_memory_dataset|used_memory_rss_human|maxmemory_human|maxmemory_policy):'
```

```text
used_memory_human:1.01M
used_memory_rss_human:8.91M
used_memory_dataset:112384
maxmemory_human:64.00M
maxmemory_policy:allkeys-lru
```

PowerShell keeps only matching lines. The dataset value is in bytes after subtracting overhead.

### Use commands in scripts

```powershell
docker compose exec -T redis redis-cli PING
docker compose exec -T redis redis-cli DBSIZE
```

```text
PONG
0
```

The flag `-T` disables terminal allocation. The client may print a plain number without the integer label.

### Compare evictions and expirations

```powershell
docker compose exec -T redis redis-cli INFO stats | Select-String 'evicted_keys|expired_keys'
```

```text
expired_keys:0
evicted_keys:0
```

Expired keys reached their time limit. Evicted keys were removed under memory pressure.

## Topic 2 — One command per PowerShell invocation

These are alternatives to the [interactive Redis exercise](Redis.md#topic-2-basic-key-value-operations). Use the local practice service. Run each line separately.

```powershell
docker compose exec redis redis-cli GET learn:demo:ip:192.0.2.10
docker compose exec redis redis-cli SET learn:demo:ip:192.0.2.10 suspicious NX EX 600
docker compose exec redis redis-cli GET learn:demo:ip:192.0.2.10
docker compose exec redis redis-cli EXISTS learn:demo:ip:192.0.2.10
docker compose exec redis redis-cli TTL learn:demo:ip:192.0.2.10
docker compose exec redis redis-cli EXPIRE learn:demo:ip:192.0.2.10 60
docker compose exec redis redis-cli DEL learn:demo:ip:192.0.2.10
```

Possible responses in order for an initially missing key:

```text
(nil)
OK
"suspicious"
(integer) 1
(integer) 594
(integer) 1
(integer) 1
```

Each invocation opens a new client against the same server. SET creates the missing key with a ten-minute lifetime. GET reads it, EXISTS checks presence, TTL reports seconds left, EXPIRE changes the lifetime to one minute and DEL removes the practice key.

### Reconnect to Redis

Type `exit` at the Redis prompt. Back in PowerShell, open a new client.

```powershell
docker compose exec redis redis-cli
```

```text
127.0.0.1:6379>
```

Run these inside the client.

```redis
GET learn:demo:ip:192.0.2.10
TTL learn:demo:ip:192.0.2.10
```

Possible output before expiry:

```text
"suspicious"
(integer) 485
```

Exiting closes only the client. The server keeps counting down. A missing key gives (nil) and -2.

## Optional lifecycle commands

These interrupt service. The development Redis configuration can lose keys on shutdown. Skip this section while practicing memory inspection.

### Restart Redis

```powershell
docker compose restart redis
```

```text
✔ Container sentinel-dev-redis-1  Started
```

Stops and starts the same container.

### Stop Redis

```powershell
docker compose stop redis
```

```text
✔ Container sentinel-dev-redis-1  Stopped
```

Keeps the container for a later start. The API readiness check fails while Redis is down.

### Remove the project containers

```powershell
docker compose down
```

```text
✔ Container sentinel-dev-redis-1  Removed
...
✔ Network sentinel-dev_default  Removed
```

Affects the whole Compose project, including the API, web and database containers. Named volumes remain by default. Use this only for project teardown.
