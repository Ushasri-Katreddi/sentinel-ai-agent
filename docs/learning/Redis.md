# Redis in Sentinel AI

[Learning index](README.md) · [NGINX](NGINX.md) · [Development setup](../PBI-004.md)

**Current status · PBI-004** — The development API checks Redis connectivity. It does not yet store threat records, reputation results, predictions or login counters in Redis.

**Reading guide** — The original lesson below preserves the earlier walkthrough, including the historical machine-status note in section 7. For the later measurements and corrections, see [the follow-up](#topic-1-follow-up). The [repository notes](#repository-notes) contain additional code references.

Continue to [Topic 2 — Basic key-value operations](#topic-2-basic-key-value-operations).

# Redis Learning — Topic 1: Fundamentals and Architecture

Let's learn Redis from scratch, relating every concept to Sentinel AI.

We'll cover one topic at a time, practice it, discuss interview questions and then move forward.

## 1. What is Redis?

**Redis stands for Remote Dictionary Server.**

It is an in-memory data store that allows applications to store and retrieve information using keys and values.

Think of a Python dictionary.

```python
cache = {
    "user": "admin",
    "failed_attempts": 5,
    "threat_score": 85
}
```

To retrieve a value:

```python
print(cache["threat_score"])
```

Output:

```text
85
```

Redis provides a similar key-value concept through an independent server that multiple applications can access.

```redis
SET threat_score 85
GET threat_score
```

Expected output:

```text
"85"
```

## 2. Why do we need Redis when we already have PostgreSQL?

Imagine Sentinel AI receives 1,000 security events involving the same IP address.

Without caching, we might repeatedly retrieve the same reputation information from a database or external API.

With Redis, we can temporarily store the result and reuse it.

```mermaid
flowchart TD
    A[Incoming Security Event] --> B{Available in Redis?}
    B -->|Yes| C[Return Cached Result]
    B -->|No| D[Retrieve from Database or API]
    D --> E[Store Result in Redis]
    E --> C
```

This is called the **cache-aside pattern**, which we'll explore in Topic 5.

| Feature | PostgreSQL | Redis |
|---|---|---|
| Primary storage model | Persistent database | In-memory data store |
| Data organization | Tables and relationships | Keys and data structures |
| Query mechanism | SQL | Redis commands |
| Data expiration | Application-managed | Built-in TTL |
| Typical Sentinel use | Historical security events | Temporary detection state |
| Persistence | Durable transactions | Configurable |

Redis can also persist data to disk, although our current development configuration treats it as temporary storage.

---

## 3. How Redis works internally

Redis follows a client-server architecture.

```text
        Python Application
                │
         Redis Client
           (redis-py)
                │
           TCP Connection
           Port 6379
                │
                ▼
         Redis Server
        ┌─────────────────┐
        │      RAM        │
        │                 │
        │ Key     Value   │
        │ user    admin   │
        │ score   85      │
        │ count   5       │
        └─────────────────┘
```

There are three important components.

### Redis Server

The process responsible for storing data, executing commands and managing memory.

In our project, it runs inside Docker.

### Redis Client

A library that allows our application to communicate with Redis.

In our project:

```python
from redis import Redis
```

### Redis CLI

A command-line interface that allows us to interact directly with the Redis server.

```powershell
docker compose exec redis redis-cli
```

Both the Python client and Redis CLI communicate with the same Redis server.

---

## 4. Why can't we simply use a Python dictionary?

This is one of the most important concepts for our project.

Remember that we implemented NGINX with multiple FastAPI replicas.

Suppose we want to detect five failed login attempts within ten minutes.

### Without Redis

```text
                 NGINX
                /     \
               /       \
         FastAPI 1    FastAPI 2
             │            │
         Dictionary   Dictionary
             │            │
         Attempts: 3  Attempts: 2
```

Total failed attempts = 5.

However:

- FastAPI 1 knows about only three attempts.
- FastAPI 2 knows about only two attempts.
- Neither instance detects the threshold.

Why?

Because each Python process has its own memory.

### With Redis

```text
                 NGINX
                /     \
               /       \
         FastAPI 1    FastAPI 2
             │            │
             └─────┬──────┘
                   ▼
                 Redis
            ┌─────────────┐
            │ Attempts: 5 │
            └─────────────┘
                   │
                   ▼
          Detection Threshold
                 Reached
```

Both instances can update the same shared counter using Redis atomic operations.

This is called **shared state across distributed application instances**.

Of course, we still need to implement the counting logic, expiration window and duplicate handling.

## 5. Understanding keys and values

A key identifies the data stored in Redis.

For Sentinel AI, we could use the following naming conventions.

| Key | Value |
|---|---|
| `sentinel:tenant1:login:admin` | `5` |
| `sentinel:tenant1:ip:192.0.2.10` | `85` |
| `sentinel:tenant1:rule:101` | Rule definition |
| `sentinel:tenant1:ml:abc123` | Prediction result |
| `sentinel:tenant1:rate_limit` | `450` |

For example:

```text
sentinel:tenant1:login:admin
    │       │       │     │
    │       │       │     └── Username
    │       └──────────────── Category
    └──────────────────────── Application
```

Organizing keys consistently makes cache management easier.

However, simply including a tenant identifier in a key does not enforce security. The application must validate tenant permissions.

---

## 6. How Redis is currently configured in Sentinel AI

Open [compose.yaml](../../compose.yaml#L17).

We have configured:

| Configuration | Current value |
|---|---|
| Redis version | 7.4 Alpine |
| Internal hostname | `redis` |
| Internal port | `6379` |
| Managed memory limit | 64 MB |
| Eviction policy | `allkeys-lru` |
| Periodic snapshots | Disabled |
| Health check interval | 3 seconds |

Now open [dev_api.py](../../backend/dev_api.py#L20).

```python
cache = Redis(
    host="redis",
    socket_connect_timeout=1,
    socket_timeout=1
)
```

We have created a Redis client.

We use it here:

```python
cache.ping()
```

Our current application flow is:

```text
GET /api/health/ready
        ↓
      NGINX
        ↓
     FastAPI
        ↓
 PostgreSQL Check
        ↓
    Redis PING
        ↓
  Health Response
```

We haven't implemented any actual security data caching yet.

## 7. First practical exercise

There are two simple Redis commands to understand today.

### PING

```powershell
docker compose exec -T redis redis-cli PING
```

Expected response:

```text
PONG
```

This checks whether the Redis server is responsive.

### DBSIZE

```powershell
docker compose exec -T redis redis-cli DBSIZE
```

This returns the number of keys in the selected Redis database.

An empty database would return:

```text
0
```

**Current machine status:** I attempted to start Docker Desktop, but its Linux engine timed out and subsequently returned an internal server error. These two commands haven't been verified live today.

I've also updated [Redis.md](Redis.md) with today's lesson.

---

## 8. Interview questions

**Q1. What is Redis?**

Redis is an in-memory data store supporting multiple data structures, commonly used for caching, counters, session management and real-time processing.

**Q2. Why is Redis fast?**

Redis primarily operates on data held in RAM and provides efficient data structures and commands. Actual performance also depends on network latency, workload and command complexity.

**Q3. Why use Redis instead of a Python dictionary?**

A Python dictionary is local to a process. Redis provides shared state that multiple processes and application instances can access.

**Q4. Can Redis replace PostgreSQL in Sentinel AI?**

We use PostgreSQL for durable relational security records and Redis for temporary, frequently accessed information. They serve complementary purposes.

---

## 9. Quick knowledge check

Before we move to **Topic 2 — Redis CLI and basic commands**, try answering these three questions in your own words.

1. If we have three FastAPI replicas, why can't we reliably use an individual Python dictionary in each replica to detect repeated failed logins?
2. If Redis returns `PONG` but `DBSIZE` returns `0`, what does that mean?
3. If we store threat intelligence in Redis and Redis loses all its data, how should Sentinel AI handle that situation?

Once you're comfortable with these concepts, we'll start working with `SET`, `GET`, `DEL`, `EXISTS`, `EXPIRE` and `TTL` practically.

---

## Topic 1 follow-up

### <u>Why a shared atomic counter matters more than a separate Python dictionary per replica</u>

<u>Shared state gives all replicas one count. An atomic increment prevents two simultaneous updates from overwriting each other.</u>

These solve two different problems. A third replica that receives no failures sees zero in its own dictionary. The other two see three and two. No process knows the total. Redis can hold one shared key, but Sentinel must choose that key and issue a command for each distinct event. Redis cannot infer the account, client address or failure outcome from HTTP traffic.

Suppose three failures are already recorded. Two more arrive at nearly the same time. Both replicas use the same Redis key. The rule should fire at five.

| Step | Separate GET and SET commands | Atomic INCR commands |
|---|---|---|
| Start | 3 | 3 |
| A handles event 4 | A reads 3 | A increments and receives 4 |
| B handles event 5 | B also reads 3 | B increments and receives 5 |
| Finish | A writes 4, then B writes 4. The alert is missed | The counter is 5. One caller observes the threshold |

The order of A and B can reverse. What matters is that another command cannot intervene inside one [INCR operation](https://redis.io/docs/latest/commands/incr/). A shared PostgreSQL row with an atomic update can also provide this property. Redis is a candidate for frequent temporary updates. A process-local dictionary remains useful when other processes do not need the same value.

**Counter experiment.** In an empty disposable database, these commands model the exact interleaving above. The first two writes each use the stale value 3 plus 1. Run only on a synthetic practice key.

```redis
SET demo:count 3 EX 60
GET demo:count
GET demo:count
SET demo:count 4 KEEPTTL
SET demo:count 4 KEEPTTL
GET demo:count
SET demo:count 3 EX 60
INCR demo:count
INCR demo:count
GET demo:count
```

**Observed on 24 December 2026.** A separate disposable Redis container returned 3 for both reads and 4 after the stale writes. After resetting to 3, the increments returned 4 and 5, and the final read returned 5. This scripted ordering demonstrates a lost update. It was not a concurrent load test.

**Three limits of this example**

1. A retried event can still increment twice. Deduplicate by authenticated source and event ID before counting, with retry-safe recovery.
2. A single expiring counter cannot answer every rolling ten-minute query. For a rolling window, keep timestamps and unique event IDs. Remove expired entries, add the current event and count in one bounded atomic operation. Preserve durable events for replay after a cache loss.
3. The grouping rule changes the meaning of the number. Five failures from one address across five accounts differ from five against one account. Shared office networks and VPNs can put multiple people behind one address. Include verified tenant and rule scope in the key. For a per-account rule include a stable account ID.

### Where Redis runs and what 64 MB means

```text
Physical Windows computer and RAM
  └─ Docker Desktop Linux environment
       ├─ Redis container → redis-server process → in-memory keys and values
       ├─ API container   → redis-py client
       └─ PostgreSQL     → separate persistent development volume
```

The word server here refers to a running program. It can run locally, on a dedicated machine, on a rented VM or in a managed service. Our Compose configuration uses local hardware. Downloading a Redis image does not create a cloud subscription.

| Question | Answer |
|---|---|
| How much memory can Redis use for eviction accounting? | The configured threshold is 64 MiB, or 67,108,864 bytes. It applies across the instance. It is neither a reservation nor a per-key allowance |
| How long can one key live? | A TTL is a deadline on a key. Without an expiry it may remain indefinitely, subject to eviction, deletion and persistence behavior |
| What happens under pressure? | With allkeys-lru, Redis can evict even a key whose TTL has time left. The policy approximates least recently used |
| Can a restart lose data? | Yes. This project disables scheduled snapshots and does not configure append-only recovery. TTL provides no backup |
| Can I raise the limit? | Yes, within the RAM available to Docker and the host. Leave room for Redis overhead, other services and the OS. Estimate capacity with representative keys and monitor evictions |

**Measured 24 December 2026.** The regular service was stopped. An empty disposable container using the same Redis image, 64mb limit and eviction policy returned PONG and zero keys. Redis reported 1,036,672 allocated bytes, 5.76 MiB resident memory and zero bytes excluded from eviction accounting. The approximate gap to the configured threshold was 66,072,192 bytes (63.01 MiB). This is a point-in-time measurement, not guaranteed payload capacity or a reading of the stopped service. Key names, values, expiry metadata and internal structures all consume memory.

```powershell
docker compose exec -T redis redis-cli INFO memory
docker compose exec -T redis redis-cli INFO stats | Select-String 'evicted_keys|expired_keys'
```

Compare used_memory with maxmemory. The operating system reports resident memory separately as used_memory_rss. See [INFO field definitions](https://redis.io/docs/latest/commands/info/) and [eviction accounting](https://redis.io/docs/latest/develop/reference/eviction/).

### Manual Docker practice with the project's Redis service

**Whose RAM does Redis use?** An image contains files for starting a process. Sending an image transfers neither the running process nor its in-memory keys. If a client runs the same [Compose file](../../compose.yaml) on their laptop, Redis uses their laptop's RAM through Docker. If they run it on a cloud VM, Redis uses the VM's RAM. The 64 MiB eviction setting travels with our Compose configuration. The image alone does not specify our limit.

Run each step yourself from the project root in PowerShell. No Python environment is required. The Python package is a client used by FastAPI. Here we use the client inside the Redis container.

**1. Find the service and inspect its state.**

```powershell
docker compose config --services
docker compose ps -a redis
```

The first command lists service names defined by Compose. The second includes stopped containers. If you see `service "redis" is not running`, Compose could not execute the client. Redis never received the command.

**2. Choose one action based on the status.**

If the container is stopped (`Exited` or `Created`), start that existing container.

```powershell
docker compose start redis
```

If there is no container row and you want to create the project's Redis service, run this instead. It starts in the background. Skip both commands if Redis is already running.

```powershell
docker compose up -d redis
```

Check again. If it exits immediately, read the last 30 log lines.

```powershell
docker compose ps -a redis
docker compose logs --tail 30 redis
```

**3. Inspect the running server.** These commands leave the keys unchanged.

```powershell
docker compose exec redis redis-cli PING
docker compose exec redis redis-cli DBSIZE
docker compose exec redis redis-cli INFO memory
```

```text
docker compose exec  → run a command inside a running service container
redis                → service name in compose.yaml
redis-cli            → client program inside that container
INFO memory          → command and section requested from the Redis server
```

| Reading | What it tells you |
|---|---|
| PONG | The server answered this client |
| DBSIZE | Number of keys in the selected database, database 0 by default |
| used_memory_human | Memory allocated by Redis across the server, including overhead |
| used_memory_dataset | Bytes attributed to the dataset after subtracting overhead |
| used_memory_rss_human | Resident memory reported by the operating system |
| maxmemory_human | Eviction threshold, expected to be 64 MiB with our Compose settings |
| maxmemory_policy | How Redis selects keys to evict, expected to be allkeys-lru |

For a shorter view, filter the output in PowerShell.

```powershell
docker compose exec redis redis-cli INFO memory | Select-String '^(used_memory_human|used_memory_dataset|used_memory_rss_human|maxmemory_human|maxmemory_policy):'
```

**Revision question** — How can Redis return zero keys and still use RAM?

Redis needs memory for its own data structures and client connections even with an empty database. One small counter and one large value each count as one key. Key count alone cannot tell you memory usage.

**4. Optional cleanup.** If you started Redis just for practice, this stops the container. In this setup keys can be lost on stop and the development API readiness check will fail while Redis is down.

```powershell
docker compose stop redis
```

### Reading our Redis memory snapshot

This reading came from the manually started Sentinel Redis container. The earlier disposable example above came from a different process.

```powershell
docker compose exec redis redis-cli INFO memory
```

Selected lines from the actual output follow.

```text
used_memory:1061112
used_memory_human:1.01M
used_memory_rss_human:8.91M
used_memory_peak_human:1.18M
used_memory_peak_perc:85.48%
used_memory_overhead:948728
used_memory_startup:948536
used_memory_dataset:112384
used_memory_dataset_perc:99.83%
total_system_memory_human:3.78G
maxmemory:67108864
maxmemory_human:64.00M
maxmemory_policy:allkeys-lru
allocator_frag_ratio:1.25
mem_fragmentation_ratio:9.14
mem_not_counted_for_evict:0
```

**How close are we to eviction?** Redis reports zero excluded bytes, so compare allocated bytes directly with the configured threshold.

```text
Threshold used = 1,061,112 / 67,108,864 × 100 = 1.58%
Remaining gap  = 67,108,864 − 1,061,112 = 66,047,752 bytes ≈ 62.99 MiB
```

New keys also consume metadata and allocation space. Under memory pressure, allkeys-lru can evict any key, favoring less recently used keys. A failed-login counter could disappear before its TTL expires.

| Reading | What it means |
|---|---|
| 3.78 GiB | System memory visible to Redis in its Linux environment. This does not measure free Windows RAM or the container's allowance. |
| 8.91 MiB RSS | RAM resident for the Redis process, including code, stacks and allocator pages. Adding this to 1.01 MiB would double-count memory. |
| 85.48% | Current allocations compared with the historical peak of about 1.18 MiB. |
| 99.83% | Dataset accounting divided by allocations above startup, or 112,384 / (1,061,112 − 948,536). |
| 9.14 | Process RSS relative to sampled allocations. Fixed costs make this ratio large on a small instance. Redis samples these counters separately, so dividing the displayed values may give a different ratio. |
| 1.25 | Active allocator pages divided by allocated bytes. This narrows the comparison to the allocator itself. |

**Interview question — How can DBSIZE return 0 while the dataset shows 112,384 bytes?**

DBSIZE counted keys in the selected database. Redis calculates the server-wide dataset figure by subtracting classified overhead from total allocations (1,061,112 − 948,728). The remainder can include internal allocations. It cannot establish how many bytes of application logs are stored.

See the [Redis INFO definitions](https://redis.io/docs/latest/commands/info/) and [Redis 7.4 memory calculations](https://github.com/redis/redis/blob/7.4/src/object.c#L1070-L1082).

### Pricing

Local Docker uses your hardware and incurs no Redis Cloud usage bill. A rented VM adds compute, storage, network, monitoring and operations costs. Managed hosting charges for a service plan. The [Redis pricing page](https://redis.io/pricing/) checked on 24 December 2026 lists a free 30 MB database, Essentials from US$5/month and Pro with a US$200/month minimum. The free plan is smaller than our configured 64 MiB threshold. Check regional pricing, availability, license and redistribution terms before quoting a client.

### From a login click to a security incident

**Proposed integration.** The customer application handles the user's login. Sentinel receives a separate record of the outcome. The two HTTP requests can have entirely different source addresses.

```mermaid
sequenceDiagram
    participant B as Browser
    participant E as Customer edge
    participant A as Login application
    participant C as Log collector
    participant S as Sentinel ingestion
    participant P as PostgreSQL
    participant W as Detection worker
    participant R as Redis
    B->>E: HTTPS POST /login
    E->>A: Forward request with trusted client metadata
    A-->>B: Login failed via edge
    A->>C: Redacted authentication failure record
    C->>S: Authenticated POST /api/v1/events
    S->>P: Commit receipt, event payload and job
    S-->>C: 202 after commit
    W->>P: Claim work and load event
    W->>R: Apply tenant and rule scoped window update
    R-->>W: Five distinct failures
    W->>P: Persist match, correlate incident and queue delivery
```

1. The user clicks Sign in. Browser code or an HTML form submits a request over HTTPS to the application's login URL. DNS resolves the hostname when needed. The application or its identity provider determines the outcome.
2. The first trusted edge observes the connecting peer. A direct server can obtain this from its socket. Behind proxies the socket peer may be the proxy. Use only metadata set by known proxies that strip or sanitize incoming forwarding headers. Never blindly accept the first X-Forwarded-For value. See [MDN guidance](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For).
3. The application logs the outcome, timestamp, observed IP and a stable principal reference. Never forward passwords, access tokens, cookies or raw login bodies. The collector is explicitly configured to send these events. Installing Sentinel alone does not give it visibility into other applications.
4. The collector's connection to Sentinel might come from 198.51.100.20 while the original login came from 192.0.2.10. Preserve both roles. Authenticate the collector, derive the tenant from its credential and validate the event fields. The collector's IP should not replace the original observed address.

An illustrative future event contains one observation, without a client-computed total.

```json
{
  "schema_version": 1,
  "external_event_id": "login-005",
  "occurred_at": "2026-12-24T09:04:00Z",
  "category": "authentication",
  "type": "login",
  "outcome": "failure",
  "principal": "account-7",
  "source_ip": "192.0.2.10",
  "asset_ref": "demo-portal"
}
```

**Current code versus design.** The [Docker preview](../../backend/dev_api.py#L105) reads a [ThreatLog](../../backend/app/schemas/threat.py) containing source_ip and failed_attempts from the submitted body. The [legacy events route](../../backend/app/api/routes/events.py) also copies supplied fields. The [engine](../../backend/app/engines/threat_engine.py#L13) adds 40 points at ten supplied failures. The example of five distinct failures in ten minutes is a proposed window rule. The proposed ingestion API, worker-side counter and automatic incident path above have not been implemented. The replica diagram in section 4 illustrates concurrency. In the target pipeline workers perform the updates after durable acceptance.

### Interview follow-up

**Can a Redis outage make an IP safe?** No. A cache miss means evidence is missing from the cache. Use a permitted, fresh, durable result if available. Otherwise request a bounded, authorized refresh. If that fails, record unavailable intelligence and continue local detection. Rebuild counters from retained events and mark incomplete windows while recovering. Never assume a zero reputation score. The demo database currently stores synthetic analyses, not a complete provider cache.

**Does PONG with DBSIZE zero prove caching was never used?** No. PONG verifies responsiveness. DBSIZE counts keys in the selected logical database now. Keys could have expired, been evicted or never existed, and the process still uses memory.

## Topic 2 Basic key-value operations

Practice with a synthetic reputation label on the local development service. These are manual examples. Sentinel's development API only pings Redis.

### Part 1 — Write once and read twice

Open the client from PowerShell.

```powershell
docker compose exec redis redis-cli
```

At the Redis prompt, enter one line at a time. Predict the second GET before running it.

```redis
GET learn:demo:ip:192.0.2.10
SET learn:demo:ip:192.0.2.10 suspicious NX EX 600
GET learn:demo:ip:192.0.2.10
EXISTS learn:demo:ip:192.0.2.10
DBSIZE
```

Expected responses if the database starts empty and no other keys change during the exercise:

```text
(nil)
OK
"suspicious"
(integer) 1
(integer) 1
```

| Part | Meaning |
|---|---|
| learn:demo:ip:192.0.2.10 | One key. Colons are a naming convention. The prefix provides no access control. |
| suspicious | A string value we invented for practice |
| NX | Only create the key if absent. A repeat SET with NX returns (nil) and leaves the original value and deadline untouched. |
| EX 600 | Set a ten-minute expiry in the same operation as the write |
| GET | Read the string. A missing key returns (nil), which means the reputation is unknown. |
| EXISTS | For one named key, 1 means present and 0 means absent. |
| DBSIZE | Count all keys in the selected database. Other keys can change this result. |

### Can two users share a suspicious IP?

Yes. A router using network address translation (NAT) can give two people on the same Wi-Fi one public IPv4 address. An internet provider may also reassign an address to someone else later.

If both requests use the same practice key while it exists, both lookups return the same value.

```redis
GET learn:demo:ip:192.0.2.10
```

```text
"suspicious"
```

**The label describes the IP. It tells us nothing conclusive about who sent the second request.** A shorter TTL reduces stale results after reassignment but cannot distinguish simultaneous users.

For example, nine failures against Alice's account and one against Bob's account total ten from that IP. An IP-level rule can flag the pattern. Bob's account still has just one failure. Keep account and network activity separate within each authorized tenant. This is a teaching example. The development API only pings Redis.

See [RFC 6269 on shared addresses](https://www.rfc-editor.org/rfc/rfc6269.html).

### Which log field identifies a returning account?

The current [ThreatLog](../../backend/app/schemas/threat.py) includes a username, IP and device description. None guarantees a stable account identity. An event ID identifies one event.

For a future integration, use a stable account ID from a trusted application or verified [OpenID Connect issuer and subject](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability) within the authorized tenant and application. Redis can look up prior activity under that account. A failed login naming the account identifies a target only. Even a successful login cannot establish who was physically at the keyboard.

### Same device, different IP tomorrow

Suppose ten failed logins today triggered incident INC-42. Tomorrow the public IP changes. Redis cannot connect the two IPs on its own. If a trusted identity provider reports the same managed device ID on both days, Sentinel could cache a reference to the earlier incident.

```redis
SET learn:demo:app1:device:D7:last_incident INC-42 EX 172800
GET learn:demo:app1:device:D7:last_incident
```

The example key lasts up to 48 hours and contains no IP. The same lookup can return "INC-42" tomorrow. On a miss, check authorized durable history. Keep the five-minute failed-login count separate. One new failure tomorrow counts as one in that window.

The same device can have multiple users. A matching target account only identifies the account being tried. If the logs contain only IPs, the link remains unknown. This is a proposed teaching example, not live correlation.

### Checkpoint — Repeat NX and reconnect

In the manual exercise, DBSIZE went from 0 to 1. GET changed from (nil) to "suspicious". TTL returned 533, so about 67 seconds of the original 600 had elapsed.

**Will repeating SET with NX refresh the timer?** No. While the key exists, Redis skips the entire write. Try a different value and deadline to make this visible. If the key has expired, repeat Part 1 first.

```redis
SET learn:demo:ip:192.0.2.10 changed NX EX 900
GET learn:demo:ip:192.0.2.10
TTL learn:demo:ip:192.0.2.10
```

Example responses while the original key exists:

```text
(nil)
"suspicious"
(integer) 510
```

GET returning (nil) means the key was missing. Here SET returning (nil) means the key already existed. If SET returns OK, the key was absent and Redis created it with the new value.

**Does closing the client delete the key?** The server owns the key and continues the countdown. Type `exit`, then [reconnect from PowerShell](Docker.md#reconnect-to-redis). An unexpired key should still be readable in the same database unless something removed it. This checks client disconnection only. Restarting the server is a separate test.

### Part 2 — Change the deadline and remove the key

Continue before the ten minutes elapse. If the key has expired, repeat Part 1.

```redis
TTL learn:demo:ip:192.0.2.10
EXPIRE learn:demo:ip:192.0.2.10 60
TTL learn:demo:ip:192.0.2.10
DEL learn:demo:ip:192.0.2.10
GET learn:demo:ip:192.0.2.10
TTL learn:demo:ip:192.0.2.10
exit
```

Possible output when you run the commands promptly:

```text
(integer) 582
(integer) 1
(integer) 59
(integer) 1
(nil)
(integer) -2
```

TTL reports remaining seconds. A value of -1 means the key exists without an expiry. A value of -2 means it is missing. EXPIRE replaces the deadline. DEL returns the number of keys removed. If you wait over 60 seconds after EXPIRE, DEL should return 0. Exit closes the client and leaves Redis running.

### Interview questions

**Why combine SET and EX?** A client could disconnect between a separate write and expiry command, leaving an unintended permanent key. SET with EX applies both together.

**What happens if I use plain SET on the same key?** It replaces the value and removes the old expiry. Use EX to set a new deadline or KEEPTTL to retain an existing one.

**Does a cache miss mean the IP is safe?** No. A missing label provides no verdict. A future cache consumer should seek authorized fresh evidence or report the result as unknown.

## Repository notes

**Learning goal** — Explain where Redis runs, what a key represents and how two independent API processes could share a count.

Redis is a server that keeps its working data in RAM. A client sends a command over a connection and receives a reply. A **key** names a piece of data. Its **value** is what Redis stores under that name.

| Example | Meaning |
|---|---|
| `demo:org-a:login-failures:account-7` | A synthetic key chosen by the application |
| `5` | An example count held under that key |

The colons are a naming convention. Redis does not infer a tenant boundary or time window from that name. The application must enforce access and define which events count. This example has not been written to Redis.

```text
FastAPI replica A → Python Redis client ─┐
                                        ├──→ Redis server (redis:6379)
FastAPI replica B → Python Redis client ─┘             ↑
                                          redis-cli inside Docker
```

Docker runs the server. The Python client and the command-line client are two ways to talk to it. Each API replica has its own client, while both reach the same service. A Python dictionary lives inside one process. A Redis call crosses a network boundary, so it can time out and adds a round trip.

### Why share memory across processes?

Imagine five failed logins for the same account within ten minutes. NGINX sends three requests to API replica A and two to replica B. If each process counts only its own requests, neither reaches five. A shared store can let both processes see the same window of activity.

Redis holds values in memory under keys that multiple clients can access. PostgreSQL holds the durable history in our design. A Redis counter can be useful because reading it avoids scanning the entire event history each time a login arrives.

### Trace a request

Compare these two paths in the isolated development stack.

```text
GET /api/health/ready → NGINX → FastAPI → PostgreSQL check → Redis PING
GET /api/threats      → NGINX → FastAPI → PostgreSQL query → up to 100 rows
```

The [history handler](../../backend/dev_api.py#L98) queries PostgreSQL on each request. Refreshing the dashboard does not populate Redis. A database failure can stop the readiness check before it reaches Redis.

| Location | What happens today |
|---|---|
| [Compose service](../../compose.yaml#L17) | Starts Redis 7.4 on the internal network. Docker checks it with `redis-cli ping`. Port 6379 is internal to the project |
| [Python dependency](../../backend/requirements.dev.in) | The Redis client library lets Python send commands to the server |
| [Client setup](../../backend/dev_api.py#L20) | The client resolves the Docker service name `redis`. Connect and socket timeouts are each configured for one second |
| [API readiness](../../backend/dev_api.py#L85) | Checks the PostgreSQL table, then calls `cache.ping()`. A database or Redis error returns HTTP 503 |
| [Shutdown](../../backend/dev_api.py#L61) | Closes the Redis client when the application exits |

The existing [ML cache](../../backend/app/cache/ml_cache.py) uses a Python dictionary with a one-hour expiry checked on access. It belongs to one process. The legacy [graph](../../backend/app/graph/workflow.py#L65) imports the separate ML node in `ml_node.py`, bypassing the cached implementation in `nodes.py`. The Docker demo runs local rules only.

### Try it locally

With the development stack running, use PowerShell at the repository root. These checks are read-only.

```powershell
docker compose ps redis api
docker compose exec -T redis redis-cli PING
docker compose exec -T redis redis-cli DBSIZE
Invoke-RestMethod http://127.0.0.1:8088/api/health/ready
```

- `PONG` means the server responded inside its container. The readiness request also checks the API's ability to reach it.
- `DBSIZE` reports the number of keys in the selected Redis database. Zero is consistent with a healthy server used only for pings. A nonzero count alone cannot tell you which component wrote those keys.
- If Redis responds but readiness fails, check PostgreSQL and the API logs. The same readiness endpoint checks both dependencies.

### Check your understanding

1. If Redis replies PONG and DBSIZE returns zero, is the service broken?
2. If five failed logins are split across two API replicas, why might a local dictionary miss the threshold?
3. Does connecting both replicas to Redis automatically count logins? Which code would have to change?

**Next topic** — Use the Redis CLI to create, read, expire and remove a temporary synthetic key.

## Reference · Expiration and eviction

A **time to live (TTL)** sets how long a key may remain valid. **Eviction** can remove a key earlier when memory is scarce. The demo configures `maxmemory 64mb`, approximate least-recently-used eviction across all keys and disabled periodic snapshots. The memory setting is a Redis eviction threshold, not a hard limit on the container's total RAM. See [Redis key eviction](https://redis.io/docs/latest/develop/reference/eviction/).

For a reputation cache, an evicted entry means the application needs fresh evidence. For a detection counter, an evicted entry could hide earlier failed logins. Rebuild incomplete windows from durable events and mark evidence gaps explicitly. A missing result must never imply that an address is safe.

## Planned applications

| Work item | Proposed behavior | What to test |
|---|---|---|
| PBI-021 · Login windows | Group by authenticated tenant, rule, principal and asset. Track unique event IDs by occurrence time in a sorted set | A retry counts once. Old events leave the window. Two tenants never share a count |
| PBI-025 · Reputation caching | Look up a scoped provider result, reuse it while fresh and coordinate concurrent misses | A provider outage remains unavailable. Check licensing before retaining results |
| PBI-055 · ML predictions | Include tenant, model digest, feature schema and input fingerprint in cache identity | A model change cannot reuse an old prediction. Measure whether repeated inputs justify caching |

**Interview answer.** “We connected Redis to FastAPI and verified it through readiness checks. The next use case is counting events across replicas. We need duplicate handling and a recovery path because Redis can evict a counter before its detection window ends.”
