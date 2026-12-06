# MirageNet — Deceptive API Honeypot & Zero-Trust Guard

**MirageNet** is a zero-trust API security proxy, threat-scoring engine, and deceptive honeypot system built with **Node.js (Express)**, **PostgreSQL**, **Redis**, and **React**.

Instead of immediately blocking suspicious callers with a `403` or `429` error—which tips off attackers that they have been detected—MirageNet tracks session behavior over time, silently forwards untrusted traffic to a **decoy honeypot** behind the scenes, embeds **canary honeytokens** inside fake responses, and raises a database-level alert when those tokens are reused.

---

## System Architecture

```
                                    ┌─────────────────────────────┐
                                    │   Client / Scanner / Bot    │
                                    └──────────────┬──────────────┘
                                                │ HTTP Request (:4000)
                                                ▼
            ┌──────────────────────────────────────────────────────────────────────┐
            │                   MirageNet Proxy (:4000)                            │
            │  ┌────────────────────────────────────────────────────────────────┐  │
            │  │              @miragenet/guard (Reusable Package)               │  │
            │  │  1. Fingerprint -> SHA-256(IP | User-Agent | Authorization)    │  │
            │  │  2. Canary Check  -> Scan URL/headers/body for canary_key_...  │  │
            │  │  3. Burst Limit   -> Redis INCR + EXPIRE (time window)         │  │
            │  │  4. Heuristics    -> Suspicious paths & SQLi/XSS patterns      │  │
            │  │  5. Threat Score  -> Redis INCRBY -> >= threshold ? DECOY:REAL │  │
            │  └──────────┬──────────────────────────────────────────┬──────────┘  │
            │             │                                          │             │
            │   Reads/Writes sessions,                       Reads/Writes rate: &  │
            │   canary_tokens, security_events               score: counters       │
            └─────────────┼──────────────────────────────────────────┼─────────────┘
                        ▼                                          ▼
            ┌─────────────────────┐                    ┌─────────────────────┐
            │  PostgreSQL (:5432) │                    │    Redis (:6379)    │
            │  - sessions         │                    │  - rate:<hash>      │
            │  - canary_tokens    │                    │  - score:<hash>     │
            │  - security_events  │                    │                     │
            │  - trg_canary_trip  │                    └─────────────────────┘
            └──────────┬──────────┘
                        │ pg_notify('canary_alerts')
                        ▼
            ┌──────────────────────────────────────────┬────────────────────────┐
            │  Real API (:4001)                        │  Decoy Honeypot (:4002)│
            │  - Clean application endpoints           │  - Fake sensitive data │
            │  - Zero MirageNet code required          │  - Issues canary tokens│
            └──────────────────────────────────────────┴────────────────────────┘
```

### Architectural Components & Data Flow

* **Edge Reverse Proxy (`proxy` on `:4000`):** Acts as the single entry point for incoming API traffic, mounts `@miragenet/guard`, and exposes `/_mirage/state` to inspect sessions, canary tokens, and security events.
* **Reusable Security Guard (`@miragenet/guard`):** Computes deterministic session hashes, checks incoming requests for planted canary tokens, updates Redis rate/score counters, evaluates path and injection heuristics, and picks either `REAL` or `DECOY` upstream routing.
* **Real Application Backend (`real-api` on `:4001`):** Receives requests from sessions below the threat threshold and serves normal application data without needing honeypot-specific logic.
* **Decoy Honeypot Backend (`decoy-api` on `:4002`):** Receives requests from suspicious sessions at or above the threat threshold, returns realistic fake sensitive records/keys, and mints unique `canary_key_...` tokens tied to the caller's session.
* **Fast Ephemeral State Store (`Redis` on `:6379`):** Stores short-lived burst counters (`rate:<session_hash>`) and cumulative session threat scores (`score:<session_hash>`) for low-latency scoring on every request.
* **Durable Audit & Alert Store (`PostgreSQL` on `:5432`):** Persists `sessions`, `canary_tokens`, and `security_events`, and uses the `trg_canary_trip` trigger to emit `pg_notify('canary_alerts', ...)` when a canary token is reused.

---

## How MirageNet Works

### 1. Session Fingerprinting
Every incoming request is identified by hashing `client_ip|user-agent|authorization` into a 64-character SHA-256 `session_hash`. This groups repeated requests from the same caller or script across time without relying solely on client cookies.

### 2. Canary Honeytoken Tripwire Check
Before routing a request, MirageNet scans the incoming URL, headers, and body for planted canary tokens (such as `canary_key_...`). When a previously issued canary token appears in a request:
* The token is marked as triggered in PostgreSQL along with the timestamp and caller IP.
* A `CANARY_TRIPWIRE` event is logged in `security_events`.
* **+100 threat points** are added to the session.
* A PostgreSQL trigger (`trg_canary_trip`) fires `pg_notify('canary_alerts', ...)` so alert listeners can react immediately.

### 3. Burst Rate Detection
MirageNet tracks request velocity per session in Redis using a short-lived sliding window counter (`rate:<session_hash>`). If a session sends too many requests within the window, **+30 threat points** (`BURST_TRAFFIC`) are added.

### 4. Heuristic Path & Payload Inspection
MirageNet inspects incoming paths and payloads for common probing and exploitation patterns:
* **Suspicious paths** (such as `.env`, `admin/export`, `backup.sql`, or `/etc/passwd`) add **+40 threat points** (`SUSPICIOUS_PATH`).
* **Injection patterns** (such as `UNION SELECT`, `' OR '1'='1`, or `<script>`) add **+50 threat points** (`INJECTION_PATTERN`).

### 5. Threat Scoring & Silent Routing (`REAL` vs. `DECOY`)
MirageNet accumulates threat points per session in Redis (`score:<session_hash>`) and compares the score against a configurable threshold (default `50`):
* **Below threshold (`REAL`):** Traffic is forwarded to the real application backend (`http://localhost:4001`).
* **At or above threshold (`DECOY`):** Traffic is silently forwarded to the decoy honeypot backend (`http://localhost:4002`) without issuing a client redirect, keeping the decoy switch invisible to the caller.

Session state (`threat_score`, `routing_mode`, `last_seen`) is upserted into PostgreSQL (`sessions`), and anomalous activity is recorded in `security_events`.

### 6. Canary Honeytoken Issuance
When a decoyed session hits endpoints on the decoy API (`http://localhost:4002`), the decoy generates a unique canary token tied to that `session_hash` and `endpoint_leaked`, records it in PostgreSQL (`canary_tokens`), and returns it inside realistic decoy data. If the caller later attempts to use that token, Step 2 catches it.

---

## Project Structure

```text
miragenet/
├── package.json                  # Root orchestration scripts (install:all, start:services, start:all)
├── .env.example                  # Sample environment variables
├── README.md                     # Project documentation
├── sql/
│   └── init.sql                  # PostgreSQL schema, indexes, trigger & pg_notify function
├── packages/
│   └── miragenet-guard/            # Reusable security & deception package (@miragenet/guard)
│       ├── package.json
│       ├── index.js
│       └── README.md
├── proxy/                        # Port 4000 — Reverse proxy + /_mirage/state telemetry API
│   ├── package.json
│   └── server.js
├── real-api/                     # Port 4001 — Real application backend
│   ├── package.json
│   └── server.js
└── decoy-api/                    # Port 4002 — Decoy honeypot issuing canary tokens
    ├── package.json
    └── server.js
```

---

## Prerequisites

* **Node.js** v18 or higher (uses built-in `fetch` and `crypto`)
* **PostgreSQL** running locally on `localhost:5432`
* **Redis** (or **Memurai** on Windows) running locally on `localhost:6379`

---

## Setup & Installation

### Step 1: Install All Dependencies
From the root `miragenet` folder in PowerShell:

```powershell
npm run install:all
```

### Step 2: Create the Database & Initialize Tables
Set `PGPASSWORD` for `psql`, create `miragenet_db`, and execute `sql\init.sql`:

```powershell
$env:PGPASSWORD="YOUR_POSTGRES_PASSWORD"
psql -U postgres -c "CREATE DATABASE miragenet_db;"
psql -U postgres -d miragenet_db -f .\sql\init.sql
```

*(If your password contains special characters like `@`, URL-encode them as `%40` when building `DATABASE_URL` in Step 3—for example, `root@123` becomes `root%40123`.)*

### Step 3: Start All Services
Set `DATABASE_URL` and start `proxy` (`:4000`), `real-api` (`:4001`), and `decoy-api` (`:4002`):

```powershell
$env:DATABASE_URL="postgresql://postgres:YOUR_URL_ENCODED_PASSWORD@localhost:5432/miragenet_db"
npm run start:services
```

Wait until `[REAL-API]`, `[DECOY-API]`, and `[PROXY]` all report that they are listening.

### Step 4: Graceful Shutdown
Press **`Ctrl + C`** in the terminal running `npm run start:services` to close HTTP sockets, quit Redis cleanly, and drain the PostgreSQL connection pool.

---

## End-to-End Verification & Testing

Keep `npm run start:services` running in Terminal 1, open a **second PowerShell terminal**, and run the following steps:

### 1. Normal Request (`REAL` Backend on `:4001`)
```powershell
Invoke-RestMethod -Uri "http://localhost:4000/api/records"
```
* **Expected:** Returns `"source": "REAL_BACKEND"` with standard application records.

### 2. Trigger Deception Mode (`DECOY` Backend on `:4002`)
Send two suspicious probes (`+40` points each = `80` points, crossing the `50`-point threshold):

```powershell
Invoke-RestMethod -Uri "http://localhost:4000/api/records?file=.env"
$decoy = Invoke-RestMethod -Uri "http://localhost:4000/api/records?file=backup.sql"
$decoy
$decoy.service_token
```
* **Expected:** The second response silently switches to `"source": "DECOY_HONEYPOT"`, returns fake confidential records, and prints a unique `canary_key_...` token.

### 3. Trip the Canary Honeytoken Alarm
Pass the `canary_key_...` value from Step 2 in any header, query parameter, or request body:

```powershell
Invoke-RestMethod -Uri "http://localhost:4000/api/records" -Headers @{ "x-api-key" = $decoy.service_token }
```
* **Expected:** Adds `+100` threat points, marks `is_triggered = true` in `canary_tokens`, logs `CANARY_TRIPWIRE` in `security_events`, and triggers `pg_notify('canary_alerts', ...)`.

### 4. Inspect Live Telemetry State
```powershell
Invoke-RestMethod -Uri "http://localhost:4000/_mirage/state" | ConvertTo-Json -Depth 4
```
* **Expected:** JSON output showing active `sessions`, `canaryTokens`, and `events`.
