# MirageNet

MirageNet is a zero-trust API security proxy, threat-scoring engine, and deceptive honeypot system built with Node.js (Express), PostgreSQL, Redis, and React. It profiles session behavior, detects automated bots and scanners, silently routes suspicious traffic to a universal decoy honeypot, plants canary honeytokens, and logs security events and tripwire alerts in real time.

## Project Demo

Watch the full demo: Click the image above to see MirageNet in action, including bot diversion, silent decoy routing, canary token tripwires, and live telemetry state.

## System Architecture

```text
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
│  │  3. Bot & Burst   -> Bot UAs, headers, Redis rate/score        │  │
│  │  4. Heuristics    -> Suspicious paths, traps & SQLi/XSS        │  │
│  │  5. Silent Route  -> >= threshold ? DECOY (:4002) : REAL(:4001)│  │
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
   ┌──────────────────────────────────────────┬─────────────────────────┐
   │  Real API (:4001 / REAL_API_URL)         │  Decoy Honeypot (:4002) │
   │  - Clean application endpoints           │  - Catch-all fake routes│
   │  - Zero MirageNet code required          │  - Issues canary tokens │
   └──────────────────────────────────────────┴─────────────────────────┘
```

## How MirageNet Works

- **Session Fingerprinting:** Hashes `client_ip|user-agent|authorization` using SHA-256 into a 64-character `session_hash` to track sessions consistently across requests without relying solely on client cookies.
- **Canary Honeytoken Tripwires:** Scans incoming URLs, headers, and bodies for planted canary tokens (`canary_key_...`). When reused, it marks the token triggered in PostgreSQL with timestamp and caller IP, logs a `CANARY_TRIPWIRE` event, adds `+100` threat points, and fires `pg_notify('canary_alerts', ...)`.
- **Bot & Automation Detection:** Scores missing or automated/headless `User-Agent` strings (`sqlmap`, `curl`, `python-requests`, scrapers, and automation tools), missing `Accept` headers, honeypot trap paths, and burst request rates in Redis (`rate:<session_hash>`).
- **Heuristic Path & Payload Checks:** Flags suspicious reconnaissance paths (`.env`, `backup.sql`, `admin/export`, `/etc/passwd`) and injection signatures (`UNION SELECT`, `' OR '1'='1`, `<script>`).
- **Threat Scoring & Silent Routing (`REAL` vs. `DECOY`):** Accumulates session threat scores in Redis (`score:<session_hash>`) and compares against a configurable threshold (default `50`). Traffic below threshold routes to the real backend (`REAL_API_URL` / `:4001`); traffic at or above threshold is silently forwarded to the decoy honeypot (`DECOY_API_URL` / `:4002`) without a client redirect.
- **Universal Decoy & Canary Issuance:** The decoy service handles requests across routes, mints unique `canary_key_...` tokens tied to the caller's `session_hash` and requested path in PostgreSQL (`canary_tokens`), and returns realistic decoy data.
- **Reusable Guard Package (`@miragenet/guard`):** Encapsulates fingerprinting, canary checks/issuance, Redis scoring, heuristics, and routing so other Express apps or reverse proxies can mount it directly.

## Key Features
- **Zero-Tip-Off Bot Diversion:** Diverts bots and scanners silently to a decoy honeypot instead of immediately alerting them with `403` or `429` blocks.
- **Mountable Proxy & Middleware:** Works as a standalone reverse proxy gateway in front of any backend (`REAL_API_URL`) or as middleware inside an Express application.
- **Canary Honeytoken Alarms:** Tracks planted tokens from issuance to reuse with database-level `pg_notify` triggers.
- **Live Telemetry Endpoint:** Exposes `/_mirage/state` on the proxy to inspect sessions, issued/tripped canary tokens, and security events.

## Project Structure

```text
miragenet/
├── package.json                  # Root scripts: install:all, start:services, start:all
├── .env.example                  # Sample environment configuration
├── README.md                     # Project overview, architecture, setup & testing guide
├── sql/
│   └── init.sql                  # PostgreSQL schema, indexes, and trg_canary_trip trigger
├── packages/
│   └── miragenet-guard/            # Reusable guard middleware & canary helpers (@miragenet/guard)
│       ├── package.json
│       └── index.js
├── proxy/                        # Port 4000 — Reverse proxy gateway + /_mirage/state endpoint
│   ├── package.json
│   └── server.js
├── real-api/                     # Port 4001 — Real application backend
│   ├── package.json
│   └── server.js
└── decoy-api/                    # Port 4002 — Universal decoy honeypot issuing canary tokens
    ├── package.json
    └── server.js
```

## Technology Stack
- **Runtime & APIs:** Node.js with Express (`proxy` on `:4000`, `real-api` on `:4001`, `decoy-api` on `:4002`).
- **Security Middleware:** `@miragenet/guard` workspace package.
- **Database & Telemetry:** PostgreSQL (`sessions`, `canary_tokens`, `security_events`, and `trg_canary_trip` trigger) plus `/_mirage/state`.
- **Cache & Scoring:** Redis for burst counters (`rate:<hash>`) and threat scores (`score:<hash>`).
- **Frontend:** React for visualizing sessions, bot diversion, canary alerts, and security events.

## Prerequisites
- **Node.js** (v18 or higher).
- **PostgreSQL** running on `localhost:5432`.
- **Redis** (or **Memurai** on Windows) running on `localhost:6379`.

## Setup & Installation
1. Install dependencies across workspace packages from the project root (`miragenet`):
   ```powershell
   npm run install:all
   ```
2. Install any additional service packages if needed (`cors` in `proxy`, `redis` in `decoy-api`):
   ```powershell
   npm --prefix proxy install cors
   npm --prefix decoy-api install redis
   ```
3. Create the `miragenet_db` database in PostgreSQL and initialize `sql\init.sql`:
   ```powershell
   $env:PGPASSWORD="YOUR_POSTGRES_PASSWORD"
   psql -U postgres -c "CREATE DATABASE miragenet_db;"
   psql -U postgres -d miragenet_db -f .\sql\init.sql
   ```
4. Set `DATABASE_URL` (URL-encoding `@` as `%40`, e.g., `root%40123`) and start the backend services:
   ```powershell
   $env:DATABASE_URL="postgresql://postgres:YOUR_URL_ENCODED_PASSWORD@localhost:5432/miragenet_db"
   npm run start:services
   ```

## End-to-End Verification & Testing
With `npm run start:services` running in one terminal, open a second terminal and run these checks against `http://localhost:4000`:

1. **Clean Browser Traffic (`REAL` Route):** Send a request with standard browser `User-Agent` and `Accept` headers and confirm it returns the real backend response with score `0`.
2. **Bot / Scanner Diversion (`DECOY` Route):** Send a request with a bot `User-Agent` (such as `sqlmap/1.8`) to confirm the session crosses the `50`-point threshold, silently diverts to the decoy honeypot, and returns a `canary_key_...` token (`session_token`).
3. **Canary Honeytoken Tripwire:** Replay the issued `canary_key_...` token in a request header (such as `x-api-key`) to trigger a `+100` score increase, mark `is_triggered = true` in PostgreSQL, log a `CANARY_TRIPWIRE` event, and emit `pg_notify`.
4. **Inspect Telemetry:** Query `http://localhost:4000/_mirage/state` to verify tracked sessions, issued/tripped canary tokens, and security events.

## Disclaimer
This software is for security research, defensive engineering, and educational purposes only. Unauthorized deployment or deception testing against systems without explicit authorization is prohibited.