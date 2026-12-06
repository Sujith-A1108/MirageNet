# MirageNet

MirageNet is a zero-trust API security proxy and deceptive honeypot system built with Node.js (Express), PostgreSQL, Redis, and React. It profiles session behavior, silently routes suspicious traffic to a decoy backend, plants canary honeytokens, and logs security events and tripwire alerts in real time.

## Project Demo

Watch the full demo: Click the image above to see MirageNet in action, including silent decoy routing, canary token tripwires, and live telemetry state.

## Key Features
- **Session Fingerprinting:** Hashes `client_ip|user-agent|authorization` using SHA-256 to track sessions consistently across requests without relying solely on client cookies.
- **Silent Decoy Routing:** Accumulates per-session threat scores in Redis and silently forwards requests at or above the threshold to the decoy API (`:4002`) while keeping trusted traffic on the real API (`:4001`).
- **Heuristic & Burst Detection:** Flags rapid request bursts, suspicious paths (`.env`, `backup.sql`, `admin/export`, `/etc/passwd`), and injection signatures (`UNION SELECT`, `' OR '1'='1`, `<script>`).
- **Canary Honeytoken Tripwires:** Issues unique `canary_key_...` tokens inside decoy responses and triggers a `+100` score penalty, `CANARY_TRIPWIRE` event log, and PostgreSQL `pg_notify` alert when reused.
- **Reusable Guard Package (`@miragenet/guard`):** Packages threat scoring, canary issuance/verification, and routing into a reusable middleware module (`packages/miragenet-guard`).

## Technology Stack
- **Runtime & APIs:** Node.js with Express (`proxy` on `:4000`, `real-api` on `:4001`, `decoy-api` on `:4002`).
- **Security Middleware:** `@miragenet/guard` workspace package.
- **Database & Telemetry:** PostgreSQL (`sessions`, `canary_tokens`, `security_events`, and `trg_canary_trip` trigger) plus `/_mirage/state` endpoint.
- **Cache & Scoring:** Redis for sliding-window burst counters (`rate:<hash>`) and threat scores (`score:<hash>`).
- **Frontend:** React for visualizing telemetry and security events.

## Getting Started
1. Install dependencies across all workspace packages: `npm run install:all`
2. Configure PostgreSQL, create `miragenet_db`, and initialize the schema:
   ```powershell
   $env:PGPASSWORD="YOUR_POSTGRES_PASSWORD"
   psql -U postgres -c "CREATE DATABASE miragenet_db;"
   psql -U postgres -d miragenet_db -f .\sql\init.sql
   ```
3. Set `DATABASE_URL` (URL-encoding special characters like `@` as `%40`) and start the backend services:
   ```powershell
   $env:DATABASE_URL="postgresql://postgres:YOUR_URL_ENCODED_PASSWORD@localhost:5432/miragenet_db"
   npm run start:services
   ```
4. Send test requests against `http://localhost:4000` (normal requests to `/api/records`, repeated suspicious probes like `?file=.env` and `?file=backup.sql`, and a follow-up request reusing the issued `canary_key_...` token), then inspect `http://localhost:4000/_mirage/state`.

## Disclaimer
This software is for security research, defensive engineering, and educational purposes only. Unauthorized deployment or deception testing against systems without explicit authorization is prohibited.
