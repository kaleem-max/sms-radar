# `sms-radar` — Modular Multi-Provider Serverless SMS Drop Engine

[![CI](https://github.com/kaleem-max/sms-radar/actions/workflows/ci.yml/badge.svg)](https://github.com/kaleem-max/sms-radar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`sms-radar` is a $0/month, zero-Playwright serverless monitoring engine that tracks fresh physical-SIM and rotating temporary SMS number drops across **4 verified providers**, scores each line by real inbox cleanliness, and delivers instant, deduplicated push notifications via `ntfy.sh`—driven 24/7 with zero cron jitter by an edge **Cloudflare Worker (`sms-radar-trigger`)**.

---

## Architecture

```mermaid
flowchart LR
    CF["Cloudflare Worker\nsms-radar-trigger\n(2 Crons + /health + /trigger + 4h Watchdog)"] -->|workflow_dispatch| Relay["GitHub Actions 3-Runner Fresh-IP Relay\n(shared concurrency: sms-radar-engine)"]
    Relay --> Engine["radar.py\n(5 Anti-Spam Shields + Health Scoring)"]

    Engine --> A1["adapters/proxied.py\n(Dual-pool JSON API)"]
    Engine --> A2["adapters/temp_number.py\n(SSR HTML batch feed)"]
    Engine --> A3["adapters/anosim.py\n(13-24 KB fragments)"]
    Engine --> A4["adapters/freeussms.py\n(2-step US SIM JSON)"]

    Engine --> State["state/*.json + global_seen.json + health.json\n(zero empty heartbeat commits)"]
    State -.->|GET /health & Watchdog| CF
    Engine --> Ntfy["ntfy.sh Push Alerts\n(PKT timestamps + Copy Local/Full + Inbox link)"]
    CF -.->|Watchdog / Dispatch Alerts| Ntfy
```

---

## Cloudflare Worker Scheduler (`cf-trigger/`)

The `sms-radar-trigger` Worker (`cf-trigger/src/index.js`) drives `radar.yml` with **only 2 Cron Triggers**, leaving room on Cloudflare's 5-cron free tier:

| Schedule (UTC) | Responsibility | Guardrails |
| :--- | :--- | :--- |
| `28 2,14 * * *` | Dispatches `burst_morning` (`02:28 UTC`) and `burst_evening` (`14:28 UTC`) | Captures `temp_number` drop windows at **12s** cadence (`02:30–02:55` & `14:30–14:55 UTC`) and `proxied` `03:00 UTC` drops at **6s** cadence (`02:59:50–03:02:00 UTC`) |
| `*/5 * * * *` | Dispatches 5-minute `sweep` passes + aligned 4-hour Watchdog (`01:00, 05:00, 09:00, 13:00, 17:00, 21:00 UTC`) | **UTC Minute-of-Day Burst-Overlap Guard** skips `02:28–03:06 UTC` and `14:28–14:52 UTC` so sweeps never collide with burst loops |

### Worker Endpoints & Watchdog
- **`GET /health`** *(public, `Cache-Control: no-store`, `X-Robots-Tag: noindex, nofollow`)*: Queries GitHub Actions runs and `state/health.json` in parallel, separating `activeRun` (in-progress/queued) from `lastCompletedRun` / `lastSuccessAt` so long bursts never show false-negative health. Reports `ok`, `stale` (`> 3h`), `degradedProviders`, and per-provider active counts.
- **`POST /trigger`** *(admin, fail-closed `503` if `ADMIN_TOKEN` unset, constant-time SHA-256 Bearer auth)*: Accepts query params and/or JSON body (`mode`, `providers`, `send_test_alert`) with strict allowlist validation and triggers `radar.yml` on demand.
- **4-Hour Dead-Man's-Switch Watchdog**: Runs via `Promise.allSettled` independently of dispatch status; stays silent when healthy, alerts via UTF-8 JSON `POST https://ntfy.sh/` if the pipeline stalls (`> 3h` or 3 consecutive failed runs) or `>= 2` providers are degraded.

---

## Monitored Providers

| Provider | Pool Type | Data Source | Freshness Signal | Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **Proxied** (`proxied`) | Dual-pool real SIM (`service-1` + `service-2`) | Direct uncached `papi.proxied.com` JSON API (bypasses Next.js 10m cache) | Exact `createdAt` (`03:00 UTC` daily drop cron) + message `total` | Tier-1 US + EU |
| **TempNumber** (`temp_number`) | Rotating batch drops | Open SSR HTML (`/temporary-numbers`) | ISO `<time>` & relative card badges + card message count | Tier-1 US, CA, UK, EU |
| **Anosim** (`anosim`) | Active mobile lines (archived filtered out) | 13–24 KB `/online-sms/by-isoAlpha2` fragments + selective inbox check | Oldest visible SMS (`Europe/Berlin` -> UTC) + 50-row cap detection | Tier-1 US, UK, CA, EU |
| **FreeUSSMS** (`freeussms`) | Physical US SIM bank | 2-step `/sms-api/v1/catalog-session` -> `/sms-api/v1/numbers` JSON | Unseen US SIM detection + live `message_count` | USA (`+1`) |

---

## Number Health Indicator

Every alert displays a traffic-light cleanliness badge computed from live inbox traffic:

| SMS Count | Health Badge | Alert Action |
| :--- | :--- | :--- |
| `0` | `🟢 Virgin (0 SMS)` | Alert immediately |
| `1–10` | `🟢 Fresh (N SMS)` | Alert immediately |
| `11–35` | `🟡 Active (N SMS)` | Alert immediately |
| `36–60` | `🟠 Busy (N SMS)` | Alert immediately |
| `50` *(Anosim UK display cap)* | `🟠 Busy (50+ SMS)` | Alert with explicit cap marker |
| `> 60` | *(Silent drop)* | Recorded in `state/`, **never alerts** |

---

## 5 Anti-Spam Shields

1. **Tier-1 Allowlist + Hard Cleanliness/Age Gate:** Only allowlisted US/CA/UK/EU numbers with `sms_count <= 60` and `age <= 6h` (`8h` skew margin for Anosim EU timestamps) can trigger alerts.
2. **Global Cross-Provider E.164 Deduplication (`state/global_seen.json`):** A number already alerted by one provider is silently recorded by any other provider without duplicate push notifications.
3. **Zero-Spam Bootstrap (`--mode seed`):** Initial seeding records all currently live numbers with **0 alerts sent**.
4. **Live-Safe 60-Day Pruning (`complete_fetch` Guard):** Pruning runs **only** when every endpoint/pool for a provider succeeds cleanly and **never** removes currently live numbers.
5. **Burst Circuit-Breaker & Zero-Commit-Spam State:** Caps alerts at `6` cleanest/newest numbers per provider per sweep (all discovered numbers still saved immediately), omits per-sweep heartbeat timestamps so quiet runs create **0 git commits**, and isolates single-provider failures (degraded alert at 5 consecutive failures; automatic recovery alert on return).

---

## Usage & Tests

```bash
# Run Python engine & adapter unit tests
python -m unittest discover -s tests -v

# Run Cloudflare Worker unit tests (Node 22+)
node --test cf-trigger/test_cf_trigger.mjs

# Seed current live inventory silently (0 notifications)
python radar.py --mode seed

# Run a single sweep across all providers (dry run)
python radar.py --mode sweep --dry-run
```

---

## Repository Structure

```text
sms-radar/
├── .github/
│   ├── actions/run-radar/action.yml  # Composite Python runner + 3-retry rebase state commit
│   └── workflows/
│       ├── radar.yml                 # 3-Runner Fresh-IP Relay (shared concurrency group)
│       └── ci.yml                    # Python + Node Cloudflare Worker CI test suites
├── cf-trigger/
│   ├── src/index.js                  # 2-cron Worker dispatcher, /health, /trigger, 4h Watchdog
│   ├── wrangler.jsonc                # Worker config (2 crons, public non-secret vars only)
│   ├── package.json                  # ESM config & test/deploy scripts
│   └── test_cf_trigger.mjs           # Node built-in unit tests (zero network calls)
├── adapters/
│   ├── __init__.py                   # Provider registry (ALL_ADAPTERS)
│   ├── base.py                       # BaseAdapter ABC, NumberRecord, AdapterFetchResult
│   ├── proxied.py                    # Dual-pool papi.proxied.com JSON adapter
│   ├── temp_number.py                # temp-number.com SSR HTML batch adapter
│   ├── anosim.py                     # anosim.net by-isoAlpha2 fragment + inbox verifier
│   └── freeussms.py                  # freeussms.com 2-step catalog-session JSON adapter
├── core/
│   ├── config.py                     # Constants, Tier-1 allowlist + dial codes, health tiers
│   ├── http_client.py                # Multi-tier TLS client (curl_cffi chrome/safari -> urllib)
│   ├── state.py                      # Per-provider state, global E.164 dedup, pruning, health.json
│   └── notifier.py                   # PKT ntfy.sh JSON formatter, pacing, 429 retry, scrubbing
├── state/                            # Auto-managed JSON snapshots (committed only on diff)
├── tests/
│   ├── fixtures/                     # Offline HTML/JSON test fixtures
│   ├── test_adapters.py              # Adapter unit tests
│   └── test_engine.py                # Anti-spam shields, formatting, outage & handoff tests
├── radar.py                          # CLI engine entrypoint
├── requirements.txt                  # curl_cffi, beautifulsoup4, lxml (zero Playwright)
└── LICENSE                           # MIT License
```
