# `sms-radar` — Modular Multi-Provider Serverless SMS Drop Engine

[![CI](https://img.shields.io/github/actions/workflow/status/kaleem-max/sms-radar/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/kaleem-max/sms-radar/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f?style=flat-square)](LICENSE)

`sms-radar` is a `$0/month`, zero-Playwright serverless monitoring engine that tracks fresh physical-SIM and rotating temporary SMS number drops across **4 verified providers** and **28 tiered countries**, ranks multi-line batches by country tier and live inbox cleanliness, and delivers reverse-priority push alerts via `ntfy.sh` so the highest-value numbers always land at the top of the mobile feed.

---

## Architecture

```mermaid
flowchart LR
    CF["Cloudflare Worker<br/>sms-radar-trigger<br/>(2 Crons + /health + /trigger + 4h Watchdog)"] -->|"workflow_dispatch"| Relay["GitHub Actions 3-Runner Fresh-IP Relay<br/>(concurrency: sms-radar-engine)"]
    Relay --> Engine["radar.py<br/>(4-Tier Ranking + 5 Anti-Spam Shields)"]

    Engine --> A1["adapters/proxied.py<br/>Dual-Pool JSON API"]
    Engine --> A2["adapters/temp_number.py<br/>SSR HTML Batch Feed"]
    Engine --> A3["adapters/anosim.py<br/>24 Active Fragments + Inbox Check"]
    Engine --> A4["adapters/freeussms.py<br/>2-Step Physical US SIM JSON"]

    Engine --> State["state/*.json + global_seen.json + health.json<br/>(zero empty heartbeat commits)"]
    State -.->|"GET /health & Watchdog"| CF
    Engine -->|"Reverse-Priority Push"| Ntfy["ntfy.sh Mobile Alerts<br/>(PKT time + Copy Local / Copy Full / Inbox)"]
    CF -.->|"Watchdog / Dispatch Alerts"| Ntfy
```

---

## 4-Tier Country Priority Model (28 Approved Markets)

When a provider drops more than `MAX_ALERTS_PER_PROVIDER_SWEEP` (`8`) eligible lines in a single sweep, `sms-radar` selects the top `8` ranked strictly by `(tier, sms_count, newest)` and dispatches them in **reverse ranking order** (Tier 3/4 first → Tier 2 → **Tier 1 US & Virgin `0 SMS` LAST**) so the single highest-value number sits at the top of the phone notification tray. All discovered lines (`100%`) are persisted to `state/` immediately.

| Tier | Priority (`ntfy`) | Role | Approved Countries (28) |
| :---: | :---: | :--- | :--- |
| **Tier 1** | `5` *(Urgent)* | Primary Target | 🇺🇸 USA (`+1`) |
| **Tier 2** | `4` *(High)* | Western & Core EU | 🇬🇧 UK (`+44`), 🇨🇦 Canada (`+1`), 🇦🇺 Australia (`+61`), 🇮🇪 Ireland (`+353`), 🇩🇪 Germany (`+49`), 🇨🇭 Switzerland (`+41`), 🇫🇷 France (`+33`), 🇮🇹 Italy (`+39`), 🇸🇪 Sweden (`+46`), 🇫🇮 Finland (`+358`), 🇪🇸 Spain (`+34`), 🇦🇹 Austria (`+43`), 🇧🇪 Belgium (`+32`), 🇩🇰 Denmark (`+45`), 🇵🇹 Portugal (`+351`), 🇨🇿 Czechia (`+420`), 🇵🇱 Poland (`+48`), 🇪🇪 Estonia (`+372`), 🇱🇹 Lithuania (`+370`), 🇸🇮 Slovenia (`+386`) |
| **Tier 3** | `3` *(Normal)* | Secondary Active Markets | 🇺🇦 Ukraine (`+380`), 🇷🇴 Romania (`+40`), 🇱🇻 Latvia (`+371`), 🇲🇹 Malta (`+356`), 🇧🇷 Brazil (`+55`) |
| **Tier 4** | `3` *(Normal)* | Overflow Only *(never crowds out Tiers 1–3)* | 🇳🇱 Netherlands (`+31`), 🇭🇰 Hong Kong (`+852`) |

> **Strictly Excluded:** `IN`, `GE`, `IL`, `AF`, `MX`, `PR`, and sanctioned prefixes (`RU`, `BY`, `IR`, `KP`, `SY`, `CU`).

---

## Empirical Drop Schedule & Cloudflare Worker (`cf-trigger/`)

The `sms-radar-trigger` Worker drives `radar.yml` with **strictly 2 Cron Triggers** (`0`-second precision, leaving room on Cloudflare's 5-cron Free tier):

| Schedule (UTC) | Window (PKT = UTC+5) | Mode & Targets | Cadence & Guardrails |
| :--- | :--- | :--- | :--- |
| `28 2,14 * * *` | `07:28 AM` & `07:28 PM PKT` | `burst_morning` & `burst_evening` | Polls `temp_number` every **12s** (`02:30–02:55` & `14:30–14:55 UTC`), clamps morning handoff to `02:59:50 UTC`, polls `proxied` every **6s** (`02:59:50–03:02:00 UTC`), then sweeps `anosim` + `freeussms`. |
| `*/5 * * * *` | Every 5 minutes (24/7) | `sweep` (`express_loop=true`) + 4h Watchdog (`01:00, 05:00, 09:00, 13:00, 17:00, 21:00 UTC`) | **Strategy 5 Fast-First Streaming** (`freeussms` -> `temp_number` -> `proxied` -> `anosim`) + **Strategy 4 Express Fast-Lane** (`T+85s` & `T+170s` passes on zero-throttle `freeussms` + `temp_number` -> **~52s** average random-drop latency; `anosim` runs cleanly on fresh runner IPs every 5 min to stay under IIS/Plesk's ~25 req/IP rolling quota) with **UTC Burst-Lockout Guard** (`02:27–03:06` & `14:27–14:52 UTC`), `185s` wall ceiling, early exit on drop, and zero empty commits. |

### Worker Endpoints & Dead-Man's-Switch
- **`GET /health`** *(public, `Cache-Control: no-store`, `X-Robots-Tag: noindex, nofollow`)*: Inspects GitHub Actions runs and `state/health.json` in parallel, separating `activeRun` from `lastCompletedRun` so active bursts never trigger false negatives.
- **`POST /trigger`** *(admin, fail-closed `503` when `ADMIN_TOKEN` unset, constant-time SHA-256 Bearer auth)*: Validates `mode`, `providers`, and `send_test_alert` before dispatching `radar.yml`.
- **4-Hour Watchdog:** Executes via `Promise.allSettled` independently of dispatch outcomes; stays silent when healthy and alerts on pipeline stalls (`> 3h` or 3 consecutive failures) or `>= 2` degraded providers.

---

## Monitored Providers

| Provider | Pool Type | Data Source | Freshness Signal |
| :--- | :--- | :--- | :--- |
| **Proxied** (`proxied`) | Dual-pool real SIM (`service-1` + `service-2`) | Direct uncached `papi.proxied.com` JSON API | Exact `createdAt` (`03:00 UTC` / `08:00 AM PKT` daily drop cron) + message `total` |
| **TempNumber** (`temp_number`) | Rotating ~12h batch drops | Open SSR HTML (`/temporary-numbers`) | ISO `<time>` & relative badges + comma/`k`-aware SMS counts |
| **Anosim** (`anosim`) | Active mobile lines (archived filtered) | 24 active `/online-sms/by-isoAlpha2` fragments (`0.30s` stagger) + selective inbox check | Oldest visible SMS (`Europe/Berlin` -> UTC) + 50-row cap detection |
| **FreeUSSMS** (`freeussms`) | Physical US SIM bank | 2-step `/sms-api/v1/catalog-session` -> `/sms-api/v1/numbers` JSON (sticky-cookie TLS client) | Unseen US SIM detection + live `message_count` |

---

## Number Health Indicator & 5 Anti-Spam Shields

| SMS Count | Health Badge | Alert Action |
| :--- | :--- | :--- |
| `0` | `🟢 Virgin (0 SMS)` | Alert immediately |
| `1–10` | `🟢 Fresh (N SMS)` | Alert immediately |
| `11–35` | `🟡 Active (N SMS)` | Alert immediately |
| `36–60` | `🟠 Busy (N SMS)` | Alert immediately |
| `50` *(Anosim UK display cap)* | `🟠 Busy (50+ SMS)` | Alert with explicit cap marker |
| `> 60` | *(Silent drop)* | Recorded in `state/`, **never alerts** |

1. **4-Tier Allowlist + Cleanliness/Age Gate:** Only allowlisted markets with `sms_count <= 60` and `age <= 6h` (`8h` skew margin for Anosim EU timestamps) alert.
2. **Global Cross-Provider E.164 Deduplication (`state/global_seen.json`):** A number already alerted by one provider never re-alerts from another.
3. **Zero-Spam Seeding (`--mode seed`):** Records live inventory silently with `0` notifications.
4. **Live-Safe 60-Day Pruning (`complete_fetch` Guard):** Prunes offline entries `> 60d` only when every endpoint/pool succeeds cleanly and never evicts live numbers.
5. **8-Alert Tiered Burst Cap & Zero-Commit-Spam State:** Dispatches top `8` winners in reverse priority order, saves `100%` of seen numbers immediately, and writes `state/` only on real diffs (zero empty heartbeat commits).

---

## Repository Structure

```text
sms-radar/
├── .github/
│   ├── actions/run-radar/action.yml  # Composite Python runner + 3-retry rebase state commit
│   └── workflows/
│       ├── radar.yml                 # 3-Runner Fresh-IP Relay (timeout: 45m, shared concurrency)
│       └── ci.yml                    # Automated Python + Cloudflare Worker unit tests
├── cf-trigger/
│   ├── src/index.js                  # 2-cron Worker dispatcher, /health, /trigger, 4h Watchdog
│   ├── wrangler.jsonc                # Worker config (2 crons, public non-secret vars only)
│   ├── package.json                  # ESM config & test/deploy scripts
│   └── test_cf_trigger.mjs           # Node 22+ native unit tests (zero network calls)
├── adapters/
│   ├── __init__.py                   # Provider registry (ALL_ADAPTERS)
│   ├── base.py                       # BaseAdapter ABC, NumberRecord, AdapterFetchResult
│   ├── proxied.py                    # Dual-pool papi.proxied.com JSON adapter
│   ├── temp_number.py                # temp-number.com SSR HTML batch adapter
│   ├── anosim.py                     # anosim.net paced 24-country fragment + inbox verifier
│   └── freeussms.py                  # freeussms.com 2-step catalog-session JSON adapter
├── core/
│   ├── config.py                     # 4-tier CountrySpec (28 markets), dial codes, health tiers
│   ├── http_client.py                # Multi-tier TLS client with sticky-cookie tier pinning
│   ├── state.py                      # StateStore, tiered reverse-order ranking, pruning, health.json
│   └── notifier.py                   # PKT ntfy.sh JSON formatter, pacing, 429 retry, scrubbing
├── state/                            # Auto-managed JSON snapshots (committed only on diff)
├── tests/                            # Offline adapter, anti-spam, burst-timing & E2E suites
├── radar.py                          # CLI engine entrypoint
├── requirements.txt                  # curl_cffi, beautifulsoup4, lxml (zero Playwright)
└── LICENSE                           # MIT License
```

---

## Local Development & Testing

```bash
# Install lightweight dependencies
pip install -r requirements.txt

# Run Python engine, adapter & full-pipeline synthetic drop tests
python -m unittest discover -s tests -v

# Run Cloudflare Worker unit tests (Node 22+)
node --test cf-trigger/test_cf_trigger.mjs

# Silently seed live inventory (0 alerts)
python radar.py --mode seed

# Run a single sweep in dry-run mode
python radar.py --mode sweep --dry-run
```
