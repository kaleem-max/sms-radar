/**
 * sms-radar-trigger — Cloudflare Worker scheduler, live /health dashboard,
 * authenticated /trigger admin API, and independent 4-hour Watchdog.
 */

export const CRON_BURST = "28 2,14 * * *";
export const CRON_SWEEP = "*/5 * * * *";

export const ALLOWED_MODES = Object.freeze([
  "sweep",
  "seed",
  "burst_morning",
  "burst_evening",
]);

export const ALLOWED_PROVIDERS = Object.freeze([
  "proxied",
  "temp_number",
  "anosim",
  "freeussms",
]);

const STALE_THRESHOLD_MS = 180 * 60 * 1000; // 3 hours
const NTFY_URL = "https://ntfy.sh/";
const GITHUB_API_BASE = "https://api.github.com";
const USER_AGENT = "sms-radar-trigger";
const UPSTREAM_TIMEOUT_MS = 10_000;

/**
 * Strip leading UTF-8 BOM (\uFEFF) and surrounding whitespace defensively.
 */
export function cleanSecret(val) {
  if (val === null || val === undefined) return "";
  return String(val).replace(/^\uFEFF/, "").trim();
}

/**
 * Redact known secret values from any error or log text.
 */
export function scrubSecrets(text, env = {}) {
  let out = String(text ?? "");
  for (const key of ["NTFY_TOPIC", "GITHUB_PAT", "ADMIN_TOKEN"]) {
    const secret = cleanSecret(env?.[key]);
    if (secret && secret.length >= 4) {
      out = out.split(secret).join("[REDACTED]");
    }
  }
  return out;
}

/**
 * Constant-time string comparison via SHA-256 digests + XOR accumulator.
 */
export async function constantTimeEqual(a, b) {
  const enc = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(String(a))),
    crypto.subtle.digest("SHA-256", enc.encode(String(b))),
  ]);
  const bytesA = new Uint8Array(hashA);
  const bytesB = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < bytesA.length; i += 1) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow",
    },
  });
}

function getRepoConfig(env) {
  return {
    owner: cleanSecret(env.GITHUB_OWNER) || "kaleem-max",
    repo: cleanSecret(env.GITHUB_REPO) || "sms-radar",
    workflow: cleanSecret(env.WORKFLOW_FILE) || "radar.yml",
    ref: cleanSecret(env.GITHUB_REF) || "main",
  };
}

/**
 * UTF-8 safe ntfy.sh JSON publisher (POST https://ntfy.sh/).
 * Never puts Unicode emojis in HTTP headers and never puts NTFY_TOPIC in the URL.
 */
export async function sendNtfyAlert(env, { title, message, priority = 3 }) {
  const topic = cleanSecret(env?.NTFY_TOPIC);
  if (!topic) {
    return { ok: false, status: 0, error: "NTFY_TOPIC not configured" };
  }

  try {
    const resp = await fetch(NTFY_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": USER_AGENT,
      },
      body: JSON.stringify({
        topic,
        title: String(title),
        message: String(message),
        priority: Number(priority),
      }),
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
    return { ok: resp.ok, status: resp.status };
  } catch (err) {
    const safe = scrubSecrets(err?.message || String(err), env);
    console.error(JSON.stringify({ event: "ntfy_error", error: safe }));
    return { ok: false, status: 0, error: safe };
  }
}

/**
 * Trigger GitHub Actions workflow_dispatch on radar.yml.
 * GitHub returns HTTP 204 No Content on success.
 */
export async function dispatchWorkflow(env, inputs) {
  const pat = cleanSecret(env?.GITHUB_PAT);
  if (!pat) {
    return { ok: false, status: 503, error: "GITHUB_PAT not configured" };
  }

  const { owner, repo, workflow, ref } = getRepoConfig(env);
  const url = `${GITHUB_API_BASE}/repos/${owner}/${repo}/actions/workflows/${workflow}/dispatches`;

  try {
    const resp = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${pat}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
      },
      body: JSON.stringify({
        ref,
        inputs: {
          mode: inputs.mode,
          providers: inputs.providers,
          send_test_alert: inputs.send_test_alert,
          express_loop: inputs.express_loop ?? "false",
        },
      }),
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });

    if (resp.status === 204 || resp.ok) {
      return { ok: true, status: resp.status };
    }

    let detail = "";
    try {
      detail = (await resp.text()).slice(0, 200);
    } catch {
      detail = "";
    }
    return {
      ok: false,
      status: resp.status,
      error: scrubSecrets(`GitHub dispatch HTTP ${resp.status}${detail ? `: ${detail}` : ""}`, env),
    };
  } catch (err) {
    const safe = scrubSecrets(err?.message || String(err), env);
    return { ok: false, status: 502, error: safe };
  }
}

function summarizeRun(run) {
  if (!run) return null;
  return {
    id: run.id,
    status: run.status,
    conclusion: run.conclusion ?? null,
    event: run.event ?? null,
    createdAt: run.created_at ?? null,
    updatedAt: run.updated_at ?? null,
    htmlUrl: run.html_url ?? null,
  };
}

/**
 * Inspect live GitHub Actions runs + committed state/health.json in parallel.
 * Separates in-progress runs from completed runs so active bursts never look unhealthy.
 */
export async function inspectHealth(env, nowMs = Date.now()) {
  const pat = cleanSecret(env?.GITHUB_PAT);
  if (!pat) {
    return { httpStatus: 503, error: "GITHUB_PAT not configured" };
  }

  const { owner, repo, workflow, ref } = getRepoConfig(env);
  const runsUrl = `${GITHUB_API_BASE}/repos/${owner}/${repo}/actions/workflows/${workflow}/runs?per_page=10`;
  const healthUrl = `${GITHUB_API_BASE}/repos/${owner}/${repo}/contents/state/health.json?ref=${encodeURIComponent(ref)}`;

  const baseHeaders = {
    Authorization: `Bearer ${pat}`,
    "User-Agent": USER_AGENT,
    "X-GitHub-Api-Version": "2022-11-28",
  };

  try {
    const [runsResp, healthResp] = await Promise.all([
      fetch(runsUrl, {
        headers: { ...baseHeaders, Accept: "application/vnd.github+json" },
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
      }),
      fetch(healthUrl, {
        headers: { ...baseHeaders, Accept: "application/vnd.github.raw+json" },
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
      }),
    ]);

    if (!runsResp.ok || !healthResp.ok) {
      return {
        httpStatus: 502,
        error: `Upstream GitHub API error (runs=${runsResp.status}, health=${healthResp.status})`,
      };
    }

    const [runsData, providersData] = await Promise.all([
      runsResp.json(),
      healthResp.json(),
    ]);

    const runs = Array.isArray(runsData?.workflow_runs) ? runsData.workflow_runs : [];
    const activeRunRaw =
      runs.find((r) => r.status === "in_progress" || r.status === "queued") || null;
    const completedRuns = runs.filter((r) => r.status === "completed");
    const lastCompletedRaw = completedRuns[0] || null;
    const lastSuccessRaw =
      completedRuns.find((r) => r.conclusion === "success") || null;

    const lastSuccessAt = lastSuccessRaw?.updated_at ?? null;
    const lastSuccessMs = lastSuccessAt ? Date.parse(lastSuccessAt) : NaN;
    const stale =
      !lastSuccessRaw ||
      !Number.isFinite(lastSuccessMs) ||
      nowMs - lastSuccessMs > STALE_THRESHOLD_MS;

    const providers =
      providersData && typeof providersData === "object" && !Array.isArray(providersData)
        ? providersData
        : {};

    const degradedProviders = Object.keys(providers)
      .sort()
      .filter((key) => providers[key]?.status !== "healthy");

    const lastThreeCompletedFailed =
      completedRuns.length >= 3 &&
      completedRuns.slice(0, 3).every((r) => r.conclusion !== "success");

    const ok =
      !stale &&
      lastCompletedRaw?.conclusion === "success" &&
      degradedProviders.length <= 1;

    return {
      httpStatus: 200,
      lastThreeCompletedFailed,
      payload: {
        ok,
        stale,
        checkedAt: new Date(nowMs).toISOString(),
        lastSuccessAt,
        degradedProviders,
        activeRun: summarizeRun(activeRunRaw),
        lastCompletedRun: summarizeRun(lastCompletedRaw),
        providers,
      },
    };
  } catch (err) {
    return {
      httpStatus: 502,
      error: scrubSecrets(err?.message || String(err), env),
    };
  }
}

/**
 * Independent 4-hour dead-man's-switch watchdog.
 * Silent when healthy; alerts on stale pipeline (>3h), 3 consecutive failures, or >=2 degraded providers.
 */
export async function runWatchdog(env, nowMs = Date.now()) {
  const result = await inspectHealth(env, nowMs);
  if (result.httpStatus !== 200) {
    console.error(
      JSON.stringify({ event: "watchdog_inspect_failed", status: result.httpStatus, error: result.error })
    );
    return { inspected: false, alertsSent: 0 };
  }

  const { payload, lastThreeCompletedFailed } = result;
  let alertsSent = 0;

  if (payload.stale || lastThreeCompletedFailed) {
    const reason = payload.stale
      ? `No successful radar run in >3h (lastSuccessAt=${payload.lastSuccessAt ?? "none"}).`
      : "Last 3 completed radar workflow runs did not succeed.";
    const res = await sendNtfyAlert(env, {
      title: "\u26a0\ufe0f [WATCHDOG] sms-radar stalled",
      message: `${reason} Check GitHub Actions radar.yml.`,
      priority: 4,
    });
    if (res.ok) alertsSent += 1;
  }

  if (payload.degradedProviders.length >= 2) {
    const res = await sendNtfyAlert(env, {
      title: "\u26a0\ufe0f [WATCHDOG] Multiple sms-radar providers degraded",
      message: `Degraded providers (${payload.degradedProviders.length}): ${payload.degradedProviders.join(", ")}.`,
      priority: 3,
    });
    if (res.ok) alertsSent += 1;
  }

  return { inspected: true, alertsSent, ok: payload.ok };
}

/**
 * Pure cron planner: decides which workflow dispatch (if any) and whether watchdog runs.
 */
export function planCronActions(cron, scheduledTime) {
  const dt = new Date(scheduledTime);
  const utcHour = dt.getUTCHours();
  const utcMinute = dt.getUTCMinutes();

  if (cron === CRON_BURST) {
    if (utcHour === 2) {
      return {
        dispatch: { mode: "burst_morning", providers: "all", send_test_alert: "false", express_loop: "false" },
        runWatchdog: false,
      };
    }
    if (utcHour === 14) {
      return {
        dispatch: { mode: "burst_evening", providers: "all", send_test_alert: "false", express_loop: "false" },
        runWatchdog: false,
      };
    }
    return { dispatch: null, runWatchdog: false };
  }

  if (cron === CRON_SWEEP) {
    // UTC minute-of-day burst-overlap guard (tightened so 03:05 UTC & 14:50 UTC are ACTIVE):
    //   02:28–03:04 UTC -> 148..184 (burst_morning hands off cleanly before 03:05:00Z)
    //   14:28–14:49 UTC -> 868..889 (burst_evening hands off cleanly before 14:50:00Z)
    const utcMinutesOfDay = utcHour * 60 + utcMinute;
    const inBurstOverlap =
      (utcMinutesOfDay >= 148 && utcMinutesOfDay <= 184) ||
      (utcMinutesOfDay >= 868 && utcMinutesOfDay <= 889);

    const dispatch = inBurstOverlap
      ? null
      : { mode: "sweep", providers: "all", send_test_alert: "false", express_loop: "true" };

    // Aligned 4-hour Watchdog on 01:00, 05:00, 09:00, 13:00, 17:00, 21:00 UTC
    const shouldRunWatchdog = utcMinute === 0 && utcHour % 4 === 1;
    return { dispatch, runWatchdog: shouldRunWatchdog };
  }

  return { dispatch: null, runWatchdog: false };
}

/**
 * Validate and normalize /trigger inputs (query string + optional JSON body).
 */
export function parseTriggerInputs(url, bodyObj = null) {
  const rawMode =
    bodyObj && bodyObj.mode !== undefined
      ? bodyObj.mode
      : url.searchParams.get("mode") ?? "sweep";
  const mode = String(rawMode).trim();
  if (!ALLOWED_MODES.includes(mode)) {
    return { error: `Invalid mode '${mode}'. Allowed: ${ALLOWED_MODES.join(", ")}` };
  }

  const rawProviders =
    bodyObj && bodyObj.providers !== undefined
      ? bodyObj.providers
      : url.searchParams.get("providers") ?? "all";
  const providersStr = String(rawProviders).trim().toLowerCase();
  let normalizedProviders = "all";
  if (providersStr !== "all") {
    const parts = providersStr
      .split(",")
      .map((p) => p.trim())
      .filter(Boolean);
    if (parts.length === 0 || parts.some((p) => !ALLOWED_PROVIDERS.includes(p))) {
      return {
        error: `Invalid providers '${providersStr}'. Allowed: all or comma-separated subset of ${ALLOWED_PROVIDERS.join(", ")}`,
      };
    }
    normalizedProviders = Array.from(new Set(parts)).join(",");
  }

  const rawTest =
    bodyObj && bodyObj.send_test_alert !== undefined
      ? bodyObj.send_test_alert
      : url.searchParams.get("send_test_alert") ?? "false";

  let sendTestAlert;
  if (typeof rawTest === "boolean") {
    sendTestAlert = rawTest ? "true" : "false";
  } else {
    const s = String(rawTest).trim().toLowerCase();
    if (s === "true" || s === "false") {
      sendTestAlert = s;
    } else {
      return { error: "Invalid send_test_alert. Expected boolean or 'true'/'false'." };
    }
  }

  const rawExpress =
    bodyObj && bodyObj.express_loop !== undefined
      ? bodyObj.express_loop
      : url.searchParams.get("express_loop") ?? "false";

  let expressLoop;
  if (typeof rawExpress === "boolean") {
    expressLoop = rawExpress ? "true" : "false";
  } else {
    const s = String(rawExpress).trim().toLowerCase();
    if (s === "true" || s === "false") {
      expressLoop = s;
    } else {
      return { error: "Invalid express_loop. Expected boolean or 'true'/'false'." };
    }
  }

  return {
    inputs: {
      mode,
      providers: normalizedProviders,
      send_test_alert: sendTestAlert,
      express_loop: expressLoop,
    },
  };
}

async function handleTrigger(request, env) {
  const expectedToken = cleanSecret(env?.ADMIN_TOKEN);
  // Fail-closed: never allow empty ADMIN_TOKEN comparisons
  if (!expectedToken) {
    return jsonResponse({ error: "ADMIN_TOKEN not configured" }, 503);
  }

  const authHeader = request.headers.get("Authorization") || "";
  if (!authHeader.startsWith("Bearer ")) {
    return jsonResponse({ error: "Unauthorized" }, 401);
  }
  const providedToken = authHeader.slice("Bearer ".length).trim();
  if (!providedToken || !(await constantTimeEqual(providedToken, expectedToken))) {
    return jsonResponse({ error: "Unauthorized" }, 401);
  }

  const url = new URL(request.url);
  let bodyObj = null;
  const contentType = (request.headers.get("Content-Type") || "").toLowerCase();
  const rawBody = await request.text();
  if (rawBody.trim().length > 0 || contentType.includes("application/json")) {
    if (rawBody.trim().length > 0) {
      try {
        const parsed = JSON.parse(rawBody);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return jsonResponse({ error: "JSON body must be an object" }, 400);
        }
        bodyObj = parsed;
      } catch {
        return jsonResponse({ error: "Malformed JSON request body" }, 400);
      }
    }
  }

  const parsedInputs = parseTriggerInputs(url, bodyObj);
  if (parsedInputs.error) {
    return jsonResponse({ error: parsedInputs.error }, 400);
  }

  const { mode, providers, send_test_alert, express_loop } = parsedInputs.inputs;
  const result = await dispatchWorkflow(env, parsedInputs.inputs);
  if (!result.ok) {
    const status = result.status === 503 ? 503 : 502;
    return jsonResponse({ dispatched: false, error: result.error }, status);
  }

  return jsonResponse(
    {
      dispatched: true,
      mode,
      providers,
      send_test_alert,
      express_loop,
    },
    200
  );
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      const health = await inspectHealth(env);
      if (health.httpStatus !== 200) {
        return jsonResponse({ ok: false, error: health.error }, health.httpStatus);
      }
      return jsonResponse(health.payload, 200);
    }

    if (request.method === "POST" && url.pathname === "/trigger") {
      return handleTrigger(request, env);
    }

    return jsonResponse({ error: "Not Found" }, 404);
  },

  async scheduled(event, env, ctx) {
    const scheduledTime = event?.scheduledTime ?? Date.now();
    const plan = planCronActions(event?.cron, scheduledTime);
    const tasks = [];

    if (plan.dispatch) {
      tasks.push(
        (async () => {
          const res = await dispatchWorkflow(env, plan.dispatch);
          console.log(
            JSON.stringify({
              event: "cron_dispatch",
              cron: event?.cron,
              mode: plan.dispatch.mode,
              ok: res.ok,
              status: res.status,
            })
          );
          if (!res.ok) {
            await sendNtfyAlert(env, {
              title: `\u26a0\ufe0f [TRIGGER] Failed to dispatch ${plan.dispatch.mode}`,
              message: `Cloudflare Worker dispatch returned status ${res.status}. ${res.error || ""}`.trim(),
              priority: 4,
            });
          }
        })()
      );
    } else {
      console.log(
        JSON.stringify({
          event: "cron_skipped_overlap",
          cron: event?.cron,
          scheduledTime: new Date(scheduledTime).toISOString(),
        })
      );
    }

    if (plan.runWatchdog) {
      tasks.push(runWatchdog(env, scheduledTime));
    }

    if (tasks.length > 0) {
      ctx.waitUntil(Promise.allSettled(tasks));
    }
  },
};
