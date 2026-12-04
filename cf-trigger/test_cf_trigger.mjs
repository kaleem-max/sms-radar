import test from "node:test";
import assert from "node:assert/strict";

import worker, {
  CRON_BURST,
  CRON_SWEEP,
  cleanSecret,
  planCronActions,
  runWatchdog,
} from "./src/index.js";

const BASE_ENV = {
  GITHUB_OWNER: "kaleem-max",
  GITHUB_REPO: "sms-radar",
  WORKFLOW_FILE: "radar.yml",
  GITHUB_REF: "main",
  GITHUB_PAT: "test-gh-pat-token-1234",
  ADMIN_TOKEN: "test-admin-secret-token-5678",
  NTFY_TOPIC: "test-ntfy-channel-9999",
};

const HEALTHY_PROVIDERS = {
  anosim: {
    activeCount: 71,
    consecutiveFailures: 0,
    degradedAlertSent: false,
    lastDropAt: null,
    status: "healthy",
  },
  freeussms: {
    activeCount: 97,
    consecutiveFailures: 0,
    degradedAlertSent: false,
    lastDropAt: null,
    status: "healthy",
  },
  proxied: {
    activeCount: 19,
    consecutiveFailures: 0,
    degradedAlertSent: false,
    lastDropAt: null,
    status: "healthy",
  },
  temp_number: {
    activeCount: 20,
    consecutiveFailures: 0,
    degradedAlertSent: false,
    lastDropAt: null,
    status: "healthy",
  },
};

function makeJsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function withMockFetch(handler, fn) {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    return handler(String(url), init, calls);
  };
  try {
    return await fn(calls);
  } finally {
    globalThis.fetch = originalFetch;
  }
}

function makeCtx() {
  const pending = [];
  return {
    pending,
    waitUntil(p) {
      pending.push(p);
    },
    async flush() {
      await Promise.all(pending);
    },
  };
}

test("cleanSecret strips leading UTF-8 BOM and surrounding whitespace/newlines", () => {
  assert.equal(cleanSecret("\uFEFFmy-secret\r\n"), "my-secret");
  assert.equal(cleanSecret("  \uFEFF  token-123 \n"), "token-123");
  assert.equal(cleanSecret(null), "");
  assert.equal(cleanSecret(undefined), "");
});

test("Cron #1 dispatches burst_morning at 02:28 UTC and burst_evening at 14:28 UTC (HTTP 204)", async () => {
  for (const [iso, expectedMode] of [
    ["2026-12-03T02:28:00Z", "burst_morning"],
    ["2026-12-03T14:28:00Z", "burst_evening"],
  ]) {
    await withMockFetch(
      async () => new Response(null, { status: 204 }),
      async (calls) => {
        const ctx = makeCtx();
        await worker.scheduled(
          { cron: CRON_BURST, scheduledTime: Date.parse(iso) },
          BASE_ENV,
          ctx
        );
        await ctx.flush();

        assert.equal(calls.length, 1);
        assert.match(calls[0].url, /\/actions\/workflows\/radar\.yml\/dispatches$/);
        const body = JSON.parse(calls[0].init.body);
        assert.equal(body.ref, "main");
        assert.deepEqual(body.inputs, {
          mode: expectedMode,
          providers: "all",
          send_test_alert: "false",
          express_loop: "false",
        });
      }
    );
  }
});

test("Cron #2 (*/5) UTC minute-of-day burst-overlap guard skips 02:28–03:04 & 14:28–14:49 and activates 03:05 & 14:50", async () => {
  const skippedTimes = [
    "2026-12-03T02:30:00Z",
    "2026-12-03T02:35:00Z",
    "2026-12-03T02:50:00Z",
    "2026-12-03T03:00:00Z",
    "2026-12-03T14:30:00Z",
    "2026-12-03T14:40:00Z",
    "2026-12-03T14:45:00Z",
  ];

  for (const iso of skippedTimes) {
    await withMockFetch(
      async () => {
        throw new Error(`Unexpected fetch for ${iso}`);
      },
      async (calls) => {
        const ctx = makeCtx();
        await worker.scheduled(
          { cron: CRON_SWEEP, scheduledTime: Date.parse(iso) },
          BASE_ENV,
          ctx
        );
        await ctx.flush();
        assert.equal(calls.length, 0, `Expected 0 dispatches at ${iso}`);
      }
    );
  }

  // Adjacent boundaries right outside both windows (including newly activated 03:05 & 14:50 UTC) MUST dispatch sweep
  for (const iso of [
    "2026-12-03T02:25:00Z",
    "2026-12-03T03:05:00Z",
    "2026-12-03T03:10:00Z",
    "2026-12-03T14:25:00Z",
    "2026-12-03T14:50:00Z",
    "2026-12-03T14:55:00Z",
  ]) {
    const plan = planCronActions(CRON_SWEEP, Date.parse(iso));
    assert.deepEqual(plan.dispatch, {
      mode: "sweep",
      providers: "all",
      send_test_alert: "false",
      express_loop: "true",
    }, `Expected sweep dispatch at ${iso}`);
    assert.equal(plan.runWatchdog, false, `Unexpected watchdog at ${iso}`);
  }
});

test("Cron #2 at 01:00 UTC runs sweep AND watchdog via Promise.allSettled even when dispatch fails", async () => {
  const nowIso = "2026-12-03T01:00:00Z";
  const staleIso = "2026-12-02T20:00:00Z"; // > 5 hours stale

  await withMockFetch(
    async (url) => {
      if (url.endsWith("/dispatches")) {
        return new Response("Internal Server Error", { status: 500 });
      }
      if (url.includes("/runs?")) {
        return makeJsonResponse({
          workflow_runs: [
            { id: 10, status: "completed", conclusion: "success", updated_at: staleIso },
          ],
        });
      }
      if (url.includes("/contents/state/health.json")) {
        return makeJsonResponse(HEALTHY_PROVIDERS);
      }
      if (url === "https://ntfy.sh/") {
        return makeJsonResponse({ id: "ok" }, 200);
      }
      return new Response("Not Found", { status: 404 });
    },
    async (calls) => {
      const ctx = makeCtx();
      await worker.scheduled(
        { cron: CRON_SWEEP, scheduledTime: Date.parse(nowIso) },
        BASE_ENV,
        ctx
      );
      await ctx.flush();

      const dispatchCalls = calls.filter((c) => c.url.endsWith("/dispatches"));
      const runsCalls = calls.filter((c) => c.url.includes("/runs?"));
      const ntfyCalls = calls.filter((c) => c.url === "https://ntfy.sh/");

      assert.equal(dispatchCalls.length, 1);
      assert.equal(runsCalls.length, 1, "Watchdog MUST still run even if dispatch failed");
      // 1 dispatch-failure alert + 1 stale watchdog alert
      assert.equal(ntfyCalls.length, 2);
      const titles = ntfyCalls.map((c) => JSON.parse(c.init.body).title);
      assert.ok(titles.some((t) => t.includes("[TRIGGER]")));
      assert.ok(titles.some((t) => t.includes("[WATCHDOG] sms-radar stalled")));
    }
  );
});

test("Cron #2 aligns 4-hour Watchdog strictly to 01:00, 05:00, 09:00, 13:00, 17:00, 21:00 UTC", () => {
  for (const hr of [1, 5, 9, 13, 17, 21]) {
    const iso = `2026-12-03T${String(hr).padStart(2, "0")}:00:00Z`;
    const plan = planCronActions(CRON_SWEEP, Date.parse(iso));
    assert.equal(plan.runWatchdog, true, `Expected watchdog at ${iso}`);
    assert.equal(plan.dispatch?.mode, "sweep");
  }
  for (const iso of [
    "2026-12-03T01:05:00Z",
    "2026-12-03T01:20:00Z",
    "2026-12-03T02:00:00Z",
    "2026-12-03T03:00:00Z",
  ]) {
    const plan = planCronActions(CRON_SWEEP, Date.parse(iso));
    assert.equal(plan.runWatchdog, false, `Unexpected watchdog at ${iso}`);
  }
});

test("GET /health returns ok:true when healthy AND stays ok:true during in-progress burst run", async () => {
  const recentSuccess = new Date(Date.now() - 15 * 60 * 1000).toISOString();
  const activeStart = new Date(Date.now() - 2 * 60 * 1000).toISOString();

  await withMockFetch(
    async (url) => {
      if (url.includes("/runs?")) {
        return makeJsonResponse({
          workflow_runs: [
            {
              id: 200,
              status: "in_progress",
              conclusion: null,
              event: "workflow_dispatch",
              created_at: activeStart,
              updated_at: activeStart,
              html_url: "https://github.com/kaleem-max/sms-radar/actions/runs/200",
            },
            {
              id: 199,
              status: "completed",
              conclusion: "success",
              event: "workflow_dispatch",
              created_at: recentSuccess,
              updated_at: recentSuccess,
              html_url: "https://github.com/kaleem-max/sms-radar/actions/runs/199",
            },
          ],
        });
      }
      if (url.includes("/contents/state/health.json")) {
        return makeJsonResponse(HEALTHY_PROVIDERS);
      }
      return new Response("Not Found", { status: 404 });
    },
    async () => {
      const resp = await worker.fetch(new Request("https://example.test/health"), BASE_ENV);
      assert.equal(resp.status, 200);
      assert.equal(resp.headers.get("Cache-Control"), "no-store");
      assert.equal(resp.headers.get("X-Robots-Tag"), "noindex, nofollow");

      const data = await resp.json();
      assert.equal(data.ok, true);
      assert.equal(data.stale, false);
      assert.deepEqual(data.degradedProviders, []);
      assert.equal(data.activeRun.id, 200);
      assert.equal(data.activeRun.status, "in_progress");
      assert.equal(data.lastCompletedRun.id, 199);
      assert.equal(data.lastCompletedRun.conclusion, "success");
      assert.equal(Object.keys(data.providers).length, 4);
    }
  );
});

test("GET /health reports stale:true (>3h), degradedProviders, and 502 on upstream failure", async () => {
  const oldSuccess = new Date(Date.now() - 4 * 60 * 60 * 1000).toISOString();
  const degradedMap = {
    ...HEALTHY_PROVIDERS,
    anosim: { ...HEALTHY_PROVIDERS.anosim, status: "degraded", consecutiveFailures: 5 },
    proxied: { ...HEALTHY_PROVIDERS.proxied, status: "degraded", consecutiveFailures: 6 },
  };

  await withMockFetch(
    async (url) => {
      if (url.includes("/runs?")) {
        return makeJsonResponse({
          workflow_runs: [
            { id: 101, status: "completed", conclusion: "success", updated_at: oldSuccess },
          ],
        });
      }
      if (url.includes("/contents/state/health.json")) {
        return makeJsonResponse(degradedMap);
      }
      return new Response("Not Found", { status: 404 });
    },
    async () => {
      const resp = await worker.fetch(new Request("https://example.test/health"), BASE_ENV);
      assert.equal(resp.status, 200);
      const data = await resp.json();
      assert.equal(data.ok, false);
      assert.equal(data.stale, true);
      assert.deepEqual(data.degradedProviders, ["anosim", "proxied"]);
    }
  );

  // Upstream GitHub failure -> 502
  await withMockFetch(
    async () => new Response("Bad Gateway", { status: 500 }),
    async () => {
      const resp = await worker.fetch(new Request("https://example.test/health"), BASE_ENV);
      assert.equal(resp.status, 502);
    }
  );
});

test("POST /trigger enforces fail-closed 503, 401 auth, 400 validation, and 200 dispatch normalization", async () => {
  // 1. Fail-closed 503 when ADMIN_TOKEN is missing/empty
  const resp503 = await worker.fetch(
    new Request("https://example.test/trigger", { method: "POST" }),
    { ...BASE_ENV, ADMIN_TOKEN: "" }
  );
  assert.equal(resp503.status, 503);

  // 2. Missing / wrong Bearer token -> 401
  const resp401Missing = await worker.fetch(
    new Request("https://example.test/trigger", { method: "POST" }),
    BASE_ENV
  );
  assert.equal(resp401Missing.status, 401);

  const resp401Wrong = await worker.fetch(
    new Request("https://example.test/trigger", {
      method: "POST",
      headers: { Authorization: "Bearer wrong-token" },
    }),
    BASE_ENV
  );
  assert.equal(resp401Wrong.status, 401);

  // 3. Malformed JSON body -> 400 (never 500)
  const resp400Json = await worker.fetch(
    new Request("https://example.test/trigger", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${BASE_ENV.ADMIN_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: "{bad-json",
    }),
    BASE_ENV
  );
  assert.equal(resp400Json.status, 400);

  // 4. Invalid mode / providers / send_test_alert / express_loop -> 400
  for (const qs of [
    "?mode=invalid",
    "?providers=unknown_site",
    "?send_test_alert=maybe",
    "?express_loop=maybe",
  ]) {
    const respBad = await worker.fetch(
      new Request(`https://example.test/trigger${qs}`, {
        method: "POST",
        headers: { Authorization: `Bearer ${BASE_ENV.ADMIN_TOKEN}` },
      }),
      BASE_ENV
    );
    assert.equal(respBad.status, 400, `Expected 400 for ${qs}`);
  }

  // 5. Boolean JSON body normalization (send_test_alert: true -> "true", default express_loop: "false") + HTTP 204 -> 200
  await withMockFetch(
    async () => new Response(null, { status: 204 }),
    async (calls) => {
      const resp = await worker.fetch(
        new Request("https://example.test/trigger", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${BASE_ENV.ADMIN_TOKEN}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            mode: "sweep",
            providers: "proxied,freeussms",
            send_test_alert: true,
          }),
        }),
        BASE_ENV
      );
      assert.equal(resp.status, 200);
      const data = await resp.json();
      assert.deepEqual(data, {
        dispatched: true,
        mode: "sweep",
        providers: "proxied,freeussms",
        send_test_alert: "true",
        express_loop: "false",
      });
      assert.equal(calls.length, 1);
      const ghBody = JSON.parse(calls[0].init.body);
      assert.equal(ghBody.inputs.send_test_alert, "true");
      assert.equal(ghBody.inputs.express_loop, "false");
    }
  );

  // 6. Query string ?send_test_alert=true&express_loop=true normalization
  await withMockFetch(
    async () => new Response(null, { status: 204 }),
    async (calls) => {
      const resp = await worker.fetch(
        new Request("https://example.test/trigger?mode=sweep&send_test_alert=true&express_loop=true", {
          method: "POST",
          headers: { Authorization: `Bearer ${BASE_ENV.ADMIN_TOKEN}` },
        }),
        BASE_ENV
      );
      assert.equal(resp.status, 200);
      const ghBody = JSON.parse(calls[0].init.body);
      assert.equal(ghBody.inputs.send_test_alert, "true");
      assert.equal(ghBody.inputs.express_loop, "true");
    }
  );
});

test("Watchdog sends UTF-8 JSON POST to https://ntfy.sh/ on stale or >=2 degraded, silent when healthy", async () => {
  const nowMs = Date.parse("2026-12-03T05:05:00Z");

  // Case A: Healthy -> 0 ntfy calls
  await withMockFetch(
    async (url) => {
      if (url.includes("/runs?")) {
        return makeJsonResponse({
          workflow_runs: [
            { id: 1, status: "completed", conclusion: "success", updated_at: "2026-12-03T04:50:00Z" },
          ],
        });
      }
      if (url.includes("/contents/state/health.json")) {
        return makeJsonResponse(HEALTHY_PROVIDERS);
      }
      throw new Error(`Unexpected call: ${url}`);
    },
    async (calls) => {
      const res = await runWatchdog(BASE_ENV, nowMs);
      assert.equal(res.alertsSent, 0);
      assert.equal(calls.filter((c) => c.url.includes("ntfy.sh")).length, 0);
    }
  );

  // Case B: Stale (>3h) AND >=2 degraded -> 2 UTF-8 JSON alerts to root https://ntfy.sh/
  const degradedMap = {
    ...HEALTHY_PROVIDERS,
    anosim: { ...HEALTHY_PROVIDERS.anosim, status: "degraded" },
    temp_number: { ...HEALTHY_PROVIDERS.temp_number, status: "degraded" },
  };
  await withMockFetch(
    async (url) => {
      if (url.includes("/runs?")) {
        return makeJsonResponse({
          workflow_runs: [
            { id: 1, status: "completed", conclusion: "success", updated_at: "2026-12-03T01:00:00Z" },
          ],
        });
      }
      if (url.includes("/contents/state/health.json")) {
        return makeJsonResponse(degradedMap);
      }
      if (url === "https://ntfy.sh/") {
        return makeJsonResponse({ id: "sent" }, 200);
      }
      return new Response("Not Found", { status: 404 });
    },
    async (calls) => {
      const res = await runWatchdog(BASE_ENV, nowMs);
      assert.equal(res.alertsSent, 2);

      const ntfyCalls = calls.filter((c) => c.url === "https://ntfy.sh/");
      assert.equal(ntfyCalls.length, 2);
      for (const c of ntfyCalls) {
        // Must NOT put topic in URL path and must NOT put emojis in HTTP headers
        assert.equal(c.url, "https://ntfy.sh/");
        assert.equal(c.init.headers["Content-Type"], "application/json; charset=utf-8");
        assert.equal(c.init.headers.Title, undefined);
        const body = JSON.parse(c.init.body);
        assert.equal(body.topic, BASE_ENV.NTFY_TOPIC);
        assert.ok(body.title.includes("\u26a0\ufe0f"));
      }
    }
  );
});
