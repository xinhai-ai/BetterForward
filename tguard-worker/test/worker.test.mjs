import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { createHandler } from "../src/index.js";
import { capPrng, sha256Hex } from "../src/cap.js";

const TEST_BOT_TOKEN = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11";

function buildSignedInitData(userId, botToken = TEST_BOT_TOKEN, authDate = Math.floor(Date.now() / 1000)) {
  const fields = {
    auth_date: String(authDate),
    query_id: "AAHdF6IQAAAAAN0XohDhrOrc",
    user: JSON.stringify({ id: userId, first_name: "Tester", language_code: "zh" }),
  };
  const dataCheckString = Object.keys(fields)
    .sort()
    .map((k) => `${k}=${fields[k]}`)
    .join("\n");
  const secretKey = crypto.createHmac("sha256", "WebAppData").update(botToken).digest();
  const hash = crypto.createHmac("sha256", secretKey).update(dataCheckString).digest("hex");
  const params = new URLSearchParams({ ...fields, hash });
  return params.toString();
}

function createMockD1() {
  const db = new DatabaseSync(":memory:");
  const schema = fs.readFileSync(path.resolve("schema.sql"), "utf8");
  db.exec(schema);

  function wrapStatement(sql, params = []) {
    return {
      bind(...args) {
        return wrapStatement(sql, args);
      },
      async first() {
        const stmt = db.prepare(sql);
        const row = stmt.get(...params);
        return row === undefined ? null : row;
      },
      async all() {
        const stmt = db.prepare(sql);
        return { results: stmt.all(...params) };
      },
      async run() {
        const stmt = db.prepare(sql);
        const info = stmt.run(...params);
        return { success: true, meta: { changes: Number(info.changes || 0) } };
      },
    };
  }

  return {
    prepare(sql) {
      return wrapStatement(sql);
    },
    async batch(statements) {
      const results = [];
      for (const s of statements) {
        results.push(await s.run());
      }
      return results;
    },
    _raw: db,
  };
}

function createEnv(overrides = {}) {
  return {
    DB: createMockD1(),
    API_KEY: "test-secret-api-key",
    TURNSTILE_SECRET_KEY: "0x4AAAAAAATestSecretKey",
    BOT_TOKEN: TEST_BOT_TOKEN,
    TOKEN_TTL_SECONDS: "60",
    CAP_CHALLENGE_COUNT: "3",
    CAP_CHALLENGE_DIFFICULTY: "2",
    INIT_DATA_MAX_AGE_SECONDS: "180",
    IP_RATE_WINDOW_SECONDS: "600",
    IP_MAX_COMPLETIONS: "2",
    IP_MAX_ATTEMPTS: "10",
    ...overrides,
  };
}

async function solveCapChallenge(challengeToken, { c, s, d }) {
  const solutions = [];
  for (let i = 1; i <= c; i++) {
    const salt = capPrng(`${challengeToken}${i}`, s);
    const target = capPrng(`${challengeToken}${i}d`, d);
    let nonce = 0;
    while (true) {
      const h = await sha256Hex(`${salt}${nonce}`);
      if (h.startsWith(target)) {
        solutions.push(nonce);
        break;
      }
      nonce += 1;
    }
  }
  return solutions;
}

test("full dual verification flow (Turnstile + Cap.js) on D1", async () => {
  let siteverifyCalls = 0;
  const mockFetch = async (url, init) => {
    assert.equal(url, "https://challenges.cloudflare.com/turnstile/v0/siteverify");
    assert.equal(init.method, "POST");
    siteverifyCalls += 1;
    return new Response(
      JSON.stringify({ success: true, hostname: "tg-verify-gate.example.workers.dev" }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };

  const worker = createHandler(mockFetch);
  const env = createEnv();

  // 1. Create verification request
  const createResp = await worker.fetch(
    new Request("https://tg-verify-gate.example.workers.dev/api/verification/create", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": env.API_KEY },
      body: JSON.stringify({ user_id: 9033938698, bot_username: "my_dm_bot" }),
    }),
    env
  );
  assert.equal(createResp.status, 200);
  const created = await createResp.json();
  const token = created.token;

  // 2. Check status before completion
  const status0 = await worker.fetch(
    new Request(`https://tg-verify-gate.example.workers.dev/api/v1/verification-status/${token}`),
    env
  );
  assert.deepEqual(await status0.json(), { completed: false, expired: false });

  // 3. Submitting Turnstile alone without Cap.js must fail with 400
  const validInitData = buildSignedInitData(9033938698);
  const tsOnly = await worker.fetch(
    new Request(`https://tg-verify-gate.example.workers.dev/api/verify/${token}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ turnstile_token: "cf-ok", init_data: validInitData }),
    }),
    env
  );
  assert.equal(tsOnly.status, 400);
  assert.equal((await tsOnly.json()).error, "missing_cap_token");
  assert.equal(siteverifyCalls, 0);

  // 4. Request Cap.js challenge for this verify token
  const chResp = await worker.fetch(
    new Request(`https://tg-verify-gate.example.workers.dev/api/cap/${token}/challenge`, {
      method: "POST",
    }),
    env
  );
  assert.equal(chResp.status, 200);
  const chData = await chResp.json();
  assert.equal(chData.challenge.c, 3);
  assert.equal(chData.challenge.d, 2);

  // 5. Solve PoW challenge and redeem
  const solutions = await solveCapChallenge(chData.token, chData.challenge);
  const redeemResp = await worker.fetch(
    new Request(`https://tg-verify-gate.example.workers.dev/api/cap/${token}/redeem`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: chData.token, solutions }),
    }),
    env
  );
  assert.equal(redeemResp.status, 200);
  const redeemed = await redeemResp.json();
  assert.equal(redeemed.success, true);

  // 6. Replaying same Cap challenge must fail (single-use)
  const replayRedeem = await worker.fetch(
    new Request(`https://tg-verify-gate.example.workers.dev/api/cap/${token}/redeem`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: chData.token, solutions }),
    }),
    env
  );
  assert.equal(replayRedeem.status, 400);

  // 7. Submit BOTH Turnstile + Cap.js + valid Telegram initData -> succeeds immediately
  const submitResp = await worker.fetch(
    new Request(`https://tg-verify-gate.example.workers.dev/api/verify/${token}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "1.2.3.4" },
      body: JSON.stringify({
        turnstile_token: "cf-turnstile-token-ok",
        cap_token: redeemed.token,
        init_data: validInitData,
      }),
    }),
    env
  );
  assert.equal(submitResp.status, 200);
  const submitted = await submitResp.json();
  assert.equal(submitted.ok, true);
  assert.equal(submitted.completed, true);
  assert.equal(submitted.return_url, `https://t.me/my_dm_bot?start=tg_${token}`);
  assert.equal(siteverifyCalls, 1);

  // 8. Status is immediately completed (strong consistency)
  const status2 = await worker.fetch(
    new Request(`https://tg-verify-gate.example.workers.dev/api/v1/verification-status/${token}`),
    env
  );
  assert.equal(status2.status, 200);
  assert.deepEqual(await status2.json(), { completed: true, expired: false });
});

test("Cap.js challenge rejects unknown verify token and invalid cap token", async () => {
  const worker = createHandler();
  const env = createEnv();

  const badCh = await worker.fetch(
    new Request("https://tg-verify-gate.example.workers.dev/api/cap/nonexistenttoken123456/challenge", {
      method: "POST",
    }),
    env
  );
  assert.equal(badCh.status, 404);

  const createResp = await worker.fetch(
    new Request("https://tg-verify-gate.example.workers.dev/api/verification/create", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": env.API_KEY },
      body: JSON.stringify({ user_id: 42 }),
    }),
    env
  );
  const { token } = await createResp.json();

  const badCapSubmit = await worker.fetch(
    new Request(`https://tg-verify-gate.example.workers.dev/api/verify/${token}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        turnstile_token: "cf-ok",
        cap_token: "0123456789abcdef:0123456789abcdef0123456789abcd",
        init_data: buildSignedInitData(42),
      }),
    }),
    env
  );
  assert.equal(badCapSubmit.status, 403);
  assert.equal((await badCapSubmit.json()).error, "cap_failed");
});

test("failed turnstile keeps cap token intact and keeps pending", async () => {
  const mockFetch = async () =>
    new Response(JSON.stringify({ success: false, "error-codes": ["invalid-input-response"] }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });

  const worker = createHandler(mockFetch);
  const env = createEnv();

  const createResp = await worker.fetch(
    new Request("https://tg-verify-gate.example.workers.dev/api/verification/create", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": env.API_KEY },
      body: JSON.stringify({ user_id: 42 }),
    }),
    env
  );
  const { token } = await createResp.json();

  const chData = await (
    await worker.fetch(
      new Request(`https://tg-verify-gate.example.workers.dev/api/cap/${token}/challenge`, {
        method: "POST",
      }),
      env
    )
  ).json();
  const solutions = await solveCapChallenge(chData.token, chData.challenge);
  const redeemed = await (
    await worker.fetch(
      new Request(`https://tg-verify-gate.example.workers.dev/api/cap/${token}/redeem`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: chData.token, solutions }),
      }),
      env
    )
  ).json();

  const failResp = await worker.fetch(
    new Request(`https://tg-verify-gate.example.workers.dev/api/verify/${token}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        turnstile_token: "bad-token",
        cap_token: redeemed.token,
        init_data: buildSignedInitData(42),
      }),
    }),
    env
  );
  assert.equal(failResp.status, 403);
  assert.equal((await failResp.json()).error, "turnstile_failed");

  const statusResp = await worker.fetch(
    new Request(`https://tg-verify-gate.example.workers.dev/api/v1/verification-status/${token}`),
    env
  );
  assert.deepEqual(await statusResp.json(), { completed: false, expired: false });
});

test("rejects missing, forged, mismatched, and expired Telegram initData", async () => {
  const worker = createHandler();
  const env = createEnv();

  const { token } = await (
    await worker.fetch(
      new Request("https://tg-verify-gate.example.workers.dev/api/verification/create", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-Key": env.API_KEY },
        body: JSON.stringify({ user_id: 777 }),
      }),
      env
    )
  ).json();

  const cases = [
    { name: "missing", init_data: "", expected: "missing_init_data" },
    { name: "wrong secret", init_data: buildSignedInitData(777, "999:WRONG_BOT_TOKEN"), expected: "invalid_init_data" },
    { name: "wrong user", init_data: buildSignedInitData(888), expected: "user_mismatch" },
    { name: "expired auth_date", init_data: buildSignedInitData(777, TEST_BOT_TOKEN, Math.floor(Date.now() / 1000) - 500), expected: "init_data_expired" },
  ];

  for (const c of cases) {
    const resp = await worker.fetch(
      new Request(`https://tg-verify-gate.example.workers.dev/api/verify/${token}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          turnstile_token: "cf-ok",
          cap_token: "cap-ok",
          init_data: c.init_data,
        }),
      }),
      env
    );
    assert.equal(resp.status, 403, c.name);
    assert.equal((await resp.json()).error, c.expected, c.name);
  }
});

test("enforces D1 IP rate limit after max completions in window", async () => {
  const mockFetch = async () =>
    new Response(
      JSON.stringify({ success: true, hostname: "tg-verify-gate.example.workers.dev" }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  const worker = createHandler(mockFetch);
  const env = createEnv({ IP_MAX_COMPLETIONS: "2" });
  const ip = "203.0.113.9";

  async function completeForUser(uid) {
    const { token } = await (
      await worker.fetch(
        new Request("https://tg-verify-gate.example.workers.dev/api/verification/create", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-API-Key": env.API_KEY },
          body: JSON.stringify({ user_id: uid }),
        }),
        env
      )
    ).json();

    const chResp = await worker.fetch(
      new Request(`https://tg-verify-gate.example.workers.dev/api/cap/${token}/challenge`, {
        method: "POST",
        headers: { "CF-Connecting-IP": ip },
      }),
      env
    );
    if (chResp.status !== 200) return { stage: "challenge", status: chResp.status, body: await chResp.json() };

    const chData = await chResp.json();
    const solutions = await solveCapChallenge(chData.token, chData.challenge);
    const redeemed = await (
      await worker.fetch(
        new Request(`https://tg-verify-gate.example.workers.dev/api/cap/${token}/redeem`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "CF-Connecting-IP": ip },
          body: JSON.stringify({ token: chData.token, solutions }),
        }),
        env
      )
    ).json();

    const submitResp = await worker.fetch(
      new Request(`https://tg-verify-gate.example.workers.dev/api/verify/${token}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": ip },
        body: JSON.stringify({
          turnstile_token: "cf-ok",
          cap_token: redeemed.token,
          init_data: buildSignedInitData(uid),
        }),
      }),
      env
    );
    return { stage: "verify", status: submitResp.status, body: await submitResp.json() };
  }

  assert.equal((await completeForUser(1001)).status, 200);
  assert.equal((await completeForUser(1002)).status, 200);

  const third = await completeForUser(1003);
  assert.equal(third.stage, "challenge");
  assert.equal(third.status, 429);
  assert.equal(third.body.error, "rate_limited");
});

test("records full verification funnel traces invisibly and serves admin traces only with API key", async () => {
  const mockFetch = async () =>
    new Response(
      JSON.stringify({ success: true, hostname: "tg-verify-gate.example.workers.dev" }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  const worker = createHandler(mockFetch);
  const env = createEnv({
    ASSETS: {
      async fetch() {
        return new Response("<html>verify</html>", {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      },
    },
  });

  // 1. Create token
  const { token } = await (
    await worker.fetch(
      new Request("https://tg-verify-gate.example.workers.dev/api/verification/create", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-Key": env.API_KEY },
        body: JSON.stringify({ user_id: 555666, bot_username: "my_dm_bot" }),
      }),
      env
    )
  ).json();

  // 2. Simulate visiting /verify from external headless browser
  const pageReq = new Request(`https://tg-verify-gate.example.workers.dev/verify?t=${token}`, {
    method: "GET",
    headers: {
      "CF-Connecting-IP": "198.51.100.22",
      "User-Agent": "HeadlessChrome/130.0",
      "Accept-Language": "en-US,en;q=0.9",
    },
  });
  const pageResp = await worker.fetch(pageReq, env);
  assert.equal(pageResp.status, 200);
  assert.equal(await pageResp.text(), "<html>verify</html>");

  // 3. Simulate client_env report via POST /api/v1/verification-status/:token (non-MiniApp)
  const envResp = await worker.fetch(
    new Request(`https://tg-verify-gate.example.workers.dev/api/v1/verification-status/${token}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.22",
        "User-Agent": "HeadlessChrome/130.0",
      },
      body: JSON.stringify({
        stage: "load",
        has_tg_obj: true,
        is_tg_miniapp: false,
        tg_platform: "unknown",
        webdriver: true,
        timezone: "UTC",
        screen: "800x600",
      }),
    }),
    env
  );
  assert.equal(envResp.status, 200);
  assert.deepEqual(await envResp.json(), { completed: false, expired: false });

  // 4. Unauthenticated /api/admin/traces must return 404 (stealth)
  const unauth = await worker.fetch(
    new Request("https://tg-verify-gate.example.workers.dev/api/admin/traces"),
    env
  );
  assert.equal(unauth.status, 404);

  // 5. Authenticated /api/admin/traces returns complete ordered trace
  const tracesResp = await worker.fetch(
    new Request(`https://tg-verify-gate.example.workers.dev/api/admin/traces?token=${token}`, {
      headers: { "X-API-Key": env.API_KEY },
    }),
    env
  );
  assert.equal(tracesResp.status, 200);
  const traces = await tracesResp.json();
  assert.deepEqual(
    traces.events.map((e) => e.stage),
    ["created", "page_visit", "client_env"]
  );
  assert.equal(traces.events[1].ip, "198.51.100.22");
  assert.equal(traces.events[1].ua, "HeadlessChrome/130.0");
  assert.equal(traces.events[2].is_tg_miniapp, false);
  assert.equal(traces.events[2].meta.webdriver, true);
  assert.equal(traces.events[2].user_id, 555666);
});
