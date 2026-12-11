import {
  createCapChallenge,
  redeemCapChallenge,
  checkCapToken,
  consumeCapToken,
  sha256Hex,
} from "./cap.js";

const TOKEN_RE = /^[A-Za-z0-9_-]{16,64}$/;
const BOT_USERNAME_RE = /^[A-Za-z0-9_]{5,32}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const DEFAULT_TTL_SECONDS = 600;
const DEFAULT_BOT_TIMEOUT_SECONDS = 30;
const DEFAULT_INIT_DATA_MAX_AGE_SECONDS = 180;
const INIT_DATA_FUTURE_SKEW_SECONDS = 30;
const DEFAULT_IP_RATE_WINDOW_SECONDS = 600;
const DEFAULT_IP_MAX_COMPLETIONS = 2;
const DEFAULT_IP_MAX_ATTEMPTS = 10;
const COMPLETED_RETENTION_MS = 24 * 60 * 60 * 1000;
const TRACE_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function timingSafeEqualString(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const enc = new TextEncoder();
  const aBytes = enc.encode(a);
  const bBytes = enc.encode(b);
  if (aBytes.byteLength !== bBytes.byteLength) return false;
  if (typeof crypto?.subtle?.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(aBytes, bBytes);
  }
  let diff = 0;
  for (let i = 0; i < aBytes.length; i++) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

function generateToken() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function parsePositiveInt(raw, fallback, minVal, maxVal) {
  const parsed = Number.parseInt(String(raw ?? fallback), 10);
  if (!Number.isFinite(parsed) || parsed < minVal) return fallback;
  return Math.min(parsed, maxVal);
}

function parseTtlSeconds(raw) {
  return parsePositiveInt(raw, DEFAULT_TTL_SECONDS, 30, 3600);
}

function bytesToHex(buffer) {
  return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmacSha256Raw(keyBytes, messageStr) {
  const enc = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return crypto.subtle.sign("HMAC", cryptoKey, enc.encode(messageStr));
}

export async function verifyTelegramInitData(initData, botToken, expectedUserId, options = {}) {
  if (typeof initData !== "string" || !initData.trim()) {
    return { valid: false, error: "missing_init_data" };
  }
  if (!botToken) {
    return { valid: false, error: "misconfigured" };
  }

  const params = new URLSearchParams(initData.trim());
  const providedHash = (params.get("hash") || "").trim().toLowerCase();
  if (!HEX64_RE.test(providedHash)) {
    return { valid: false, error: "invalid_init_data" };
  }

  const pairs = [];
  for (const [k, v] of params.entries()) {
    if (k === "hash") continue;
    pairs.push([k, v]);
  }
  if (pairs.length === 0) {
    return { valid: false, error: "invalid_init_data" };
  }
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const dataCheckString = pairs.map(([k, v]) => `${k}=${v}`).join("\n");

  const enc = new TextEncoder();
  const secretKey = await hmacSha256Raw(enc.encode("WebAppData"), botToken);
  const expectedHash = bytesToHex(await hmacSha256Raw(secretKey, dataCheckString));
  if (!timingSafeEqualString(providedHash, expectedHash)) {
    return { valid: false, error: "invalid_init_data" };
  }

  const authDate = Number.parseInt(params.get("auth_date") || "", 10);
  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const maxAge = parsePositiveInt(
    options.maxAgeSeconds,
    DEFAULT_INIT_DATA_MAX_AGE_SECONDS,
    15,
    3600
  );
  if (
    !Number.isFinite(authDate) ||
    nowSec - authDate > maxAge ||
    authDate - nowSec > INIT_DATA_FUTURE_SKEW_SECONDS
  ) {
    return { valid: false, error: "init_data_expired" };
  }

  let userObj;
  try {
    userObj = JSON.parse(params.get("user") || "");
  } catch {
    return { valid: false, error: "invalid_init_data" };
  }
  if (!userObj || !Number.isSafeInteger(Number(userObj.id))) {
    return { valid: false, error: "invalid_init_data" };
  }
  if (expectedUserId != null && Number(userObj.id) !== Number(expectedUserId)) {
    return { valid: false, error: "user_mismatch" };
  }

  return { valid: true, userId: Number(userObj.id), authDate };
}

async function hashClientIp(env, ip) {
  const salt = env.API_KEY || "tguard-ip-salt";
  return sha256Hex(`${salt}:${ip}`);
}

async function countIpEvents(env, ipHash, eventType, sinceMs) {
  const row = await env.DB.prepare(
    "SELECT COUNT(*) AS cnt FROM ip_rate_events WHERE ip_hash = ? AND event_type = ? AND created_at >= ?"
  )
    .bind(ipHash, eventType, sinceMs)
    .first();
  return Number(row?.cnt || 0);
}

async function recordIpEvent(env, ipHash, eventType, nowMs) {
  await env.DB.prepare(
    "INSERT INTO ip_rate_events (ip_hash, event_type, created_at) VALUES (?, ?, ?)"
  )
    .bind(ipHash, eventType, nowMs)
    .run();
}

async function checkIpRateLimit(request, env, nowMs, { checkAttempts = false } = {}) {
  const ip = (request.headers.get("CF-Connecting-IP") || "").trim();
  if (!ip) return { allowed: true, ipHash: null };

  const windowSec = parsePositiveInt(
    env.IP_RATE_WINDOW_SECONDS,
    DEFAULT_IP_RATE_WINDOW_SECONDS,
    30,
    86400
  );
  const maxCompletions = parsePositiveInt(
    env.IP_MAX_COMPLETIONS,
    DEFAULT_IP_MAX_COMPLETIONS,
    1,
    100
  );
  const maxAttempts = parsePositiveInt(
    env.IP_MAX_ATTEMPTS,
    DEFAULT_IP_MAX_ATTEMPTS,
    1,
    200
  );

  const ipHash = await hashClientIp(env, ip);
  const sinceMs = nowMs - windowSec * 1000;

  const completions = await countIpEvents(env, ipHash, "verify_ok", sinceMs);
  if (completions >= maxCompletions) {
    return { allowed: false, ipHash, reason: "ip_completions_exceeded" };
  }

  if (checkAttempts) {
    const attempts = await countIpEvents(env, ipHash, "verify_attempt", sinceMs);
    if (attempts >= maxAttempts) {
      return { allowed: false, ipHash, reason: "ip_attempts_exceeded" };
    }
  }

  return { allowed: true, ipHash };
}

function buildReturnUrl(botUsername, token) {
  if (!botUsername || !BOT_USERNAME_RE.test(botUsername)) return "";
  return `https://t.me/${botUsername}?start=tg_${token}`;
}

async function readRecord(env, token) {
  const row = await env.DB.prepare(
    "SELECT token, user_id, bot_username, completed, created_at, expires_at, completed_at FROM verifications WHERE token = ?"
  )
    .bind(token)
    .first();
  if (!row) return null;
  return {
    token: row.token,
    user_id: Number(row.user_id),
    bot_username: row.bot_username || null,
    completed: Number(row.completed) === 1,
    created_at: Number(row.created_at),
    expires_at: Number(row.expires_at),
    completed_at: row.completed_at != null ? Number(row.completed_at) : null,
  };
}

function extractRequestContext(request) {
  const cf = request?.cf || {};
  const header = (name, maxLen) => {
    const val = (request?.headers?.get(name) || "").trim();
    return val ? val.slice(0, maxLen) : null;
  };
  const asnNum = Number(cf.asn);
  const extra = {};
  if (cf.httpProtocol) extra.http_protocol = String(cf.httpProtocol).slice(0, 20);
  const chPlat = header("Sec-CH-UA-Platform", 60);
  const chMob = header("Sec-CH-UA-Mobile", 16);
  if (chPlat) extra.sec_ch_ua_platform = chPlat;
  if (chMob) extra.sec_ch_ua_mobile = chMob;

  return {
    ip: header("CF-Connecting-IP", 64),
    country: cf.country ? String(cf.country).slice(0, 16) : null,
    asn: Number.isFinite(asnNum) && asnNum > 0 ? asnNum : null,
    as_org: cf.asOrganization ? String(cf.asOrganization).slice(0, 120) : null,
    colo: cf.colo ? String(cf.colo).slice(0, 16) : null,
    ua: header("User-Agent", 300),
    accept_lang: header("Accept-Language", 120),
    sec_ch_ua: header("Sec-CH-UA", 200),
    referer: header("Referer", 250),
    extra,
  };
}

function cleanStr(val, maxLen = 100) {
  if (typeof val !== "string") return null;
  const s = val.trim();
  return s ? s.slice(0, maxLen) : null;
}

function toBoolInt(val) {
  if (val === true || val === 1) return 1;
  if (val === false || val === 0) return 0;
  return null;
}

async function recordTraceEvent(env, request, details) {
  try {
    const now = details.ts ?? Date.now();
    const record = details.record || null;
    const token = String(details.token || record?.token || "").slice(0, 64);
    if (!token) return;

    const userId = details.userId ?? record?.user_id ?? null;
    const elapsedMs =
      details.elapsedMs !== undefined
        ? details.elapsedMs
        : record && Number.isFinite(record.created_at)
        ? Math.max(0, now - record.created_at)
        : null;

    const botTimeoutMs =
      parsePositiveInt(env.BOT_TIMEOUT_SECONDS, DEFAULT_BOT_TIMEOUT_SECONDS, 5, 3600) * 1000;
    let isTimedOut = details.isTimedOut;
    if (isTimedOut === undefined) {
      if (record) {
        isTimedOut =
          now >= record.expires_at || (elapsedMs !== null && elapsedMs >= botTimeoutMs) ? 1 : 0;
      } else {
        isTimedOut = null;
      }
    } else {
      isTimedOut = toBoolInt(isTimedOut);
    }

    const reqCtx = extractRequestContext(request);
    const meta = { ...reqCtx.extra, ...(details.meta || {}) };
    const metaJson = Object.keys(meta).length > 0 ? JSON.stringify(meta).slice(0, 1500) : null;

    await env.DB.prepare(
      `INSERT INTO verification_events (
        token, user_id, stage, outcome, ts, elapsed_ms,
        ip, country, asn, as_org, colo, ua, accept_lang, sec_ch_ua, referer,
        is_tg_miniapp, tg_platform, tg_version, init_data_valid, is_timed_out, meta_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        token,
        userId != null ? Number(userId) : null,
        String(details.stage || "unknown").slice(0, 40),
        cleanStr(details.outcome, 64),
        now,
        elapsedMs,
        reqCtx.ip,
        reqCtx.country,
        reqCtx.asn,
        reqCtx.as_org,
        reqCtx.colo,
        reqCtx.ua,
        reqCtx.accept_lang,
        reqCtx.sec_ch_ua,
        reqCtx.referer,
        toBoolInt(details.isTgMiniapp),
        cleanStr(details.tgPlatform, 32),
        cleanStr(details.tgVersion, 24),
        toBoolInt(details.initDataValid),
        isTimedOut,
        metaJson
      )
      .run();
  } catch {
    // Telemetry must never break verification.
  }
}

async function pruneExpired(env, now) {
  const completedCutoff = now - COMPLETED_RETENTION_MS;
  const ipWindowSec = parsePositiveInt(
    env.IP_RATE_WINDOW_SECONDS,
    DEFAULT_IP_RATE_WINDOW_SECONDS,
    30,
    86400
  );
  const ipCutoff = now - ipWindowSec * 1000;
  const traceCutoff = now - TRACE_RETENTION_MS;
  await env.DB.batch([
    env.DB.prepare(
      "DELETE FROM verifications WHERE (completed = 0 AND expires_at < ?) OR (completed = 1 AND completed_at < ?)"
    ).bind(now - 60000, completedCutoff),
    env.DB.prepare("DELETE FROM cap_challenges WHERE expires_at < ?").bind(now),
    env.DB.prepare("DELETE FROM cap_tokens WHERE expires_at < ?").bind(now),
    env.DB.prepare("DELETE FROM ip_rate_events WHERE created_at < ?").bind(ipCutoff),
    env.DB.prepare("DELETE FROM verification_events WHERE ts < ?").bind(traceCutoff),
  ]);
}

async function handleCreateVerification(request, env, url) {
  if (!env.API_KEY) {
    return jsonResponse({ error: "API_KEY not configured" }, 500);
  }
  const providedKey = request.headers.get("X-API-Key") || "";
  if (!timingSafeEqualString(providedKey, env.API_KEY)) {
    return jsonResponse({ error: "Unauthorized" }, 401);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: "Invalid JSON body" }, 400);
  }

  const userId = body?.user_id;
  if (
    userId === undefined ||
    userId === null ||
    !/^\d+$/.test(String(userId))
  ) {
    return jsonResponse({ error: "Invalid user_id" }, 400);
  }

  const rawBotUsername = typeof body?.bot_username === "string" ? body.bot_username.trim() : "";
  const botUsername = BOT_USERNAME_RE.test(rawBotUsername) ? rawBotUsername : null;

  const ttlSeconds = parseTtlSeconds(env.TOKEN_TTL_SECONDS);
  const now = Date.now();
  const expiresAtMs = now + ttlSeconds * 1000;
  const token = generateToken();

  await env.DB.prepare(
    "INSERT INTO verifications (token, user_id, bot_username, completed, created_at, expires_at, completed_at) VALUES (?, ?, ?, 0, ?, ?, NULL)"
  )
    .bind(token, Number(userId), botUsername, now, expiresAtMs)
    .run();

  await recordTraceEvent(env, request, {
    token,
    userId: Number(userId),
    stage: "created",
    outcome: "ok",
    ts: now,
    elapsedMs: 0,
    isTimedOut: 0,
    meta: { ttl_seconds: ttlSeconds, bot_username: botUsername },
  });

  // Best-effort cleanup of old expired rows.
  await pruneExpired(env, now).catch(() => {});

  const origin = (env.PUBLIC_ORIGIN || url.origin).replace(/\/+$/, "");
  const query = new URLSearchParams({ t: token, e: String(expiresAtMs) });
  if (botUsername) {
    query.set("b", botUsername);
  }

  return jsonResponse({
    token,
    verification_url: `${origin}/verify?${query.toString()}`,
    expires_at: new Date(expiresAtMs).toISOString(),
  });
}

async function handleVerifyPage(request, env, url) {
  const token = (url.searchParams.get("t") || "").trim();
  const now = Date.now();
  if (TOKEN_RE.test(token)) {
    const record = await readRecord(env, token).catch(() => null);
    let outcome = "unknown";
    let isTimedOut = 1;
    if (record) {
      if (record.completed) {
        outcome = "already_completed";
        isTimedOut = 0;
      } else if (now >= record.expires_at) {
        outcome = "expired";
        isTimedOut = 1;
      } else {
        const botTimeoutMs =
          parsePositiveInt(env.BOT_TIMEOUT_SECONDS, DEFAULT_BOT_TIMEOUT_SECONDS, 5, 3600) * 1000;
        const overBotTimeout = now - record.created_at >= botTimeoutMs;
        outcome = overBotTimeout ? "bot_timeout" : "active";
        isTimedOut = overBotTimeout ? 1 : 0;
      }
    }
    await recordTraceEvent(env, request, {
      token,
      record,
      stage: "page_visit",
      outcome,
      ts: now,
      isTimedOut,
    });
  }

  if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
    return env.ASSETS.fetch(request);
  }
  return new Response("Not Found", { status: 404 });
}

async function handleVerificationStatus(request, env, token, isPost = false) {
  const now = Date.now();
  let clientBody = null;
  if (isPost) {
    try {
      clientBody = await request.json();
    } catch {
      clientBody = null;
    }
  }

  if (!TOKEN_RE.test(token)) {
    return jsonResponse({ expired: true, completed: false }, 404);
  }

  const record = await readRecord(env, token);
  const outcome = !record
    ? "not_found"
    : record.completed === true
    ? "completed"
    : now >= record.expires_at
    ? "expired"
    : "pending";

  if (isPost && clientBody && typeof clientBody === "object") {
    const rawStage = cleanStr(clientBody.stage, 32) || "load";
    const stageName =
      rawStage === "turnstile_ok"
        ? "client_turnstile_ok"
        : rawStage === "cap_ok"
        ? "client_cap_ok"
        : "client_env";
    const meta = {};
    if (typeof clientBody.webdriver === "boolean") meta.webdriver = clientBody.webdriver;
    if (typeof clientBody.init_data_len === "number") meta.init_data_len = clientBody.init_data_len;
    if (clientBody.init_user_id != null && /^\d+$/.test(String(clientBody.init_user_id))) {
      meta.init_user_id = Number(clientBody.init_user_id);
    }
    if (cleanStr(clientBody.timezone, 64)) meta.timezone = cleanStr(clientBody.timezone, 64);
    if (cleanStr(clientBody.screen, 32)) meta.screen = cleanStr(clientBody.screen, 32);
    if (typeof clientBody.dpr === "number" && Number.isFinite(clientBody.dpr)) meta.dpr = clientBody.dpr;
    if (Array.isArray(clientBody.languages)) {
      meta.languages = clientBody.languages.slice(0, 6).map((x) => String(x).slice(0, 16));
    }
    if (typeof clientBody.hw === "number" && Number.isFinite(clientBody.hw)) meta.hw = clientBody.hw;
    if (typeof clientBody.touch === "number" && Number.isFinite(clientBody.touch)) meta.touch = clientBody.touch;
    if (typeof clientBody.plugins === "number" && Number.isFinite(clientBody.plugins)) {
      meta.plugins = clientBody.plugins;
    }
    if (typeof clientBody.has_tg_obj === "boolean") meta.has_tg_obj = clientBody.has_tg_obj;

    await recordTraceEvent(env, request, {
      token,
      record,
      stage: stageName,
      outcome,
      ts: now,
      isTgMiniapp: typeof clientBody.is_tg_miniapp === "boolean" ? clientBody.is_tg_miniapp : null,
      tgPlatform: cleanStr(clientBody.tg_platform, 32),
      tgVersion: cleanStr(clientBody.tg_version, 24),
      meta,
    });
  } else {
    await recordTraceEvent(env, request, {
      token,
      record,
      stage: "status_poll",
      outcome,
      ts: now,
    });
  }

  if (!record) {
    return jsonResponse({ expired: true, completed: false }, 404);
  }

  if (record.completed === true) {
    return jsonResponse({ completed: true, expired: false }, 200);
  }

  if (now >= record.expires_at) {
    return jsonResponse({ completed: false, expired: true }, 200);
  }

  return jsonResponse({ completed: false, expired: false }, 200);
}

async function handleAdminTraces(request, env, url) {
  const providedKey = request.headers.get("X-API-Key") || "";
  if (!env.API_KEY || !timingSafeEqualString(providedKey, env.API_KEY)) {
    // Return 404 so unauthenticated callers cannot even discover this endpoint.
    return jsonResponse({ error: "Not Found" }, 404);
  }

  const hours = parsePositiveInt(url.searchParams.get("hours"), 72, 1, 720);
  const limit = parsePositiveInt(url.searchParams.get("limit"), 300, 1, 1000);
  const tokenFilter = cleanStr(url.searchParams.get("token"), 64);
  const userIdRaw = cleanStr(url.searchParams.get("user_id"), 32);
  const userIdFilter = userIdRaw && /^\d+$/.test(userIdRaw) ? Number(userIdRaw) : null;
  const sinceMs = Date.now() - hours * 3600 * 1000;

  const where = ["ts >= ?"];
  const binds = [sinceMs];
  if (tokenFilter) {
    where.push("token = ?");
    binds.push(tokenFilter);
  }
  if (userIdFilter !== null) {
    where.push("user_id = ?");
    binds.push(userIdFilter);
  }

  // Fetch the most recent `limit` matching rows, then return in ascending chronological order.
  const sql = `
    SELECT * FROM (
      SELECT id, token, user_id, stage, outcome, ts, elapsed_ms,
             ip, country, asn, as_org, colo, ua, accept_lang, sec_ch_ua, referer,
             is_tg_miniapp, tg_platform, tg_version, init_data_valid, is_timed_out, meta_json
      FROM verification_events
      WHERE ${where.join(" AND ")}
      ORDER BY ts DESC, id DESC
      LIMIT ?
    ) ORDER BY ts ASC, id ASC
  `;
  binds.push(limit);

  const { results } = await env.DB.prepare(sql).bind(...binds).all();
  const events = (results || []).map((r) => {
    let meta = null;
    if (r.meta_json) {
      try {
        meta = JSON.parse(r.meta_json);
      } catch {
        meta = null;
      }
    }
    return {
      id: Number(r.id),
      token: r.token,
      user_id: r.user_id != null ? Number(r.user_id) : null,
      stage: r.stage,
      outcome: r.outcome,
      ts: Number(r.ts),
      elapsed_ms: r.elapsed_ms != null ? Number(r.elapsed_ms) : null,
      ip: r.ip,
      country: r.country,
      asn: r.asn != null ? Number(r.asn) : null,
      as_org: r.as_org,
      colo: r.colo,
      ua: r.ua,
      accept_lang: r.accept_lang,
      sec_ch_ua: r.sec_ch_ua,
      referer: r.referer,
      is_tg_miniapp: r.is_tg_miniapp == null ? null : Number(r.is_tg_miniapp) === 1,
      tg_platform: r.tg_platform,
      tg_version: r.tg_version,
      init_data_valid: r.init_data_valid == null ? null : Number(r.init_data_valid) === 1,
      is_timed_out: r.is_timed_out == null ? null : Number(r.is_timed_out) === 1,
      meta,
    };
  });

  return jsonResponse({ count: events.length, hours, events }, 200);
}

async function handleCapChallenge(request, env, verifyToken) {
  if (!TOKEN_RE.test(verifyToken)) {
    return jsonResponse({ error: "expired" }, 404);
  }

  const now = Date.now();
  const record = await readRecord(env, verifyToken);
  const rateCheck = await checkIpRateLimit(request, env, now);
  if (!rateCheck.allowed) {
    await recordTraceEvent(env, request, {
      token: verifyToken,
      record,
      stage: "cap_challenge",
      outcome: "rate_limited",
      ts: now,
      meta: { reason: rateCheck.reason },
    });
    return jsonResponse({ error: "rate_limited" }, 429);
  }

  if (!record) {
    await recordTraceEvent(env, request, {
      token: verifyToken,
      stage: "cap_challenge",
      outcome: "not_found",
      ts: now,
      isTimedOut: 1,
    });
    return jsonResponse({ error: "expired" }, 404);
  }
  if (record.completed === true) {
    await recordTraceEvent(env, request, {
      token: verifyToken,
      record,
      stage: "cap_challenge",
      outcome: "already_completed",
      ts: now,
    });
    return jsonResponse({ error: "already_completed" }, 409);
  }
  if (now >= record.expires_at) {
    await recordTraceEvent(env, request, {
      token: verifyToken,
      record,
      stage: "cap_challenge",
      outcome: "expired",
      ts: now,
      isTimedOut: 1,
    });
    return jsonResponse({ error: "expired" }, 410);
  }

  const challenge = await createCapChallenge(env, verifyToken, record.expires_at);
  await recordTraceEvent(env, request, {
    token: verifyToken,
    record,
    stage: "cap_challenge",
    outcome: "ok",
    ts: now,
    meta: { c: challenge.challenge.c, d: challenge.challenge.d },
  });
  return jsonResponse(challenge, 200);
}

async function handleCapRedeem(request, env, verifyToken) {
  if (!TOKEN_RE.test(verifyToken)) {
    return jsonResponse({ success: false, error: "expired" }, 404);
  }

  const now = Date.now();
  const record = await readRecord(env, verifyToken);
  if (!record) {
    await recordTraceEvent(env, request, {
      token: verifyToken,
      stage: "cap_redeem",
      outcome: "not_found",
      ts: now,
      isTimedOut: 1,
    });
    return jsonResponse({ success: false, error: "expired" }, 404);
  }
  if (now >= record.expires_at) {
    await recordTraceEvent(env, request, {
      token: verifyToken,
      record,
      stage: "cap_redeem",
      outcome: "expired",
      ts: now,
      isTimedOut: 1,
    });
    return jsonResponse({ success: false, error: "expired" }, 410);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ success: false, error: "Invalid JSON body" }, 400);
  }

  const result = await redeemCapChallenge(env, verifyToken, body);
  if (!result.success) {
    await recordTraceEvent(env, request, {
      token: verifyToken,
      record,
      stage: "cap_redeem",
      outcome: "failed",
      ts: now,
      meta: { error: result.message },
    });
    return jsonResponse({ success: false, error: result.message }, result.status || 400);
  }

  await recordTraceEvent(env, request, {
    token: verifyToken,
    record,
    stage: "cap_redeem",
    outcome: "ok",
    ts: now,
  });
  return jsonResponse(
    { success: true, token: result.token, expires: result.expires },
    200
  );
}

async function handleSubmitVerify(request, env, token, url, fetchImpl = fetch) {
  if (!TOKEN_RE.test(token)) {
    return jsonResponse({ ok: false, error: "expired" }, 404);
  }

  if (!env.TURNSTILE_SECRET_KEY) {
    return jsonResponse({ ok: false, error: "misconfigured" }, 503);
  }

  const record = await readRecord(env, token);
  if (!record) {
    return jsonResponse({ ok: false, error: "expired" }, 404);
  }

  const returnUrl = buildReturnUrl(record.bot_username, token);

  if (record.completed === true) {
    await recordTraceEvent(env, request, {
      token,
      record,
      stage: "verify_submit",
      outcome: "already_completed",
    });
    return jsonResponse({ ok: true, completed: true, return_url: returnUrl || null }, 200);
  }

  const now = Date.now();
  if (now >= record.expires_at) {
    await recordTraceEvent(env, request, {
      token,
      record,
      stage: "verify_submit",
      outcome: "expired",
      ts: now,
      isTimedOut: 1,
    });
    return jsonResponse({ ok: false, error: "expired" }, 410);
  }

  const rateCheck = await checkIpRateLimit(request, env, now, { checkAttempts: true });
  if (!rateCheck.allowed) {
    await recordTraceEvent(env, request, {
      token,
      record,
      stage: "verify_submit",
      outcome: "rate_limited",
      ts: now,
      meta: { reason: rateCheck.reason },
    });
    return jsonResponse({ ok: false, error: "rate_limited" }, 429);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "invalid_json" }, 400);
  }

  if (rateCheck.ipHash) {
    await recordIpEvent(env, rateCheck.ipHash, "verify_attempt", now);
  }

  const rawInitData = typeof body?.init_data === "string" ? body.init_data.trim() : "";
  const isTgMiniappHint = rawInitData.length > 0;
  let initDataValid = null;
  let initDataMeta = {};

  // 0. Validate Telegram Mini App initData HMAC-SHA256 & user_id binding.
  if (env.REQUIRE_INIT_DATA !== "false") {
    if (!env.BOT_TOKEN) {
      return jsonResponse({ ok: false, error: "misconfigured" }, 503);
    }
    const initCheck = await verifyTelegramInitData(
      body?.init_data,
      env.BOT_TOKEN,
      record.user_id,
      {
        nowMs: now,
        maxAgeSeconds: env.INIT_DATA_MAX_AGE_SECONDS,
      }
    );
    if (!initCheck.valid) {
      initDataValid = false;
      await recordTraceEvent(env, request, {
        token,
        record,
        stage: "verify_submit",
        outcome: initCheck.error,
        ts: now,
        isTgMiniapp: isTgMiniappHint,
        initDataValid: false,
        meta: { init_data_len: rawInitData.length },
      });
      const status = initCheck.error === "misconfigured" ? 503 : 403;
      return jsonResponse({ ok: false, error: initCheck.error }, status);
    }
    initDataValid = true;
    initDataMeta = {
      init_user_id: initCheck.userId,
      init_auth_age_sec: Math.floor(now / 1000) - initCheck.authDate,
    };
  }

  const turnstileToken = typeof body?.turnstile_token === "string" ? body.turnstile_token.trim() : "";
  if (!turnstileToken) {
    await recordTraceEvent(env, request, {
      token,
      record,
      stage: "verify_submit",
      outcome: "missing_turnstile_token",
      ts: now,
      isTgMiniapp: isTgMiniappHint,
      initDataValid,
      meta: initDataMeta,
    });
    return jsonResponse({ ok: false, error: "missing_turnstile_token" }, 400);
  }

  const capToken = typeof body?.cap_token === "string" ? body.cap_token.trim() : "";
  if (!capToken) {
    await recordTraceEvent(env, request, {
      token,
      record,
      stage: "verify_submit",
      outcome: "missing_cap_token",
      ts: now,
      isTgMiniapp: isTgMiniappHint,
      initDataValid,
      meta: initDataMeta,
    });
    return jsonResponse({ ok: false, error: "missing_cap_token" }, 400);
  }

  // 1. Validate Cap.js PoW token first (bound to this verifyToken) before consuming Turnstile.
  const capCheck = await checkCapToken(env, token, capToken);
  if (!capCheck.valid) {
    await recordTraceEvent(env, request, {
      token,
      record,
      stage: "verify_submit",
      outcome: "cap_failed",
      ts: now,
      isTgMiniapp: isTgMiniappHint,
      initDataValid,
      meta: initDataMeta,
    });
    return jsonResponse({ ok: false, error: "cap_failed" }, 403);
  }

  // 2. Validate Cloudflare Turnstile token.
  const form = new URLSearchParams();
  form.set("secret", env.TURNSTILE_SECRET_KEY);
  form.set("response", turnstileToken);
  const ip = request.headers.get("CF-Connecting-IP");
  if (ip) {
    form.set("remoteip", ip);
  }

  let verifyResult;
  try {
    const verifyResp = await fetchImpl(TURNSTILE_VERIFY_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    });
    verifyResult = await verifyResp.json();
  } catch {
    await recordTraceEvent(env, request, {
      token,
      record,
      stage: "verify_submit",
      outcome: "turnstile_unreachable",
      ts: now,
      isTgMiniapp: isTgMiniappHint,
      initDataValid,
      meta: initDataMeta,
    });
    return jsonResponse({ ok: false, error: "turnstile_unreachable" }, 502);
  }

  if (!verifyResult || verifyResult.success !== true) {
    const codes = Array.isArray(verifyResult?.["error-codes"]) ? verifyResult["error-codes"] : [];
    await recordTraceEvent(env, request, {
      token,
      record,
      stage: "verify_submit",
      outcome: "turnstile_failed",
      ts: now,
      isTgMiniapp: isTgMiniappHint,
      initDataValid,
      meta: { ...initDataMeta, turnstile_codes: codes },
    });
    return jsonResponse(
      {
        ok: false,
        error: "turnstile_failed",
        codes,
      },
      403
    );
  }

  if (
    env.ENFORCE_HOSTNAME !== "false" &&
    verifyResult.hostname &&
    url.hostname !== "localhost" &&
    url.hostname !== "127.0.0.1" &&
    verifyResult.hostname.toLowerCase() !== url.hostname.toLowerCase()
  ) {
    await recordTraceEvent(env, request, {
      token,
      record,
      stage: "verify_submit",
      outcome: "hostname_mismatch",
      ts: now,
      isTgMiniapp: isTgMiniappHint,
      initDataValid,
      meta: { ...initDataMeta, turnstile_hostname: verifyResult.hostname },
    });
    return jsonResponse({ ok: false, error: "hostname_mismatch" }, 403);
  }

  // Both checks passed -> consume Cap token & mark verification completed immediately in D1.
  await consumeCapToken(env, capCheck.key);

  const completedNow = Date.now();
  await env.DB.prepare(
    "UPDATE verifications SET completed = 1, completed_at = ? WHERE token = ?"
  )
    .bind(completedNow, token)
    .run();

  if (rateCheck.ipHash) {
    await recordIpEvent(env, rateCheck.ipHash, "verify_ok", completedNow);
  }

  await recordTraceEvent(env, request, {
    token,
    record,
    stage: "verify_submit",
    outcome: "passed",
    ts: completedNow,
    isTgMiniapp: isTgMiniappHint,
    initDataValid,
    meta: initDataMeta,
  });

  return jsonResponse({ ok: true, completed: true, return_url: returnUrl || null }, 200);
}

export function createHandler(fetchImpl = fetch) {
  return {
    async fetch(request, env) {
      if (!env.DB) {
        return jsonResponse({ error: "DB binding missing" }, 500);
      }

      const url = new URL(request.url);
      const { pathname } = url;
      const method = request.method.toUpperCase();

      if ((method === "GET" || method === "HEAD") && (pathname === "/verify" || pathname === "/verify.html")) {
        return handleVerifyPage(request, env, url);
      }

      if (method === "GET" && pathname === "/api/admin/traces") {
        return handleAdminTraces(request, env, url);
      }

      if (method === "POST" && pathname === "/api/verification/create") {
        return handleCreateVerification(request, env, url);
      }

      const statusMatch = pathname.match(/^\/api\/v1\/verification-status\/([^/]+)$/);
      if ((method === "GET" || method === "POST") && statusMatch) {
        return handleVerificationStatus(
          request,
          env,
          decodeURIComponent(statusMatch[1]),
          method === "POST"
        );
      }

      const capChallengeMatch = pathname.match(/^\/api\/cap\/([^/]+)\/challenge$/);
      if (method === "POST" && capChallengeMatch) {
        return handleCapChallenge(request, env, decodeURIComponent(capChallengeMatch[1]));
      }

      const capRedeemMatch = pathname.match(/^\/api\/cap\/([^/]+)\/redeem$/);
      if (method === "POST" && capRedeemMatch) {
        return handleCapRedeem(request, env, decodeURIComponent(capRedeemMatch[1]));
      }

      const submitMatch = pathname.match(/^\/api\/verify\/([^/]+)$/);
      if (method === "POST" && submitMatch) {
        return handleSubmitVerify(
          request,
          env,
          decodeURIComponent(submitMatch[1]),
          url,
          fetchImpl
        );
      }

      return jsonResponse({ error: "Not Found" }, 404);
    },
  };
}

export default createHandler();
