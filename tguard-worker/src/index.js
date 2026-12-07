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
const DEFAULT_INIT_DATA_MAX_AGE_SECONDS = 180;
const INIT_DATA_FUTURE_SKEW_SECONDS = 30;
const DEFAULT_IP_RATE_WINDOW_SECONDS = 600;
const DEFAULT_IP_MAX_COMPLETIONS = 2;
const DEFAULT_IP_MAX_ATTEMPTS = 10;
const COMPLETED_RETENTION_MS = 24 * 60 * 60 * 1000;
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

async function pruneExpired(env, now) {
  const completedCutoff = now - COMPLETED_RETENTION_MS;
  const ipWindowSec = parsePositiveInt(
    env.IP_RATE_WINDOW_SECONDS,
    DEFAULT_IP_RATE_WINDOW_SECONDS,
    30,
    86400
  );
  const ipCutoff = now - ipWindowSec * 1000;
  await env.DB.batch([
    env.DB.prepare(
      "DELETE FROM verifications WHERE (completed = 0 AND expires_at < ?) OR (completed = 1 AND completed_at < ?)"
    ).bind(now - 60000, completedCutoff),
    env.DB.prepare("DELETE FROM cap_challenges WHERE expires_at < ?").bind(now),
    env.DB.prepare("DELETE FROM cap_tokens WHERE expires_at < ?").bind(now),
    env.DB.prepare("DELETE FROM ip_rate_events WHERE created_at < ?").bind(ipCutoff),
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

async function handleVerificationStatus(env, token) {
  if (!TOKEN_RE.test(token)) {
    return jsonResponse({ expired: true, completed: false }, 404);
  }

  const record = await readRecord(env, token);
  if (!record) {
    return jsonResponse({ expired: true, completed: false }, 404);
  }

  if (record.completed === true) {
    return jsonResponse({ completed: true, expired: false }, 200);
  }

  if (Date.now() >= record.expires_at) {
    return jsonResponse({ completed: false, expired: true }, 200);
  }

  return jsonResponse({ completed: false, expired: false }, 200);
}

async function handleCapChallenge(request, env, verifyToken) {
  if (!TOKEN_RE.test(verifyToken)) {
    return jsonResponse({ error: "expired" }, 404);
  }

  const now = Date.now();
  const rateCheck = await checkIpRateLimit(request, env, now);
  if (!rateCheck.allowed) {
    return jsonResponse({ error: "rate_limited" }, 429);
  }

  const record = await readRecord(env, verifyToken);
  if (!record) {
    return jsonResponse({ error: "expired" }, 404);
  }
  if (record.completed === true) {
    return jsonResponse({ error: "already_completed" }, 409);
  }
  if (now >= record.expires_at) {
    return jsonResponse({ error: "expired" }, 410);
  }

  const challenge = await createCapChallenge(env, verifyToken, record.expires_at);
  return jsonResponse(challenge, 200);
}

async function handleCapRedeem(request, env, verifyToken) {
  if (!TOKEN_RE.test(verifyToken)) {
    return jsonResponse({ success: false, error: "expired" }, 404);
  }

  const record = await readRecord(env, verifyToken);
  if (!record) {
    return jsonResponse({ success: false, error: "expired" }, 404);
  }
  if (Date.now() >= record.expires_at) {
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
    return jsonResponse({ success: false, error: result.message }, result.status || 400);
  }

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
    return jsonResponse({ ok: true, completed: true, return_url: returnUrl || null }, 200);
  }

  if (Date.now() >= record.expires_at) {
    return jsonResponse({ ok: false, error: "expired" }, 410);
  }

  const now = Date.now();
  const rateCheck = await checkIpRateLimit(request, env, now, { checkAttempts: true });
  if (!rateCheck.allowed) {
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
      const status = initCheck.error === "misconfigured" ? 503 : 403;
      return jsonResponse({ ok: false, error: initCheck.error }, status);
    }
  }

  const turnstileToken = typeof body?.turnstile_token === "string" ? body.turnstile_token.trim() : "";
  if (!turnstileToken) {
    return jsonResponse({ ok: false, error: "missing_turnstile_token" }, 400);
  }

  const capToken = typeof body?.cap_token === "string" ? body.cap_token.trim() : "";
  if (!capToken) {
    return jsonResponse({ ok: false, error: "missing_cap_token" }, 400);
  }

  // 1. Validate Cap.js PoW token first (bound to this verifyToken) before consuming Turnstile.
  const capCheck = await checkCapToken(env, token, capToken);
  if (!capCheck.valid) {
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
    return jsonResponse({ ok: false, error: "turnstile_unreachable" }, 502);
  }

  if (!verifyResult || verifyResult.success !== true) {
    return jsonResponse(
      {
        ok: false,
        error: "turnstile_failed",
        codes: Array.isArray(verifyResult?.["error-codes"]) ? verifyResult["error-codes"] : [],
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

      if (method === "POST" && pathname === "/api/verification/create") {
        return handleCreateVerification(request, env, url);
      }

      const statusMatch = pathname.match(/^\/api\/v1\/verification-status\/([^/]+)$/);
      if (method === "GET" && statusMatch) {
        return handleVerificationStatus(env, decodeURIComponent(statusMatch[1]));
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
