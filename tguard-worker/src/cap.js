const CAP_TOKEN_HEX_RE = /^[a-f0-9]{16,128}$/i;
const DEFAULT_CHALLENGE_COUNT = 50;
const DEFAULT_CHALLENGE_SIZE = 32;
const DEFAULT_CHALLENGE_DIFFICULTY = 4;

export function randomHex(bytesCount) {
  const bytes = new Uint8Array(bytesCount);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function sha256Hex(str) {
  const data = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest("SHA-256", data);
  const bytes = new Uint8Array(digest);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function capPrng(seed, length) {
  function fnv1a(str) {
    let hash = 2166136261;
    for (let i = 0; i < str.length; i++) {
      hash ^= str.charCodeAt(i);
      hash +=
        (hash << 1) + (hash << 4) + (hash << 7) + (hash << 8) + (hash << 24);
    }
    return hash >>> 0;
  }

  let state = fnv1a(seed);
  let result = "";

  function next() {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  }

  while (result.length < length) {
    const rnd = next();
    result += rnd.toString(16).padStart(8, "0");
  }

  return result.substring(0, length);
}

function parseIntBounded(raw, fallback, min, max) {
  const parsed = Number.parseInt(String(raw ?? fallback), 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(min, Math.min(max, parsed));
}

export async function createCapChallenge(env, verifyToken, verifyExpiresAtMs) {
  const c = parseIntBounded(env.CAP_CHALLENGE_COUNT, DEFAULT_CHALLENGE_COUNT, 1, 100);
  const s = parseIntBounded(env.CAP_CHALLENGE_SIZE, DEFAULT_CHALLENGE_SIZE, 8, 64);
  const d = parseIntBounded(env.CAP_CHALLENGE_DIFFICULTY, DEFAULT_CHALLENGE_DIFFICULTY, 1, 6);

  const now = Date.now();
  const maxLifetimeMs = 10 * 60 * 1000;
  const expires = Math.min(Number(verifyExpiresAtMs || now + maxLifetimeMs), now + maxLifetimeMs);
  const token = randomHex(25);

  await env.DB.prepare(
    "INSERT INTO cap_challenges (challenge_token, verify_token, c, s, d, expires_at) VALUES (?, ?, ?, ?, ?, ?)"
  )
    .bind(token, verifyToken, c, s, d, expires)
    .run();

  return { challenge: { c, s, d }, token, expires };
}

export async function redeemCapChallenge(env, verifyToken, body) {
  const challengeToken = typeof body?.token === "string" ? body.token.trim() : "";
  const solutions = body?.solutions;

  if (
    !CAP_TOKEN_HEX_RE.test(challengeToken) ||
    !Array.isArray(solutions) ||
    solutions.some((n) => typeof n !== "number" || !Number.isFinite(n))
  ) {
    return { success: false, status: 400, message: "Invalid body" };
  }

  const row = await env.DB.prepare(
    "SELECT c, s, d, expires_at FROM cap_challenges WHERE challenge_token = ? AND verify_token = ?"
  )
    .bind(challengeToken, verifyToken)
    .first();

  if (!row) {
    return { success: false, status: 400, message: "Challenge invalid or expired" };
  }

  const del = await env.DB.prepare(
    "DELETE FROM cap_challenges WHERE challenge_token = ? AND verify_token = ?"
  )
    .bind(challengeToken, verifyToken)
    .run();

  if ((del?.meta?.changes ?? 0) === 0 || Number(row.expires_at || 0) < Date.now()) {
    return { success: false, status: 400, message: "Challenge invalid or expired" };
  }

  const c = Number(row.c);
  const s = Number(row.s);
  const d = Number(row.d);

  if (solutions.length !== c) {
    return { success: false, status: 400, message: "Invalid solution" };
  }

  const checks = await Promise.all(
    Array.from({ length: c }, (_, idx) => {
      const i = idx + 1;
      const salt = capPrng(`${challengeToken}${i}`, s);
      const target = capPrng(`${challengeToken}${i}d`, d);
      return sha256Hex(`${salt}${solutions[idx]}`).then((h) => h.startsWith(target));
    })
  );

  if (!checks.every(Boolean)) {
    return { success: false, status: 400, message: "Invalid solution" };
  }

  const vertoken = randomHex(15);
  const id = randomHex(8);
  const hash = await sha256Hex(vertoken);
  const expires = Date.now() + 15 * 60 * 1000;
  const tokenKey = `${id}:${hash}`;

  await env.DB.prepare(
    "INSERT INTO cap_tokens (token_key, verify_token, expires_at) VALUES (?, ?, ?)"
  )
    .bind(tokenKey, verifyToken, expires)
    .run();

  return {
    success: true,
    status: 200,
    token: `${id}:${vertoken}`,
    expires,
  };
}

export async function checkCapToken(env, verifyToken, capToken) {
  if (typeof capToken !== "string") return { valid: false, key: null };
  const parts = capToken.trim().split(":");
  if (parts.length !== 2) return { valid: false, key: null };
  const [id, vertoken] = parts;
  if (!CAP_TOKEN_HEX_RE.test(id) || !CAP_TOKEN_HEX_RE.test(vertoken)) {
    return { valid: false, key: null };
  }

  const hash = await sha256Hex(vertoken);
  const tokenKey = `${id}:${hash}`;

  const row = await env.DB.prepare(
    "SELECT expires_at FROM cap_tokens WHERE token_key = ? AND verify_token = ?"
  )
    .bind(tokenKey, verifyToken)
    .first();

  if (!row) return { valid: false, key: null };

  const expires = Number(row.expires_at);
  if (!Number.isFinite(expires) || expires <= Date.now()) {
    await env.DB.prepare("DELETE FROM cap_tokens WHERE token_key = ?").bind(tokenKey).run();
    return { valid: false, key: null };
  }

  return { valid: true, key: tokenKey };
}

export async function consumeCapToken(env, tokenKey) {
  if (tokenKey) {
    await env.DB.prepare("DELETE FROM cap_tokens WHERE token_key = ?").bind(tokenKey).run();
  }
}
