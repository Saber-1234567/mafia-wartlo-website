import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import { handleVerifyMyketPurchase } from "./verify_myket_purchase.ts";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, content-type, x-wartlo-ice-timeout-ms",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};

const reply = (data: unknown, status = 200, extraHeaders: Record<string, string> = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { ...cors, "Content-Type": "application/json", ...extraHeaders },
  });

// ============================================================================
// Server-authoritative economy, ownership and security layer.
// Clients NEVER choose prices, balances, target userIds or ownership lists.
// ============================================================================

type RateBucket = { count: number; resetAt: number };
type JsonRecord = Record<string, unknown>;

const MAX_BODY_BYTES = 16 * 1024; // 16 KiB hard cap on request bodies
const NAME_CHANGE_COST = 300; // coins (matches Profile UI "۳۰۰ سکه")
const STARTER_COINS = 1000;
const DEFAULT_FREE_AVATARS = ["avatar_01", "avatar_02"];

const AVATAR_PRICES: Record<string, number> = {
  avatar_01: 0,
  avatar_02: 0,
  avatar_03: 50,
  avatar_04: 100,
  avatar_05: 150,
  avatar_06: 300,
  avatar_07: 180,
  avatar_08: 120,
  avatar_09: 140,
  avatar_10: 150,
  avatar_11: 180,
  avatar_12: 200,
  avatar_13: 220,
  avatar_14: 250,
  avatar_15: 270,
  avatar_16: 280,
  avatar_17: 500,
  avatar_18: 500,
  avatar_19: 500,
  avatar_20: 500,
};
const FRAME_PRICES: Record<string, number> = {};
for (let i = 1; i <= 8; i++) {
  FRAME_PRICES[`frame_${String(i).padStart(2, "0")}`] = 800;
}
const CROWN_PRICES: Record<string, number> = {};
for (let i = 1; i <= 6; i++) {
  CROWN_PRICES[`crown_${String(i).padStart(2, "0")}`] = 1200;
}
const SHOP_CATALOG: Record<string, Record<string, number>> = {
  avatar: AVATAR_PRICES,
  frame: FRAME_PRICES,
  crown: CROWN_PRICES,
};
const PURCHASED_FIELD_MAP: Record<string, string> = {
  avatar: "purchasedAvatars",
  frame: "purchasedFrames",
  crown: "purchasedCrowns",
};

const SECURITY_KEY_NAMES = [
  "price", "gemPrice", "gems", "coins", "xp", "level", "cups",
  "purchasedAvatars", "purchasedFrames", "purchasedCrowns",
  "isAdmin", "isOwner", "accessLevel", "role",
];

function findPrivilegedBodyKeys(body: JsonRecord): string[] {
  return SECURITY_KEY_NAMES.filter((k) => Object.prototype.hasOwnProperty.call(body, k));
}

// --- Rate limiting (per-isolate sliding/fixed windows with stale cleanup) ----
const rateBuckets = new Map<string, RateBucket>();
function checkRateLimit(
  key: string,
  limit: number,
  windowMs = 60_000
): { allowed: boolean; retryAfterSec: number } {
  const now = Date.now();
  if (rateBuckets.size > 10_000) {
    for (const [k, bucket] of rateBuckets) {
      if (bucket.resetAt <= now) rateBuckets.delete(k);
    }
    if (rateBuckets.size > 20_000) rateBuckets.clear();
  }
  const existing = rateBuckets.get(key);
  if (!existing || existing.resetAt <= now) {
    rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return { allowed: true, retryAfterSec: 0 };
  }
  existing.count += 1;
  const retryAfterSec = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
  if (existing.count > limit) {
    return { allowed: false, retryAfterSec };
  }
  return { allowed: true, retryAfterSec: 0 };
}

// Per-user promise-chain mutex serializes economy check-and-write in isolate.
const userLocks = new Map<string, Promise<void>>();
function withUserLock<T>(userId: string, fn: () => Promise<T>): Promise<T> {
  const prev = userLocks.get(userId) ?? Promise.resolve();
  const run = prev.then(fn, fn);
  const settled = run.then(() => undefined, () => undefined);
  userLocks.set(userId, settled);
  settled.then(() => {
    if (userLocks.get(userId) === settled) userLocks.delete(userId);
  });
  return run;
}

// Explicit client requestId idempotency cache (TTL 2 minutes).
const idempotencyCache = new Map<string, { at: number; result: unknown }>();
function getIdempotent(key: string): unknown | undefined {
  if (!key) return undefined;
  const entry = idempotencyCache.get(key);
  if (!entry) return undefined;
  if (Date.now() - entry.at > 120_000) {
    idempotencyCache.delete(key);
    return undefined;
  }
  return entry.result;
}
function putIdempotent(key: string, result: unknown): void {
  if (!key) return;
  if (idempotencyCache.size > 5_000) {
    const now = Date.now();
    for (const [k, entry] of idempotencyCache) {
      if (now - entry.at > 120_000) idempotencyCache.delete(k);
    }
  }
  idempotencyCache.set(key, { at: Date.now(), result });
}

function getClientIp(req: Request): string {
  const raw = req.headers.get("cf-connecting-ip")
    || (req.headers.get("x-forwarded-for") || "").split(",")[0]
    || req.headers.get("x-real-ip")
    || "unknown";
  return String(raw).trim().slice(0, 64) || "unknown";
}

function escapePbFilter(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function isPlainObject(v: unknown): v is JsonRecord {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function toSafeInt(v: unknown, fallback = 0): number {
  const n = typeof v === "number" ? v : Number(v);
  if (!Number.isFinite(n)) return fallback;
  const i = Math.floor(n);
  return Number.isSafeInteger(i) ? i : fallback;
}

function normalizeIdList(raw: unknown): string[] {
  const out: string[] = [];
  const push = (v: unknown) => {
    if (typeof v !== "string") return;
    const s = v.trim();
    if (!s || s.length > 64) return;
    if (!/^[A-Za-z0-9_\-]+$/.test(s)) return;
    if (!out.includes(s)) out.push(s);
  };
  const visit = (val: unknown, depth: number) => {
    if (depth > 4) return;
    if (Array.isArray(val)) {
      for (const item of val.slice(0, 500)) {
        if (typeof item === "string") push(item);
      }
      return;
    }
    if (typeof val === "string") {
      const trimmed = val.trim();
      if (!trimmed) return;
      if (trimmed.startsWith("[")) {
        try {
          visit(JSON.parse(trimmed), depth + 1);
          return;
        } catch {
          return;
        }
      }
      if (trimmed.startsWith('"')) {
        try {
          visit(JSON.parse(trimmed), depth + 1);
          return;
        } catch { /* fall through to single id */ }
      }
      push(trimmed);
    }
  };
  visit(raw, 0);
  return out;
}

function avatarsWithDefaults(raw: unknown): string[] {
  const list = normalizeIdList(raw);
  for (const freeId of DEFAULT_FREE_AVATARS) {
    if (!list.includes(freeId)) list.push(freeId);
  }
  return list;
}

function sanitizeLogDetail(input: unknown): JsonRecord {
  const SENSITIVE = /pass|token|secret|authorization|cookie|password/i;
  const clean = (v: unknown, depth: number): unknown => {
    if (depth > 5) return "[max-depth]";
    if (v === null || typeof v === "boolean" || typeof v === "number") return v;
    if (typeof v === "string") return v.slice(0, 500);
    if (Array.isArray(v)) return v.slice(0, 30).map((x) => clean(x, depth + 1));
    if (isPlainObject(v)) {
      const o: JsonRecord = {};
      for (const [k, val] of Object.entries(v).slice(0, 40)) {
        o[k.slice(0, 64)] = SENSITIVE.test(k) ? "[REDACTED]" : clean(val, depth + 1);
      }
      return o;
    }
    return String(v).slice(0, 200);
  };
  const result = clean(input ?? {}, 0);
  const obj = isPlainObject(result) ? result : { value: result };
  try {
    const s = JSON.stringify(obj);
    if (s.length > 16_000) {
      return { truncated: true, preview: s.slice(0, 15_000) };
    }
  } catch {
    return { unserializable: true };
  }
  return obj;
}

// --- PocketBase superuser token management (cached, single-flight, retry) ----
let cachedAdminToken = "";
let adminTokenExpiresAt = 0;
let adminTokenInFlight: Promise<string> | null = null;

async function getPbAdminToken(pbUrl: string, forceRefresh = false): Promise<string> {
  const now = Date.now();
  if (!forceRefresh && cachedAdminToken && adminTokenExpiresAt > now + 30_000) {
    return cachedAdminToken;
  }
  if (adminTokenInFlight) return adminTokenInFlight;

  adminTokenInFlight = (async () => {
    const email = Deno.env.get("PB_SUPERUSER_EMAIL");
    const password = Deno.env.get("PB_SUPERUSER_PASSWORD");
    if (!email || !password) {
      throw new Error("PocketBase superuser credentials are not configured");
    }
    const res = await fetch(`${pbUrl}/api/collections/_superusers/auth-with-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identity: email, password }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) {
      await res.text().catch(() => "");
      throw new Error(`PocketBase superuser auth failed (${res.status})`);
    }
    const data = await res.json();
    if (!data || typeof data.token !== "string" || !data.token) {
      throw new Error("PocketBase superuser token missing");
    }
    cachedAdminToken = data.token;
    let expMs = Date.now() + 10 * 60_000;
    try {
      const part = data.token.split(".")[1];
      const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
      const payload = JSON.parse(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)));
      if (typeof payload.exp === "number") expMs = payload.exp * 1000;
    } catch { /* keep default 10m */ }
    adminTokenExpiresAt = expMs;
    return cachedAdminToken;
  })().finally(() => {
    adminTokenInFlight = null;
  });

  return adminTokenInFlight;
}

async function pbAdminRequest(
  pbUrl: string,
  path: string,
  init: { method?: string; body?: string } = {},
  allowRetry = true
): Promise<Response> {
  const adminToken = await getPbAdminToken(pbUrl);
  const res = await fetch(`${pbUrl}${path}`, {
    method: init.method || "GET",
    headers: {
      Authorization: adminToken,
      ...(init.body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    body: init.body,
    signal: AbortSignal.timeout(10_000),
  });
  if (res.status === 401 && allowRetry) {
    await res.text().catch(() => "");
    cachedAdminToken = "";
    adminTokenExpiresAt = 0;
    return pbAdminRequest(pbUrl, path, init, false);
  }
  return res;
}

// --- securityLogs collection (all API rules null = superuser-only) ----------
let securityLogsReadyUntil = 0;
let securityLogsNextAttemptAt = 0;

function securityLogsCollectionDefinition() {
  return {
    name: "securityLogs",
    type: "base",
    listRule: null,
    viewRule: null,
    createRule: null,
    updateRule: null,
    deleteRule: null,
    fields: [
      { id: "custom_eventType", name: "eventType", type: "text", required: true, max: 64, min: 0, pattern: "", help: "", hidden: false, presentable: false, system: false },
      { id: "custom_severity", name: "severity", type: "text", required: false, max: 20, min: 0, pattern: "", help: "", hidden: false, presentable: false, system: false },
      { id: "custom_userId", name: "userId", type: "text", required: false, max: 64, min: 0, pattern: "", help: "", hidden: false, presentable: false, system: false },
      { id: "custom_ip", name: "ip", type: "text", required: false, max: 64, min: 0, pattern: "", help: "", hidden: false, presentable: false, system: false },
      { id: "custom_action", name: "action", type: "text", required: false, max: 64, min: 0, pattern: "", help: "", hidden: false, presentable: false, system: false },
      { id: "custom_detail", name: "detail", type: "json", required: false, maxSize: 200_000, help: "", hidden: false, presentable: false, system: false },
      { id: "custom_created", name: "created", type: "autodate", required: false, onCreate: true, onUpdate: false, help: "", hidden: false, presentable: false, system: false },
      { id: "custom_updated", name: "updated", type: "autodate", required: false, onCreate: true, onUpdate: true, help: "", hidden: false, presentable: false, system: false },
    ],
  };
}

async function ensureSecurityLogsCollection(pbUrl: string, force = false): Promise<void> {
  const now = Date.now();
  if (!force && (now < securityLogsReadyUntil || now < securityLogsNextAttemptAt)) return;
  try {
    const existing = await pbAdminRequest(pbUrl, "/api/collections/securityLogs");
    if (existing.ok) {
      await existing.text().catch(() => "");
      securityLogsReadyUntil = Date.now() + 30 * 60_000;
      securityLogsNextAttemptAt = 0;
      return;
    }
    await existing.text().catch(() => "");
    const createRes = await pbAdminRequest(pbUrl, "/api/collections", {
      method: "POST",
      body: JSON.stringify(securityLogsCollectionDefinition()),
    });
    if (createRes.ok || createRes.status === 400) {
      await createRes.text().catch(() => "");
      securityLogsReadyUntil = Date.now() + 30 * 60_000;
      securityLogsNextAttemptAt = 0;
      return;
    }
    await createRes.text().catch(() => "");
    securityLogsNextAttemptAt = Date.now() + 60_000;
  } catch (err) {
    securityLogsNextAttemptAt = Date.now() + 60_000;
    console.error("ensureSecurityLogsCollection failed:", (err as Error)?.message);
  }
}

async function logSecurityEvent(
  pbUrl: string,
  evt: {
    eventType: string;
    severity: "info" | "low" | "medium" | "high" | "critical";
    userId?: string;
    action?: string;
    ip?: string;
    detail?: unknown;
  }
): Promise<void> {
  try {
    await ensureSecurityLogsCollection(pbUrl);
    const res = await pbAdminRequest(pbUrl, "/api/collections/securityLogs/records", {
      method: "POST",
      body: JSON.stringify({
        eventType: String(evt.eventType || "unknown").slice(0, 64),
        severity: String(evt.severity || "info").slice(0, 20),
        userId: String(evt.userId || "").slice(0, 64),
        action: String(evt.action || "").slice(0, 64),
        ip: String(evt.ip || "").slice(0, 64),
        detail: sanitizeLogDetail(evt.detail),
      }),
    });
    await res.text().catch(() => "");
  } catch (err) {
    // Logging must never break or leak into the caller response.
    console.error("logSecurityEvent failed:", (err as Error)?.message);
  }
}

// --- Staff lookup (server-side via superuser; never trust client roles) -----
type StaffAccess = { isStaff: boolean; isOwner: boolean; accessLevel: string };

async function getStaffAccess(pbUrl: string, userId: string): Promise<StaffAccess> {
  try {
    const filter = `userId="${escapePbFilter(userId)}" && active=true`;
    const res = await pbAdminRequest(
      pbUrl,
      `/api/collections/adminAccess/records?filter=${encodeURIComponent(filter)}&perPage=1`
    );
    if (!res.ok) {
      await res.text().catch(() => "");
      return { isStaff: false, isOwner: false, accessLevel: "" };
    }
    const data = await res.json().catch(() => ({}));
    const row = Array.isArray(data?.items) ? data.items[0] : null;
    const level = row && typeof row.accessLevel === "string" ? row.accessLevel : "";
    const isStaff = level === "owner" || level === "admin";
    return { isStaff, isOwner: level === "owner", accessLevel: level };
  } catch {
    return { isStaff: false, isOwner: false, accessLevel: "" };
  }
}

// --- Players shop schema awareness (json vs legacy text fields) -------------
let playersSchemaCheckedAt = 0;
let playersFieldTypes: Record<string, string> = {};
let playersUsesLegacySchemaKey = false;

function indexCollectionFields(col: JsonRecord): { types: Record<string, string>; fields: JsonRecord[] } {
  const fields: JsonRecord[] = Array.isArray(col?.fields)
    ? (col.fields as JsonRecord[])
    : (Array.isArray(col?.schema) ? (col.schema as JsonRecord[]) : []);
  playersUsesLegacySchemaKey = !Array.isArray(col?.fields) && Array.isArray(col?.schema);
  const types: Record<string, string> = {};
  for (const f of fields) {
    if (f && typeof f.name === "string") types[f.name] = String(f.type || "");
  }
  return { types, fields };
}

async function ensurePlayersShopFields(
  pbUrl: string,
  force = false
): Promise<Record<string, string>> {
  if (!force && Date.now() - playersSchemaCheckedAt < 10 * 60_000) {
    return playersFieldTypes;
  }
  try {
    const res = await pbAdminRequest(pbUrl, "/api/collections/players");
    if (!res.ok) {
      await res.text().catch(() => "");
      return playersFieldTypes;
    }
    const col = await res.json();
    if (!isPlainObject(col)) return playersFieldTypes;
    const { types, fields } = indexCollectionFields(col);
    playersFieldTypes = types;

    const wanted: JsonRecord[] = [];
    for (const name of ["purchasedAvatars", "purchasedFrames", "purchasedCrowns"]) {
      if (!(name in types)) {
        wanted.push({
          id: `custom_${name}`, name, type: "json", required: false,
          maxSize: 2_000_000, help: "", hidden: false, presentable: false, system: false,
        });
      }
    }
    for (const name of ["avatarId", "frameId", "crownId"]) {
      if (!(name in types)) {
        wanted.push({
          id: `custom_${name}`, name, type: "text", required: false,
          max: 100, min: 0, pattern: "", help: "", hidden: false,
          presentable: false, system: false,
        });
      }
    }
    if (wanted.length > 0 && typeof col.id === "string" && col.id) {
      // Always append to the FULL existing field list (never drop fields).
      const fullFields = [...fields, ...wanted];
      const bodyKey = playersUsesLegacySchemaKey ? "schema" : "fields";
      const patchRes = await pbAdminRequest(pbUrl, `/api/collections/${col.id}`, {
        method: "PATCH",
        body: JSON.stringify({ [bodyKey]: fullFields }),
      });
      const patchText = await patchRes.text().catch(() => "");
      if (patchRes.ok) {
        try {
          const updatedCol = JSON.parse(patchText);
          playersFieldTypes = indexCollectionFields(updatedCol).types;
        } catch {
          for (const w of wanted) playersFieldTypes[String(w.name)] = String(w.type);
        }
      }
    }
    playersSchemaCheckedAt = Date.now();
  } catch (err) {
    console.error("ensurePlayersShopFields failed:", (err as Error)?.message);
  }
  return playersFieldTypes;
}

/**
 * PocketBase silently coerces a raw array into "" (HTTP 200!) when a field is
 * text-typed. So for legacy text columns we stringify upfront, and for every
 * write we verify the returned record actually contains what we wrote before
 * reporting success to the client.
 */
function writeStateConsistent(sent: JsonRecord, data: JsonRecord): boolean {
  for (const [k, v] of Object.entries(sent)) {
    if (k.startsWith("purchased")) {
      const expected = normalizeIdList(v);
      const actual = normalizeIdList(data[k]);
      for (const id of expected) {
        if (!actual.includes(id)) return false;
      }
    } else if (k === "gems" || k === "coins" || k === "level" || k === "xp") {
      if (data[k] === undefined || Number(data[k]) !== Number(v)) return false;
    } else if (data[k] !== undefined && data[k] !== null) {
      if (String(data[k]) !== String(v)) return false;
    } else if (typeof v === "string" && v !== "" && data[k] === "") {
      return false;
    }
  }
  return true;
}

function buildWriteCandidates(
  bodyObj: JsonRecord,
  types: Record<string, string>,
  hasAvatarLegacyField: boolean
): JsonRecord[] {
  const prepared: JsonRecord = { ...bodyObj };
  for (const k of Object.keys(prepared)) {
    if (k.startsWith("purchased") && Array.isArray(prepared[k])) {
      if (types[k] === "text") prepared[k] = JSON.stringify(prepared[k]);
    }
  }

  const candidates: JsonRecord[] = [];
  const pushUnique = (obj: JsonRecord) => {
    const sig = JSON.stringify(obj);
    if (!candidates.some((c) => JSON.stringify(c) === sig)) candidates.push(obj);
  };

  const withLegacyAvatar = hasAvatarLegacyField && types.avatar !== "file";
  const basePrepared: JsonRecord = { ...prepared };
  if (!withLegacyAvatar) delete basePrepared.avatar;

  pushUnique(basePrepared);

  // Fallback for unknown field types where PB coerced arrays to "".
  const stringified: JsonRecord = { ...basePrepared };
  let hasRawArrayLeft = false;
  for (const k of Object.keys(stringified)) {
    if (k.startsWith("purchased") && Array.isArray(stringified[k]) && types[k] !== "json") {
      stringified[k] = JSON.stringify(stringified[k]);
      hasRawArrayLeft = true;
    }
  }
  if (hasRawArrayLeft) pushUnique(stringified);

  if ("avatar" in basePrepared) {
    const noAvatar: JsonRecord = { ...basePrepared };
    delete noAvatar.avatar;
    pushUnique(noAvatar);
  }
  return candidates;
}

async function writePlayerRecordWithFallback(
  pbUrl: string,
  recordId: string | null,
  bodyObj: JsonRecord,
  verifyFields: boolean
): Promise<{ ok: boolean; status: number; data: JsonRecord }> {
  const types = await ensurePlayersShopFields(pbUrl);
  const candidates = buildWriteCandidates(bodyObj, types, "avatar" in bodyObj);
  const path = recordId
    ? `/api/collections/players/records/${encodeURIComponent(recordId)}`
    : "/api/collections/players/records";
  const method = recordId ? "PATCH" : "POST";

  let lastStatus = 502;
  let lastData: JsonRecord = {};
  for (const candidate of candidates) {
    try {
      const res = await pbAdminRequest(pbUrl, path, {
        method,
        body: JSON.stringify(candidate),
      });
      const text = await res.text().catch(() => "");
      let parsed: JsonRecord = {};
      try {
        const j = JSON.parse(text);
        if (isPlainObject(j)) parsed = j;
      } catch { /* keep {} */ }
      lastStatus = res.status;
      lastData = parsed;
      if (res.ok) {
        if (!verifyFields || writeStateConsistent(candidate, parsed)) {
          return { ok: true, status: res.status, data: parsed };
        }
        // 200 but field didn't persist (e.g. text field coerced array to "") -> try next candidate.
      }
    } catch (err) {
      lastStatus = 502;
      console.error("writePlayerRecordWithFallback error:", (err as Error)?.message);
    }
  }
  return { ok: false, status: lastStatus || 502, data: lastData };
}

function findMyPlayerInItems(items: unknown[], authUserId: string): JsonRecord | null {
  for (const raw of items) {
    if (!isPlainObject(raw)) continue;
    const recUserId = typeof raw.userId === "string" ? raw.userId : "";
    const recGoogleUid = typeof raw.googleUid === "string" ? raw.googleUid : "";
    if (recUserId && recUserId !== authUserId) continue;
    if (recUserId === authUserId || recGoogleUid === authUserId) return raw;
  }
  return null;
}

async function findCallerPlayerRecord(
  pbUrl: string,
  authUserId: string
): Promise<JsonRecord | null> {
  const u = escapePbFilter(authUserId);
  const queries = [
    `(userId="${u}" || googleUid="${u}")`,
    `userId="${u}"`,
    `googleUid="${u}"`,
  ];
  for (let i = 0; i < queries.length; i++) {
    const res = await pbAdminRequest(
      pbUrl,
      `/api/collections/players/records?filter=${encodeURIComponent(queries[i])}&perPage=5`
    );
    if (res.ok) {
      const d = await res.json().catch(() => ({}));
      const items: unknown[] = Array.isArray(d?.items) ? d.items : [];
      const found = findMyPlayerInItems(items, authUserId);
      if (found) return found;
      if (i === 0) {
        // OR query succeeded and found nothing -> user genuinely has no row.
        return null;
      }
    } else {
      await res.text().catch(() => "");
    }
  }
  return null;
}

function playerPublicView(record: JsonRecord): JsonRecord {
  const out: JsonRecord = { ...record };
  out.purchasedAvatars = avatarsWithDefaults(record.purchasedAvatars);
  out.purchasedFrames = normalizeIdList(record.purchasedFrames);
  out.purchasedCrowns = normalizeIdList(record.purchasedCrowns);
  return out;
}

function formatPlayerOwnershipResult(
  record: JsonRecord,
  extra: JsonRecord
): JsonRecord {
  return {
    ok: true,
    gems: toSafeInt(record.gems, 0),
    coins: toSafeInt(record.coins, 0),
    level: toSafeInt(record.level, 1),
    xp: toSafeInt(record.xp, 0),
    name: typeof record.name === "string" ? record.name : "",
    avatarId: typeof record.avatarId === "string" && record.avatarId ? record.avatarId : "avatar_01",
    frameId: typeof record.frameId === "string" && record.frameId ? record.frameId : "frame_none",
    crownId: typeof record.crownId === "string" && record.crownId ? record.crownId : "crown_none",
    purchasedAvatars: avatarsWithDefaults(record.purchasedAvatars),
    purchasedFrames: normalizeIdList(record.purchasedFrames),
    purchasedCrowns: normalizeIdList(record.purchasedCrowns),
    ...extra,
  };
}

// --- friendlyLobbyBlocks collection (superuser-only; never client-editable) ---
let friendlyBlocksReadyUntil = 0;
let friendlyBlocksNextAttemptAt = 0;

function friendlyBlocksCollectionDefinition() {
  return {
    name: "friendlyLobbyBlocks",
    type: "base",
    listRule: null,
    viewRule: null,
    createRule: null,
    updateRule: null,
    deleteRule: null,
    fields: [
      { id: "custom_lobbyId", name: "lobbyId", type: "text", required: true, max: 128 },
      { id: "custom_userId", name: "userId", type: "text", required: true, max: 128 },
      { id: "custom_created", name: "created", type: "autodate", required: false, onCreate: true, onUpdate: false },
    ],
    indexes: ["CREATE UNIQUE INDEX idx_friendly_block ON friendlyLobbyBlocks (lobbyId, userId)"],
  };
}

async function ensureFriendlyBlocksCollection(pbUrl: string): Promise<boolean> {
  const now = Date.now();
  if (now < friendlyBlocksReadyUntil) return true;
  if (now < friendlyBlocksNextAttemptAt) return false;
  try {
    const existing = await pbAdminRequest(pbUrl, "/api/collections/friendlyLobbyBlocks");
    await existing.text().catch(() => "");
    if (existing.ok) {
      friendlyBlocksReadyUntil = now + 30 * 60_000;
      friendlyBlocksNextAttemptAt = 0;
      return true;
    }
    const createRes = await pbAdminRequest(pbUrl, "/api/collections", {
      method: "POST",
      body: JSON.stringify(friendlyBlocksCollectionDefinition()),
    });
    await createRes.text().catch(() => "");
    if (createRes.ok || createRes.status === 400) {
      friendlyBlocksReadyUntil = now + 30 * 60_000;
      friendlyBlocksNextAttemptAt = 0;
      return true;
    }
    friendlyBlocksNextAttemptAt = now + 60_000;
    return false;
  } catch (err) {
    friendlyBlocksNextAttemptAt = now + 60_000;
    console.error("ensureFriendlyBlocksCollection failed:", (err as Error)?.message);
    return false;
  }
}

async function isLobbyBlocked(pbUrl: string, lobbyId: string, userId: string): Promise<boolean> {
  if (!lobbyId || !userId) return false;
  const url = new URL(`${pbUrl}/api/collections/friendlyLobbyBlocks/records`);
  url.searchParams.set("filter", `lobbyId="${escapePbFilter(lobbyId)}" && userId="${escapePbFilter(userId)}"`);
  url.searchParams.set("perPage", "1");
  try {
    const r = await pbAdminRequest(pbUrl, url.pathname + url.search);
    if (!r.ok) return false;
    const data = await r.json();
    return Array.isArray(data.items) && data.items.length > 0;
  } catch {
    return false;
  }
}

// ============================================================================
// Friendly lobby text chat & strict 1-hour server-side lobby expiry
// - Chat messages live in ONE collection: friendlyChatMessages, keyed by lobbyId.
// - Only lobby members (friendlyLobbyMembers row matching lobbyId + auth user id)
//   can list/view/send. Sender userId is always @request.auth.id; username is
//   pinned to the sender's own membership username when non-empty.
// - Lobby lifetime is 1 hour measured on the SERVER clock against PocketBase's
//   server-written `created` autodate (never a device clock).
// ============================================================================
const FRIENDLY_LOBBY_TTL_MS = 60 * 60 * 1000; // 3,600,000 ms = 1 hour, fixed in production
const FRIENDLY_CHAT_COLLECTION = "friendlyChatMessages";
const FRIENDLY_CHAT_MAX_TEXT = 500;
// Same `mem` alias on both join conditions => ONE membership row of this exact
// lobby must belong to the authenticated sender. Never trusts client-supplied
// username/avatarId: those body fields are forbidden on create, and clients
// resolve the real display name/avatar from friendlyLobbyMembers by userId.
const FRIENDLY_CHAT_MEMBER_RULE =
  '@request.auth.id != "" && @collection.friendlyLobbyMembers:mem.lobbyId ?= lobbyId && @collection.friendlyLobbyMembers:mem.userId ?= @request.auth.id';
const FRIENDLY_CHAT_CREATE_RULE =
  `@request.auth.id != "" && userId = @request.auth.id && @request.body.username:isset = false && @request.body.avatarId:isset = false && (${FRIENDLY_CHAT_MEMBER_RULE})`;

function friendlyChatCollectionDefinition() {
  return {
    name: FRIENDLY_CHAT_COLLECTION,
    type: "base",
    listRule: FRIENDLY_CHAT_MEMBER_RULE,
    viewRule: FRIENDLY_CHAT_MEMBER_RULE,
    createRule: FRIENDLY_CHAT_CREATE_RULE,
    updateRule: null,
    deleteRule: null,
    fields: [
      { name: "lobbyId", type: "text", required: true, max: 64 },
      { name: "userId", type: "text", required: true, max: 64 },
      { name: "username", type: "text", required: false, max: 80 },
      { name: "avatarId", type: "text", required: false, max: 40 },
      { name: "text", type: "text", required: true, max: 500, pattern: ".*\\S.*" },
      { name: "clientMessageId", type: "text", required: false, max: 64 },
      { name: "created", type: "autodate", required: false, onCreate: true, onUpdate: false },
      { name: "updated", type: "autodate", required: false, onCreate: true, onUpdate: true },
    ],
    indexes: [
      "CREATE UNIQUE INDEX idx_friendly_chat_dedupe ON friendlyChatMessages (lobbyId, userId, clientMessageId) WHERE clientMessageId != ''",
      "CREATE INDEX idx_friendly_chat_lobby_created ON friendlyChatMessages (lobbyId, created)",
    ],
  };
}

let friendlyChatReadyUntil = 0;
let friendlyChatNextAttemptAt = 0;

async function ensureFriendlyChatCollection(pbUrl: string, force = false): Promise<boolean> {
  const now = Date.now();
  if (!force) {
    if (now < friendlyChatReadyUntil) return true;
    if (now < friendlyChatNextAttemptAt) return false;
  }
  try {
    // The chat @collection join requires friendlyLobbyMembers.listRule != null.
    // Never loosen an existing non-null rule; only replace null if needed.
    const membersColRes = await pbAdminRequest(pbUrl, "/api/collections/friendlyLobbyMembers");
    if (membersColRes.ok) {
      const membersCol = await membersColRes.json();
      if (isPlainObject(membersCol) && membersCol.listRule === null && typeof membersCol.id === "string") {
        const fixRes = await pbAdminRequest(pbUrl, `/api/collections/${encodeURIComponent(String(membersCol.id))}`, {
          method: "PATCH",
          body: JSON.stringify({ listRule: '@request.auth.id != ""' }),
        });
        await fixRes.text().catch(() => "");
      }
    } else {
      await membersColRes.text().catch(() => "");
    }

    const def = friendlyChatCollectionDefinition();
    const existingRes = await pbAdminRequest(pbUrl, `/api/collections/${FRIENDLY_CHAT_COLLECTION}`);
    if (existingRes.status === 404) {
      await existingRes.text().catch(() => "");
      const createRes = await pbAdminRequest(pbUrl, "/api/collections", {
        method: "POST",
        body: JSON.stringify(def),
      });
      await createRes.text().catch(() => "");
      if (!createRes.ok && createRes.status !== 400) {
        friendlyChatNextAttemptAt = now + 60_000;
        return false;
      }
    } else if (existingRes.ok) {
      const col = await existingRes.json();
      if (isPlainObject(col) && typeof col.id === "string") {
        const rulePatch: JsonRecord = {};
        for (const rk of ["listRule", "viewRule", "createRule", "updateRule", "deleteRule"]) {
          const cur = (col as JsonRecord)[rk] === undefined ? null : (col as JsonRecord)[rk];
          const want = (def as JsonRecord)[rk] === undefined ? null : (def as JsonRecord)[rk];
          if (cur !== want) rulePatch[rk] = want;
        }
        // Append-only field merge: NEVER drop or re-id existing fields (preserves data).
        const existingFields = Array.isArray(col.fields) ? (col.fields as JsonRecord[]) : [];
        const fieldNames = new Set(existingFields.map((f) => String(f?.name || "")));
        const missingFields = def.fields.filter((f) => !fieldNames.has(f.name));
        const existingIndexes = Array.isArray(col.indexes) ? (col.indexes as string[]) : [];
        const indexNames = new Set<string>();
        for (const sql of existingIndexes) {
          const m = /INDEX\s+([^\s(]+)/i.exec(String(sql));
          if (m) indexNames.add(m[1].replace(/"/g, "").toLowerCase());
        }
        const missingIndexes = def.indexes.filter((sql) => {
          const m = /INDEX\s+([^\s(]+)/i.exec(sql);
          return m ? !indexNames.has(m[1].replace(/"/g, "").toLowerCase()) : !existingIndexes.includes(sql);
        });
        const patchBody: JsonRecord = { ...rulePatch };
        if (missingFields.length > 0) patchBody.fields = [...existingFields, ...missingFields];
        if (missingIndexes.length > 0) patchBody.indexes = [...existingIndexes, ...missingIndexes];
        if (Object.keys(patchBody).length > 0) {
          const patchRes = await pbAdminRequest(pbUrl, `/api/collections/${encodeURIComponent(String(col.id))}`, {
            method: "PATCH",
            body: JSON.stringify(patchBody),
          });
          await patchRes.text().catch(() => "");
          if (!patchRes.ok) {
            friendlyChatNextAttemptAt = now + 60_000;
            return false;
          }
        }
      }
    } else {
      await existingRes.text().catch(() => "");
      friendlyChatNextAttemptAt = now + 60_000;
      return false;
    }

    friendlyChatReadyUntil = Date.now() + 10 * 60_000;
    friendlyChatNextAttemptAt = 0;
    return true;
  } catch (err) {
    friendlyChatNextAttemptAt = Date.now() + 60_000;
    console.error("ensureFriendlyChatCollection failed:", (err as Error)?.message);
    return false;
  }
}

// Enforce lobby title immutability over REST by adding `@request.body.title:isset = false`
// to a non-null updateRule. Never touches null (superuser-only) rules. Heartbeats and
// currentPlayers/status updates never carry `title`, so they keep working unchanged.
let friendlyTitleRuleReadyUntil = 0;
let friendlyTitleRuleNextAttemptAt = 0;

async function ensureFriendlyLobbiesTitleImmutable(pbUrl: string, force = false): Promise<boolean> {
  const now = Date.now();
  if (!force) {
    if (now < friendlyTitleRuleReadyUntil) return true;
    if (now < friendlyTitleRuleNextAttemptAt) return false;
  }
  try {
    const res = await pbAdminRequest(pbUrl, "/api/collections/friendlyLobbies");
    if (!res.ok) {
      await res.text().catch(() => "");
      friendlyTitleRuleNextAttemptAt = now + 60_000;
      return false;
    }
    const col = await res.json();
    // null = superuser-only (already immutable); "" = public update (MUST be
    // restricted); non-empty expression = append the title guard to it.
    if (col?.updateRule === null) {
      friendlyTitleRuleReadyUntil = Date.now() + 30 * 60_000;
      friendlyTitleRuleNextAttemptAt = 0;
      return true;
    }
    const current = typeof col?.updateRule === "string" ? col.updateRule.trim() : "";
    if (current.includes("title:isset")) {
      friendlyTitleRuleReadyUntil = Date.now() + 30 * 60_000;
      friendlyTitleRuleNextAttemptAt = 0;
      return true;
    }
    const nextRule = current
      ? `(${current}) && @request.body.title:isset = false`
      : '@request.body.title:isset = false';
    const pr = await pbAdminRequest(pbUrl, `/api/collections/${encodeURIComponent(String(col.id))}`, {
      method: "PATCH",
      body: JSON.stringify({ updateRule: nextRule }),
    });
    await pr.text().catch(() => "");
    if (!pr.ok) {
      friendlyTitleRuleNextAttemptAt = now + 60_000;
      return false;
    }
    friendlyTitleRuleReadyUntil = Date.now() + 30 * 60_000;
    friendlyTitleRuleNextAttemptAt = 0;
    return true;
  } catch (err) {
    friendlyTitleRuleNextAttemptAt = now + 60_000;
    console.error("ensureFriendlyLobbiesTitleImmutable failed:", (err as Error)?.message);
    return false;
  }
}

function parsePbTimestampMs(value: unknown): number {
  if (typeof value !== "string") return Number.NaN;
  const raw = value.trim();
  if (!raw) return Number.NaN;
  // PocketBase autodate serializes as "YYYY-MM-DD HH:MM:SS.mmmZ"; normalize to ISO T form.
  const iso = raw.includes("T") ? raw : raw.replace(" ", "T");
  return Date.parse(iso);
}

function isFriendlyLobbyExpired(lobby: JsonRecord | null | undefined, ttlMs = FRIENDLY_LOBBY_TTL_MS, nowMs = Date.now()): boolean {
  if (!lobby || typeof lobby !== "object") return false;
  if (String(lobby.status || "") === "expired") return true;
  const createdMs = parsePbTimestampMs(lobby.created);
  if (!Number.isFinite(createdMs)) return false;
  return nowMs - createdMs >= ttlMs;
}

function normalizeFriendlyExpiryTtlMs(raw: unknown): number {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return FRIENDLY_LOBBY_TTL_MS;
  const v = Math.floor(raw);
  // Test-only override may SHORTEN the TTL (>= 1s) for verification, never lengthen past 1h.
  if (v < 1000) return 1000;
  if (v > FRIENDLY_LOBBY_TTL_MS) return FRIENDLY_LOBBY_TTL_MS;
  return v;
}

async function pbAdminListRecords(
  pbUrl: string,
  collection: string,
  filter: string,
  perPage = 200,
  maxPages = 10,
): Promise<JsonRecord[]> {
  const out: JsonRecord[] = [];
  for (let page = 1; page <= maxPages; page++) {
    const u = new URL(`${pbUrl}/api/collections/${encodeURIComponent(collection)}/records`);
    u.searchParams.set("perPage", String(perPage));
    u.searchParams.set("page", String(page));
    if (filter) u.searchParams.set("filter", filter);
    const r = await pbAdminRequest(pbUrl, u.pathname + u.search);
    if (!r.ok) {
      await r.text().catch(() => "");
      throw new Error(`list_${collection}_${r.status}`);
    }
    const d = await r.json();
    const items = Array.isArray(d?.items) ? (d.items as JsonRecord[]) : [];
    for (const it of items) {
      if (it && typeof it === "object") out.push(it);
    }
    if (items.length < perPage) break;
  }
  return out;
}

async function pbAdminDeleteRecord(pbUrl: string, collection: string, id: string): Promise<boolean> {
  if (!id) return false;
  try {
    const r = await pbAdminRequest(
      pbUrl,
      `/api/collections/${encodeURIComponent(collection)}/records/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
    await r.text().catch(() => "");
    return r.ok || r.status === 404;
  } catch {
    return false;
  }
}

// Deletes matching rows in bounded page-1 batches so offset shifting never skips rows.
async function pbAdminDeleteMatching(
  pbUrl: string,
  collection: string,
  filter: string,
  maxBatches = 15,
): Promise<{ deleted: number; failed: number }> {
  let deleted = 0;
  let failed = 0;
  for (let batch = 0; batch < maxBatches; batch++) {
    let rows: JsonRecord[] = [];
    try {
      rows = await pbAdminListRecords(pbUrl, collection, filter, 200, 1);
    } catch {
      // Collection absent (404) or filter unsupported: nothing more to delete here.
      return { deleted, failed: failed + 1 };
    }
    if (!rows.length) break;
    let progress = 0;
    for (const row of rows) {
      const id = typeof row.id === "string" ? row.id : "";
      if (!id) {
        failed++;
        continue;
      }
      if (await pbAdminDeleteRecord(pbUrl, collection, id)) {
        deleted++;
        progress++;
      } else {
        failed++;
      }
    }
    if (progress === 0) break;
  }
  return { deleted, failed };
}

async function collectLobbySessionIds(
  pbUrl: string,
  lobbyId: string,
  extraSessionId: string,
  memberRows: JsonRecord[],
  lobbyRecord: JsonRecord | null,
): Promise<Set<string>> {
  const sessionIds = new Set<string>();
  const safeLobby = escapePbFilter(lobbyId);

  // Primary lookup: sessions tagged with lobbyId (superuser sees even hidden fields).
  try {
    const rows = await pbAdminListRecords(pbUrl, "friendlyGameSessions", `lobbyId="${safeLobby}"`, 200, 10);
    for (const r of rows) if (r.id) sessionIds.add(String(r.id));
  } catch { /* legacy schema fallback below */ }

  // Secondary lookup: sessions hosted by members/owner of THIS lobby (for legacy
  // sessions with empty lobbyId). Never touch a session tagged with another lobbyId.
  const userIds = new Set<string>();
  if (lobbyRecord && lobbyRecord.ownerId) userIds.add(String(lobbyRecord.ownerId));
  for (const m of memberRows) if (m.userId) userIds.add(String(m.userId));
  const uArr = [...userIds].filter((s) => s && s.length <= 64);
  for (let i = 0; i < uArr.length; i += 20) {
    const chunk = uArr.slice(i, i + 20);
    const filter = `(${chunk.map((u) => `hostId="${escapePbFilter(u)}"`).join(" || ")})`;
    try {
      const rows = await pbAdminListRecords(pbUrl, "friendlyGameSessions", filter, 200, 10);
      for (const r of rows) {
        const sessLobby = typeof r.lobbyId === "string" ? r.lobbyId.trim() : "";
        if (sessLobby && sessLobby !== lobbyId) continue;
        if (r.id) sessionIds.add(String(r.id));
      }
    } catch { /* best effort */ }
  }

  // Validate client-supplied sessionId before including it in cascade deletion.
  if (extraSessionId && extraSessionId.length <= 128) {
    try {
      const r = await pbAdminRequest(
        pbUrl,
        `/api/collections/friendlyGameSessions/records/${encodeURIComponent(extraSessionId)}`,
      );
      if (r.ok) {
        const s = await r.json();
        const sessLobby = typeof s?.lobbyId === "string" ? s.lobbyId.trim() : "";
        const hostOk = Boolean(s?.hostId && userIds.has(String(s.hostId)));
        if ((sessLobby && sessLobby === lobbyId) || (!sessLobby && hostOk)) {
          sessionIds.add(extraSessionId);
        }
      } else {
        await r.text().catch(() => "");
      }
    } catch { /* best effort */ }
  }

  return sessionIds;
}

// Server-authoritative, idempotent teardown of lobby dependents (including chat).
// Every step is isolated in its own error handling so one failure never aborts the
// remaining cleanup. Deletes the friendlyLobbies record LAST.
async function cleanupLobbyDependents(
  pbUrl: string,
  lobbyId: string,
  opts: { extraSessionId?: string; deleteLobbyRecord?: boolean } = {},
): Promise<{ chatDeleted: number; warnings: number }> {
  const safeLobbyId = String(lobbyId || "").trim().slice(0, 128);
  let warnings = 0;
  if (!safeLobbyId) return { chatDeleted: 0, warnings: 1 };
  const filter = `lobbyId="${escapePbFilter(safeLobbyId)}"`;

  let memberRows: JsonRecord[] = [];
  try {
    memberRows = await pbAdminListRecords(pbUrl, "friendlyLobbyMembers", filter, 200, 10);
  } catch {
    warnings++;
  }

  let lobbyRecord: JsonRecord | null = null;
  try {
    const lr = await pbAdminRequest(pbUrl, `/api/collections/friendlyLobbies/records/${encodeURIComponent(safeLobbyId)}`);
    if (lr.ok) lobbyRecord = await lr.json();
    else await lr.text().catch(() => "");
  } catch { /* ignore */ }

  const sessionIds = await collectLobbySessionIds(
    pbUrl,
    safeLobbyId,
    opts.extraSessionId || "",
    memberRows,
    lobbyRecord,
  );

  // 1) Chat messages for this lobby (required cleanup).
  const chatRes = await pbAdminDeleteMatching(pbUrl, FRIENDLY_CHAT_COLLECTION, filter);
  if (chatRes.failed > 0) warnings++;

  // 2) Per-session game players, voice signals, and session rows.
  for (const sid of sessionIds) {
    const gp = await pbAdminDeleteMatching(pbUrl, "friendlyGamePlayers", `sessionId="${escapePbFilter(sid)}"`);
    if (gp.failed > 0) warnings++;
    await pbAdminDeleteMatching(pbUrl, "friendlyVoiceSignals", `sessionId="${escapePbFilter(sid)}"`);
    if (!(await pbAdminDeleteRecord(pbUrl, "friendlyGameSessions", sid))) warnings++;
  }
  const extraSessions = await pbAdminDeleteMatching(pbUrl, "friendlyGameSessions", filter);
  if (extraSessions.failed > 0) warnings++;

  // 3) Lobby members (and per-lobby block entries for hygiene).
  const mem = await pbAdminDeleteMatching(pbUrl, "friendlyLobbyMembers", filter);
  if (mem.failed > 0) warnings++;
  await pbAdminDeleteMatching(pbUrl, "friendlyLobbyBlocks", filter);

  // 4) Lobby record itself, LAST.
  if (opts.deleteLobbyRecord !== false) {
    if (!(await pbAdminDeleteRecord(pbUrl, "friendlyLobbies", safeLobbyId))) warnings++;
  }

  return { chatDeleted: chatRes.deleted, warnings };
}

async function expireOneLobby(
  pbUrl: string,
  lobbyId: string,
  ttlMs: number,
): Promise<"expired" | "alreadyGone" | "skippedFresh" | "claimFailed"> {
  const nowMs = Date.now();
  let lobby: JsonRecord | null = null;
  try {
    const r = await pbAdminRequest(pbUrl, `/api/collections/friendlyLobbies/records/${encodeURIComponent(lobbyId)}`);
    if (r.status === 404) {
      await r.text().catch(() => "");
      await cleanupLobbyDependents(pbUrl, lobbyId, { deleteLobbyRecord: true }).catch(() => null);
      return "alreadyGone";
    }
    if (!r.ok) {
      await r.text().catch(() => "");
      return "claimFailed";
    }
    lobby = await r.json() as JsonRecord;
  } catch {
    return "claimFailed";
  }

  if (!isFriendlyLobbyExpired(lobby, ttlMs, nowMs)) return "skippedFresh";

  // Claim by marking status="expired" BEFORE cascade deletion:
  // - clients polling/realtime see status="expired" immediately and exit cleanly,
  // - concurrent sweeps / late leave/reset calls can never revive the lobby,
  // - if a sweep crashes mid-cleanup, status="expired" rows are re-collected by the
  //   next sweep and cleanup finishes (idempotent, never reactivated).
  if (String(lobby.status || "") !== "expired") {
    try {
      const pr = await pbAdminRequest(pbUrl, `/api/collections/friendlyLobbies/records/${encodeURIComponent(lobbyId)}`, {
        method: "PATCH",
        body: JSON.stringify({ status: "expired" }),
      });
      await pr.text().catch(() => "");
      if (pr.status === 404) {
        await cleanupLobbyDependents(pbUrl, lobbyId, { deleteLobbyRecord: true }).catch(() => null);
        return "alreadyGone";
      }
      if (!pr.ok) return "claimFailed";
    } catch {
      return "claimFailed";
    }
  }

  await cleanupLobbyDependents(pbUrl, lobbyId, { deleteLobbyRecord: true }).catch(() => null);
  return "expired";
}

async function runFriendlyExpirySweep(
  pbUrl: string,
  opts: { ttlMs?: unknown; onlyLobbyId?: string } = {},
) {
  const ttlMs = normalizeFriendlyExpiryTtlMs(opts.ttlMs);
  const serverTimeMs = Date.now();
  const summary = {
    ok: true,
    ttlMs,
    candidates: 0,
    expired: 0,
    alreadyGone: 0,
    skippedFresh: 0,
    claimFailed: 0,
    serverTime: new Date(serverTimeMs).toISOString(),
  };

  if (opts.onlyLobbyId) {
    summary.candidates = 1;
    const res = await expireOneLobby(pbUrl, opts.onlyLobbyId, ttlMs);
    if (res === "expired") summary.expired++;
    else if (res === "alreadyGone") summary.alreadyGone++;
    else if (res === "skippedFresh") summary.skippedFresh++;
    else {
      summary.claimFailed++;
      summary.ok = false;
    }
    return summary;
  }

  const cutoff = new Date(serverTimeMs - ttlMs).toISOString().replace("T", " ");
  const byId = new Map<string, JsonRecord>();
  try {
    const rows = await pbAdminListRecords(
      pbUrl,
      "friendlyLobbies",
      `(status="expired" || created <= "${escapePbFilter(cutoff)}")`,
      200,
      5,
    );
    for (const r of rows) {
      const id = typeof r.id === "string" ? r.id : "";
      if (id && !byId.has(id)) byId.set(id, r);
    }
  } catch {
    try {
      const rows = await pbAdminListRecords(pbUrl, "friendlyLobbies", `status="expired"`, 200, 2);
      for (const r of rows) if (r.id) byId.set(String(r.id), r);
    } catch {
      summary.ok = false;
    }
  }

  const list = [...byId.values()]
    .sort((a, b) => {
      const ta = parsePbTimestampMs(a.created);
      const tb = parsePbTimestampMs(b.created);
      return (Number.isFinite(ta) ? ta : 0) - (Number.isFinite(tb) ? tb : 0);
    })
    .slice(0, 40);

  summary.candidates = list.length;
  for (const item of list) {
    const id = String(item.id || "");
    if (!id) continue;
    const res = await expireOneLobby(pbUrl, id, ttlMs);
    if (res === "expired") summary.expired++;
    else if (res === "alreadyGone") summary.alreadyGone++;
    else if (res === "skippedFresh") summary.skippedFresh++;
    else {
      summary.claimFailed++;
      summary.ok = false;
    }
  }
  if (summary.expired > 0 || summary.claimFailed > 0 || !summary.ok) {
    // Counts only: never log chat text, tokens, or secrets.
    console.log("friendly-expire-sweep:", JSON.stringify({
      expired: summary.expired,
      alreadyGone: summary.alreadyGone,
      skippedFresh: summary.skippedFresh,
      claimFailed: summary.claimFailed,
      ttlMs: summary.ttlMs,
    }));
  }
  return summary;
}

function hasValidOpsSecret(req: Request): boolean {
  const expected = Deno.env.get("OPS_SHARED_SECRET") || "";
  if (!expected || expected.length < 16) return false;
  const got = req.headers.get("x-ops-secret") || "";
  if (got.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected.charCodeAt(i) ^ got.charCodeAt(i);
  }
  return diff === 0;
}

function runBackgroundTask(task: Promise<unknown>): void {
  const safe = task.catch((err) => {
    console.error("friendly background task failed:", (err as Error)?.message);
  });
  try {
    const er = (globalThis as Record<string, unknown>).EdgeRuntime as
      | { waitUntil?: (p: Promise<unknown>) => void }
      | undefined;
    if (er && typeof er.waitUntil === "function") {
      er.waitUntil(safe);
    }
  } catch { /* ignore */ }
  void safe;
}

let lastFriendlyPiggybackAt = 0;
let friendlyPiggybackInFlight = false;

// Piggyback expiry sweep (at most once per 30s per isolate) in ADDITION to pg_cron
// and request-path guards: expiry keeps advancing even if external cron hiccups.
function scheduleFriendlyExpiryPiggyback(pbUrl: string): void {
  const now = Date.now();
  if (friendlyPiggybackInFlight || now - lastFriendlyPiggybackAt < 30_000) return;
  friendlyPiggybackInFlight = true;
  lastFriendlyPiggybackAt = now;
  runBackgroundTask(
    runFriendlyExpirySweep(pbUrl, {}).finally(() => {
      friendlyPiggybackInFlight = false;
    }),
  );
}

function snapshotCollectionForAudit(col: JsonRecord): JsonRecord {
  const out: JsonRecord = {
    id: col.id,
    name: col.name,
    type: col.type,
    system: col.system === true,
    fields: Array.isArray(col.fields) ? col.fields : [],
    indexes: Array.isArray(col.indexes) ? col.indexes : [],
  };
  for (const k of Object.keys(col)) {
    if (k.endsWith("Rule")) out[k] = col[k] === undefined ? null : col[k];
  }
  return out;
}

// --- Hardened PocketBase collection API rules (applied ONLY by owner) -------
// NOTE: users.manageRule is intentionally NEVER set — non-empty manageRule would
// grant HasManageAccess() which skips oldPassword checks on password changes.
// Friendly collections are NOT restricted here because cross-record lobby
// cleanup / non-owner member-count updates require broader rules or pb_hooks.
const AUTH_ONLY_RULE = '@request.auth.id != ""';
const HARDENED_PB_RULES: Record<string, Record<string, string | null>> = {
  players: {
    listRule: AUTH_ONLY_RULE,
    viewRule: AUTH_ONLY_RULE,
    createRule: null,
    updateRule: null,
    deleteRule: null,
  },
  adminAccess: {
    listRule: "userId = @request.auth.id",
    viewRule: "userId = @request.auth.id",
    createRule: null,
    updateRule: null,
    deleteRule: null,
  },
  users: {
    listRule: "id = @request.auth.id",
    viewRule: "id = @request.auth.id",
    updateRule: "id = @request.auth.id && @request.body.blocked:isset = false",
    deleteRule: null,
  },
  securityLogs: {
    listRule: null,
    viewRule: null,
    createRule: null,
    updateRule: null,
    deleteRule: null,
  },
};

type ActionResult = { status: number; payload: unknown; extraHeaders?: Record<string, string> };

function resultReply(r: ActionResult): Response {
  return reply(r.payload, r.status, r.extraHeaders || {});
}

function hasForeignUserField(body: JsonRecord, authUserId: string): string | null {
  for (const key of ["userId", "googleUid"]) {
    const v = body[key];
    if (typeof v === "string" && v.trim() !== "" && v.trim() !== authUserId) {
      return `${key}=${v.trim().slice(0, 64)}`;
    }
  }
  return null;
}

function requestedRecordId(body: JsonRecord): string {
  const raw = body.recordId !== undefined ? body.recordId : body.playerRecordId;
  return typeof raw === "string" ? raw.trim() : "";
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });

  try {
    const PB_URL = Deno.env.get("PB_URL");
    const url = new URL(req.url);
    const segments = url.pathname.split("/").filter(Boolean);
    const lastSeg = segments.length > 0 ? segments[segments.length - 1] : "";

    // Content-Length pre-check before buffering the body.
    const contentLength = Number(req.headers.get("content-length") || "0");
    if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
      if (PB_URL) {
        await logSecurityEvent(PB_URL, {
          eventType: "oversized_body",
          severity: "medium",
          ip: getClientIp(req),
          action: lastSeg || "wartlo-api",
          detail: { contentLength, cap: MAX_BODY_BYTES },
        });
      }
      return reply({ error: "Request body too large", code: "PAYLOAD_TOO_LARGE" }, 413);
    }

    let rawText = "";
    if (req.method !== "GET" && req.method !== "HEAD" && req.method !== "OPTIONS") {
      rawText = await req.text();
      if (new TextEncoder().encode(rawText).length > MAX_BODY_BYTES) {
        if (PB_URL) {
          await logSecurityEvent(PB_URL, {
            eventType: "oversized_body",
            severity: "medium",
            ip: getClientIp(req),
            action: lastSeg || "wartlo-api",
            detail: { bytes: new TextEncoder().encode(rawText).length, cap: MAX_BODY_BYTES },
          });
        }
        return reply({ error: "Request body too large", code: "PAYLOAD_TOO_LARGE" }, 413);
      }
    }

    let parsedBody: JsonRecord = {};
    let invalidJson = false;
    if (rawText.trim() !== "") {
      try {
        const parsed = JSON.parse(rawText);
        if (isPlainObject(parsed)) parsedBody = parsed;
      } catch {
        invalidJson = true;
      }
    }

    const action = lastSeg && lastSeg !== "wartlo-api"
      ? lastSeg
      : (typeof parsedBody.action === "string" ? parsedBody.action.trim() : "");

    // Health endpoint stays unauthenticated and does not depend on env config.
    if (action === "health") {
      return reply({ status: "ok", service: "MAFIA WARTLO" });
    }

    if (!PB_URL) {
      return reply({ error: "Server configuration missing" }, 500);
    }

    // ========================================================================
    // Server-to-server ops endpoints (authenticated ONLY by x-ops-secret, never
    // by user tokens). Used by Supabase pg_cron every minute for 1-hour lobby
    // expiry and by trusted maintenance scripts. No secrets are ever returned.
    // ========================================================================
    if (action === "friendly-expire-sweep" || action === "friendly-chat-ops") {
      if (!hasValidOpsSecret(req)) {
        return reply({ error: "Forbidden" }, 403);
      }
      if (req.method !== "POST") return reply({ error: "POST required" }, 405);

      if (action === "friendly-expire-sweep") {
        const onlyLobbyId = typeof parsedBody.onlyLobbyId === "string" ? parsedBody.onlyLobbyId.trim() : "";
        if (onlyLobbyId && !/^[a-zA-Z0-9]{6,64}$/.test(onlyLobbyId)) {
          return reply({ error: "Invalid onlyLobbyId" }, 400);
        }
        const sweep = await runFriendlyExpirySweep(PB_URL, {
          ttlMs: typeof parsedBody.ttlMs === "number" ? parsedBody.ttlMs : undefined,
          onlyLobbyId: onlyLobbyId || undefined,
        });
        return reply(sweep, 200);
      }

      const op = String(parsedBody.op || "").trim();
      try {
        if (op === "snapshot") {
          const all: JsonRecord[] = [];
          for (let page = 1; page <= 5; page++) {
            const r = await pbAdminRequest(PB_URL, `/api/collections?perPage=200&page=${page}`);
            if (!r.ok) {
              await r.text().catch(() => "");
              return reply({ ok: false, error: "Snapshot failed" }, 502);
            }
            const d = await r.json();
            const items = Array.isArray(d?.items) ? d.items : [];
            for (const it of items) {
              if (isPlainObject(it) && !String(it.name || "").startsWith("_")) {
                all.push(snapshotCollectionForAudit(it));
              }
            }
            if (items.length < 200) break;
          }
          return reply({ ok: true, serverTime: new Date().toISOString(), collections: all });
        }
        if (op === "ensure_chat") {
          const chatOk = await ensureFriendlyChatCollection(PB_URL, true);
          const titleOk = await ensureFriendlyLobbiesTitleImmutable(PB_URL, true);
          const readOne = async (name: string): Promise<JsonRecord | null> => {
            const r = await pbAdminRequest(PB_URL, `/api/collections/${encodeURIComponent(name)}`);
            if (!r.ok) { await r.text().catch(() => ""); return null; }
            const c = await r.json();
            return isPlainObject(c) ? snapshotCollectionForAudit(c) : null;
          };
          return reply({
            ok: chatOk && titleOk,
            chatOk,
            titleImmutableOk: titleOk,
            chat: await readOne(FRIENDLY_CHAT_COLLECTION),
            membersListRule: (await readOne("friendlyLobbyMembers"))?.listRule ?? null,
            lobbiesUpdateRule: (await readOne("friendlyLobbies"))?.updateRule ?? null,
          }, chatOk ? 200 : 502);
        }
        if (op === "delete_users") {
          const rawIds = Array.isArray(parsedBody.userIds) ? parsedBody.userIds : [];
          const ids = rawIds
            .map((v) => String(v || "").trim())
            .filter((s) => /^[a-zA-Z0-9]{10,20}$/.test(s))
            .slice(0, 50);
          let processed = 0;
          for (const id of ids) {
            // Also clean any players profile rows owned by this user (best effort).
            try {
              await pbAdminDeleteMatching(PB_URL, "players", `userId="${escapePbFilter(id)}"`, 3);
            } catch { /* best effort */ }
            if (await pbAdminDeleteRecord(PB_URL, "users", id)) processed++;
          }
          return reply({ ok: true, processed, requested: ids.length });
        }
        return reply({ error: "Unknown op" }, 400);
      } catch (err) {
        console.error("friendly-chat-ops failed:", (err as Error)?.message);
        return reply({ error: "Ops failed" }, 502);
      }
    }

    const clientIp = getClientIp(req);

    const ipRate = checkRateLimit(`ip:${clientIp}`, 120);
    if (!ipRate.allowed) {
      await logSecurityEvent(PB_URL, {
        eventType: "rate_limit",
        severity: "medium",
        ip: clientIp,
        action,
        detail: { scope: "ip", limit: 120 },
      });
      return reply({ error: "Too many requests", code: "RATE_LIMITED" }, 429, {
        "Retry-After": String(ipRate.retryAfterSec),
      });
    }

    if (invalidJson && req.method === "POST") {
      return reply({ error: "Invalid JSON body" }, 400);
    }

    const token = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
    if (!token) return reply({ error: "Unauthorized" }, 401);

    // One bounded deadline shared by every upstream call in a voice-ice request.
    // The client declares its socket read timeout minus safety margin, so this
    // function can never outlast the client's budget (no 7s vs 20s mismatch).
    const isVoiceIce = action === "voice-ice";
    const requestedVoiceBudget = Number(req.headers.get("x-wartlo-ice-timeout-ms"));
    const voiceBudgetMs = Number.isFinite(requestedVoiceBudget)
      ? Math.max(6000, Math.min(18000, Math.round(requestedVoiceBudget)))
      : 18000;
    const voiceDeadline = isVoiceIce ? AbortSignal.timeout(voiceBudgetMs) : null;
    const stageSignal = (stageMs: number) => {
      const stage = AbortSignal.timeout(stageMs);
      if (!voiceDeadline) return stage;
      return typeof AbortSignal.any === "function"
        ? AbortSignal.any([voiceDeadline, stage])
        : voiceDeadline;
    };

    // Verify the user's PocketBase session via auth-refresh.
    let authRes: Response;
    try {
      authRes = await fetch(`${PB_URL}/api/collections/users/auth-refresh`, {
        method: "POST",
        headers: { Authorization: token },
        signal: stageSignal(5000),
      });
    } catch {
      console.error("voice-ice stage=auth_refresh fetch failed");
      return reply({ error: "Authentication service temporarily unavailable", code: "AUTH_UNAVAILABLE" }, 502);
    }
    if (authRes.status === 401 || authRes.status === 403) {
      return reply({ error: "Invalid session" }, 401);
    }
    if (!authRes.ok) {
      console.error("PocketBase auth-refresh failed:", authRes.status);
      return reply({ error: "Authentication service temporarily unavailable", code: "AUTH_UNAVAILABLE" }, 502);
    }
    let authData: { record?: { id?: string; blocked?: boolean }; token?: string };
    try {
      authData = await authRes.json();
    } catch {
      return reply({ error: "Authentication service returned invalid data", code: "AUTH_UNAVAILABLE" }, 502);
    }
    const userId = authData?.record?.id;
    const freshToken: string = typeof authData.token === "string" && authData.token
      ? authData.token
      : token;

    if (!userId) return reply({ error: "User not found" }, 401);

    // Blocked accounts are rejected server-side on EVERY wartlo-api action.
    if (authData.record && authData.record.blocked === true) {
      await logSecurityEvent(PB_URL, {
        eventType: "blocked_account_attempt",
        severity: "high",
        userId,
        ip: clientIp,
        action,
        detail: {},
      });
      return reply({ error: "Account is blocked", code: "ACCOUNT_BLOCKED" }, 403);
    }

    const userRate = checkRateLimit(`user:${userId}`, 90);
    if (!userRate.allowed) {
      await logSecurityEvent(PB_URL, {
        eventType: "rate_limit",
        severity: "medium",
        userId,
        ip: clientIp,
        action,
        detail: { scope: "user_general", limit: 90 },
      });
      return reply({ error: "Too many requests", code: "RATE_LIMITED" }, 429, {
        "Retry-After": String(userRate.retryAfterSec),
      });
    }

    const postOnly = async (
      r: () => Promise<ActionResult>
    ): Promise<ActionResult> => {
      if (req.method !== "POST") {
        return { status: 405, payload: { error: "POST required" } };
      }
      return r();
    };

    const rateLimitGuard = async (
      key: string,
      limit: number
    ): Promise<ActionResult | null> => {
      const rl = checkRateLimit(key, limit);
      if (rl.allowed) return null;
      await logSecurityEvent(PB_URL, {
        eventType: "rate_limit",
        severity: "medium",
        userId,
        ip: clientIp,
        action,
        detail: { limit, windowMs: 60000 },
      });
      return {
        status: 429,
        payload: { ok: false, error: "Too many requests", code: "RATE_LIMITED", retryAfter: rl.retryAfterSec },
        extraHeaders: { "Retry-After": String(rl.retryAfterSec) },
      };
    };

    // ======================================================================
    // MAFIA WARTLO: official Myket server-side purchase verification & atomic
    // fulfillment. Keep BEFORE adminAccess so ordinary players can purchase.
    // ======================================================================
    if (action === "verify_myket_purchase") {
      if (req.method !== "POST") {
        return reply({ error: "POST required" }, 405);
      }
      return await handleVerifyMyketPurchase({
        body: parsedBody,
        userId,
        freshToken,
        pbUrl: PB_URL,
        pbSuperuserEmail: Deno.env.get("PB_SUPERUSER_EMAIL") || "",
        pbSuperuserPassword: Deno.env.get("PB_SUPERUSER_PASSWORD") || "",
        myketAccessToken: Deno.env.get("MYKET_ACCESS_TOKEN"),
        signal: stageSignal(12000),
        reply,
      });
    }

    // ======================================================================
    // MAFIA WARTLO: authenticated TURN ICE config for friendly-room members.
    // Keep this branch BEFORE the adminAccess check so ordinary players can use it.
    // ======================================================================
    if (action === "voice-ice") {
      if (req.method !== "POST") {
        return reply({ error: "POST required" }, 405);
      }
      const rl = checkRateLimit(`voice:${userId}`, 40);
      if (!rl.allowed) {
        await logSecurityEvent(PB_URL, {
          eventType: "rate_limit",
          severity: "medium",
          userId,
          ip: clientIp,
          action,
          detail: { limit: 40 },
        });
        return reply({ error: "Too many requests", code: "RATE_LIMITED" }, 429, {
          "Retry-After": String(rl.retryAfterSec),
        });
      }

      const sessionId = String(parsedBody.sessionId || "").trim();
      if (!sessionId || sessionId.length > 128) {
        return reply({ error: "Valid sessionId required" }, 400);
      }
      const redact = (text: string, key: string) => text
        .replaceAll(key, "[REDACTED]")
        .replace(/apiKey=[^&\s]*/gi, "apiKey=[REDACTED]")
        .slice(0, 1000);

      // Membership is checked strictly for the authenticated user in this
      // sessionId, using the fresh token returned by auth-refresh.
      const memberUrl = new URL(`${PB_URL}/api/collections/friendlyGamePlayers/records`);
      memberUrl.searchParams.set("filter", `userId="${userId}" && sessionId="${sessionId.replace(/\\/g, "\\\\").replace(/"/g, "\\\"")}"`);
      memberUrl.searchParams.set("perPage", "1");

      let memberRes: Response;
      try {
        memberRes = await fetch(memberUrl.toString(), {
          headers: { Authorization: freshToken },
          signal: stageSignal(5000),
        });
      } catch (e) {
        console.error("voice-ice stage=membership fetch failed:", e instanceof Error ? e.name : "error");
        return reply({ error: "Room membership check temporarily unavailable", code: "MEMBERSHIP_UNAVAILABLE" }, 502);
      }
      if (memberRes.status === 401 || memberRes.status === 403) {
        return reply({ error: "Room membership check denied", code: "MEMBERSHIP_DENIED" }, 403);
      }
      if (!memberRes.ok) {
        console.error("voice-ice stage=membership failed status=", memberRes.status);
        return reply({ error: "Room membership check failed", code: "MEMBERSHIP_UNAVAILABLE" }, 502);
      }

      let memberData: { items?: unknown[] };
      try {
        memberData = await memberRes.json();
      } catch {
        return reply({ error: "Room membership check failed", code: "MEMBERSHIP_UNAVAILABLE" }, 502);
      }
      if (!Array.isArray(memberData?.items) || memberData.items.length === 0) {
        return reply({ error: "You are not a member of this friendly room", code: "NOT_ROOM_MEMBER" }, 403);
      }

      try {
        const sessRes = await fetch(
          `${PB_URL}/api/collections/friendlyGameSessions/records/${encodeURIComponent(sessionId)}`,
          { headers: { Authorization: freshToken }, signal: stageSignal(4000) }
        );
        if (sessRes.ok) {
          const sess = await sessRes.json();
          const lobbyId = typeof sess?.lobbyId === "string" ? sess.lobbyId : "";
          if (await isLobbyBlocked(PB_URL, lobbyId, userId)) {
            return reply({ error: "You are blocked from this lobby", code: "LOBBY_BLOCKED" }, 403);
          }
        }
      } catch { /* membership above is still authoritative */ }

      const meteredCredentialApiKey = Deno.env.get("METERED_CREDENTIAL_API_KEY");
      if (!meteredCredentialApiKey) {
        console.error("voice-ice stage=turn_config failed: METERED_CREDENTIAL_API_KEY is not set");
        return reply({ error: "TURN service is not configured", code: "TURN_NOT_CONFIGURED" }, 503);
      }

      const meteredUrl = new URL("https://mafiawartlo.metered.live/api/v1/turn/credentials");
      meteredUrl.searchParams.set("apiKey", meteredCredentialApiKey);
      let meteredRes: Response;
      try {
        meteredRes = await fetch(meteredUrl.toString(), {
          headers: { Accept: "application/json" },
          signal: stageSignal(8000),
        });
      } catch (e) {
        console.error("voice-ice stage=metered_credentials fetch failed:", e instanceof Error ? e.name : "error");
        return reply({ error: "TURN credentials temporarily unavailable", code: "TURN_UPSTREAM_UNAVAILABLE" }, 502);
      }
      if (!meteredRes.ok) {
        const meteredErrorText = await meteredRes.text();
        const safeMeteredErrorText = redact(meteredErrorText, meteredCredentialApiKey);
        console.error("voice-ice stage=metered_credentials request failed:", {
          status: meteredRes.status,
          response: safeMeteredErrorText,
        });
        if (meteredRes.status === 401 || meteredRes.status === 403) {
          return reply({ error: "TURN credential key rejected", code: "TURN_KEY_REJECTED" }, 503);
        }
        return reply({ error: "TURN credentials temporarily unavailable", code: "TURN_UPSTREAM_UNAVAILABLE" }, 502);
      }

      let rawServers: unknown;
      try {
        rawServers = await meteredRes.json();
      } catch {
        console.error("voice-ice stage=metered_credentials response was not valid JSON");
        return reply({ error: "Metered returned an invalid ICE server list", code: "TURN_INVALID_RESPONSE" }, 502);
      }

      // Normalize to the contract expected by FriendlyVoiceManager:
      // { iceServers: [{ urls: string[], username?: string, credential?: string }] }
      const normalized: Array<{ urls: string[]; username?: string; credential?: string }> = [];
      const rawList: unknown[] = Array.isArray(rawServers)
        ? rawServers
        : (rawServers && typeof rawServers === "object" && Array.isArray((rawServers as { iceServers?: unknown }).iceServers)
          ? (rawServers as { iceServers: unknown[] }).iceServers : []);
      for (const rawItem of rawList) {
        const server = isPlainObject(rawItem) ? rawItem : {};
        const rawUrls = Array.isArray(server.urls) ? server.urls : [server.urls];
        const urls = rawUrls.filter((value: unknown): value is string =>
          typeof value === "string" && /^(stun|turn|turns):/i.test(value));
        if (urls.length === 0) continue;
        const entry: { urls: string[]; username?: string; credential?: string } = { urls };
        if (typeof server.username === "string" && server.username
          && !server.username.includes(meteredCredentialApiKey)) {
          entry.username = server.username;
        }
        if (typeof server.credential === "string" && server.credential
          && !server.credential.includes(meteredCredentialApiKey)) {
          entry.credential = server.credential;
        }
        normalized.push(entry);
      }
      // The client requires an authenticated TURN/turns entry before it
      // declares TURN healthy; never forward a STUN-only response as success.
      if (!normalized.some((server) => server.username && server.credential
        && server.urls.some((u) => /^(turn|turns):/i.test(u)))) {
        console.error("voice-ice stage=metered_credentials response had no authenticated TURN server");
        return reply({ error: "Metered returned an invalid ICE server list", code: "TURN_INVALID_RESPONSE" }, 502);
      }

      // No TTL is guessed. Only an explicit upstream Cache-Control max-age is
      // forwarded (private), otherwise the client keeps its own refresh schedule.
      const maxAge = meteredRes.headers.get("cache-control")?.match(/max-age=(\d+)/)?.[1];
      if (maxAge) {
        return new Response(JSON.stringify({ iceServers: normalized }), {
          status: 200,
          headers: { ...cors, "Content-Type": "application/json", "Cache-Control": `private, max-age=${maxAge}` },
        });
      }

      return reply({ iceServers: normalized });
    }

    if (action === "friendly-can-join") {
      if (req.method !== "POST") return reply({ error: "POST required" }, 405);
      const lobbyId = String(parsedBody.lobbyId || "").trim();
      if (!lobbyId || lobbyId.length > 128) return reply({ error: "Invalid lobbyId" }, 400);

      // Keep expiry & chat infrastructure advancing without delaying join.
      scheduleFriendlyExpiryPiggyback(PB_URL);
      runBackgroundTask(ensureFriendlyChatCollection(PB_URL).catch(() => false));
      runBackgroundTask(ensureFriendlyLobbiesTitleImmutable(PB_URL).catch(() => false));

      // Authoritative lobby existence + 1-hour server-clock expiry check.
      let lobbyRes: Response;
      try {
        lobbyRes = await pbAdminRequest(PB_URL, `/api/collections/friendlyLobbies/records/${encodeURIComponent(lobbyId)}`);
      } catch {
        return reply({ error: "Lobby check failed" }, 502);
      }
      if (lobbyRes.status === 404) {
        await lobbyRes.text().catch(() => "");
        return reply({ error: "Lobby not found", code: "LOBBY_NOT_FOUND" }, 404);
      }
      if (!lobbyRes.ok) {
        await lobbyRes.text().catch(() => "");
        return reply({ error: "Lobby check failed" }, 502);
      }
      const lobby = await lobbyRes.json() as JsonRecord;
      if (isFriendlyLobbyExpired(lobby)) {
        // Expire + cascade immediately on the server; never allow joining an expired lobby.
        await runFriendlyExpirySweep(PB_URL, { onlyLobbyId: lobbyId }).catch(() => null);
        return reply({ error: "Lobby expired after 1 hour", code: "LOBBY_EXPIRED" }, 403);
      }
      if (await isLobbyBlocked(PB_URL, lobbyId, userId)) {
        return reply({ error: "You are blocked from this lobby", code: "LOBBY_BLOCKED" }, 403);
      }
      return reply({ ok: true, serverTime: new Date().toISOString() });
    }

    // ======================================================================
    // MAFIA WARTLO: server-authoritative friendly lobby management & reactions.
    // Owner checks are made against the stored lobby record using a trusted
    // admin token, never against client-supplied owner flags.
    // ======================================================================
    if (action === "friendly-moderate") {
      if (req.method !== "POST") return reply({ error: "POST required" }, 405);
      const rl = checkRateLimit(`friendly-mod:${userId}`, 120);
      if (!rl.allowed) return reply({ error: "Too many requests" }, 429, {
        "Retry-After": String(rl.retryAfterSec),
      });
      scheduleFriendlyExpiryPiggyback(PB_URL);
      runBackgroundTask(ensureFriendlyChatCollection(PB_URL).catch(() => false));
      runBackgroundTask(ensureFriendlyLobbiesTitleImmutable(PB_URL).catch(() => false));

      const lobbyId = String(parsedBody.lobbyId || "").trim();
      const sessionId = String(parsedBody.sessionId || "").trim();
      const op = String(parsedBody.op || "").trim();
      const targetUserId = String(parsedBody.targetUserId || "").trim();
      const value = String(parsedBody.value || "").trim();
      const clientPlayerCode = String(parsedBody.playerCode || "").trim();
      if (!lobbyId || lobbyId.length > 128 || !op) {
        return reply({ error: "Invalid moderation request" }, 400);
      }
      // playerCode must be the real WRT-XXXXXXXX code of the authenticated
      // account, never a client-chosen or empty value. Derive authoritatively
      // from the user's players record / PocketBase user id and reject forgeries.
      let authoritativePlayerCode = `WRT-${userId.substring(0, 8).toUpperCase()}`;
      try {
        const codeRes = await pbAdminRequest(PB_URL,
          `/api/collections/players/records?filter=${encodeURIComponent(`userId="${escapePbFilter(userId)}"`)}&perPage=1`);
        if (codeRes.ok) {
          const codeData = await codeRes.json();
          const storedCode = String(codeData?.items?.[0]?.playerId || "").trim();
          if (/^WRT-[A-Z0-9]{8}$/.test(storedCode)) authoritativePlayerCode = storedCode;
        } else {
          await codeRes.text().catch(() => "");
        }
      } catch { /* deterministic derivation above remains authoritative */ }
      if (clientPlayerCode && clientPlayerCode !== authoritativePlayerCode) {
        return reply({ error: "Invalid playerCode" }, 403);
      }

      const safeFilter = (v: string) => escapePbFilter(v.slice(0, 128));
      const getRecords = async (collection: string, filter: string, page = 1) => {
        const u = new URL(`${PB_URL}/api/collections/${collection}/records`);
        u.searchParams.set("filter", filter);
        u.searchParams.set("perPage", "200");
        if (page > 1) u.searchParams.set("page", String(page));
        const r = await pbAdminRequest(PB_URL, u.pathname + u.search);
        if (!r.ok) throw new Error(`fetch ${collection}:${r.status}`);
        const d = await r.json();
        return Array.isArray(d.items) ? d.items : [];
      };
      const getAllRecords = async (collection: string, filter: string): Promise<JsonRecord[]> => {
        const all: JsonRecord[] = [];
        for (let page = 1; page <= 10; page++) {
          const rows = await getRecords(collection, filter, page);
          for (const row of rows) {
            if (row && typeof row === "object") all.push(row as JsonRecord);
          }
          if (rows.length < 200) break;
        }
        return all;
      };
      const deleteAllMatching = async (collection: string, filter: string) => {
        const rows = await getAllRecords(collection, filter);
        for (const row of rows) await deleteRecord(collection, String(row.id));
        return rows.length;
      };
      const patchRecord = async (collection: string, id: string, body: JsonRecord) => {
        const r = await pbAdminRequest(PB_URL, `/api/collections/${collection}/records/${encodeURIComponent(id)}`, {
          method: "PATCH", body: JSON.stringify(body),
        });
        if (!r.ok) throw new Error(`patch ${collection}:${r.status}`);
        return await r.json();
      };
      const deleteRecord = async (collection: string, id: string) => {
        const r = await pbAdminRequest(PB_URL, `/api/collections/${collection}/records/${encodeURIComponent(id)}`, {
          method: "DELETE",
        });
        if (!r.ok && r.status !== 404) throw new Error(`delete ${collection}:${r.status}`);
      };

      // Server-authoritative, idempotent teardown of an entire friendly lobby.
      // Removes every session, player, voice signal and membership before the
      // lobby itself so no incomplete/orphan records survive in PocketBase.
      const closeLobbyCascade = async (lobbyKey: string, sessionKey: string) => {
        // Includes friendlyChatMessages cleanup; per-step isolated, idempotent,
        // and deletes the lobby record last.
        await cleanupLobbyDependents(PB_URL, lobbyKey, {
          extraSessionId: sessionKey,
          deleteLobbyRecord: true,
        });
      };

      // A player leaving a started game invalidates that round: reset to a
      // completely fresh waiting room (no started flag, ready/voice/reaction
      // state, or stale voice signals) so no remaining player is stuck.
      const resetStartedSessions = async (lobbyKey: string): Promise<boolean> => {
        const sessions = await getAllRecords("friendlyGameSessions",
          `lobbyId="${safeFilter(lobbyKey)}"`);
        let didReset = false;
        for (const sess of sessions) {
          if (sess.started !== true) continue;
          const sid = String(sess.id || "");
          if (!sid) continue;
          await patchRecord("friendlyGameSessions", sid, { started: false });
          try { await patchRecord("friendlyGameSessions", sid, { phase: "waiting", round: 0 }); }
          catch { /* older schemas may not carry phase/round */ }
          const players = await getAllRecords("friendlyGamePlayers",
            `sessionId="${safeFilter(sid)}"`);
          for (const p of players) {
            const fresh: JsonRecord = { ready: false, voiceActive: false };
            if ("reaction" in p) fresh.reaction = "";
            try { await patchRecord("friendlyGamePlayers", String(p.id), fresh); }
            catch { /* keep sweeping remaining players */ }
          }
          try { await deleteAllMatching("friendlyVoiceSignals", `sessionId="${safeFilter(sid)}"`); }
          catch { /* signaling collection optional */ }
          didReset = true;
        }
        // NEVER reactivate an expired/expiring lobby (status must never return to waiting).
        try {
          const lbRes = await pbAdminRequest(PB_URL,
            `/api/collections/friendlyLobbies/records/${encodeURIComponent(lobbyKey)}`);
          if (lbRes.ok) {
            const freshLobby = await lbRes.json() as JsonRecord;
            if (!isFriendlyLobbyExpired(freshLobby)) {
              await patchRecord("friendlyLobbies", lobbyKey, { status: "waiting" });
            }
          } else {
            await lbRes.text().catch(() => "");
          }
        } catch { /* best effort */ }
        return didReset;
      };

      // Every reaction is visible for exactly 3 seconds for all players.
      // Expiry uses the server-written reactionAt timestamp, never a device
      // clock, and only clears reaction/reactionAt (never player records).
      const REACTION_TTL_MS = 3000;
      const reactionAgeMs = (record: JsonRecord): number => {
        const raw = String(record?.reactionAt || "").trim();
        if (!raw) return Number.POSITIVE_INFINITY;
        const parsed = Date.parse(raw);
        if (!Number.isFinite(parsed)) return Number.POSITIVE_INFINITY;
        return Math.max(0, Date.now() - parsed);
      };
      const expireSessionReactions = async (sessionKey: string): Promise<number> => {
        const rows = await getRecords("friendlyGamePlayers",
          `sessionId="${safeFilter(sessionKey)}"`);
        let cleared = 0;
        for (const row of rows) {
          if (!row || typeof row !== "object") continue;
          const item = row as JsonRecord;
          if (item.reaction !== "like" && item.reaction !== "dislike") continue;
          if (reactionAgeMs(item) < REACTION_TTL_MS) continue;
          // Only clear the reaction field: other player data and schema-typed
          // timestamp fields are left untouched.
          try {
            await patchRecord("friendlyGamePlayers", String(item.id), { reaction: "" });
            cleared++;
          } catch { /* skip one stale record, keep sweeping the rest */ }
        }
        return cleared;
      };

      try {
        const lobbyRes = await pbAdminRequest(PB_URL,
          `/api/collections/friendlyLobbies/records/${encodeURIComponent(lobbyId)}`);
        if (lobbyRes.status === 404) return reply({ error: "Lobby not found" }, 404);
        if (!lobbyRes.ok) return reply({ error: "Lobby check failed" }, 502);
        const lobby = await lobbyRes.json() as JsonRecord;
        // Expiry guard for EVERY moderation operation (leave, resetGame, start,
        // reaction, owner ops, closeInactiveLobby): expired lobbies are never mutated
        // back to life and never used for further game actions.
        if (isFriendlyLobbyExpired(lobby)) {
          try {
            await runFriendlyExpirySweep(PB_URL, { onlyLobbyId: lobbyId });
          } catch { /* best effort */ }
          if (op === "leave") return reply({ ok: true, expired: true, closed: true });
          return reply({ error: "Lobby expired after 1 hour", code: "LOBBY_EXPIRED" }, 403);
        }
        const isOwner = lobby.ownerId === userId;

        // Reaction is self-service and strictly limited to like/dislike/clear.
        if (op === "reaction") {
          if (value !== "like" && value !== "dislike" && value !== "") {
            return reply({ error: "Invalid reaction" }, 400);
          }
          if (await isLobbyBlocked(PB_URL, lobbyId, userId)) {
            return reply({ error: "You are blocked from this lobby" }, 403);
          }
          const players = await getRecords("friendlyGamePlayers",
            `sessionId="${safeFilter(sessionId)}" && userId="${safeFilter(userId)}"`);
          if (!players.length) return reply({ error: "Not a room member" }, 403);
          // Enforce the same 3000ms window on the server so rapid taps from
          // any device cannot stack or re-post a reaction. Only an active
          // reaction starts the window; a cleared reaction never blocks play.
          const mine = players[0] as JsonRecord;
          const activeReaction = mine.reaction === "like" || mine.reaction === "dislike";
          if (activeReaction && reactionAgeMs(mine) < REACTION_TTL_MS) {
            return reply({ error: "Reaction is still active", code: "REACTION_COOLDOWN" }, 429);
          }
          // Idempotent sweep keeps every member's device synchronized through
          // PocketBase realtime without touching any other player field.
          try { await expireSessionReactions(sessionId); } catch { /* best effort */ }
          const reactionPatch: JsonRecord = {
            reaction: value,
            reactionAt: new Date().toISOString(),
          };
          // Include the account's real playerCode when the collection carries
          // it (required by updated PocketBase / deployed API schemas).
          if ("playerCode" in players[0]) {
            reactionPatch.playerCode = authoritativePlayerCode;
          }
          try {
            await patchRecord("friendlyGamePlayers", String(players[0].id), reactionPatch);
          } catch {
            // Backward compatible with older collection schemas.
            await patchRecord("friendlyGamePlayers", String(players[0].id), { reaction: value });
          }
          return reply({ ok: true, reaction: value });
        }

        // Idempotent reaction expiry sweep: any room member may trigger it
        // when their independent 3-second local timer elapses.
        if (op === "reaction-expire") {
          const mine = await getRecords("friendlyGamePlayers",
            `sessionId="${safeFilter(sessionId)}" && userId="${safeFilter(userId)}"`);
          if (!mine.length) return reply({ error: "Not a room member" }, 403);
          const cleared = await expireSessionReactions(sessionId);
          return reply({ ok: true, cleared });
        }

        // Authoritative, idempotent leave. Owner departure dissolves the whole
        // lobby for every member; a regular player's departure removes only
        // their own records and resets a started game to a fresh state.
        if (op === "leave") {
          const myMembers = await getRecords("friendlyLobbyMembers",
            `lobbyId="${safeFilter(lobbyId)}" && userId="${safeFilter(userId)}"`);
          const myPlayers = sessionId
            ? await getRecords("friendlyGamePlayers",
                `sessionId="${safeFilter(sessionId)}" && userId="${safeFilter(userId)}"`)
            : [];
          if (!myMembers.length && !myPlayers.length) {
            return reply({ ok: true, alreadyLeft: true });
          }
          if (isOwner) {
            await closeLobbyCascade(lobbyId, sessionId);
            return reply({ ok: true, closed: true });
          }
          await deleteAllMatching("friendlyLobbyMembers",
            `lobbyId="${safeFilter(lobbyId)}" && userId="${safeFilter(userId)}"`);
          if (sessionId) {
            await deleteAllMatching("friendlyGamePlayers",
              `sessionId="${safeFilter(sessionId)}" && userId="${safeFilter(userId)}"`);
            try {
              await deleteAllMatching("friendlyVoiceSignals",
                `sessionId="${safeFilter(sessionId)}" && (fromUserId="${safeFilter(userId)}" || toUserId="${safeFilter(userId)}")`);
            } catch { /* signaling collection optional */ }
          }
          const remaining = await getRecords("friendlyLobbyMembers",
            `lobbyId="${safeFilter(lobbyId)}"`);
          try {
            await patchRecord("friendlyLobbies", lobbyId, { currentPlayers: remaining.length });
          } catch { /* best-effort count sync */ }
          const reset = await resetStartedSessions(lobbyId);
          return reply({ ok: true, reset });
        }

        // Remaining members close an orphaned lobby only after the server
        // confirms the owner's heartbeat/updated timestamp really expired.
        if (op === "closeInactiveLobby") {
          const mine = await getRecords("friendlyLobbyMembers",
            `lobbyId="${safeFilter(lobbyId)}" && userId="${safeFilter(userId)}"`);
          if (!mine.length) {
            return reply({ error: "Not a lobby member", code: "NOT_ROOM_MEMBER" }, 403);
          }
          let latestSeen = Date.parse(String(lobby.updated || "")) || 0;
          const ownerId = String(lobby.ownerId || "");
          if (ownerId) {
            const ownerRows = await getRecords("friendlyLobbyMembers",
              `lobbyId="${safeFilter(lobbyId)}" && userId="${safeFilter(ownerId)}"`);
            for (const row of ownerRows) {
              latestSeen = Math.max(latestSeen,
                Date.parse(String(row.updated || "")) || 0,
                Date.parse(String(row.lastHeartbeat || "")) || 0);
            }
          }
          if (latestSeen <= 0 || (Date.now() - latestSeen) <= 15000) {
            return reply({ error: "Lobby owner is still active", code: "OWNER_STILL_ACTIVE" }, 409);
          }
          await closeLobbyCascade(lobbyId, sessionId);
          return reply({ ok: true, closed: true });
        }

        if (!isOwner) {
          return reply({ error: "Only the lobby owner may perform this action" }, 403);
        }

        if (op === "observer") {
          if (!targetUserId || (value !== "observer1" && value !== "observer2" && value !== "player")) {
            return reply({ error: "Invalid observer request" }, 400);
          }
          const members = await getRecords("friendlyLobbyMembers", `lobbyId="${safeFilter(lobbyId)}"`);
          const target = members.find((m) => m.userId === targetUserId);
          if (!target) return reply({ error: "Member not found" }, 404);
          if (value.startsWith("observer")) {
            for (const m of members) {
              if (m.role === value && m.id !== target.id) {
                await patchRecord("friendlyLobbyMembers", String(m.id), { role: "player" });
              }
            }
          }
          await patchRecord("friendlyLobbyMembers", String(target.id), { role: value });
          return reply({ ok: true });
        }

        if (op === "kick" || op === "block") {
          if (!targetUserId || targetUserId === userId) {
            return reply({ error: "Invalid target" }, 400);
          }
          const members = await getRecords("friendlyLobbyMembers", `lobbyId="${safeFilter(lobbyId)}"`);
          const target = members.find((m) => m.userId === targetUserId);
          if (target) {
            if (op === "block") {
              await patchRecord("friendlyLobbyMembers", String(target.id), { role: "blocked" });
            }
            await deleteRecord("friendlyLobbyMembers", String(target.id));
          }
          if (op === "block" && await ensureFriendlyBlocksCollection(PB_URL)) {
            const blockUrl = new URL(`${PB_URL}/api/collections/friendlyLobbyBlocks/records`);
            const blockRes = await pbAdminRequest(PB_URL, blockUrl.pathname, {
              method: "POST",
              body: JSON.stringify({ lobbyId, userId: targetUserId }),
            });
            if (!blockRes.ok && blockRes.status !== 400) {
              await blockRes.text().catch(() => "");
              return reply({ error: "Could not persist block" }, 502);
            }
            await blockRes.text().catch(() => "");
          }
          if (sessionId) {
            const players = await getRecords("friendlyGamePlayers",
              `sessionId="${safeFilter(sessionId)}" && userId="${safeFilter(targetUserId)}"`);
            for (const p of players) await deleteRecord("friendlyGamePlayers", String(p.id));
          }
          const remaining = await getRecords("friendlyLobbyMembers", `lobbyId="${safeFilter(lobbyId)}"`);
          await patchRecord("friendlyLobbies", lobbyId, { currentPlayers: remaining.length });
          return reply({ ok: true });
        }

        if (op === "transferOwnership") {
          if (!targetUserId || targetUserId === userId) {
            return reply({ error: "Invalid target" }, 400);
          }
          const members = await getRecords("friendlyLobbyMembers", `lobbyId="${safeFilter(lobbyId)}"`);
          if (!members.some((m) => m.userId === targetUserId)) {
            return reply({ error: "Target is not a lobby member" }, 404);
          }
          await patchRecord("friendlyLobbies", lobbyId, { ownerId: targetUserId, ownerName: value.slice(0, 100) });
          if (sessionId) {
            const sessions = await getRecords("friendlyGameSessions", `id="${safeFilter(sessionId)}"`);
            if (sessions.length) {
              await patchRecord("friendlyGameSessions", sessionId, { hostId: targetUserId });
            }
          }
          return reply({ ok: true });
        }

        if (op === "start") {
          if (sessionId) {
            const sessions = await getRecords("friendlyGameSessions", `id="${safeFilter(sessionId)}"`);
            if (!sessions.length) return reply({ error: "Session not found" }, 404);
            await patchRecord("friendlyGameSessions", sessionId, { started: true });
          }
          await patchRecord("friendlyLobbies", lobbyId, { status: "playing" });
          return reply({ ok: true });
        }

        if (op === "closeLobby") {
          await closeLobbyCascade(lobbyId, sessionId);
          return reply({ ok: true, closed: true });
        }

        if (op === "resetGame") {
          const reset = await resetStartedSessions(lobbyId);
          return reply({ ok: true, reset });
        }

        return reply({ error: "Unknown operation" }, 400);
      } catch (e) {
        console.error("friendly-moderate failed:", e instanceof Error ? e.message : e);
        return reply({ error: "Moderation temporarily unavailable" }, 502);
      }
    }

    // ======================================================================
    // Server-authoritative economy, ownership and account actions
    // ======================================================================

    if (action === "purchase_item") {
      const out = await postOnly(async (): Promise<ActionResult> => {
        const limited = await rateLimitGuard(`purchase:${userId}`, 12);
        if (limited) return limited;

        const foreign = hasForeignUserField(parsedBody, userId);
        if (foreign) {
          await logSecurityEvent(PB_URL, {
            eventType: "idor_attempt",
            severity: "high",
            userId,
            ip: clientIp,
            action,
            detail: { field: foreign, itemType: parsedBody.itemType, itemId: parsedBody.itemId },
          });
          return { status: 403, payload: { ok: false, code: "FORBIDDEN_TARGET", error: "Forbidden target user" } };
        }

        const itemType = typeof parsedBody.itemType === "string" ? parsedBody.itemType.trim() : "";
        const itemId = typeof parsedBody.itemId === "string" ? parsedBody.itemId.trim() : "";
        if (!SHOP_CATALOG[itemType] || !Object.prototype.hasOwnProperty.call(SHOP_CATALOG[itemType], itemId)) {
          return { status: 400, payload: { ok: false, code: "INVALID_ITEM", error: "Invalid item" } };
        }
        if (itemId.length > 64 || !/^[A-Za-z0-9_-]+$/.test(itemId)) {
          return { status: 400, payload: { ok: false, code: "INVALID_ITEM", error: "Invalid item id" } };
        }

        const tamperedKeys = findPrivilegedBodyKeys(parsedBody);
        if (tamperedKeys.length > 0) {
          await logSecurityEvent(PB_URL, {
            eventType: "price_tampering",
            severity: "high",
            userId,
            ip: clientIp,
            action,
            detail: {
              keys: tamperedKeys,
              clientPrice: parsedBody.price,
              clientGems: parsedBody.gems,
              itemType,
              itemId,
            },
          });
        }

        const rawReqId = typeof parsedBody.requestId === "string"
          ? parsedBody.requestId.trim()
          : "";
        const reqId = /^[A-Za-z0-9_-]{8,80}$/.test(rawReqId) ? rawReqId : "";
        const idemKey = reqId ? `purchase:${userId}:${reqId}` : "";
        const cached = getIdempotent(idemKey);
        if (cached !== undefined) return { status: 200, payload: cached };

        const outcome = await withUserLock(userId, async (): Promise<ActionResult> => {
          const cachedInside = getIdempotent(idemKey);
          if (cachedInside !== undefined) return { status: 200, payload: cachedInside };

          const record = await findCallerPlayerRecord(PB_URL, userId);
          if (!record || typeof record.id !== "string" || !record.id) {
            return { status: 400, payload: { ok: false, code: "PLAYER_NOT_FOUND", error: "Player profile not found" } };
          }

          const reqRecordId = requestedRecordId(parsedBody);
          if (reqRecordId && reqRecordId !== record.id) {
            await logSecurityEvent(PB_URL, {
              eventType: "idor_attempt",
              severity: "high",
              userId,
              ip: clientIp,
              action,
              detail: { recordId: reqRecordId },
            });
            return { status: 403, payload: { ok: false, code: "FORBIDDEN_TARGET", error: "Forbidden record target" } };
          }

          const purchasedField = PURCHASED_FIELD_MAP[itemType];
          const currentOwned = itemType === "avatar"
            ? avatarsWithDefaults(record[purchasedField])
            : normalizeIdList(record[purchasedField]);
          const serverPrice = SHOP_CATALOG[itemType][itemId];
          const currentGems = Math.max(0, toSafeInt(record.gems, 0));

          if (currentOwned.includes(itemId)) {
            const payload = formatPlayerOwnershipResult(record, {
              alreadyOwned: true,
              itemType,
              itemId,
            });
            if (idemKey) putIdempotent(idemKey, payload);
            return { status: 200, payload };
          }

          if (currentGems < serverPrice) {
            return { status: 400, payload: { ok: false, code: "INSUFFICIENT_GEMS", error: "Insufficient gems" } };
          }

          const updatedList = [...currentOwned, itemId];
          const patchBody: JsonRecord = {
            gems: currentGems - serverPrice,
            [purchasedField]: updatedList,
          };
          const writeRes = await writePlayerRecordWithFallback(PB_URL, record.id, patchBody, true);
          if (!writeRes.ok) {
            await logSecurityEvent(PB_URL, {
              eventType: "purchase_write_failed",
              severity: "medium",
              userId,
              ip: clientIp,
              action,
              detail: { itemType, itemId, status: writeRes.status },
            });
            return { status: 502, payload: { ok: false, code: "PURCHASE_FAILED", error: "Purchase could not be persisted" } };
          }

          const merged: JsonRecord = { ...record, ...writeRes.data };
          merged[purchasedField] = updatedList;
          merged.gems = writeRes.data.gems !== undefined
            ? writeRes.data.gems
            : currentGems - serverPrice;

          const payload = formatPlayerOwnershipResult(merged, {
            alreadyOwned: false,
            itemType,
            itemId,
          });
          if (idemKey) putIdempotent(idemKey, payload);

          await logSecurityEvent(PB_URL, {
            eventType: "purchase_item",
            severity: "info",
            userId,
            ip: clientIp,
            action,
            detail: { itemType, itemId, serverPrice },
          });

          return { status: 200, payload };
        });

        return outcome;
      });
      return resultReply(out);
    }

    if (action === "equip_item") {
      const res = await postOnly(async (): Promise<ActionResult> => {
        const limited = await rateLimitGuard(`equip:${userId}`, 30);
        if (limited) return limited;

        const itemType = typeof parsedBody.itemType === "string" ? parsedBody.itemType.trim() : "";
        const itemId = typeof parsedBody.itemId === "string" ? parsedBody.itemId.trim() : "";
        if (!(itemType in SHOP_CATALOG)) {
          return { status: 400, payload: { ok: false, code: "INVALID_ITEM_TYPE", error: "Invalid itemType" } };
        }
        if (!itemId || itemId.length > 64 || !/^[A-Za-z0-9_-]+$/.test(itemId)) {
          return { status: 400, payload: { ok: false, code: "INVALID_ITEM", error: "Invalid itemId" } };
        }

        const catalog = SHOP_CATALOG[itemType];
        const isDefaultSlot = (itemType === "frame" && itemId === "frame_none")
          || (itemType === "crown" && itemId === "crown_none");
        if (!isDefaultSlot && !Object.prototype.hasOwnProperty.call(catalog, itemId)) {
          return { status: 400, payload: { ok: false, code: "INVALID_ITEM", error: "Unknown item" } };
        }

        const foreign = hasForeignUserField(parsedBody, userId);
        if (foreign) {
          await logSecurityEvent(PB_URL, {
            eventType: "idor_attempt",
            severity: "high",
            userId,
            ip: clientIp,
            action,
            detail: { field: foreign, itemType, itemId },
          });
          return { status: 403, payload: { ok: false, code: "FORBIDDEN_TARGET", error: "Forbidden target user" } };
        }

        const tamperedKeys = findPrivilegedBodyKeys(parsedBody);
        if (tamperedKeys.length > 0) {
          await logSecurityEvent(PB_URL, {
            eventType: "price_tampering",
            severity: "medium",
            userId,
            ip: clientIp,
            action,
            detail: { keys: tamperedKeys },
          });
        }

        const outcome = await withUserLock(userId, async (): Promise<ActionResult> => {
          const record = await findCallerPlayerRecord(PB_URL, userId);
          if (!record || typeof record.id !== "string" || !record.id) {
            return { status: 400, payload: { ok: false, code: "PLAYER_NOT_FOUND", error: "Player profile not found" } };
          }

          const reqRecordId = requestedRecordId(parsedBody);
          if (reqRecordId && reqRecordId !== record.id) {
            await logSecurityEvent(PB_URL, {
              eventType: "idor_attempt",
              severity: "high",
              userId,
              ip: clientIp,
              action,
              detail: { recordId: reqRecordId },
            });
            return { status: 403, payload: { ok: false, code: "FORBIDDEN_TARGET", error: "Forbidden record target" } };
          }

          let owned = false;
          if (isDefaultSlot || (itemType === "avatar" && (DEFAULT_FREE_AVATARS.includes(itemId) || AVATAR_PRICES[itemId] === 0))) {
            owned = true;
          } else {
            owned = normalizeIdList(record[PURCHASED_FIELD_MAP[itemType]]).includes(itemId);
          }

          if (!owned) {
            await logSecurityEvent(PB_URL, {
              eventType: "equip_unowned",
              severity: "high",
              userId,
              ip: clientIp,
              action,
              detail: { itemType, itemId },
            });
            return { status: 403, payload: { ok: false, code: "NOT_OWNED", error: "Item not owned" } };
          }

          const patchBody: JsonRecord = itemType === "avatar"
            ? { avatarId: itemId, avatar: itemId }
            : itemType === "frame"
              ? { frameId: itemId }
              : { crownId: itemId };

          const writeRes = await writePlayerRecordWithFallback(PB_URL, record.id, patchBody, true);
          if (!writeRes.ok) {
            return { status: 502, payload: { ok: false, code: "EQUIP_FAILED", error: "Equip failed" } };
          }

          const merged: JsonRecord = { ...record, ...writeRes.data };
          merged.avatarId = itemType === "avatar" ? itemId : merged.avatarId;
          merged.frameId = itemType === "frame" ? itemId : merged.frameId;
          merged.crownId = itemType === "crown" ? itemId : merged.crownId;

          // Equipping NEVER modifies purchased* or balances.
          return {
            status: 200,
            payload: formatPlayerOwnershipResult(merged, { itemType, itemId }),
          };
        });

        return outcome;
      });
      return resultReply(res);
    }

    if (action === "update_name") {
      const res = await postOnly(async (): Promise<ActionResult> => {
        const limited = await rateLimitGuard(`name:${userId}`, 6);
        if (limited) return limited;

        const rawName = parsedBody.name !== undefined ? parsedBody.name : parsedBody.username;
        const newName = typeof rawName === "string" ? rawName.trim() : "";
        if (newName.length < 2 || newName.length > 20 || /[\u0000-\u001F\u007F-\u009F]/.test(newName)) {
          return { status: 400, payload: { ok: false, code: "INVALID_NAME", error: "Name must be 2-20 characters" } };
        }

        const foreign = hasForeignUserField(parsedBody, userId);
        if (foreign) {
          await logSecurityEvent(PB_URL, {
            eventType: "idor_attempt",
            severity: "high",
            userId,
            ip: clientIp,
            action,
            detail: { field: foreign },
          });
          return { status: 403, payload: { ok: false, code: "FORBIDDEN_TARGET", error: "Forbidden target user" } };
        }

        const tamperedKeys = findPrivilegedBodyKeys(parsedBody);
        if (tamperedKeys.length > 0) {
          await logSecurityEvent(PB_URL, {
            eventType: "price_tampering",
            severity: "medium",
            userId,
            ip: clientIp,
            action,
            detail: { keys: tamperedKeys, clientCoins: parsedBody.coins },
          });
        }

        const outcome = await withUserLock(userId, async (): Promise<ActionResult> => {
          const record = await findCallerPlayerRecord(PB_URL, userId);
          if (!record || typeof record.id !== "string" || !record.id) {
            return { status: 400, payload: { ok: false, code: "PLAYER_NOT_FOUND", error: "Player profile not found" } };
          }

          const reqRecordId = requestedRecordId(parsedBody);
          if (reqRecordId && reqRecordId !== record.id) {
            await logSecurityEvent(PB_URL, {
              eventType: "idor_attempt",
              severity: "high",
              userId,
              ip: clientIp,
              action,
              detail: { recordId: reqRecordId },
            });
            return { status: 403, payload: { ok: false, code: "FORBIDDEN_TARGET", error: "Forbidden record target" } };
          }

          const currentName = typeof record.name === "string" ? record.name : "";
          if (newName === currentName) {
            return { status: 200, payload: formatPlayerOwnershipResult(record, { charged: 0 }) };
          }

          const currentCoins = Math.max(0, toSafeInt(record.coins, 0));
          if (currentCoins < NAME_CHANGE_COST) {
            return { status: 400, payload: { ok: false, code: "INSUFFICIENT_COINS", error: "Insufficient coins" } };
          }

          const writeRes = await writePlayerRecordWithFallback(
            PB_URL,
            record.id,
            { name: newName, coins: currentCoins - NAME_CHANGE_COST },
            true
          );
          if (!writeRes.ok) {
            return { status: 502, payload: { ok: false, code: "NAME_UPDATE_FAILED", error: "Name change failed" } };
          }

          const merged: JsonRecord = { ...record, ...writeRes.data, name: newName };
          merged.coins = writeRes.data.coins !== undefined
            ? writeRes.data.coins
            : currentCoins - NAME_CHANGE_COST;
          return {
            status: 200,
            payload: formatPlayerOwnershipResult(merged, { charged: NAME_CHANGE_COST }),
          };
        });
        return outcome;
      });
      return resultReply(res);
    }

    if (action === "register_player") {
      const res = await postOnly(async (): Promise<ActionResult> => {
        const limited = await rateLimitGuard(`register:${userId}`, 5);
        if (limited) return limited;

        const rawName = parsedBody.username !== undefined ? parsedBody.username : parsedBody.name;
        const username = typeof rawName === "string" ? rawName.trim() : "";
        if (!username || username.length > 20 || /[\u0000-\u001F\u007F-\u009F]/.test(username)) {
          return { status: 400, payload: { ok: false, code: "INVALID_NAME", error: "Invalid username" } };
        }

        // Never trust client-supplied userId/coins/stats: force server values.
        const foreign = hasForeignUserField(parsedBody, userId);
        if (foreign) {
          await logSecurityEvent(PB_URL, {
            eventType: "idor_attempt",
            severity: "high",
            userId,
            ip: clientIp,
            action,
            detail: { field: foreign },
          });
          return { status: 403, payload: { ok: false, code: "FORBIDDEN_TARGET", error: "Forbidden target user" } };
        }
        const tamperedKeys = findPrivilegedBodyKeys(parsedBody);
        if (tamperedKeys.length > 0) {
          await logSecurityEvent(PB_URL, {
            eventType: "price_tampering",
            severity: "high",
            userId,
            ip: clientIp,
            action,
            detail: { keys: tamperedKeys, clientCoins: parsedBody.coins, clientGems: parsedBody.gems },
          });
        }

        const outcome = await withUserLock(userId, async (): Promise<ActionResult> => {
          const existing = await findCallerPlayerRecord(PB_URL, userId);
          if (existing) {
            return {
              status: 200,
              payload: { ok: true, alreadyExists: true, player: playerPublicView(existing) },
            };
          }

          // Server-side username uniqueness check (superuser read).
          const nameFilter = encodeURIComponent(`username="${escapePbFilter(username)}"`);
          const dupRes = await pbAdminRequest(
            PB_URL,
            `/api/collections/players/records?filter=${nameFilter}&perPage=1`
          );
          if (dupRes.ok) {
            const dupData = await dupRes.json().catch(() => ({}));
            if (Array.isArray(dupData?.items) && dupData.items.length > 0) {
              return {
                status: 400,
                payload: { ok: false, code: "USERNAME_TAKEN", error: "Username already taken" },
              };
            }
          } else {
            await dupRes.text().catch(() => "");
          }

          const createBody: JsonRecord = {
            playerId: "WRT-" + userId.substring(0, 8).toUpperCase(),
            userId,
            googleUid: userId,
            name: username,
            username,
            phone: "",
            phoneVerified: true,
            level: 1,
            xp: 0,
            coins: STARTER_COINS,
            gems: 0,
            cups: 0,
            citizenWins: 0,
            mafiaWins: 0,
            totalGames: 0,
            totalWins: 0,
            totalLosses: 0,
            avatar: "avatar_01",
            avatarId: "avatar_01",
            frameId: "frame_none",
            crownId: "crown_none",
            purchasedAvatars: [...DEFAULT_FREE_AVATARS],
            purchasedFrames: [],
            purchasedCrowns: [],
          };

          const createRes = await writePlayerRecordWithFallback(PB_URL, null, createBody, true);
          if (!createRes.ok) {
            await logSecurityEvent(PB_URL, {
              eventType: "register_player_failed",
              severity: "medium",
              userId,
              ip: clientIp,
              action,
              detail: { status: createRes.status },
            });
            return {
              status: 400,
              payload: { ok: false, code: "REGISTER_FAILED", error: "Could not create player profile" },
            };
          }

          const created: JsonRecord = { ...createBody, ...createRes.data };
          created.userId = userId;
          created.googleUid = userId;
          created.coins = toSafeInt(createRes.data.coins, STARTER_COINS);
          created.gems = toSafeInt(createRes.data.gems, 0);

          await logSecurityEvent(PB_URL, {
            eventType: "register_player",
            severity: "info",
            userId,
            ip: clientIp,
            action,
            detail: { playerRecordId: created.id },
          });

          return {
            status: 200,
            payload: { ok: true, alreadyExists: false, player: playerPublicView(created) },
          };
        });
        return outcome;
      });
      return resultReply(res);
    }

    if (action === "set_initial_password") {
      const res = await postOnly(async (): Promise<ActionResult> => {
        const limited = await rateLimitGuard(`initpw:${userId}`, 5);
        if (limited) return limited;

        const password = typeof parsedBody.password === "string" ? parsedBody.password : "";
        if (password.length < 8 || password.length > 72) {
          return { status: 400, payload: { ok: false, code: "INVALID_PASSWORD", error: "Password must be 8-72 characters" } };
        }

        const outcome = await withUserLock(userId, async (): Promise<ActionResult> => {
          // Allowed ONLY before a players profile exists (Google OAuth signup setup).
          // Once a player profile exists, password changes must go through the
          // normal oldPassword flow in PocketBase.
          const existingPlayer = await findCallerPlayerRecord(PB_URL, userId);
          if (existingPlayer) {
            await logSecurityEvent(PB_URL, {
              eventType: "initial_password_rejected",
              severity: "medium",
              userId,
              ip: clientIp,
              action,
              detail: { reason: "player_record_exists" },
            });
            return {
              status: 400,
              payload: { ok: false, code: "PASSWORD_SETUP_CLOSED", error: "Initial password setup is no longer allowed" },
            };
          }

          let pbRes: Response;
          try {
            pbRes = await pbAdminRequest(
              PB_URL,
              `/api/collections/users/records/${encodeURIComponent(userId)}`,
              {
                method: "PATCH",
                body: JSON.stringify({ password, passwordConfirm: password }),
              }
            );
          } catch {
            return { status: 502, payload: { ok: false, error: "Password service unavailable" } };
          }
          const text = await pbRes.text().catch(() => "");
          if (!pbRes.ok) {
            await logSecurityEvent(PB_URL, {
              eventType: "initial_password_failed",
              severity: "medium",
              userId,
              ip: clientIp,
              action,
              detail: { status: pbRes.status, hasBody: text.length > 0 },
            });
            return { status: 400, payload: { ok: false, code: "PASSWORD_SET_FAILED", error: "Could not set password" } };
          }

          await logSecurityEvent(PB_URL, {
            eventType: "set_initial_password",
            severity: "info",
            userId,
            ip: clientIp,
            action,
            detail: {},
          });

          return { status: 200, payload: { ok: true } };
        });
        return outcome;
      });
      return resultReply(res);
    }

    if (action === "set_blocked") {
      const res = await postOnly(async (): Promise<ActionResult> => {
        const staff = await getStaffAccess(PB_URL, userId);
        if (!staff.isStaff) {
          await logSecurityEvent(PB_URL, {
            eventType: "unauthorized_admin_action",
            severity: "high",
            userId,
            ip: clientIp,
            action,
            detail: { targetUserId: parsedBody.targetUserId, blocked: parsedBody.blocked },
          });
          return { status: 403, payload: { ok: false, error: "Permission denied" } };
        }

        const limited = await rateLimitGuard(`setblock:${userId}`, 30);
        if (limited) return limited;

        const targetUserId = typeof parsedBody.targetUserId === "string" ? parsedBody.targetUserId.trim() : "";
        if (!targetUserId || targetUserId.length > 64 || !/^[A-Za-z0-9_-]+$/.test(targetUserId)) {
          return { status: 400, payload: { ok: false, error: "Valid targetUserId required" } };
        }
        if (targetUserId === userId) {
          return { status: 400, payload: { ok: false, code: "SELF_BLOCK_FORBIDDEN", error: "Cannot block/unblock yourself" } };
        }
        if (typeof parsedBody.blocked !== "boolean") {
          return { status: 400, payload: { ok: false, error: "blocked must be a boolean" } };
        }
        const blocked = parsedBody.blocked;

        let pbRes: Response;
        try {
          pbRes = await pbAdminRequest(
            PB_URL,
            `/api/collections/users/records/${encodeURIComponent(targetUserId)}`,
            { method: "PATCH", body: JSON.stringify({ blocked }) }
          );
        } catch {
          return { status: 502, payload: { ok: false, error: "Account service unavailable" } };
        }
        await pbRes.text().catch(() => "");
        if (pbRes.status === 404) {
          return { status: 404, payload: { ok: false, error: "Target user not found" } };
        }
        if (!pbRes.ok) {
          return { status: 502, payload: { ok: false, error: "Failed to update block status" } };
        }

        await logSecurityEvent(PB_URL, {
          eventType: blocked ? "admin_block" : "admin_unblock",
          severity: blocked ? "high" : "medium",
          userId,
          ip: clientIp,
          action,
          detail: { targetUserId, blocked, staffLevel: staff.accessLevel },
        });

        return { status: 200, payload: { ok: true, blocked } };
      });
      return resultReply(res);
    }

    if (action === "security_logs") {
      const res = await postOnly(async (): Promise<ActionResult> => {
        const staff = await getStaffAccess(PB_URL, userId);
        if (!staff.isOwner) {
          await logSecurityEvent(PB_URL, {
            eventType: "unauthorized_admin_action",
            severity: "high",
            userId,
            ip: clientIp,
            action,
            detail: { scope: "security_logs" },
          });
          return { status: 403, payload: { ok: false, error: "Owner only" } };
        }

        await ensureSecurityLogsCollection(PB_URL);
        const limit = Math.min(200, Math.max(1, toSafeInt(parsedBody.limit, 50)));
        const params = new URLSearchParams();
        params.set("sort", "-created");
        params.set("perPage", String(limit));
        const sev = typeof parsedBody.severity === "string" ? parsedBody.severity.trim() : "";
        if (["info", "low", "medium", "high", "critical"].includes(sev)) {
          params.set("filter", `severity="${sev}"`);
        }

        const logsRes = await pbAdminRequest(
          PB_URL,
          `/api/collections/securityLogs/records?${params.toString()}`
        );
        if (!logsRes.ok) {
          await logsRes.text().catch(() => "");
          return { status: 502, payload: { ok: false, error: "Could not load security logs" } };
        }
        const data = await logsRes.json().catch(() => ({}));
        const items = Array.isArray(data?.items) ? data.items : [];
        return { status: 200, payload: { ok: true, logs: items, totalItems: items.length } };
      });
      return resultReply(res);
    }

    if (action === "apply_security_rules") {
      const res = await postOnly(async (): Promise<ActionResult> => {
        const staff = await getStaffAccess(PB_URL, userId);
        if (!staff.isOwner) {
          await logSecurityEvent(PB_URL, {
            eventType: "unauthorized_admin_action",
            severity: "high",
            userId,
            ip: clientIp,
            action,
            detail: { scope: "apply_security_rules" },
          });
          return { status: 403, payload: { ok: false, error: "Owner only" } };
        }

        // 1) Snapshot current rules BEFORE changing anything (audit + rollback aid).
        const snapshot: JsonRecord[] = [];
        for (const name of Object.keys(HARDENED_PB_RULES)) {
          try {
            const r = await pbAdminRequest(PB_URL, `/api/collections/${encodeURIComponent(name)}`);
            if (!r.ok) {
              await r.text().catch(() => "");
              snapshot.push({ name, found: false });
              continue;
            }
            const col = await r.json();
            if (isPlainObject(col)) {
              const rulesOnly: JsonRecord = { name: col.name, id: col.id, found: true };
              for (const rk of ["listRule", "viewRule", "createRule", "updateRule", "deleteRule", "manageRule"]) {
                if (rk in col) rulesOnly[rk] = col[rk];
              }
              snapshot.push(rulesOnly);
            }
          } catch {
            snapshot.push({ name, found: false, error: true });
          }
        }
        await ensureSecurityLogsCollection(PB_URL, true);
        await logSecurityEvent(PB_URL, {
          eventType: "rules_snapshot",
          severity: "info",
          userId,
          ip: clientIp,
          action,
          detail: { snapshot },
        });

        // 2) Ensure shop fields exist (append-only) and securityLogs collection exists.
        await ensureSecurityLogsCollection(PB_URL, true);
        await ensurePlayersShopFields(PB_URL, true);

        // 3) Apply hardened rules to the four verified-safe collections only.
        const applied: string[] = [];
        const skipped: string[] = [];
        const failed: JsonRecord[] = [];
        for (const [name, rules] of Object.entries(HARDENED_PB_RULES)) {
          try {
            const getRes = await pbAdminRequest(PB_URL, `/api/collections/${encodeURIComponent(name)}`);
            if (!getRes.ok) {
              await getRes.text().catch(() => "");
              skipped.push(name);
              continue;
            }
            const col = await getRes.json();
            if (!isPlainObject(col) || typeof col.id !== "string" || !col.id) {
              skipped.push(name);
              continue;
            }
            // Never include manageRule in PATCH body.
            const rulePatch: JsonRecord = { ...rules };
            const patchRes = await pbAdminRequest(PB_URL, `/api/collections/${col.id}`, {
              method: "PATCH",
              body: JSON.stringify(rulePatch),
            });
            await patchRes.text().catch(() => "");
            if (patchRes.ok) {
              applied.push(name);
            } else {
              failed.push({ name, status: patchRes.status });
            }
          } catch (err) {
            failed.push({ name, error: (err as Error)?.message || "error" });
          }
        }

        await logSecurityEvent(PB_URL, {
          eventType: "apply_security_rules",
          severity: "info",
          userId,
          ip: clientIp,
          action,
          detail: { applied, skipped, failed },
        });

        let friendlyChatOk = false;
        let friendlyTitleImmutableOk = false;
        try { friendlyChatOk = await ensureFriendlyChatCollection(PB_URL, true); } catch { friendlyChatOk = false; }
        try { friendlyTitleImmutableOk = await ensureFriendlyLobbiesTitleImmutable(PB_URL, true); } catch { friendlyTitleImmutableOk = false; }

        return {
          status: failed.length === 0 ? 200 : 207,
          payload: {
            ok: failed.length === 0,
            applied,
            skipped,
            failed,
            friendlyChat: friendlyChatOk,
            friendlyLobbiesTitleImmutable: friendlyTitleImmutableOk,
            rules: HARDENED_PB_RULES,
          },
        };
      });
      return resultReply(res);
    }

    // ======================================================================
    // Existing staff admin endpoints (search / status / ban / unban / block / unblock / logs)
    // ======================================================================

    const SUPABASE_URL = Deno.env.get("SUPABASE_URL");
    const secretKeys = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}");
    const SERVICE_KEY = secretKeys["default"];
    if (!SUPABASE_URL || !SERVICE_KEY) {
      return reply({ error: "Server configuration missing" }, 500);
    }
    const db = createClient(SUPABASE_URL, SERVICE_KEY);

    // Verify staff access in PocketBase.
    const filter = encodeURIComponent(`userId="${userId}" && active=true`);
    const staffRes = await fetch(
      `${PB_URL}/api/collections/adminAccess/records?filter=${filter}&perPage=1`,
      { headers: { Authorization: freshToken } },
    );

    if (!staffRes.ok) return reply({ error: "Staff access check failed" }, 403);

    const staffData = await staffRes.json();
    const staff = staffData.items?.[0];

    if (!staff || !["owner", "admin"].includes(staff.accessLevel)) {
      return reply({ error: "Permission denied" }, 403);
    }

    const body: JsonRecord = req.method === "POST" ? parsedBody : {};
    const playerCode = String(body.playerCode || "").trim();
    const reason = String(body.reason || "").trim();
    const isOwner = staff.accessLevel === "owner";
    const managerId = userId;

    // Search player securely.
    if (action === "search") {
      if (!/^WRT-[A-Z0-9]{8}$/.test(playerCode)) {
        return reply({ error: "Invalid player code" }, 400);
      }

      let adminToken: string;
      try {
        adminToken = await getPbAdminToken(PB_URL);
      } catch {
        return reply({ error: "PocketBase authentication failed" }, 502);
      }

      const searchUrl = new URL(`${PB_URL}/api/collections/players/records`);
      searchUrl.searchParams.set("filter", `playerId="${playerCode}"`);
      searchUrl.searchParams.set("perPage", "1");

      const playerRes = await fetch(searchUrl.toString(), {
        headers: { Authorization: adminToken },
      });

      if (!playerRes.ok) {
        return reply({ error: "Player search failed" }, 502);
      }

      const playerData = await playerRes.json();
      const player = playerData.items?.[0];

      if (!player) {
        return reply({ found: false, message: "Player not found" }, 404);
      }

      return reply({
        found: true,
        player: {
          playerId: player.playerId,
          name: player.name || player.username || "بدون نام",
        },
      });
    }

    if (action === "status") {
      if (!playerCode) return reply({ error: "playerCode required" }, 400);

      const now = new Date().toISOString();
      await db.from("bans")
        .update({ active: false })
        .eq("player_code", playerCode)
        .eq("active", true)
        .eq("permanent", false)
        .lt("expires_at", Date.now());

      const { data: bans, error } = await db.from("bans")
        .select("*")
        .eq("player_code", playerCode)
        .eq("active", true)
        .order("banned_at", { ascending: false })
        .limit(1);

      if (error) throw error;

      const { data: blocks, error: blockError } = await db.from("account_blocks")
        .select("*")
        .eq("player_code", playerCode)
        .eq("active", true)
        .limit(1);

      if (blockError) throw blockError;

      return reply({
        banned: !!bans?.length,
        ban: bans?.[0] || null,
        accountBlocked: !!blocks?.length,
        block: blocks?.[0] || null,
        checkedAt: now,
      });
    }

    if (!playerCode) return reply({ error: "playerCode required" }, 400);

    if (action === "ban") {
      const allowed = [120, 1440, 4320, 10080, 20160, 43200];
      const permanent = body.permanent === true;
      const duration = Number(body.durationMinutes);

      if (!permanent && !allowed.includes(duration)) {
        return reply({ error: "Invalid ban duration" }, 400);
      }

      if (!reason) return reply({ error: "Reason required" }, 400);

      const banId = "BAN-" + crypto.randomUUID().replaceAll("-", "").slice(0, 12).toUpperCase();
      const now = new Date();

      const { error } = await db.from("bans").insert({
        ban_id: banId,
        player_code: playerCode,
        active: true,
        permanent,
        banned_at: now.toISOString(),
        expires_at: permanent ? null : Date.now() + duration * 60000,
        reason,
        banned_by: managerId,
      });

      if (error) throw error;

      await db.from("ban_logs").insert({
        ban_id: banId,
        player_code: playerCode,
        manager_id: managerId,
        action: "ban",
        reason,
        created_at: now.toISOString(),
      });

      return reply({ success: true, banId });
    }

    if (action === "unban") {
      const banId = String(body.banId || "").trim();
      if (!banId) return reply({ error: "banId required" }, 400);

      const { data, error } = await db.from("bans")
        .update({ active: false })
        .eq("ban_id", banId)
        .eq("player_code", playerCode)
        .eq("active", true)
        .select()
        .maybeSingle();

      if (error) throw error;
      if (!data) return reply({ error: "Active ban not found" }, 404);

      await db.from("ban_logs").insert({
        ban_id: banId,
        player_code: playerCode,
        manager_id: managerId,
        action: "unban",
        reason: String(body.reason || ""),
        created_at: new Date().toISOString(),
      });

      return reply({ success: true });
    }

    if (action === "block") {
      if (!isOwner) return reply({ error: "Owner only" }, 403);
      if (!reason) return reply({ error: "Reason required" }, 400);

      const blockId = "BLK-" + crypto.randomUUID().replaceAll("-", "").slice(0, 12).toUpperCase();

      const { error } = await db.from("account_blocks").insert({
        block_id: blockId,
        player_code: playerCode,
        active: true,
        blocked_at: new Date().toISOString(),
        reason,
        blocked_by: managerId,
      });

      if (error) throw error;
      return reply({ success: true, blockId });
    }

    if (action === "unblock") {
      if (!isOwner) return reply({ error: "Owner only" }, 403);
      const blockId = String(body.blockId || "").trim();
      if (!blockId) return reply({ error: "blockId required" }, 400);

      const { data, error } = await db.from("account_blocks")
        .update({ active: false })
        .eq("block_id", blockId)
        .eq("player_code", playerCode)
        .eq("active", true)
        .select()
        .maybeSingle();

      if (error) throw error;
      if (!data) return reply({ error: "Active block not found" }, 404);
      return reply({ success: true });
    }

    if (action === "logs") {
      if (!isOwner) return reply({ error: "Owner only" }, 403);

      const { data, error } = await db.from("ban_logs")
        .select("*")
        .order("created_at", { ascending: false })
        .limit(100);

      if (error) throw error;
      return reply({ logs: data });
    }

    return reply({ error: "Unknown endpoint" }, 404);
  } catch (error) {
    console.error(error);
    return reply({ error: "Internal server error" }, 500);
  }
});
