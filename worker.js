const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: JSON_HEADERS });
}

function cleanBase(url) {
  return String(url || "").replace(/\/+$/, "");
}

async function pbRequest(env, path, token, options = {}) {
  const base = cleanBase(env.PB_URL);
  if (!base) throw new Error("PB_URL_NOT_CONFIGURED");
  const headers = { "content-type": "application/json" };
  if (token) headers.Authorization = token;
  const response = await fetch(base + path, { ...options, headers: { ...headers, ...(options.headers || {}) } });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(body?.message || "POCKETBASE_REQUEST_FAILED");
    error.status = response.status;
    throw error;
  }
  return body;
}

async function authenticate(request, env) {
  const authHeader = request.headers.get("authorization") || "";
  const token = authHeader.replace(/^Bearer\s+/i, "").trim();
  if (!token) throw Object.assign(new Error("ورود مدیر لازم است"), { status: 401 });

  // PocketBase validates the supplied token and returns the authenticated user.
  const auth = await pbRequest(
    env,
    "/api/collections/users/auth-refresh",
    token,
    { method: "POST", body: "{}" }
  );

  const userId = auth?.record?.id;
  if (!userId) throw Object.assign(new Error("توکن ورود معتبر نیست"), { status: 401 });

  const filter = encodeURIComponent(`userId="${userId}" && active=true`);
  const access = await pbRequest(
    env,
    `/api/collections/adminAccess/records?filter=${filter}&perPage=1`,
    token
  );
  const staff = access?.items?.[0];
  if (!staff) throw Object.assign(new Error("دسترسی مدیریتی ندارید"), { status: 403 });

  const level = String(staff.accessLevel || "").toLowerCase();
  const owner = level === "owner";
  const admin = level === "admin";
  let permissions = {};
  try {
    permissions = typeof staff.permissions === "string"
      ? JSON.parse(staff.permissions || "{}")
      : (staff.permissions || {});
  } catch (_) {
    permissions = {};
  }

  if (!owner && !admin) throw Object.assign(new Error("دسترسی مدیریتی ندارید"), { status: 403 });
  return { token, userId, owner, admin, permissions, staff };
}

function hasPermission(actor, permission) {
  if (actor.owner) return true;
  if (!actor.admin) return false;
  // Accept only explicit true permission values for non-owner admins.
  return actor.permissions?.[permission] === true;
}

async function findPlayer(env, token, playerCode) {
  const code = String(playerCode || "").trim().toUpperCase();
  if (!/^WRT-[A-Z0-9-]{4,40}$/.test(code)) {
    throw Object.assign(new Error("شناسه بازیکن معتبر نیست"), { status: 400 });
  }
  const filter = encodeURIComponent(`playerId="${code}"`);
  const result = await pbRequest(
    env,
    `/api/collections/players/records?filter=${filter}&perPage=1`,
    token
  );
  if (!result?.items?.length) {
    throw Object.assign(new Error("بازیکنی با این شناسه پیدا نشد"), { status: 404 });
  }
  return code;
}

async function managerName(actor) {
  const record = actor.staff || {};
  return String(record.name || record.playerName || record.playerCode || actor.userId);
}

async function logAction(db, entry) {
  await db.prepare(
    `INSERT INTO ban_logs (ban_id, player_code, manager_id, action, reason, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).bind(
    entry.banId || null,
    entry.playerCode,
    entry.managerId,
    entry.action,
    entry.reason || "",
    new Date().toISOString()
  ).run();
}

async function handleStatus(url, env) {
  const code = String(url.searchParams.get("playerCode") || "").trim().toUpperCase();
  if (!/^WRT-[A-Z0-9-]{4,40}$/.test(code)) {
    return json({ error: "شناسه بازیکن معتبر نیست" }, 400);
  }
  const now = Date.now();
  await env.DB.prepare(
    "UPDATE bans SET active=0 WHERE active=1 AND permanent=0 AND expires_at IS NOT NULL AND expires_at<=?"
  ).bind(now).run();

  const ban = await env.DB.prepare(
    "SELECT ban_id, player_code, permanent, banned_at, expires_at, reason FROM bans WHERE player_code=? AND active=1 ORDER BY banned_at DESC LIMIT 1"
  ).bind(code).first();

  const block = await env.DB.prepare(
    "SELECT block_id, player_code, blocked_at, reason FROM account_blocks WHERE player_code=? AND active=1 ORDER BY blocked_at DESC LIMIT 1"
  ).bind(code).first();

  return json({
    playerCode: code,
    banned: !!ban,
    ban: ban || null,
    accountBlocked: !!block,
    accountBlock: block || null
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: {
        "access-control-allow-origin": "*",
        "access-control-allow-methods": "GET, POST, OPTIONS",
        "access-control-allow-headers": "authorization, content-type"
      }});
    }

    try {
      if (url.pathname === "/health" && request.method === "GET") {
        return json({ ok: true, service: "MAFIA WARTLO API" });
      }

      if (url.pathname === "/status" && request.method === "GET") {
        return await handleStatus(url, env);
      }

      if (request.method !== "POST") return json({ error: "مسیر یا روش درخواست معتبر نیست" }, 404);

      const actor = await authenticate(request, env);
      const body = await request.json().catch(() => ({}));
      const db = env.DB;

      if (url.pathname === "/ban") {
        if (!hasPermission(actor, "manageBans")) {
          return json({ error: "مجوز مدیریت بن ندارید" }, 403);
        }
        const playerCode = await findPlayer(env, actor.token, body.playerCode);
        const reason = String(body.reason || "").trim().slice(0, 1000);
        const permanent = body.permanent === true;
        const allowed = [120, 1440, 4320, 10080, 20160, 43200];
        const durationMinutes = Number(body.durationMinutes);
        if (!permanent && !allowed.includes(durationMinutes)) {
          return json({ error: "مدت بن معتبر نیست" }, 400);
        }
        const banId = "BAN-" + crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase();
        const bannedAt = new Date().toISOString();
        const expiresAt = permanent ? null : Date.now() + durationMinutes * 60000;
        await db.prepare(
          `INSERT INTO bans (ban_id, player_code, active, permanent, banned_at, expires_at, reason, banned_by)
           VALUES (?, ?, 1, ?, ?, ?, ?, ?)`
        ).bind(banId, playerCode, permanent ? 1 : 0, bannedAt, expiresAt, reason, actor.userId).run();
        await logAction(db, { banId, playerCode, managerId: actor.userId, action: permanent ? "PERMANENT_BAN" : "TEMPORARY_BAN", reason });
        return json({ ok: true, banId, playerCode, permanent, bannedAt, expiresAt, reason, managerName: await managerName(actor) });
      }

      if (url.pathname === "/unban") {
        if (!hasPermission(actor, "manageBans")) return json({ error: "مجوز رفع بن ندارید" }, 403);
        const banId = String(body.banId || "").trim().toUpperCase();
        if (!/^BAN-[A-F0-9]{12}$/.test(banId)) return json({ error: "شناسه بن معتبر نیست" }, 400);
        const existing = await db.prepare(
          "SELECT ban_id, player_code, active FROM bans WHERE ban_id=?"
        ).bind(banId).first();
        if (!existing || !existing.active) return json({ error: "این بن فعال پیدا نشد" }, 404);
        await db.prepare("UPDATE bans SET active=0 WHERE ban_id=?").bind(banId).run();
        await logAction(db, { banId, playerCode: existing.player_code, managerId: actor.userId, action: "UNBAN", reason: "" });
        return json({ ok: true, banId, playerCode: existing.player_code });
      }

      if (url.pathname === "/block") {
        if (!hasPermission(actor, "manageAccountBlocks")) return json({ error: "مجوز مسدودسازی حساب ندارید" }, 403);
        const playerCode = await findPlayer(env, actor.token, body.playerCode);
        const reason = String(body.reason || "").trim().slice(0, 1000);
        const blockId = "BLK-" + crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase();
        const blockedAt = new Date().toISOString();
        await db.prepare(
          `INSERT INTO account_blocks (block_id, player_code, active, blocked_at, reason, blocked_by)
           VALUES (?, ?, 1, ?, ?, ?)`
        ).bind(blockId, playerCode, blockedAt, reason, actor.userId).run();
        await logAction(db, { banId: blockId, playerCode, managerId: actor.userId, action: "ACCOUNT_BLOCK", reason });
        return json({ ok: true, blockId, playerCode, blockedAt, reason });
      }

      if (url.pathname === "/unblock") {
        if (!hasPermission(actor, "manageAccountBlocks")) return json({ error: "مجوز رفع مسدودی حساب ندارید" }, 403);
        const blockId = String(body.blockId || "").trim().toUpperCase();
        if (!/^BLK-[A-F0-9]{12}$/.test(blockId)) return json({ error: "شناسه مسدودی معتبر نیست" }, 400);
        const existing = await db.prepare(
          "SELECT block_id, player_code, active FROM account_blocks WHERE block_id=?"
        ).bind(blockId).first();
        if (!existing || !existing.active) return json({ error: "این مسدودی فعال پیدا نشد" }, 404);
        await db.prepare("UPDATE account_blocks SET active=0 WHERE block_id=?").bind(blockId).run();
        await logAction(db, { banId: blockId, playerCode: existing.player_code, managerId: actor.userId, action: "ACCOUNT_UNBLOCK", reason: "" });
        return json({ ok: true, blockId, playerCode: existing.player_code });
      }

      return json({ error: "مسیر پیدا نشد" }, 404);
    } catch (error) {
      const status = Number(error.status) || 500;
      return json({ error: status >= 500 ? "خطای داخلی سرویس" : error.message }, status);
    }
  }
};
