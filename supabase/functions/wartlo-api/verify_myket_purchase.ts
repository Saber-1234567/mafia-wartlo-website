/**
 * MAFIA WARTLO - Official Myket in-app purchase verification & atomic fulfillment.
 *
 * Integrates into the existing Supabase Edge Function `wartlo-api` right after
 * PocketBase auth-refresh (before the staff/adminAccess check).
 *
 * Official Myket server API:
 *   POST https://developer.myket.ir/api/partners/applications/{PACKAGE_NAME}/purchases/products/{SKU_ID}/verify
 *   Header: X-Access-Token: {MYKET_ACCESS_TOKEN}   (secret, from developer.myket.ir/en/tokens)
 *   Body:   { "tokenId": "{purchaseToken}" }
 *   Response: { kind, purchaseTime, developerPayload, purchaseState, consumptionState }
 *
 * No secrets are embedded in this file. MYKET_ACCESS_TOKEN must be configured as
 * a Supabase Edge Function secret.
 */

export const MYKET_PACKAGE_NAME = "com.mafia.wartlo";
export const MYKET_PUBLIC_KEY_BASE64 =
  "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCS0YEXJSPaFfGxlggmTesyomjO/sTLwYb3Esm29ri0mEVO51oMdicDR3V/jbd9GIEbAbYVbH3EZ+Wzc74YhXF4X3tIaEJqZwov8arZrapciN5KknvVZnAnXPUOCnaMyvLVS80wk/cJYNfhUHxjYG/0jsJ3hgK2NYEmj1FDF8InpQIDAQAB";

/** Server-authoritative SKU -> grant table. Never trust client-provided amounts. */
export const MYKET_SKU_CATALOG: Record<string, { coins: number; gems: number }> = {
  coins_500: { coins: 500, gems: 0 },
  coins_1000: { coins: 1000, gems: 0 },
  coins_5000: { coins: 5000, gems: 0 },
  gems_50: { coins: 0, gems: 50 },
  gems_100: { coins: 0, gems: 100 },
  gems_280: { coins: 0, gems: 280 },
  gems_500: { coins: 0, gems: 500 },
  gems_1000: { coins: 0, gems: 1000 },
  gems_5000: { coins: 0, gems: 5000 },
};

const MYKET_VERIFY_BASE =
  "https://developer.myket.ir/api/partners/applications";

const TEXT_ENCODER = new TextEncoder();

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  const bin = atob(clean);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

/** Deterministic 16-hex-char account tag used inside developerPayload. */
export async function shortAccountHash(account: string): Promise<string> {
  const data = TEXT_ENCODER.encode(account || "");
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .slice(0, 8)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Verifies Myket IAB RSA signature (SHA1withRSA, per official IabHelper/Security).
 * Defense-in-depth on top of the authoritative Myket server verification API.
 */
export async function verifyMyketSignature(
  originalJson: string,
  dataSignature: string,
  publicKeyBase64: string = MYKET_PUBLIC_KEY_BASE64,
): Promise<boolean> {
  try {
    if (!originalJson || !dataSignature) return false;
    const key = await crypto.subtle.importKey(
      "spki",
      base64ToBytes(publicKeyBase64),
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      key,
      base64ToBytes(dataSignature),
      TEXT_ENCODER.encode(originalJson),
    );
  } catch {
    return false;
  }
}

function safeSqlQuote(value: string): string {
  return value.replaceAll("'", "''");
}

async function makeOrderLedgerIdAsync(orderId: string, purchaseToken: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    TEXT_ENCODER.encode(`${orderId}|${purchaseToken}`),
  );
  const bytes = new Uint8Array(digest);
  const alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
  let out = "";
  for (let i = 0; i < 15; i++) out += alphabet[bytes[i] % alphabet.length];
  return out;
}

export interface VerifyArgs {
  body: Record<string, unknown>;
  userId: string;               // authenticated PocketBase user id
  freshToken: string;           // fresh PocketBase user token (auth-refresh)
  pbUrl: string;
  pbSuperuserEmail: string;
  pbSuperuserPassword: string;
  myketAccessToken: string | undefined;
  signal?: AbortSignal;
  reply: (data: unknown, status?: number) => Response;
  fetchImpl?: typeof fetch;
}

/**
 * Verifies a Myket purchase through the official server-to-server API and
 * atomically credits the player via a single SQLite statement + trigger in
 * PocketBase (see myket_purchase_setup.sql).
 */
export async function handleVerifyMyketPurchase(args: VerifyArgs): Promise<Response> {
  const {
    body, userId, freshToken, pbUrl,
    pbSuperuserEmail, pbSuperuserPassword,
    myketAccessToken, signal, reply,
  } = args;
  const http = args.fetchImpl ?? fetch;

  const sku = String(body.sku || "").trim();
  const orderId = String(body.orderId || "").trim();
  const purchaseToken = String(body.purchaseToken || "").trim();
  const originalJson = String(body.originalJson || "");
  const dataSignature = String(body.dataSignature || "");
  const developerPayload = String(body.developerPayload || "");
  const packageName = String(body.packageName || "").trim();

  const grant = MYKET_SKU_CATALOG[sku];
  if (!grant) return reply({ ok: false, error: "Unknown product" }, 400);
  if (!orderId || !purchaseToken) {
    return reply({ ok: false, error: "orderId and purchaseToken required" }, 400);
  }
  if (packageName && packageName !== MYKET_PACKAGE_NAME) {
    return reply({ ok: false, error: "Package mismatch" }, 400);
  }
  if (Number(body.purchaseState ?? 0) !== 0) {
    return reply({ ok: false, error: "Purchase not completed" }, 400);
  }
  if (!myketAccessToken) {
    return reply(
      { ok: false, code: "MYKET_TOKEN_MISSING", error: "Myket verification token is not configured" },
      503,
    );
  }

  // 1) Locate the authenticated user's player record (authoritative identity).
  const playerUrl = new URL(`${pbUrl}/api/collections/players/records`);
  playerUrl.searchParams.set("filter", `userId="${userId}"`);
  playerUrl.searchParams.set("perPage", "1");
  let playerRes: Response;
  try {
    playerRes = await http(playerUrl.toString(), {
      headers: { Authorization: freshToken },
      signal,
    });
  } catch {
    return reply({ ok: false, error: "Player lookup unavailable" }, 502);
  }
  if (!playerRes.ok) return reply({ ok: false, error: "Player lookup failed" }, 502);
  const playerData = await playerRes.json().catch(() => ({}));
  const player = playerData.items?.[0];
  if (!player?.id) return reply({ ok: false, error: "Player record not found" }, 404);

  // 2) Bind developerPayload to this account and SKU.
  const accountIds = [userId, String(player.userId || ""), String(player.googleUid || ""), String(player.playerId || "")]
    .filter(Boolean);
  const validTags = new Set<string>();
  for (const id of new Set(accountIds)) {
    validTags.add(await shortAccountHash(id));
  }
  const parts = developerPayload.split("|");
  const payloadOk =
    parts.length >= 4 &&
    parts[0] === "mw1" &&
    validTags.has(parts[1]) &&
    parts[2] === sku;
  if (!payloadOk) {
    return reply({ ok: false, error: "Developer payload verification failed" }, 400);
  }

  // 3) Verify raw purchase signature (defense-in-depth, SHA1withRSA) and make
  //    sure the signed receipt matches every field used for verification/credit.
  if (!(await verifyMyketSignature(originalJson, dataSignature))) {
    return reply({ ok: false, error: "Purchase signature verification failed" }, 400);
  }
  let signed: Record<string, unknown>;
  try {
    signed = JSON.parse(originalJson);
  } catch {
    return reply({ ok: false, error: "Invalid purchase receipt" }, 400);
  }
  const signedToken = String(signed.token || signed.purchaseToken || "").trim();
  if (
    signed.productId !== sku ||
    signed.orderId !== orderId ||
    signedToken !== purchaseToken ||
    signed.developerPayload !== developerPayload ||
    Number(signed.purchaseState ?? 0) !== 0 ||
    (signed.packageName && signed.packageName !== MYKET_PACKAGE_NAME)
  ) {
    return reply({ ok: false, error: "Signed purchase receipt mismatch" }, 400);
  }

  // 4) Authoritative verification through Myket's official server-to-server API.
  const verifyUrl =
    `${MYKET_VERIFY_BASE}/${encodeURIComponent(MYKET_PACKAGE_NAME)}` +
    `/purchases/products/${encodeURIComponent(sku)}/verify`;
  let myketRes: Response;
  try {
    myketRes = await http(verifyUrl, {
      method: "POST",
      headers: {
        "X-Access-Token": myketAccessToken,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ tokenId: purchaseToken }),
      signal,
    });
  } catch {
    return reply({ ok: false, error: "Myket verification service unavailable" }, 502);
  }
  const myketData = await myketRes.json().catch(() => ({}));
  if (!myketRes.ok || myketData.purchaseState !== 0) {
    return reply(
      { ok: false, error: "Myket rejected purchase", myketCode: myketData.messageCode || myketRes.status },
      400,
    );
  }
  if (myketData.developerPayload && myketData.developerPayload !== developerPayload) {
    return reply({ ok: false, error: "Developer payload mismatch" }, 400);
  }

  // 5) Atomic, idempotent credit + ledger insert in PocketBase SQLite.
  //    The trigger (myket_purchase_setup.sql) updates players in the same
  //    statement/transaction; ON CONFLICT DO NOTHING makes retries no-ops.
  if (!pbSuperuserEmail || !pbSuperuserPassword) {
    return reply(
      { ok: false, code: "PB_SUPERUSER_MISSING", error: "Ledger credentials not configured" },
      503,
    );
  }
  let superToken: string;
  try {
    const loginRes = await http(`${pbUrl}/api/collections/_superusers/auth-with-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identity: pbSuperuserEmail, password: pbSuperuserPassword }),
      signal,
    });
    if (!loginRes.ok) return reply({ ok: false, error: "Ledger auth failed" }, 502);
    const loginData = await loginRes.json();
    superToken = loginData.token;
    if (!superToken) return reply({ ok: false, error: "Ledger auth token missing" }, 502);
  } catch {
    return reply({ ok: false, error: "Ledger auth unavailable" }, 502);
  }

  const ledgerId = await makeOrderLedgerIdAsync(orderId, purchaseToken);
  const insertSql =
    "INSERT INTO myket_purchases " +
    "(id, order_id, purchase_token, sku, player_id, coins, gems, created_at) " +
    `VALUES ('${safeSqlQuote(ledgerId)}', '${safeSqlQuote(orderId)}', '${safeSqlQuote(purchaseToken)}', ` +
    `'${safeSqlQuote(sku)}', '${safeSqlQuote(player.id)}', ${grant.coins}, ${grant.gems}, ` +
    "strftime('%Y-%m-%d %H:%M:%fZ', 'now')) " +
    "ON CONFLICT(order_id) DO NOTHING RETURNING order_id;";

  let insertRes: Response;
  try {
    insertRes = await http(`${pbUrl}/api/sql`, {
      method: "POST",
      headers: { Authorization: superToken, "Content-Type": "application/json" },
      body: JSON.stringify({ query: insertSql }),
      signal,
    });
  } catch {
    return reply({ ok: false, error: "Ledger unavailable" }, 502);
  }
  const insertData = await insertRes.json().catch(() => ({}));
  if (!insertRes.ok) {
    const msg = String(insertData.message || "");
    // purchase_token unique across different orders -> reuse/replay attempt
    if (msg.includes("UNIQUE constraint failed") || msg.includes("purchase_token")) {
      return reply({ ok: false, error: "Purchase token already used by another order" }, 409);
    }
    if (msg.includes("no such table: myket_purchases") ||
        msg.includes("no such column") ||
        msg.includes("no such trigger")) {
      return reply(
        { ok: false, code: "LEDGER_NOT_READY", error: "Purchase ledger table is not initialized" },
        503,
      );
    }
    return reply({ ok: false, error: "Ledger write failed" }, 502);
  }

  const credited = Array.isArray(insertData.rows) && insertData.rows.length > 0;
  const duplicate = !credited;

  // 6) Read authoritative post-credit balances from PocketBase.
  const selectSql =
    `SELECT coins, gems FROM players WHERE id = '${safeSqlQuote(player.id)}';`;
  let selectRes: Response;
  try {
    selectRes = await http(`${pbUrl}/api/sql`, {
      method: "POST",
      headers: { Authorization: superToken, "Content-Type": "application/json" },
      body: JSON.stringify({ query: selectSql }),
      signal,
    });
  } catch {
    return reply({ ok: false, error: "Balance read unavailable" }, 502);
  }
  const selectData = await selectRes.json().catch(() => ({}));
  const row = Array.isArray(selectData.rows) ? selectData.rows[0] : null;
  if (!selectRes.ok || !row) {
    return reply({ ok: false, error: "Balance read failed" }, 502);
  }

  return reply({
    ok: true,
    duplicate,
    orderId,
    sku,
    balances: { coins: Number(row[0] ?? 0), gems: Number(row[1] ?? 0) },
  });
}

