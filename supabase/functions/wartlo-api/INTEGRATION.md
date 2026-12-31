# Myket IAP — Integration into `wartlo-api`

## 1. Required external information (not guessable)

| Item | Where to obtain | Where to configure |
| --- | --- | --- |
| `MYKET_ACCESS_TOKEN` | Myket Developer Panel → In-app products / Tokens (`https://developer.myket.ir/en/tokens`). Secret; server-to-server only. | Supabase Edge Function secret for `wartlo-api` (`supabase secrets set MYKET_ACCESS_TOKEN=...`). Never put in code or Git. |
| 9 products on Myket | Myket Developer Panel → `com.mafia.wartlo` → In-app products | SKU IDs must match exactly (case-sensitive): `coins_500`, `coins_1000`, `coins_5000`, `gems_50`, `gems_100`, `gems_280`, `gems_500`, `gems_1000`, `gems_5000` |
| One-time PocketBase ledger setup | Run `myket_purchase_setup.sql` in PocketBase SQL Console | Creates `myket_purchases` table + atomic credit trigger |
| Supabase deploy access | Supabase project `wleluexqrvoqrhfduytr` Management API / CLI credentials | Needed to deploy `wartlo-api` (not available in this environment) |

Already configured (existing secrets of `wartlo-api`, no changes needed):
`PB_URL`, `PB_SUPERUSER_EMAIL`, `PB_SUPERUSER_PASSWORD`, `SUPABASE_URL`, `SUPABASE_SECRET_KEYS`.

## 2. Code integration into the live `wartlo-api/index.ts`

Add near the top:

```ts
import { handleVerifyMyketPurchase } from "./verify_myket_purchase.ts";
```

Insert **immediately after `if (!userId) return reply({ error: "User not found" }, 401);`** and **before** the `adminAccess` staff check (ordinary players must be able to call it):

```ts
if (action === "verify_myket_purchase") {
  if (req.method !== "POST") return reply({ error: "POST required" }, 405);

  const myketBody = await req.clone().json().catch(() => ({}));
  return await handleVerifyMyketPurchase({
    body: myketBody,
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
```

## 3. Server verification flow (official Myket API)

1. Authenticate caller via PocketBase `auth-refresh`; resolve their `players` record.
2. Validate `developerPayload` (`mw1|<sha256(account)[0:16]>|<sku>|<uuid>`) against the authenticated account and SKU.
3. Verify raw `originalJson` + `dataSignature` with the RSA public key (`SHA1withRSA`, matching Myket `IabHelper`/`Security`).
4. Call official server-to-server API:
   `POST https://developer.myket.ir/api/partners/applications/com.mafia.wartlo/purchases/products/{SKU}/verify`
   with `X-Access-Token` header and `{"tokenId": purchaseToken}` body; require `purchaseState === 0`.
5. Atomic, idempotent credit in PocketBase SQLite:
   `INSERT INTO myket_purchases ... ON CONFLICT(order_id) DO NOTHING RETURNING order_id`
   with `trg_myket_purchase_credit` AFTER INSERT trigger incrementing `players.coins` / `players.gems`.
   Unique constraints on both `order_id` and `purchase_token` block duplicate credits.
6. Return `{ ok: true, duplicate, balances: { coins, gems } }`.

The Android client calls `consumeAsync` **only after** this endpoint returns `ok: true`.
Because `myket_purchases` is the idempotency ledger, a repeated verify for the same
purchase (e.g. after crash) returns `duplicate: true` without crediting again.
