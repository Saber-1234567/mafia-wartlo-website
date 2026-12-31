// TEMPORARY one-time ledger initializer (removed after production setup).
export const SETUP_SQL = `
CREATE TABLE IF NOT EXISTS myket_purchases (
  id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL UNIQUE,
  purchase_token TEXT NOT NULL UNIQUE,
  sku TEXT NOT NULL,
  player_id TEXT NOT NULL,
  coins INTEGER NOT NULL DEFAULT 0,
  gems INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_myket_purchases_player ON myket_purchases (player_id, created_at);
CREATE TRIGGER IF NOT EXISTS trg_myket_purchase_credit
AFTER INSERT ON myket_purchases
BEGIN
  UPDATE players SET coins = coins + NEW.coins, gems = gems + NEW.gems WHERE id = NEW.player_id;
END;
`;

export async function runMyketLedgerSetup(
  pbUrl: string,
  email: string,
  password: string,
): Promise<{ ok: boolean; status: number; detail: unknown }> {
  if (!pbUrl || !email || !password) {
    return { ok: false, status: 503, detail: "Credentials not configured" };
  }
  const login = await fetch(`${pbUrl}/api/collections/_superusers/auth-with-password`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ identity: email, password }),
  });
  const loginData = await login.json().catch(() => ({}));
  if (!login.ok || !loginData.token) {
    return { ok: false, status: 502, detail: { status: login.status, loginData } };
  }
  const sqlRes = await fetch(`${pbUrl}/api/sql`, {
    method: "POST",
    headers: { Authorization: loginData.token, "Content-Type": "application/json" },
    body: JSON.stringify({ query: SETUP_SQL }),
  });
  const sqlData = await sqlRes.json().catch(() => ({}));
  return { ok: sqlRes.ok, status: sqlRes.ok ? 200 : 502, detail: sqlData };
}
