-- MAFIA WARTLO: one-time PocketBase SQLite setup for atomic, idempotent Myket fulfillment.
-- Run once in PocketBase Dashboard -> Settings -> SQL Console on the production PocketBase instance.
--
-- Why SQLite trigger: a single INSERT ... ON CONFLICT DO NOTHING statement plus an
-- AFTER INSERT trigger executes atomically, so a retried/duplicated purchase can
-- never credit coins or gems twice, and concurrent requests cannot lose increments.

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

CREATE INDEX IF NOT EXISTS idx_myket_purchases_player
  ON myket_purchases (player_id, created_at);

CREATE TRIGGER IF NOT EXISTS trg_myket_purchase_credit
AFTER INSERT ON myket_purchases
BEGIN
  UPDATE players
  SET coins = coins + NEW.coins,
      gems = gems + NEW.gems
  WHERE id = NEW.player_id;
END;
