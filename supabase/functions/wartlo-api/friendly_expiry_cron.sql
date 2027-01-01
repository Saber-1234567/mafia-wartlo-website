-- MAFIA WARTLO: strict 1-hour friendly-lobby expiry scheduler
-- Compatible with the existing Supabase Edge Function + PostgreSQL infra.
-- Already provisioned on the live project: Vault secret `wartlo_ops_shared_secret`
-- and cron job `mafia-wartlo-friendly-expire-sweep` (* * * * *). Only re-run this
-- file in Supabase Dashboard -> SQL Editor (owner only) when re-provisioning.
--
-- Prerequisites (set in Supabase Dashboard -> Edge Functions -> wartlo-api -> Secrets):
--   OPS_SHARED_SECRET = <a random secret >= 16 chars>
--   PB_URL, PB_SUPERUSER_EMAIL, PB_SUPERUSER_PASSWORD (already used by wartlo-api)
--
-- IMPORTANT: the secret below is a placeholder. Replace '<OPS_SHARED_SECRET>'
-- with the EXACT value of the Edge Function secret OPS_SHARED_SECRET.
-- Using Supabase Vault keeps the secret out of cron.job and query logs.

create extension if not exists pg_cron;
create extension if not exists pg_net;
-- Supabase Vault is enabled by default (Dashboard -> Extensions -> Vault).

-- Store the ops secret once in Vault (idempotent by name).
do $$
begin
  if not exists (select 1 from vault.decrypted_secrets where name = 'wartlo_ops_shared_secret') then
    perform vault.create_secret('<OPS_SHARED_SECRET>', 'wartlo_ops_shared_secret');
  end if;
end $$;

-- Remove any previous 1-hour expiry schedule with this name (idempotent).
select cron.unschedule('mafia-wartlo-friendly-expire-sweep')
where exists (
  select 1 from cron.job where jobname = 'mafia-wartlo-friendly-expire-sweep'
);

-- Sweep every minute on the SERVER clock. wartlo-api computes each lobby's age
-- from PocketBase's server-written `created` (FRIENDLY_LOBBY_TTL_MS = 3600000),
-- claims status="expired", and idempotently cascades chat, members, sessions,
-- players, voice signals and block entries before deleting the lobby.
select cron.schedule(
  'mafia-wartlo-friendly-expire-sweep',
  '* * * * *',
  $$
  select net.http_post(
    url := 'https://wleluexqrvoqrhfduytr.supabase.co/functions/v1/wartlo-api/friendly-expire-sweep',
    headers := jsonb_build_object(
      'Content-Type', 'application/json',
      'x-ops-secret', (
        select decrypted_secret
        from vault.decrypted_secrets
        where name = 'wartlo_ops_shared_secret'
        limit 1
      )
    ),
    body := '{}'::jsonb,
    timeout_milliseconds := 20000
  ) as request_id;
  $$
);

-- Check for the old 5-minute lobby auto-rename job (disable/delete it if present):
--   select jobid, jobname, schedule, command from cron.job;
--   select cron.unschedule('<old_rename_job_name>');
--
-- Also check PocketBase Dashboard -> Settings -> Hooks / pb_hooks for any JS hook
-- that writes `title` to friendlyLobbies on a 5-minute timer, and remove it.
