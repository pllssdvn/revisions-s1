-- =====================================================================
-- Révisions S1 : statistiques d'utilisation pour le tableau de bord admin
-- À coller dans Supabase > SQL Editor > New query, puis « Run ».
-- Le script peut être relancé sans risque.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- 1) Les événements envoyés par le site (connexions, activité, séances, signalements)
create table if not exists public.events (
  id         bigserial primary key,
  u          text        not null check (char_length(u) between 1 and 40),
  kind       text        not null check (kind in ('signup','hello','login','act','session','report','epreuve')),
  ts         timestamptz not null default now(),
  client_ts  timestamptz,
  d          jsonb       not null default '{}'::jsonb check (pg_column_size(d) < 4000)
);
create index if not exists events_ts_idx on public.events (ts);

-- Sécurité : avec la clé publique, on peut seulement AJOUTER des lignes.
-- Aucune lecture, modification ni suppression possible.
alter table public.events enable row level security;
revoke all on public.events from anon, authenticated;
grant insert on public.events to anon;
grant usage on sequence public.events_id_seq to anon;
drop policy if exists events_insert_only on public.events;
create policy events_insert_only on public.events
  for insert to anon
  with check (ts > now() - interval '5 minutes' and ts < now() + interval '5 minutes');

-- 2) Le mot de passe admin (stocké uniquement sous forme chiffrée, illisible par le site)
create table if not exists public.admin_secret (
  id   int  primary key default 1 check (id = 1),
  hash text not null
);
alter table public.admin_secret enable row level security;
revoke all on public.admin_secret from anon, authenticated;

-- 3) Lecture réservée à l'admin : il faut fournir le bon mot de passe
create or replace function public.admin_events(pw text, since timestamptz default now() - interval '180 days')
returns setof public.events
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not exists (select 1 from public.admin_secret s where s.hash = extensions.crypt(pw, s.hash)) then
    perform pg_sleep(1);
    raise exception 'forbidden';
  end if;
  return query select * from public.events e where e.ts >= since order by e.ts;
end $$;

create or replace function public.admin_report_done(pw text, rid bigint)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not exists (select 1 from public.admin_secret s where s.hash = extensions.crypt(pw, s.hash)) then
    perform pg_sleep(1);
    raise exception 'forbidden';
  end if;
  update public.events set d = d || '{"done": true}'::jsonb where id = rid and kind = 'report';
end $$;

revoke all on function public.admin_events(text, timestamptz) from public;
revoke all on function public.admin_report_done(text, bigint) from public;
grant execute on function public.admin_events(text, timestamptz) to anon;
grant execute on function public.admin_report_done(text, bigint) to anon;

-- =====================================================================
-- 4) DÉFINIR TON MOT DE PASSE ADMIN : dans une NOUVELLE requête (New query),
--    colle la ligne ci-dessous SANS les deux tirets du début, remplace
--    TON_MOT_DE_PASSE, puis « Run ». Relance-la pour changer de mot de passe.
--    Choisis un mot de passe différent de celui de ton compte du site.
--
-- insert into public.admin_secret (id, hash) values (1, extensions.crypt('TON_MOT_DE_PASSE', extensions.gen_salt('bf'))) on conflict (id) do update set hash = excluded.hash;
-- =====================================================================
