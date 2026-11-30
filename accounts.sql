-- =====================================================================
-- Révisions S1 : comptes « réels » centralisés
-- Permet de se connecter depuis n'importe quel appareil, avec
-- récupération du mot de passe réservée à l'administrateur.
--
-- À coller dans Supabase > SQL Editor > New query, puis « Run ».
-- (À faire APRÈS supabase.sql, qui crée la table admin_secret.)
-- Le script peut être relancé sans risque.
--
-- Principes de sécurité :
--  - Le mot de passe n'est stocké que haché (bcrypt), jamais en clair.
--  - La clé de contenu reste « zéro-connaissance » : le serveur ne garde
--    qu'un coffre chiffré (s,i,k) qu'il est incapable d'ouvrir.
--  - La clé publique ne peut qu'appeler les fonctions ci-dessous ;
--    aucun accès direct aux tables (lecture/écriture/suppression).
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.accounts (
  u       text primary key check (char_length(u) between 1 and 40),
  n       text        not null,
  pass    text        not null,             -- bcrypt du mot de passe
  ptok    text        not null,             -- bcrypt d'un jeton de session (tourne à chaque connexion)
  s       text        not null,             -- sel PBKDF2
  i       text        not null,             -- IV AES-GCM
  k       text        not null,             -- clé de contenu chiffrée (coffre)
  created timestamptz not null default now()
);

create table if not exists public.progress (
  u       text primary key references public.accounts(u) on delete cascade,
  data    jsonb       not null default '{}'::jsonb check (pg_column_size(data) < 200000),
  updated timestamptz not null default now()
);

create table if not exists public.app_config (
  key text primary key,
  val text not null
);

alter table public.accounts   enable row level security;
alter table public.progress   enable row level security;
alter table public.app_config enable row level security;
revoke all on public.accounts, public.progress, public.app_config from anon, authenticated;

-- ---- Inscription (nécessite le code d'invitation) -------------------
create or replace function public.acct_signup(p_u text, p_n text, p_pass text, p_invite text, p_s text, p_i text, p_k text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare inv text; tok text;
begin
  if char_length(p_pass) < 8 then raise exception 'short'; end if;
  select val into inv from app_config where key = 'invite';
  if inv is null or inv <> extensions.crypt(p_invite, inv) then perform pg_sleep(0.4); raise exception 'code'; end if;
  if exists (select 1 from accounts where u = lower(p_u)) then raise exception 'taken'; end if;
  tok := encode(extensions.gen_random_bytes(18), 'base64');
  insert into accounts(u, n, pass, ptok, s, i, k)
    values (lower(p_u), p_n, extensions.crypt(p_pass, extensions.gen_salt('bf')),
            extensions.crypt(tok, extensions.gen_salt('bf')), p_s, p_i, p_k);
  return tok;
end $$;

-- ---- Connexion (renvoie le coffre + un jeton de session) -----------
create or replace function public.acct_login(p_u text, p_pass text)
returns table(n text, s text, i text, k text, created timestamptz, token text)
language plpgsql security definer set search_path = public, extensions as $$
declare r accounts%rowtype; tok text;
begin
  select * into r from accounts where u = lower(p_u);
  if not found or r.pass <> extensions.crypt(p_pass, r.pass) then perform pg_sleep(0.4); raise exception 'bad'; end if;
  tok := encode(extensions.gen_random_bytes(18), 'base64');
  update accounts set ptok = extensions.crypt(tok, extensions.gen_salt('bf')) where u = r.u;
  return query select r.n, r.s, r.i, r.k, r.created, tok;
end $$;

-- ---- Progression : lecture et écriture (jeton de session requis) ----
create or replace function public.acct_pull(p_u text, p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare r accounts%rowtype; d jsonb;
begin
  select * into r from accounts where u = lower(p_u);
  if not found or r.ptok <> extensions.crypt(p_token, r.ptok) then raise exception 'bad'; end if;
  select data into d from progress where u = r.u;
  return coalesce(d, '{}'::jsonb);
end $$;

create or replace function public.acct_push(p_u text, p_token text, p_data jsonb)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare r accounts%rowtype;
begin
  select * into r from accounts where u = lower(p_u);
  if not found or r.ptok <> extensions.crypt(p_token, r.ptok) then raise exception 'bad'; end if;
  insert into progress(u, data, updated) values (r.u, p_data, now())
    on conflict (u) do update set data = excluded.data, updated = now();
end $$;

-- ---- Admin : liste des comptes et réinitialisation -----------------
create or replace function public.acct_admin_list(pw text)
returns table(u text, n text, created timestamptz, progress_updated timestamptz)
language plpgsql security definer set search_path = public, extensions as $$
begin
  if not exists (select 1 from admin_secret s where s.hash = extensions.crypt(pw, s.hash)) then perform pg_sleep(1); raise exception 'forbidden'; end if;
  return query select a.u, a.n, a.created, p.updated from accounts a left join progress p on p.u = a.u order by a.created;
end $$;

create or replace function public.acct_admin_reset(pw text, p_u text, p_pass text, p_s text, p_i text, p_k text)
returns void language plpgsql security definer set search_path = public, extensions as $$
begin
  if not exists (select 1 from admin_secret s where s.hash = extensions.crypt(pw, s.hash)) then perform pg_sleep(1); raise exception 'forbidden'; end if;
  update accounts set pass = extensions.crypt(p_pass, extensions.gen_salt('bf')),
                      ptok = extensions.crypt('reset' || clock_timestamp()::text, extensions.gen_salt('bf')),
                      s = p_s, i = p_i, k = p_k
    where u = lower(p_u);
  if not found then raise exception 'nouser'; end if;
end $$;

revoke all on function public.acct_signup(text,text,text,text,text,text,text),
                       public.acct_login(text,text),
                       public.acct_pull(text,text),
                       public.acct_push(text,text,jsonb),
                       public.acct_admin_list(text),
                       public.acct_admin_reset(text,text,text,text,text,text) from public;
grant execute on function public.acct_signup(text,text,text,text,text,text,text),
                          public.acct_login(text,text),
                          public.acct_pull(text,text),
                          public.acct_push(text,text,jsonb),
                          public.acct_admin_list(text),
                          public.acct_admin_reset(text,text,text,text,text,text) to anon;

-- ---- Code d'invitation -------------------------------------------
-- Fixe le code d'invitation utilisé pour créer un compte (ici « SIG »).
-- Change 'SIG' si tu veux un autre code.
insert into public.app_config(key, val)
  values ('invite', extensions.crypt('SIG', extensions.gen_salt('bf')))
  on conflict (key) do update set val = excluded.val;
