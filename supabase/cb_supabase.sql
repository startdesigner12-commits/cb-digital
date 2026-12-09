-- CB digital: tabelas e funções (ficam separadas das tabelas da Rosa, todas com prefixo cb_)
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.cb_usuarios(
  id uuid primary key default gen_random_uuid(),
  nome text not null,
  usuario text not null unique,
  pin_hash text not null,
  nivel text not null default 'Atendente',
  falhas int not null default 0,
  bloqueado_ate timestamptz,
  criado timestamptz not null default now()
);
create table if not exists public.cb_sessoes(
  token text primary key,
  usuario_id uuid not null references public.cb_usuarios(id) on delete cascade,
  criado timestamptz not null default now(),
  expira timestamptz not null default now() + interval '60 days'
);
create table if not exists public.cb_registros(
  tipo text not null,
  id text not null,
  dados jsonb,
  apagado boolean not null default false,
  atualizado timestamptz not null default clock_timestamp(),
  por text,
  primary key(tipo,id)
);
create index if not exists cb_registros_atualizado on public.cb_registros(atualizado);
create sequence if not exists public.cb_seq;

alter table public.cb_usuarios enable row level security;
alter table public.cb_sessoes enable row level security;
alter table public.cb_registros enable row level security;
revoke all on public.cb_usuarios, public.cb_sessoes, public.cb_registros from anon, authenticated;
revoke all on sequence public.cb_seq from anon, authenticated;

-- sessão válida -> usuário
create or replace function public.cb_quem(p_token text) returns public.cb_usuarios
language plpgsql security definer set search_path = public, extensions as $$
declare u public.cb_usuarios;
begin
  select us.* into u from public.cb_sessoes s join public.cb_usuarios us on us.id = s.usuario_id
   where s.token = p_token and s.expira > now();
  if u.id is null then raise exception 'sessao_invalida'; end if;
  return u;
end $$;

create or replace function public.cb_tem_usuarios() returns boolean
language sql security definer set search_path = public as $$ select exists(select 1 from public.cb_usuarios) $$;

create or replace function public.cb_nova_sessao(p_uid uuid) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare t text := encode(extensions.gen_random_bytes(32), 'hex');
begin
  delete from public.cb_sessoes where expira < now();
  insert into public.cb_sessoes(token, usuario_id) values (t, p_uid);
  return t;
end $$;

create or replace function public.cb_primeiro_acesso(p_nome text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u public.cb_usuarios;
begin
  perform pg_advisory_xact_lock(778899);
  if exists(select 1 from public.cb_usuarios) then raise exception 'ja_configurado'; end if;
  if p_pin !~ '^\d{6}$' then raise exception 'pin_invalido'; end if;
  insert into public.cb_usuarios(nome, usuario, pin_hash, nivel)
   values (coalesce(nullif(trim(p_nome),''),'Administrador'), 'cbdigital', extensions.crypt(p_pin, extensions.gen_salt('bf')), 'Administrador')
   returning * into u;
  return jsonb_build_object('token', public.cb_nova_sessao(u.id), 'usuario', jsonb_build_object('id',u.id,'nome',u.nome,'user',u.usuario,'nivel',u.nivel));
end $$;

create or replace function public.cb_login(p_usuario text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u public.cb_usuarios;
begin
  select * into u from public.cb_usuarios where usuario = lower(trim(p_usuario));
  if u.id is null then perform pg_sleep(0.5); return jsonb_build_object('erro','login_invalido'); end if;
  if u.bloqueado_ate is not null and u.bloqueado_ate > now() then return jsonb_build_object('erro','bloqueado'); end if;
  if u.pin_hash <> extensions.crypt(p_pin, u.pin_hash) then
    update public.cb_usuarios set falhas = falhas + 1,
      bloqueado_ate = case when falhas + 1 >= 5 then now() + interval '10 minutes' else null end
     where id = u.id;
    return jsonb_build_object('erro', case when u.falhas + 1 >= 5 then 'bloqueado' else 'login_invalido' end);
  end if;
  update public.cb_usuarios set falhas = 0, bloqueado_ate = null where id = u.id;
  return jsonb_build_object('token', public.cb_nova_sessao(u.id), 'usuario', jsonb_build_object('id',u.id,'nome',u.nome,'user',u.usuario,'nivel',u.nivel));
end $$;

create or replace function public.cb_sair(p_token text) returns void
language sql security definer set search_path = public as $$ delete from public.cb_sessoes where token = p_token $$;

create or replace function public.cb_puxar(p_token text, p_desde timestamptz) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u public.cb_usuarios := public.cb_quem(p_token);
begin
  return jsonb_build_object('agora', clock_timestamp(), 'registros', coalesce((
    select jsonb_agg(jsonb_build_object('tipo',tipo,'id',id,'dados',dados,'apagado',apagado,'atualizado',atualizado) order by atualizado)
      from public.cb_registros where p_desde is null or atualizado > p_desde), '[]'::jsonb));
end $$;

create or replace function public.cb_enviar(p_token text, p_registros jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u public.cb_usuarios := public.cb_quem(p_token); r jsonb;
begin
  for r in select * from jsonb_array_elements(p_registros) loop
    insert into public.cb_registros(tipo, id, dados, apagado, atualizado, por)
     values (r->>'tipo', r->>'id', case when coalesce((r->>'apagado')::boolean,false) then null else r->'dados' end,
             coalesce((r->>'apagado')::boolean,false), clock_timestamp(), u.usuario)
     on conflict (tipo,id) do update set dados = excluded.dados, apagado = excluded.apagado, atualizado = excluded.atualizado, por = excluded.por;
  end loop;
  return jsonb_build_object('ok', true, 'agora', clock_timestamp());
end $$;

create or replace function public.cb_numero(p_token text) returns bigint
language plpgsql security definer set search_path = public as $$
declare u public.cb_usuarios := public.cb_quem(p_token);
begin return nextval('public.cb_seq'); end $$;

create or replace function public.cb_ajusta_numero(p_token text, p_max bigint) returns bigint
language plpgsql security definer set search_path = public as $$
declare u public.cb_usuarios := public.cb_quem(p_token); atual bigint;
begin
  select last_value into atual from public.cb_seq;
  if p_max > atual then perform setval('public.cb_seq', p_max); return p_max; end if;
  return atual;
end $$;

create or replace function public.cb_usuarios_listar(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u public.cb_usuarios := public.cb_quem(p_token);
begin
  return coalesce((select jsonb_agg(jsonb_build_object('id',id,'nome',nome,'user',usuario,'nivel',nivel) order by criado) from public.cb_usuarios), '[]'::jsonb);
end $$;

create or replace function public.cb_usuario_criar(p_token text, p_nome text, p_usuario text, p_pin text, p_nivel text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare u public.cb_usuarios := public.cb_quem(p_token);
begin
  if u.nivel <> 'Administrador' then raise exception 'sem_permissao'; end if;
  if p_pin !~ '^\d{6}$' then raise exception 'pin_invalido'; end if;
  if lower(trim(p_usuario)) in ('cadu','cbdigital') or exists(select 1 from public.cb_usuarios where usuario = lower(trim(p_usuario))) then raise exception 'usuario_existe'; end if;
  insert into public.cb_usuarios(nome, usuario, pin_hash, nivel)
   values (trim(p_nome), lower(trim(p_usuario)), extensions.crypt(p_pin, extensions.gen_salt('bf')),
           case when p_nivel in ('Administrador','Atendente','Produção') then p_nivel else 'Atendente' end);
end $$;

create or replace function public.cb_usuario_remover(p_token text, p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare u public.cb_usuarios := public.cb_quem(p_token);
begin
  if u.nivel <> 'Administrador' then raise exception 'sem_permissao'; end if;
  if p_id = u.id then raise exception 'nao_pode_remover_a_si'; end if;
  if (select usuario from public.cb_usuarios where id = p_id) = 'cbdigital' then raise exception 'nao_pode_remover_admin'; end if;
  delete from public.cb_usuarios where id = p_id;
end $$;

create or replace function public.cb_usuario_pin(p_token text, p_id uuid, p_atual text, p_novo text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare u public.cb_usuarios := public.cb_quem(p_token); alvo public.cb_usuarios;
begin
  if p_novo !~ '^\d{6}$' then raise exception 'pin_invalido'; end if;
  select * into alvo from public.cb_usuarios where id = p_id;
  if alvo.id is null then raise exception 'usuario_nao_encontrado'; end if;
  if alvo.id = u.id then
    if u.pin_hash <> extensions.crypt(coalesce(p_atual,''), u.pin_hash) then raise exception 'pin_atual_incorreto'; end if;
  elsif u.nivel <> 'Administrador' then raise exception 'sem_permissao';
  end if;
  update public.cb_usuarios set pin_hash = extensions.crypt(p_novo, extensions.gen_salt('bf')), falhas = 0, bloqueado_ate = null where id = p_id;
  delete from public.cb_sessoes where usuario_id = p_id and token <> p_token;
end $$;

revoke all on function public.cb_quem(text), public.cb_nova_sessao(uuid) from public, anon, authenticated;
grant execute on function public.cb_tem_usuarios(), public.cb_primeiro_acesso(text,text), public.cb_login(text,text), public.cb_sair(text),
  public.cb_puxar(text,timestamptz), public.cb_enviar(text,jsonb), public.cb_numero(text), public.cb_ajusta_numero(text,bigint),
  public.cb_usuarios_listar(text), public.cb_usuario_criar(text,text,text,text,text), public.cb_usuario_remover(text,uuid),
  public.cb_usuario_pin(text,uuid,text,text) to anon, authenticated;
