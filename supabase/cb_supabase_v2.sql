-- CB digital v2: bases separadas (cb = dados reais da CB, teste = acesso de teste do Cadu)
alter table public.cb_usuarios add column if not exists base text not null default 'cb';
alter table public.cb_registros add column if not exists base text not null default 'cb';
alter table public.cb_registros drop constraint if exists cb_registros_pkey;
alter table public.cb_registros add primary key (base, tipo, id);
create sequence if not exists public.cb_seq_teste;
revoke all on sequence public.cb_seq_teste from anon, authenticated;

create or replace function public.cb_tem_usuarios() returns boolean
language sql security definer set search_path = public as $$ select exists(select 1 from public.cb_usuarios where usuario = 'cbdigital' and base = 'cb') $$;

create or replace function public.cb_usr_json(u public.cb_usuarios) returns jsonb
language sql security definer set search_path = public as $$ select jsonb_build_object('id',u.id,'nome',u.nome,'user',u.usuario,'nivel',u.nivel,'base',u.base) $$;
revoke all on function public.cb_usr_json(public.cb_usuarios) from public, anon, authenticated;

create or replace function public.cb_primeiro_acesso(p_nome text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u public.cb_usuarios;
begin
  perform pg_advisory_xact_lock(778899);
  if exists(select 1 from public.cb_usuarios where usuario = 'cbdigital' and base = 'cb') then raise exception 'ja_configurado'; end if;
  if p_pin !~ '^\d{6}$' then raise exception 'pin_invalido'; end if;
  insert into public.cb_usuarios(nome, usuario, pin_hash, nivel, base)
   values (coalesce(nullif(trim(p_nome),''),'Administrador'), 'cbdigital', extensions.crypt(p_pin, extensions.gen_salt('bf')), 'Administrador', 'cb')
   returning * into u;
  return jsonb_build_object('token', public.cb_nova_sessao(u.id), 'usuario', public.cb_usr_json(u));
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
  return jsonb_build_object('token', public.cb_nova_sessao(u.id), 'usuario', public.cb_usr_json(u));
end $$;

create or replace function public.cb_puxar(p_token text, p_desde timestamptz) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u public.cb_usuarios := public.cb_quem(p_token);
begin
  return jsonb_build_object('agora', clock_timestamp(), 'registros', coalesce((
    select jsonb_agg(jsonb_build_object('tipo',tipo,'id',id,'dados',dados,'apagado',apagado,'atualizado',atualizado) order by atualizado)
      from public.cb_registros where base = u.base and (p_desde is null or atualizado > p_desde)), '[]'::jsonb));
end $$;

create or replace function public.cb_enviar(p_token text, p_registros jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u public.cb_usuarios := public.cb_quem(p_token); r jsonb;
begin
  for r in select * from jsonb_array_elements(p_registros) loop
    insert into public.cb_registros(base, tipo, id, dados, apagado, atualizado, por)
     values (u.base, r->>'tipo', r->>'id', case when coalesce((r->>'apagado')::boolean,false) then null else r->'dados' end,
             coalesce((r->>'apagado')::boolean,false), clock_timestamp(), u.usuario)
     on conflict (base,tipo,id) do update set dados = excluded.dados, apagado = excluded.apagado, atualizado = excluded.atualizado, por = excluded.por;
  end loop;
  return jsonb_build_object('ok', true, 'agora', clock_timestamp());
end $$;

create or replace function public.cb_numero(p_token text) returns bigint
language plpgsql security definer set search_path = public as $$
declare u public.cb_usuarios := public.cb_quem(p_token);
begin
  if u.base = 'teste' then return nextval('public.cb_seq_teste'); end if;
  return nextval('public.cb_seq');
end $$;

create or replace function public.cb_ajusta_numero(p_token text, p_max bigint) returns bigint
language plpgsql security definer set search_path = public as $$
declare u public.cb_usuarios := public.cb_quem(p_token); atual bigint;
begin
  if u.base = 'teste' then
    select last_value into atual from public.cb_seq_teste;
    if p_max > atual then perform setval('public.cb_seq_teste', p_max); return p_max; end if;
  else
    select last_value into atual from public.cb_seq;
    if p_max > atual then perform setval('public.cb_seq', p_max); return p_max; end if;
  end if;
  return atual;
end $$;

create or replace function public.cb_usuarios_listar(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u public.cb_usuarios := public.cb_quem(p_token);
begin
  return coalesce((select jsonb_agg(jsonb_build_object('id',id,'nome',nome,'user',usuario,'nivel',nivel) order by criado) from public.cb_usuarios where base = u.base), '[]'::jsonb);
end $$;

create or replace function public.cb_usuario_criar(p_token text, p_nome text, p_usuario text, p_pin text, p_nivel text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare u public.cb_usuarios := public.cb_quem(p_token);
begin
  if u.nivel <> 'Administrador' then raise exception 'sem_permissao'; end if;
  if p_pin !~ '^\d{6}$' then raise exception 'pin_invalido'; end if;
  if lower(trim(p_usuario)) in ('cadu','cbdigital') or exists(select 1 from public.cb_usuarios where usuario = lower(trim(p_usuario))) then raise exception 'usuario_existe'; end if;
  insert into public.cb_usuarios(nome, usuario, pin_hash, nivel, base)
   values (trim(p_nome), lower(trim(p_usuario)), extensions.crypt(p_pin, extensions.gen_salt('bf')),
           case when p_nivel in ('Administrador','Atendente','Produção') then p_nivel else 'Atendente' end, u.base);
end $$;

create or replace function public.cb_usuario_remover(p_token text, p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare u public.cb_usuarios := public.cb_quem(p_token); alvo public.cb_usuarios;
begin
  if u.nivel <> 'Administrador' then raise exception 'sem_permissao'; end if;
  if p_id = u.id then raise exception 'nao_pode_remover_a_si'; end if;
  select * into alvo from public.cb_usuarios where id = p_id;
  if alvo.base <> u.base then raise exception 'sem_permissao'; end if;
  if alvo.usuario in ('cbdigital','cadu') then raise exception 'nao_pode_remover_admin'; end if;
  delete from public.cb_usuarios where id = p_id;
end $$;

create or replace function public.cb_usuario_pin(p_token text, p_id uuid, p_atual text, p_novo text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare u public.cb_usuarios := public.cb_quem(p_token); alvo public.cb_usuarios;
begin
  if p_novo !~ '^\d{6}$' then raise exception 'pin_invalido'; end if;
  select * into alvo from public.cb_usuarios where id = p_id;
  if alvo.id is null or alvo.base <> u.base then raise exception 'usuario_nao_encontrado'; end if;
  if alvo.id = u.id then
    if u.pin_hash <> extensions.crypt(coalesce(p_atual,''), u.pin_hash) then raise exception 'pin_atual_incorreto'; end if;
  elsif u.nivel <> 'Administrador' then raise exception 'sem_permissao';
  end if;
  update public.cb_usuarios set pin_hash = extensions.crypt(p_novo, extensions.gen_salt('bf')), falhas = 0, bloqueado_ate = null where id = p_id;
  delete from public.cb_sessoes where usuario_id = p_id and token <> p_token;
end $$;

-- (o usuário de teste é criado à parte, o PIN não fica no repositório)
