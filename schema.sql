-- =====================================================================
--  ZORRO · PANEL — ESQUEMA CONSOLIDADO (referencia única)
-- =====================================================================
--  Este archivo reemplaza a device.sql, security.sql y migration3..10.sql.
--  Refleja el estado REAL de la base de datos del proyecto "zorro" al
--  2026-12-28. Es idempotente: se puede correr completo en el SQL Editor
--  de Supabase sin romper lo existente (usa IF NOT EXISTS / CREATE OR
--  REPLACE). La base de datos en vivo es la fuente de verdad.
--
--  Orden de las secciones:
--    1. Extensiones
--    2. Tablas
--    3. RLS + revocar acceso directo de la llave pública
--    4. Helpers de autenticación
--    5. Setup / login / sesión
--    6. Estado (zorro_state)
--    7. Acciones de admin (revendedores, créditos, vouchers, recargas)
--    8. Acciones de revendedor
--    9. Gestión de decos (panel)
--   10. Tienda de apps
--   11. Funciones del deco / APK (llave pública)
--   12. Permisos (grants a anon/authenticated)
--   13. Storage (bucket de APKs) — nota de seguridad
-- =====================================================================


-- =====================================================================
-- 1. EXTENSIONES
-- =====================================================================
create extension if not exists pgcrypto with schema extensions;


-- =====================================================================
-- 2. TABLAS
-- =====================================================================

create table if not exists admins (
  id        uuid primary key default gen_random_uuid(),
  usuario   text not null,
  pass_hash text not null,
  creado    timestamptz default now()
);

create table if not exists resellers (
  id        uuid primary key default gen_random_uuid(),
  nombre    text not null,
  usuario   text not null,
  pass_hash text not null,
  ilimitado boolean default false,
  creditos  integer default 0,
  nivel     text default 'bronce',
  estado    text default 'activo',
  codigo    text,
  padre_id  uuid,
  creado    timestamptz default now()
);

create table if not exists decos (
  id            uuid primary key default gen_random_uuid(),
  mac           text not null,
  operador      text,
  reseller_id   uuid references resellers(id),
  estado        text default 'pendiente',
  cobrado       boolean default false,
  vivo          text default 'ok',
  ultimo_latido timestamptz,
  creado        timestamptz default now(),
  device_token  text,
  telemetria    jsonb,
  pantalla      text,          -- última captura (jpeg base64)
  watch_until   timestamptz,   -- hasta cuándo el deco debe capturar
  alias         text,          -- nombre que le pone el dueño
  apps_deco     jsonb          -- lista de apps instaladas que reporta el deco
);
create index if not exists decos_device_token_idx on decos(device_token);

create table if not exists ordenes (
  id         uuid primary key default gen_random_uuid(),
  deco_id    uuid references decos(id),
  tipo       text not null,
  payload    jsonb,
  estado     text default 'pendiente',   -- pendiente / enviada / hecha / fallida
  resultado  text,
  creado     timestamptz default now(),
  ejecutado  timestamptz,
  enviada_at timestamptz
);

create table if not exists vouchers (
  id        uuid primary key default gen_random_uuid(),
  codigo    text not null,
  creditos  integer not null,
  usado     boolean default false,
  usado_por text,
  creado    timestamptz default now()
);

create table if not exists recargas (
  id          uuid primary key default gen_random_uuid(),
  reseller_id uuid references resellers(id),
  monto       integer,
  referencia  text,
  estado      text default 'pendiente',   -- pendiente / aprobada / rechazada
  acreditado  integer,
  creado      timestamptz default now()
);

create table if not exists accesos (
  id     uuid primary key default gen_random_uuid(),
  nombre text,
  rol    text,
  creado timestamptz default now()
);

create table if not exists sesiones (
  token   text primary key,
  user_id uuid,
  rol     text,
  nombre  text,
  creado  timestamptz default now(),
  expira  timestamptz default now() + interval '30 days'
);

create table if not exists apps (
  id          uuid primary key default gen_random_uuid(),
  nombre      text not null,
  paquete     text,
  url         text not null,
  descripcion text,
  orden       integer default 0,
  activa      boolean default true,
  creado      timestamptz default now(),
  reseller_id uuid references resellers(id)   -- null = app global (admin)
);

create table if not exists logs (
  id      uuid primary key default gen_random_uuid(),
  deco_id uuid references decos(id),
  nivel   text default 'info',   -- info / warn / error
  msg     text,
  creado  timestamptz default now()
);
create index if not exists logs_deco_idx on logs(deco_id, creado desc);

create table if not exists app_version (
  id          int primary key default 1,
  codigo      int not null default 1,   -- versionCode del APK
  nombre      text,                      -- nombre visible (ej: 1.1)
  url         text,                      -- URL del APK a instalar
  notas       text,                      -- novedades
  actualizado timestamptz default now(),
  constraint app_version_una check (id=1)
);
insert into app_version(id,codigo,nombre) values(1,1,'1.0') on conflict (id) do nothing;


-- =====================================================================
-- 3. RLS: activar en todas las tablas y quitar acceso directo
--    (sin políticas = nadie entra con la llave pública; todo pasa
--     por las funciones security definer de abajo)
-- =====================================================================
alter table admins    enable row level security;
alter table resellers enable row level security;
alter table decos     enable row level security;
alter table ordenes   enable row level security;
alter table vouchers  enable row level security;
alter table recargas  enable row level security;
alter table accesos   enable row level security;
alter table sesiones  enable row level security;
alter table apps      enable row level security;
alter table logs      enable row level security;
alter table app_version enable row level security;

revoke all on admins, resellers, decos, ordenes, vouchers, recargas,
  accesos, sesiones, apps, logs, app_version from anon, authenticated;


-- =====================================================================
-- 4. HELPERS DE AUTENTICACIÓN (privados)
-- =====================================================================

-- Valida un token de sesión (login de admin/revendedor)
create or replace function _zorro_auth(p_token text)
returns sesiones language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin
  select * into s from sesiones where token=p_token and expira>now();
  if not found then raise exception 'AUTH'; end if;
  return s;
end;$$;
revoke all on function _zorro_auth(text) from public, anon, authenticated;

-- Valida el token propio de un deco (APK)
create or replace function _zorro_deco(p_token text)
returns decos language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin
  select * into d from decos where device_token=p_token;
  if not found then raise exception 'DEVICE_AUTH'; end if;
  return d;
end;$$;
revoke all on function _zorro_deco(text) from public, anon, authenticated;


-- =====================================================================
-- 5. SETUP / LOGIN / SESIÓN
-- =====================================================================

-- ¿Falta crear el super admin?
create or replace function zorro_needs_setup()
returns boolean language sql security definer set search_path=public,extensions,pg_temp as $$
  select (select count(*) from admins)=0;
$$;

-- Login (bcrypt). Admite admin o revendedor.
create or replace function zorro_login(p_usuario text, p_password text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare a admins; r resellers; tok text; sid uuid; role text; nm text;
begin
  select * into a from admins where lower(usuario)=lower(p_usuario);
  if found and a.pass_hash = crypt(p_password, a.pass_hash) then
    sid:=a.id; role:='admin'; nm:=a.usuario;
  else
    select * into r from resellers where lower(usuario)=lower(p_usuario);
    if found and r.pass_hash = crypt(p_password, r.pass_hash) then
      if r.estado<>'activo' then raise exception 'SUSPENDIDO'; end if;
      sid:=r.id; role:='reseller'; nm:=r.nombre;
    else
      raise exception 'LOGIN';
    end if;
  end if;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into sesiones(token,user_id,rol,nombre) values(tok,sid,role,nm);
  insert into accesos(nombre,rol) values(nm,role);
  return json_build_object('token',tok,'role',role,'name',nm,'id',sid);
end;$$;

-- Crear super admin (solo si no existe ninguno).
-- SEGURIDAD: el EXECUTE de esta función está revocado de la llave pública
-- (ver sección 12); úsala solo desde el SQL Editor cuando haga falta.
create or replace function zorro_bootstrap_admin(p_usuario text, p_password text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
begin
  if (select count(*) from admins)>0 then raise exception 'YA_EXISTE'; end if;
  insert into admins(usuario,pass_hash) values(p_usuario, crypt(p_password, gen_salt('bf')));
  return zorro_login(p_usuario,p_password);
end;$$;

-- Cerrar sesión
create or replace function zorro_logout(p_token text)
returns void language sql security definer set search_path=public,extensions,pg_temp as $$
  delete from sesiones where token=p_token;
$$;


-- =====================================================================
-- 6. ESTADO (lo que cada rol puede ver, filtrado)
-- =====================================================================
create or replace function zorro_state(p_token text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin
  s:=_zorro_auth(p_token);
  if s.rol='admin' then
    return json_build_object(
      'role','admin','name',s.nombre,
      'resellers',(select coalesce(json_agg(x),'[]'::json) from (select id,nombre,usuario,ilimitado,creditos,nivel,estado,codigo,creado from resellers order by creado) x),
      'decos',(select coalesce(json_agg(x),'[]'::json) from (select id,mac,alias,operador,reseller_id,estado,cobrado,vivo,ultimo_latido,telemetria,creado from decos order by creado) x),
      'recargas',(select coalesce(json_agg(x),'[]'::json) from (select id,reseller_id,monto,referencia,estado,acreditado,creado from recargas order by creado desc) x),
      'vouchers',(select coalesce(json_agg(x),'[]'::json) from (select id,codigo,creditos,usado,usado_por,creado from vouchers order by creado desc) x),
      'accesos',(select coalesce(json_agg(x),'[]'::json) from (select nombre,rol,creado from accesos order by creado desc limit 60) x),
      'apps',(select coalesce(json_agg(x),'[]'::json) from (select a.id,a.nombre,a.paquete,a.url,a.descripcion,a.activa,a.reseller_id,coalesce(r.nombre,'Global (admin)') as dueno,true as propia,a.creado from apps a left join resellers r on r.id=a.reseller_id order by a.creado) x)
    );
  else
    return json_build_object(
      'role','reseller','name',s.nombre,
      'me',(select json_build_object('id',id,'nombre',nombre,'creditos',creditos,'ilimitado',ilimitado,'nivel',nivel,'estado',estado) from resellers where id=s.user_id),
      'decos',(select coalesce(json_agg(x),'[]'::json) from (select id,mac,alias,operador,reseller_id,estado,cobrado,vivo,ultimo_latido,telemetria,creado from decos where reseller_id=s.user_id order by creado) x),
      'recargas',(select coalesce(json_agg(x),'[]'::json) from (select id,reseller_id,monto,referencia,estado,acreditado,creado from recargas where reseller_id=s.user_id order by creado desc) x),
      'apps',(select coalesce(json_agg(x),'[]'::json) from (select id,nombre,paquete,url,descripcion,activa,reseller_id,(reseller_id=s.user_id) as propia,case when reseller_id is null then 'Global (admin)' else 'Mía' end as dueno,creado from apps where reseller_id=s.user_id or reseller_id is null order by creado) x)
    );
  end if;
end;$$;


-- =====================================================================
-- 7. ACCIONES DE ADMIN
-- =====================================================================

create or replace function zorro_add_reseller(p_token text,p_nombre text,p_usuario text,p_password text,p_ilimitado boolean,p_creditos int,p_nivel text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin
  s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  insert into resellers(nombre,usuario,pass_hash,ilimitado,creditos,nivel,estado,codigo)
    values(p_nombre,p_usuario,crypt(p_password,gen_salt('bf')),coalesce(p_ilimitado,false),coalesce(p_creditos,0),coalesce(p_nivel,'bronce'),'activo','ZR-'||upper(substr(md5(random()::text),1,5)));
  return json_build_object('ok',true);
exception when unique_violation then raise exception 'USUARIO_EXISTE';
end;$$;

create or replace function zorro_add_credits(p_token text,p_id uuid,p_delta int)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  update resellers set creditos=coalesce(creditos,0)+p_delta, ilimitado=false where id=p_id;
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_set_credit_mode(p_token text,p_id uuid,p_ilimitado boolean,p_creditos int)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  if p_ilimitado then update resellers set ilimitado=true where id=p_id;
  else update resellers set ilimitado=false, creditos=coalesce(p_creditos,0) where id=p_id; end if;
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_toggle_reseller(p_token text,p_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  update resellers set estado=case when estado='activo' then 'suspendido' else 'activo' end where id=p_id;
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_reset_pass(p_token text,p_id uuid,p_password text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  update resellers set pass_hash=crypt(p_password,gen_salt('bf')) where id=p_id;
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_gen_voucher(p_token text,p_creditos int)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; cod text;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  cod:='ZV-'||upper(substr(md5(random()::text),1,6));
  insert into vouchers(codigo,creditos) values(cod,p_creditos);
  return json_build_object('ok',true,'codigo',cod,'creditos',p_creditos);
end;$$;

create or replace function zorro_approve_recharge(p_token text,p_id uuid,p_creditos int)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; rc recargas;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  select * into rc from recargas where id=p_id; if not found then raise exception 'NO_EXISTE'; end if;
  update resellers set creditos=coalesce(creditos,0)+p_creditos, ilimitado=false where id=rc.reseller_id;
  update recargas set estado='aprobada', acreditado=p_creditos where id=p_id;
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_reject_recharge(p_token text,p_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  update recargas set estado='rechazada' where id=p_id;
  return json_build_object('ok',true);
end;$$;


-- =====================================================================
-- 8. ACCIONES DE REVENDEDOR
-- =====================================================================

create or replace function zorro_pedir_recarga(p_token text,p_monto int,p_referencia text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'reseller' then raise exception 'FORBIDDEN'; end if;
  insert into recargas(reseller_id,monto,referencia,estado) values(s.user_id,p_monto,p_referencia,'pendiente');
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_canjear_voucher(p_token text,p_codigo text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; v vouchers;
begin s:=_zorro_auth(p_token); if s.rol<>'reseller' then raise exception 'FORBIDDEN'; end if;
  select * into v from vouchers where upper(codigo)=upper(p_codigo) and not usado for update;
  if not found then raise exception 'VOUCHER_INVALIDO'; end if;
  update resellers set creditos=coalesce(creditos,0)+v.creditos, ilimitado=false where id=s.user_id;
  update vouchers set usado=true, usado_por=s.nombre where id=v.id;
  return json_build_object('ok',true,'creditos',v.creditos);
end;$$;


-- =====================================================================
-- 9. GESTIÓN DE DECOS (panel)
-- =====================================================================

-- Alta manual de un deco. Admin: cualquiera (autorizado). Revendedor: suyo (pendiente).
create or replace function zorro_add_deco(p_token text,p_mac text,p_operador text,p_reseller_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; rid uuid; est text;
begin s:=_zorro_auth(p_token);
  if s.rol='reseller' then rid:=s.user_id; est:='pendiente'; else rid:=p_reseller_id; est:='autorizado'; end if;
  insert into decos(mac,operador,reseller_id,estado,cobrado,vivo) values(p_mac,p_operador,rid,est,false,'ok');
  return json_build_object('ok',true);
end;$$;

-- Vincular (autorizar) el deco — gratis, no cobra crédito.
create or replace function zorro_deco_approve(p_token text, p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin
  s:=_zorro_auth(p_token);
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  update decos set estado='autorizado' where id=p_deco_id;
  return json_build_object('ok',true);
end;$$;

-- Desbloquear eligiendo compañía — cobra 1 crédito la 1ª vez (si no es ilimitado).
-- Fija el operador y manda la orden 'desbloquear' con la compañía en el payload.
create or replace function zorro_deco_desbloquear(p_token text, p_deco_id uuid, p_operador text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos; r resellers;
begin
  s:=_zorro_auth(p_token);
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  if not d.cobrado and d.reseller_id is not null then
    select * into r from resellers where id=d.reseller_id;
    if found and not r.ilimitado then
      if coalesce(r.creditos,0) < 1 then raise exception 'SIN_CREDITOS'; end if;
      update resellers set creditos=creditos-1 where id=r.id;
    end if;
    update decos set cobrado=true where id=p_deco_id;
  end if;
  update decos set estado='autorizado', operador=coalesce(p_operador,operador) where id=p_deco_id;
  insert into ordenes(deco_id,tipo,payload,estado)
    values(p_deco_id,'desbloquear',json_build_object('operador',p_operador)::jsonb,'pendiente');
  return json_build_object('ok',true);
end;$$;

-- Cambiar estado del deco (y mandar 'bloquear' si corresponde).
create or replace function zorro_deco_set(p_token text,p_deco_id uuid,p_estado text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  update decos set estado=p_estado where id=p_deco_id;
  if p_estado='bloqueado' then insert into ordenes(deco_id,tipo,estado) values(p_deco_id,'bloquear','pendiente'); end if;
  return json_build_object('ok',true);
end;$$;

-- Mandar orden de reparación.
create or replace function zorro_deco_repair(p_token text,p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin s:=_zorro_auth(p_token);
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol='reseller' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  insert into ordenes(deco_id,tipo,estado) values(p_deco_id,'reparar','pendiente');
  return json_build_object('ok',true);
end;$$;

-- Ponerle nombre (alias) a un deco.
create or replace function zorro_deco_rename(p_token text,p_deco_id uuid,p_alias text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin s:=_zorro_auth(p_token);
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  update decos set alias=left(p_alias,60) where id=p_deco_id;
  return json_build_object('ok',true);
end;$$;

-- Borrar un deco (solo admin).
create or replace function zorro_del_deco(p_token text,p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  delete from decos where id=p_deco_id;
  return json_build_object('ok',true);
end;$$;

-- Orden genérica al deco. Tipos permitidos (no incluye bloquear/desbloquear,
-- que van por sus propias funciones que cobran crédito).
create or replace function zorro_deco_orden(p_token text,p_deco_id uuid,p_tipo text,p_payload jsonb)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin
  s:=_zorro_auth(p_token);
  if p_tipo not in ('instalar','limpiar','reiniciar','reparar',
                    'conectar','diagnostico','instalar_shizuku','milauncher',
                    'listar','desinstalar') then raise exception 'TIPO_INVALIDO'; end if;
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  insert into ordenes(deco_id,tipo,payload,estado) values(p_deco_id,p_tipo,p_payload,'pendiente');
  return json_build_object('ok',true);
end;$$;

-- Ver pantalla (tipo AnyDesk): activa la captura por ~30s.
create or replace function zorro_deco_watch(p_token text,p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin s:=_zorro_auth(p_token);
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  update decos set watch_until=now()+interval '30 seconds' where id=p_deco_id;
  return json_build_object('ok',true);
end;$$;

-- El panel lee la captura (y mantiene vivo el "watch" mientras miran).
create or replace function zorro_deco_screen_get(p_token text,p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin s:=_zorro_auth(p_token);
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  update decos set watch_until=now()+interval '20 seconds' where id=p_deco_id;
  return json_build_object('ok',true,'img',d.pantalla);
end;$$;

-- Control remoto: toque (tap) o tecla (key).
create or replace function zorro_deco_input(p_token text,p_deco_id uuid,p_modo text,p_x int,p_y int,p_key text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin s:=_zorro_auth(p_token);
  if p_modo not in ('tap','key') then raise exception 'MODO_INVALIDO'; end if;
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  insert into ordenes(deco_id,tipo,payload,estado)
    values(p_deco_id,'input',json_build_object('modo',p_modo,'x',p_x,'y',p_y,'key',p_key)::jsonb,'pendiente');
  return json_build_object('ok',true);
end;$$;

-- El panel lee la lista de apps instaladas que reportó el deco.
create or replace function zorro_deco_apps(p_token text, p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin
  s:=_zorro_auth(p_token);
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  return coalesce(d.apps_deco,'[]'::json);
end;$$;

-- Historial de un deco: últimas órdenes + últimos logs.
create or replace function zorro_deco_historial(p_token text, p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin
  s:=_zorro_auth(p_token);
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  return json_build_object(
    'ordenes',(select coalesce(json_agg(x),'[]'::json) from
      (select id,tipo,payload,estado,resultado,creado,enviada_at,ejecutado from ordenes where deco_id=p_deco_id order by creado desc limit 100) x),
    'logs',(select coalesce(json_agg(x),'[]'::json) from
      (select id,nivel,msg,creado from logs where deco_id=p_deco_id order by creado desc limit 100) x)
  );
end;$$;

-- Lee logs (de un deco, o de todos los del rol).
create or replace function zorro_logs(p_token text, p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin
  s:=_zorro_auth(p_token);
  if p_deco_id is not null then
    if s.rol<>'admin' and not exists(select 1 from decos where id=p_deco_id and reseller_id=s.user_id)
      then raise exception 'FORBIDDEN'; end if;
    return (select coalesce(json_agg(x),'[]'::json) from
      (select l.id,l.deco_id,l.nivel,l.msg,l.creado,d.mac from logs l join decos d on d.id=l.deco_id
       where l.deco_id=p_deco_id order by l.creado desc limit 100) x);
  elsif s.rol='admin' then
    return (select coalesce(json_agg(x),'[]'::json) from
      (select l.id,l.deco_id,l.nivel,l.msg,l.creado,d.mac from logs l join decos d on d.id=l.deco_id
       order by l.creado desc limit 120) x);
  else
    return (select coalesce(json_agg(x),'[]'::json) from
      (select l.id,l.deco_id,l.nivel,l.msg,l.creado,d.mac from logs l join decos d on d.id=l.deco_id
       where d.reseller_id=s.user_id order by l.creado desc limit 120) x);
  end if;
end;$$;


-- =====================================================================
-- 10. TIENDA DE APPS
-- =====================================================================

-- Agregar app: admin = global (reseller_id null), revendedor = suya.
create or replace function zorro_app_add(p_token text,p_nombre text,p_paquete text,p_url text,p_descripcion text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; rid uuid;
begin s:=_zorro_auth(p_token);
  if s.rol='admin' then rid:=null;
  elsif s.rol='reseller' then rid:=s.user_id;
  else raise exception 'FORBIDDEN'; end if;
  insert into apps(nombre,paquete,url,descripcion,reseller_id) values(p_nombre,p_paquete,p_url,p_descripcion,rid);
  return json_build_object('ok',true);
end;$$;

-- Toggle / borrar: admin cualquiera, revendedor solo las suyas.
create or replace function zorro_app_toggle(p_token text,p_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; a apps;
begin s:=_zorro_auth(p_token);
  select * into a from apps where id=p_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and a.reseller_id is distinct from s.user_id then raise exception 'FORBIDDEN'; end if;
  update apps set activa=not activa where id=p_id;
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_app_del(p_token text,p_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; a apps;
begin s:=_zorro_auth(p_token);
  select * into a from apps where id=p_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and a.reseller_id is distinct from s.user_id then raise exception 'FORBIDDEN'; end if;
  delete from apps where id=p_id;
  return json_build_object('ok',true);
end;$$;

-- Tienda del deco: apps globales + las de SU revendedor (el launcher las muestra).
create or replace function zorro_apps(p_device_token text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin d:=_zorro_deco(p_device_token);
  return (select coalesce(json_agg(x),'[]'::json) from
    (select nombre,paquete,url,descripcion from apps where activa and (reseller_id is null or reseller_id=d.reseller_id) order by orden,creado) x);
end;$$;

-- Variante heredada sin token (todas las apps activas). Se conserva por compatibilidad.
create or replace function zorro_apps()
returns json language sql security definer set search_path=public,extensions,pg_temp as $$
  select coalesce(json_agg(x),'[]'::json) from
    (select nombre,paquete,url,descripcion from apps where activa order by orden,creado) x;
$$;


-- =====================================================================
-- 11. FUNCIONES DEL DECO / APK (las llama la llave pública del dispositivo)
-- =====================================================================

-- El deco se registra y obtiene/renueva su device_token.
create or replace function zorro_deco_register(p_mac text, p_operador text, p_codigo text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos; rid uuid; tok text;
begin
  if p_codigo is not null and length(trim(p_codigo))>0 then
    select id into rid from resellers where upper(codigo)=upper(trim(p_codigo));
  end if;
  select * into d from decos where mac=p_mac;
  tok:=encode(gen_random_bytes(24),'hex');
  if found then
    update decos set device_token=tok, operador=coalesce(p_operador,operador),
      reseller_id=coalesce(reseller_id,rid), vivo='ok', ultimo_latido=now() where id=d.id;
  else
    insert into decos(mac,operador,reseller_id,estado,cobrado,vivo,device_token,ultimo_latido)
      values(p_mac,p_operador,rid,'pendiente',false,'ok',tok,now());
  end if;
  return json_build_object('ok',true,'device_token',tok);
end;$$;

-- Heartbeat + telemetría (RAM, almacenamiento, temperatura, etc.).
create or replace function zorro_deco_heartbeat(p_device_token text, p_telemetria jsonb)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin
  d:=_zorro_deco(p_device_token);
  update decos set ultimo_latido=now(), vivo='ok', telemetria=coalesce(p_telemetria,telemetria) where id=d.id;
  return json_build_object('ok',true,'estado',d.estado);
end;$$;

-- El deco pide sus órdenes pendientes (y si debe capturar la pantalla).
create or replace function zorro_deco_poll(p_device_token text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin
  d:=_zorro_deco(p_device_token);
  update decos set ultimo_latido=now(), vivo='ok' where id=d.id;
  update ordenes set estado='enviada', enviada_at=now() where deco_id=d.id and estado='pendiente';
  return json_build_object('ok',true,'estado',d.estado,
    'watch',(d.watch_until is not null and d.watch_until>now()),
    'ordenes',(select coalesce(json_agg(x),'[]'::json) from
      (select id,tipo,payload from ordenes where deco_id=d.id and estado='enviada' order by creado) x));
end;$$;

-- El deco reporta el resultado de una orden.
create or replace function zorro_deco_report(p_device_token text, p_orden_id uuid, p_ok boolean, p_resultado text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin
  d:=_zorro_deco(p_device_token);
  update ordenes set estado=case when p_ok then 'hecha' else 'fallida' end,
    resultado=p_resultado, ejecutado=now()
    where id=p_orden_id and deco_id=d.id;
  return json_build_object('ok',true);
end;$$;

-- El deco sube su captura de pantalla.
create or replace function zorro_deco_screen(p_device_token text,p_img text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin d:=_zorro_deco(p_device_token);
  update decos set pantalla=p_img, ultimo_latido=now() where id=d.id;
  return json_build_object('ok',true);
end;$$;

-- El deco reporta un log/evento (se conservan los últimos 200 por deco).
create or replace function zorro_deco_log(p_device_token text, p_nivel text, p_msg text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin
  d:=_zorro_deco(p_device_token);
  insert into logs(deco_id,nivel,msg) values(d.id,coalesce(p_nivel,'info'),left(p_msg,2000));
  delete from logs where deco_id=d.id and id not in
    (select id from logs where deco_id=d.id order by creado desc limit 200);
  return json_build_object('ok',true);
end;$$;

-- El deco reporta su lista de apps instaladas (tras la orden 'listar').
create or replace function zorro_deco_apps_report(p_device_token text, p_apps jsonb)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin
  d:=_zorro_deco(p_device_token);
  update decos set apps_deco=coalesce(p_apps,'[]'::jsonb), ultimo_latido=now() where id=d.id;
  return json_build_object('ok',true);
end;$$;


-- =====================================================================
-- 11b. VERSIÓN DEL APK (autoactualización del comunicador)
-- =====================================================================

-- Pública: el deco (y el panel) consultan la última versión publicada.
create or replace function zorro_app_version()
returns json language sql security definer set search_path=public,extensions,pg_temp as $$
  select json_build_object('codigo',codigo,'nombre',nombre,'url',url,'notas',notas,'actualizado',actualizado)
  from app_version where id=1;
$$;

-- Admin: publica una nueva versión (dispara la autoactualización en los decos).
create or replace function zorro_set_app_version(p_token text,p_codigo int,p_nombre text,p_url text,p_notas text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  update app_version set codigo=p_codigo, nombre=coalesce(p_nombre,nombre), url=coalesce(p_url,url),
    notas=p_notas, actualizado=now() where id=1;
  if not found then insert into app_version(id,codigo,nombre,url,notas) values(1,p_codigo,p_nombre,p_url,p_notas); end if;
  return json_build_object('ok',true);
end;$$;


-- =====================================================================
-- 12. PERMISOS: la llave pública (anon/authenticated) solo puede ejecutar
--     estas funciones. NOTA: zorro_bootstrap_admin NO está aquí a
--     propósito — se mantiene fuera del alcance de la llave pública para
--     que nadie pueda crear un admin desde afuera.
-- =====================================================================

-- Panel (sesión de admin/revendedor)
grant execute on function
  zorro_needs_setup(),
  zorro_login(text,text),
  zorro_logout(text),
  zorro_state(text),
  zorro_add_reseller(text,text,text,text,boolean,int,text),
  zorro_add_credits(text,uuid,int),
  zorro_set_credit_mode(text,uuid,boolean,int),
  zorro_toggle_reseller(text,uuid),
  zorro_reset_pass(text,uuid,text),
  zorro_gen_voucher(text,int),
  zorro_approve_recharge(text,uuid,int),
  zorro_reject_recharge(text,uuid),
  zorro_pedir_recarga(text,int,text),
  zorro_canjear_voucher(text,text),
  zorro_add_deco(text,text,text,uuid),
  zorro_deco_approve(text,uuid),
  zorro_deco_desbloquear(text,uuid,text),
  zorro_deco_set(text,uuid,text),
  zorro_deco_repair(text,uuid),
  zorro_deco_rename(text,uuid,text),
  zorro_del_deco(text,uuid),
  zorro_deco_orden(text,uuid,text,jsonb),
  zorro_deco_watch(text,uuid),
  zorro_deco_screen_get(text,uuid),
  zorro_deco_input(text,uuid,text,int,int,text),
  zorro_deco_apps(text,uuid),
  zorro_deco_historial(text,uuid),
  zorro_logs(text,uuid),
  zorro_app_add(text,text,text,text,text),
  zorro_app_toggle(text,uuid),
  zorro_app_del(text,uuid),
  zorro_apps(),
  zorro_apps(text),
  zorro_app_version(),
  zorro_set_app_version(text,int,text,text,text)
to anon, authenticated;

-- Deco / APK
grant execute on function
  zorro_deco_register(text,text,text),
  zorro_deco_heartbeat(text,jsonb),
  zorro_deco_poll(text),
  zorro_deco_report(text,uuid,boolean,text),
  zorro_deco_screen(text,text),
  zorro_deco_log(text,text,text),
  zorro_deco_apps_report(text,jsonb)
to anon, authenticated;

-- Asegurar que la llave pública NO puede crear admins:
revoke execute on function zorro_bootstrap_admin(text,text) from public, anon, authenticated;


-- =====================================================================
-- 13. STORAGE (bucket 'apps' con los APK)
-- =====================================================================
--  El bucket 'apps' es PÚBLICO solo para lectura: los decos descargan el
--  APK por la URL pública. Las SUBIDAS / reemplazos / borrados NO están
--  abiertos a la llave pública: storage.objects tiene RLS activo y SIN
--  políticas para anon/authenticated, así que únicamente el panel de
--  Supabase (service_role) puede subir APKs.
--
--  La vieja política de subida abierta (zorro_apps_insert / _update de
--  migration5) queda ANULADA a propósito por seguridad:
drop policy if exists zorro_apps_insert on storage.objects;
drop policy if exists zorro_apps_update on storage.objects;
-- Para subir un APK: Supabase → Storage → bucket 'apps' → Upload.
-- =====================================================================
