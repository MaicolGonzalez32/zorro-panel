-- ================= ZORRO · BLINDAJE (RLS + RPC) =================
create extension if not exists pgcrypto with schema extensions;

-- Sesiones (tokens de login)
create table if not exists sesiones (
  token text primary key,
  user_id uuid,
  rol text,
  nombre text,
  creado timestamptz default now(),
  expira timestamptz default now() + interval '30 days'
);

-- 1) Activar RLS en TODAS las tablas (sin políticas = nadie entra con la llave)
alter table admins    enable row level security;
alter table resellers enable row level security;
alter table decos     enable row level security;
alter table ordenes   enable row level security;
alter table vouchers  enable row level security;
alter table recargas  enable row level security;
alter table accesos   enable row level security;
alter table sesiones  enable row level security;

-- 2) Quitar acceso directo de la llave pública a las tablas
revoke all on admins, resellers, decos, ordenes, vouchers, recargas, accesos, sesiones from anon, authenticated;

-- ===== Helper: validar token =====
create or replace function _zorro_auth(p_token text)
returns sesiones language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin
  select * into s from sesiones where token=p_token and expira>now();
  if not found then raise exception 'AUTH'; end if;
  return s;
end;$$;
revoke all on function _zorro_auth(text) from public, anon, authenticated;

-- ===== ¿Falta crear el super admin? =====
create or replace function zorro_needs_setup()
returns boolean language sql security definer set search_path=public,extensions,pg_temp as $$
  select (select count(*) from admins)=0;
$$;

-- ===== Login (bcrypt) =====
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

-- ===== Crear super admin (solo si no existe ninguno) =====
create or replace function zorro_bootstrap_admin(p_usuario text, p_password text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
begin
  if (select count(*) from admins)>0 then raise exception 'YA_EXISTE'; end if;
  insert into admins(usuario,pass_hash) values(p_usuario, crypt(p_password, gen_salt('bf')));
  return zorro_login(p_usuario,p_password);
end;$$;

-- ===== Cerrar sesión =====
create or replace function zorro_logout(p_token text)
returns void language sql security definer set search_path=public,extensions,pg_temp as $$
  delete from sesiones where token=p_token;
$$;

-- ===== Estado (lo que el usuario puede ver, filtrado por rol) =====
create or replace function zorro_state(p_token text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin
  s:=_zorro_auth(p_token);
  if s.rol='admin' then
    return json_build_object(
      'role','admin','name',s.nombre,
      'resellers',(select coalesce(json_agg(x),'[]'::json) from (select id,nombre,usuario,ilimitado,creditos,nivel,estado,codigo,creado from resellers order by creado) x),
      'decos',(select coalesce(json_agg(x),'[]'::json) from (select id,mac,operador,reseller_id,estado,cobrado,vivo,ultimo_latido,creado from decos order by creado) x),
      'recargas',(select coalesce(json_agg(x),'[]'::json) from (select id,reseller_id,monto,referencia,estado,acreditado,creado from recargas order by creado desc) x),
      'vouchers',(select coalesce(json_agg(x),'[]'::json) from (select id,codigo,creditos,usado,usado_por,creado from vouchers order by creado desc) x),
      'accesos',(select coalesce(json_agg(x),'[]'::json) from (select nombre,rol,creado from accesos order by creado desc limit 60) x)
    );
  else
    return json_build_object(
      'role','reseller','name',s.nombre,
      'me',(select json_build_object('id',id,'nombre',nombre,'creditos',creditos,'ilimitado',ilimitado,'nivel',nivel,'estado',estado) from resellers where id=s.user_id),
      'decos',(select coalesce(json_agg(x),'[]'::json) from (select id,mac,operador,reseller_id,estado,cobrado,vivo,creado from decos where reseller_id=s.user_id order by creado) x),
      'recargas',(select coalesce(json_agg(x),'[]'::json) from (select id,reseller_id,monto,referencia,estado,acreditado,creado from recargas where reseller_id=s.user_id order by creado desc) x)
    );
  end if;
end;$$;

-- ===== Acciones admin =====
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

-- ===== Decos =====
create or replace function zorro_add_deco(p_token text,p_mac text,p_operador text,p_reseller_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; rid uuid; est text;
begin s:=_zorro_auth(p_token);
  if s.rol='reseller' then rid:=s.user_id; est:='pendiente'; else rid:=p_reseller_id; est:='autorizado'; end if;
  insert into decos(mac,operador,reseller_id,estado,cobrado,vivo) values(p_mac,p_operador,rid,est,false,'ok');
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_deco_authorize(p_token text,p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos; r resellers;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if not d.cobrado and d.reseller_id is not null then
    select * into r from resellers where id=d.reseller_id;
    if found and not r.ilimitado then
      if coalesce(r.creditos,0) < 1 then raise exception 'SIN_CREDITOS'; end if;
      update resellers set creditos=creditos-1 where id=r.id;
    end if;
    update decos set estado='autorizado', cobrado=true where id=p_deco_id;
  else
    update decos set estado='autorizado' where id=p_deco_id;
  end if;
  insert into ordenes(deco_id,tipo,estado) values(p_deco_id,'desbloquear','pendiente');
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_deco_set(p_token text,p_deco_id uuid,p_estado text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  update decos set estado=p_estado where id=p_deco_id;
  if p_estado='bloqueado' then insert into ordenes(deco_id,tipo,estado) values(p_deco_id,'bloquear','pendiente'); end if;
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_deco_repair(p_token text,p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin s:=_zorro_auth(p_token);
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol='reseller' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  insert into ordenes(deco_id,tipo,estado) values(p_deco_id,'reparar','pendiente');
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_del_deco(p_token text,p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  delete from decos where id=p_deco_id;
  return json_build_object('ok',true);
end;$$;

-- ===== Acciones revendedor =====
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

-- ===== Permisos: la llave pública solo puede llamar estas funciones =====
grant execute on function
  zorro_needs_setup(),
  zorro_login(text,text),
  zorro_bootstrap_admin(text,text),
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
  zorro_add_deco(text,text,text,uuid),
  zorro_deco_authorize(text,uuid),
  zorro_deco_set(text,uuid,text),
  zorro_deco_repair(text,uuid),
  zorro_del_deco(text,uuid),
  zorro_pedir_recarga(text,int,text),
  zorro_canjear_voucher(text,text)
to anon, authenticated;
