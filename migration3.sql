-- ============== ZORRO · MONITOREO + TIENDA ==============

-- ===== Tabla de apps de la tienda =====
create table if not exists apps (
  id uuid primary key default gen_random_uuid(),
  nombre text not null,
  paquete text,
  url text not null,
  descripcion text,
  orden int default 0,
  activa boolean default true,
  creado timestamptz default now()
);
alter table apps enable row level security;
revoke all on apps from anon, authenticated;

-- ===== zorro_state: ahora incluye telemetría y la lista de apps (admin) =====
create or replace function zorro_state(p_token text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin
  s:=_zorro_auth(p_token);
  if s.rol='admin' then
    return json_build_object(
      'role','admin','name',s.nombre,
      'resellers',(select coalesce(json_agg(x),'[]'::json) from (select id,nombre,usuario,ilimitado,creditos,nivel,estado,codigo,creado from resellers order by creado) x),
      'decos',(select coalesce(json_agg(x),'[]'::json) from (select id,mac,operador,reseller_id,estado,cobrado,vivo,ultimo_latido,telemetria,creado from decos order by creado) x),
      'recargas',(select coalesce(json_agg(x),'[]'::json) from (select id,reseller_id,monto,referencia,estado,acreditado,creado from recargas order by creado desc) x),
      'vouchers',(select coalesce(json_agg(x),'[]'::json) from (select id,codigo,creditos,usado,usado_por,creado from vouchers order by creado desc) x),
      'accesos',(select coalesce(json_agg(x),'[]'::json) from (select nombre,rol,creado from accesos order by creado desc limit 60) x),
      'apps',(select coalesce(json_agg(x),'[]'::json) from (select id,nombre,paquete,url,descripcion,activa,creado from apps order by orden,creado) x)
    );
  else
    return json_build_object(
      'role','reseller','name',s.nombre,
      'me',(select json_build_object('id',id,'nombre',nombre,'creditos',creditos,'ilimitado',ilimitado,'nivel',nivel,'estado',estado) from resellers where id=s.user_id),
      'decos',(select coalesce(json_agg(x),'[]'::json) from (select id,mac,operador,reseller_id,estado,cobrado,vivo,ultimo_latido,telemetria,creado from decos where reseller_id=s.user_id order by creado) x),
      'recargas',(select coalesce(json_agg(x),'[]'::json) from (select id,reseller_id,monto,referencia,estado,acreditado,creado from recargas where reseller_id=s.user_id order by creado desc) x)
    );
  end if;
end;$$;

-- ===== Admin: gestionar apps de la tienda =====
create or replace function zorro_app_add(p_token text,p_nombre text,p_paquete text,p_url text,p_descripcion text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  insert into apps(nombre,paquete,url,descripcion) values(p_nombre,p_paquete,p_url,p_descripcion);
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_app_toggle(p_token text,p_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  update apps set activa=not activa where id=p_id;
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_app_del(p_token text,p_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin s:=_zorro_auth(p_token); if s.rol<>'admin' then raise exception 'FORBIDDEN'; end if;
  delete from apps where id=p_id;
  return json_build_object('ok',true);
end;$$;

-- ===== Público: la tienda del deco pide las apps activas =====
create or replace function zorro_apps()
returns json language sql security definer set search_path=public,extensions,pg_temp as $$
  select coalesce(json_agg(x),'[]'::json) from
    (select nombre,paquete,url,descripcion from apps where activa order by orden,creado) x;
$$;

-- ===== Permisos =====
grant execute on function
  zorro_app_add(text,text,text,text,text),
  zorro_app_toggle(text,uuid),
  zorro_app_del(text,uuid),
  zorro_apps()
to anon, authenticated;
